using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using ReverseProxy.Admin;
using ReverseProxy.Config;
using ReverseProxy.Proxying;
using ReverseProxy.Tls;
using ReverseProxy.Traffic;
using ReverseProxy.Waf;

namespace ReverseProxy.Hosting;

/// <summary>The whole program: puts the parts together, starts and stops them.</summary>
public sealed class ProxyServer : IAsyncDisposable
{
    /// <summary>How long downloads and other open requests get to finish when the service stops.</summary>
    private static readonly TimeSpan DrainTime = TimeSpan.FromSeconds(10);

    private readonly TimeProvider _time;
    private readonly ILogger _log;
    private readonly Port _admin = new("Admin page");
    private readonly Port _adminIpv6 = new("Admin page over IPv6", quiet: true);
    private readonly AdminPassword _password;
    private readonly CancellationTokenSource _stopping = new();
    private readonly Lock _lifetime = new();
    private readonly Task _preparation;
    private Task _background = Task.CompletedTask;
    private TaskCompletionSource? _startup;
    private Task? _shutdown;
    private Task? _disposal;
    private bool _proxyStarting;
    private bool _adminStarting;

    /// <param name="certificateStore">The computer's own store on a server; tests use the current user's.</param>
    public ProxyServer(AppPaths paths, EventBuffer events, ILoggerFactory loggerFactory, TimeProvider time,
        StoreLocation certificateStore = StoreLocation.LocalMachine)
    {
        _time = time;
        _log = loggerFactory.CreateLogger<ProxyServer>();
        Port[] listeners = [Http, Https, _admin, _adminIpv6];
        foreach (var listener in listeners)
        {
            listener.Group = listeners;
        }
        Paths = paths;
        Events = events;
        Store = new ConfigStore(paths, loggerFactory.CreateLogger<ConfigStore>(), time);
        // Build the private rule engine while the two web hosts are constructed. Neither
        // listener can start until preparation finishes, even if construction is faster.
        _preparation = CoreRules.PrepareForStartupAsync(Store.Current.Config, _log);
        Certificates = new CertificateCatalog(certificateStore, time, loggerFactory.CreateLogger<CertificateCatalog>());
        Monitor = new TrafficMonitor(time);
        Refused = new RefusedClients(time);
        TrafficLog = new TrafficLog(paths, Store, time, loggerFactory.CreateLogger<TrafficLog>());
        Proxy = new ProxyApp(Http, Https, Store, Certificates, Monitor, TrafficLog, Refused, time, loggerFactory);
        _password = new AdminPassword(paths);
        Admin = new AdminApp(this, _admin, _adminIpv6, _password, time, loggerFactory);
    }

    public static string Version { get; } = typeof(ProxyServer).Assembly.GetName().Version!.ToString(3);

    public AppPaths Paths { get; }
    public EventBuffer Events { get; }
    public ConfigStore Store { get; }
    public CertificateCatalog Certificates { get; }
    public TrafficMonitor Monitor { get; }
    public TrafficLog TrafficLog { get; }
    public RefusedClients Refused { get; }
    public Port Http { get; } = new("HTTP");
    public Port Https { get; } = new("HTTPS");
    public Port AdminPage => _admin;
    public IReadOnlyList<Port> Ports => [Http, Https, _admin];
    internal ProxyApp Proxy { get; }
    internal AdminApp Admin { get; }

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        lock (_lifetime)
        {
            if (_startup is not null || _shutdown is not null)
            {
                throw new InvalidOperationException("A proxy server can only be started once.");
            }
            _startup = new(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        var running = false;
        try
        {
            using var startup = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _stopping.Token);
            var token = startup.Token;
            // CancelAsync marks its own token immediately, but linked callbacks can run later.
            void CheckCancellation()
            {
                _stopping.Token.ThrowIfCancellationRequested();
                cancellationToken.ThrowIfCancellationRequested();
            }

            CheckCancellation();
            await _preparation;
            CheckCancellation();
            SetPorts(Store.Current);
            Store.Changed += SetPorts;

            _proxyStarting = true;
            await Proxy.StartAsync(token);
            CheckCancellation();
            _adminStarting = true;
            await Admin.StartAsync(token);
            CheckCancellation();
            _background = Task.WhenAll(Store.WatchAsync(), Certificates.WatchAsync(), RemindOfExpiryAsync(), ReportTrafficLossAsync());

            AppEvents.TryWrite(() => _log.LogInformation(AppEvents.Started,
                "ReverseProxy {Version} started. Admin page: http://localhost:{Port}",
                Version, _admin.Open?.Port ?? Store.Current.Config.Listen.AdminPort));
            if (!_password.IsSet)
            {
                AppEvents.TryWrite(() =>
                    _log.LogWarning("The admin page has no password yet. Run \"ReverseProxy.exe set-password\" as an administrator."));
            }
            running = true;
        }
        finally
        {
            // Shutdown must know which hosts were started before it can drain them. Signal it
            // before joining cleanup, including when startup itself failed or was cancelled.
            _startup.SetResult();
            if (!running) await StopAsync(CancellationToken.None);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken)
    {
        lock (_lifetime)
        {
            return _shutdown ??= ShutdownAsync(cancellationToken);
        }
    }

    private async Task ShutdownAsync(CancellationToken cancellationToken)
    {
        if (_startup is { Task.IsCompleted: false } pending)
        {
            await _stopping.CancelAsync();
            await pending.Task;
        }

        Store.Changed -= SetPorts;
        using var drain = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        drain.CancelAfter(DrainTime);
        try
        {
            await Task.WhenAll(_proxyStarting ? Proxy.StopAsync(drain.Token) : Task.CompletedTask,
                _adminStarting ? Admin.StopAsync(drain.Token) : Task.CompletedTask);
        }
        finally
        {
            await _stopping.CancelAsync();
            Store.Dispose();
            Certificates.Dispose();
            await Task.WhenAll(_preparation, _background, TrafficLog.StopAsync(cancellationToken));
        }

        AppEvents.TryWrite(() => _log.LogInformation(AppEvents.Stopped, "ReverseProxy stopped."));
    }

    public ValueTask DisposeAsync()
    {
        lock (_lifetime)
        {
            return new ValueTask(_disposal ??= DisposeResourcesAsync());
        }
    }

    private async Task DisposeResourcesAsync()
    {
        try
        {
            await StopAsync(CancellationToken.None);
        }
        finally
        {
            _stopping.Dispose();
            await Task.WhenAll(Proxy.DisposeAsync().AsTask(), Admin.DisposeAsync().AsTask());
        }
    }

    private void SetPorts(ConfigSnapshot snapshot)
    {
        var listen = snapshot.Config.Listen;
        Http.Set(Port.EndPointFor(listen.Address, listen.HttpPort));
        Https.Set(Port.EndPointFor(listen.Address, listen.HttpsPort));
        _admin.Set(new IPEndPoint(IPAddress.Loopback, listen.AdminPort));
        _adminIpv6.Set(new IPEndPoint(IPAddress.IPv6Loopback, listen.AdminPort));
    }

    // Report loss off the request path, even if the writer itself is stuck. Include the final partial minute.
    private async Task ReportTrafficLossAsync()
    {
        long reported = 0;
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1), _time);
        try
        {
            while (await timer.WaitForNextTickAsync(_stopping.Token))
            {
                Report();
            }
        }
        catch (OperationCanceledException) when (_stopping.IsCancellationRequested)
        {
            Report();
        }

        void Report()
        {
            var total = TrafficLog.Dropped;
            if (total > reported)
            {
                AppEvents.TryWrite(() => _log.LogWarning(AppEvents.TrafficDropped,
                    "The traffic log queue filled. {Count} more records were dropped.", total - reported));
                reported = total;
            }
        }
    }

    /// <summary>Writes to the event log once a day while a certificate that is in use is about to expire.</summary>
    private async Task RemindOfExpiryAsync()
    {
        try
        {
            while (true)
            {
                var hosts = Store.Current.Config.Sites.SelectMany(site => site.Hosts).Distinct();
                foreach (var (host, certificate) in hosts.Select(host => (host, Certificates.Find(host))))
                {
                    if (certificate is not null && CertificateExpiry.ExpiresSoon(certificate, _time.GetUtcNow()))
                    {
                        AppEvents.TryWrite(() => _log.LogWarning(AppEvents.CertificateExpiring,
                            "The certificate for {Host} expires on {Date:yyyy-MM-dd}.", host, certificate.Certificate.NotAfter));
                    }
                }

                await Task.Delay(TimeSpan.FromDays(1), _time, _stopping.Token);
            }
        }
        catch (OperationCanceledException)
        {
            // Stopping.
        }
    }
}
