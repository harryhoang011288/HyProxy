using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;
using ReverseProxy.Admin;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

/// <summary>The complete program, running in this process with its own folder and free ports.</summary>
internal sealed class TestProxy : IAsyncDisposable
{
    public const string Password = "correct horse battery";
    private readonly ILoggerFactory _loggers;
    private readonly DirectoryInfo _folder;
    private bool _stopped;

    private TestProxy(DirectoryInfo folder, TimeProvider time, Action<ILoggingBuilder>? configureLogging)
    {
        _folder = folder;
        var events = new EventBuffer(time);
        _loggers = LoggerFactory.Create(logging =>
        {
            logging.AddProvider(events).SetMinimumLevel(LogLevel.Warning).AddFilter("ReverseProxy", LogLevel.Information);
            configureLogging?.Invoke(logging);
        });
        Server = new ProxyServer(new AppPaths(folder.FullName), events, _loggers, time, StoreLocation.CurrentUser);
    }

    public ProxyServer Server { get; }
    public int HttpPort => Server.Http.Open!.Port;
    public int HttpsPort => Server.Https.Open!.Port;
    public int AdminPort => Server.AdminPage.Open!.Port;
    public string Folder => _folder.FullName;

    /// <summary>A config with free ports and a client list that lets the tests in.</summary>
    public static ProxyConfig Config(params SiteConfig[] sites) => new()
    {
        Listen = new ListenSettings { HttpPort = TestPorts.Next(), HttpsPort = TestPorts.Next(), AdminPort = TestPorts.Next() },
        AllowedClients = ["127.0.0.1", "::1"],
        Sites = sites,
    };

    public static ProxyConfig LoopbackConfig(params SiteConfig[] sites)
    {
        var config = Config(sites);
        return config with { Listen = config.Listen with { Address = "127.0.0.1" } };
    }

    public static SiteConfig Site(string name, params string[] servers) => new()
    {
        Name = name,
        Hosts = [$"{name}.example.com"],
        Servers = [.. servers.Select(server => new ServerConfig { Address = server })],
        HealthCheck = new HealthCheckSettings { IntervalSeconds = 2 },
    };

    public static async Task<TestProxy> StartAsync(ProxyConfig config, TimeProvider? time = null, Action<DirectoryInfo>? prepare = null,
        Action<ILoggingBuilder>? configureLogging = null)
    {
        var folder = Directory.CreateTempSubdirectory("proxytest-");
        await File.WriteAllBytesAsync(Path.Combine(folder.FullName, "config.json"), ConfigJson.Write(config));
        new AdminPassword(new AppPaths(folder.FullName)).Set(Password);
        prepare?.Invoke(folder);
        var proxy = new TestProxy(folder, time ?? TimeProvider.System, configureLogging);
        await proxy.Server.StartAsync(CancellationToken.None);
        return proxy;
    }

    /// <summary>Changes the settings the way the admin page does.</summary>
    public void Change(Func<ProxyConfig, ProxyConfig> change)
    {
        var current = Server.Store.Current;
        var result = Server.Store.Save(change(current.Config), current.Version);
        Assert.Empty(result.Problems);
        Assert.False(result.Outdated);
    }

    /// <summary>
    /// A browser that finds every host name at the proxy. The from address can be any 127.x.x.x,
    /// which makes it possible to play several visitors.
    /// </summary>
    public HttpClient Client(string from = "127.0.0.1", bool cookies = false) =>
        new(new OneKindOfError(Handler(from, cookies))) { Timeout = TimeSpan.FromSeconds(30) };

    public SocketsHttpHandler Handler(string from = "127.0.0.1", bool cookies = false) => new()
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = cookies,
        SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        ConnectCallback = async (context, token) =>
        {
            var address = IPAddress.Parse(from);
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            socket.Bind(new IPEndPoint(address, 0));
            var loopback = address.AddressFamily == AddressFamily.InterNetwork ? IPAddress.Loopback : IPAddress.IPv6Loopback;
            await socket.ConnectAsync(loopback, context.DnsEndPoint.Port, token);
            return new NetworkStream(socket, ownsSocket: true);
        },
    };

    public string Url(string host, string path = "/") => $"http://{host}:{HttpPort}{path}";

    public string SecureUrl(string host, string path = "/") => $"https://{host}:{HttpsPort}{path}";

    /// <summary>Waits until a request with these properties is in the traffic list.</summary>
    public Task<TrafficRecord> LoggedAsync(Func<TrafficRecord, bool> match) =>
        Eventually.GetAsync(() => Server.Monitor.After(0, 1000).FirstOrDefault(match));

    public bool HasEvent(string text) => Server.Events.Latest.Any(item => item.Message.Contains(text));

    public async Task StopAsync()
    {
        if (!_stopped)
        {
            _stopped = true;
            await Server.StopAsync(CancellationToken.None);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync();
        await Server.DisposeAsync();
        _loggers.Dispose();
        _folder.Delete(recursive: true);
    }
}

/// <summary>
/// Visitors who are not allowed in are cut off. If that happens in the very moment they connect,
/// .NET throws a bare SocketException instead of the usual HttpRequestException.
/// </summary>
internal sealed class OneKindOfError(HttpMessageHandler inner) : DelegatingHandler(inner)
{
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        try
        {
            return await base.SendAsync(request, cancellationToken);
        }
        catch (SocketException ex)
        {
            throw new HttpRequestException(HttpRequestError.ConnectionError, ex.Message, ex);
        }
    }
}

internal static class Eventually
{
    public static async Task TrueAsync(Func<bool> condition, int seconds = 15)
    {
        for (var i = 0; i < seconds * 50; i++)
        {
            if (condition())
            {
                return;
            }

            await Task.Delay(20);
        }

        Assert.Fail($"Did not happen within {seconds} seconds.");
    }

    public static async Task<T> GetAsync<T>(Func<T?> get, int seconds = 15) where T : class
    {
        T? result = null;
        await TrueAsync(() => (result = get()) is not null, seconds);
        return result!;
    }
}
