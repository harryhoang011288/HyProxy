using System.Security.Cryptography.X509Certificates;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Proxying;
using ReverseProxy.Tls;
using ReverseProxy.Waf;

namespace ReverseProxy.Admin;

// Capture each site's health once per poll. JSON serialization can happen after another probe completes.
internal readonly record struct SiteHealth(SiteConfig Site, IReadOnlyDictionary<string, ServerState> States)
{
    public static SiteHealth[] Capture(ProxyServer server, ProxyConfig config)
    {
        if (config.Sites.Count == 0) return [];
        var health = new SiteHealth[config.Sites.Count];
        for (var i = 0; i < health.Length; i++)
        {
            var site = config.Sites[i];
            health[i] = new SiteHealth(site, server.Proxy.ServersOf(site.Name));
        }
        return health;
    }
}

internal sealed class StatusApi(ProxyServer server, TimeProvider time)
{
    private const int MaxRequests = 200;

    public object Live(long after = 0)
    {
        var snapshot = server.Store.Current;
        var routes = server.Proxy.RouteStatus(snapshot);
        var traffic = server.Monitor.Snapshot(after, MaxRequests);
        var now = traffic.Now;
        var metrics = traffic.Metrics;
        var health = SiteHealth.Capture(server, snapshot.Config);
        return new
        {
            Now = now,
            RuntimeVersion = Environment.Version.ToString(),
            Memory = new
            {
                TotalAllocatedBytes = GC.GetTotalAllocatedBytes(precise: false),
                ManagedBytes = GC.GetTotalMemory(forceFullCollection: false),
                LastGcHeapBytes = GC.GetGCMemoryInfo().HeapSizeBytes,
                Collections = new[] { GC.CollectionCount(0), GC.CollectionCount(1), GC.CollectionCount(2) },
            },
            server.Monitor.Started,
            traffic.InProgress,
            snapshot.Version,
            Routes = routes,
            Inspection = CoreRules.Status(snapshot.Config),
            Sync = server.Store.SyncStatus,
            Metrics = new { Live = new { metrics.Live.Countries, metrics.Live.Reloading }, metrics.Hour, metrics.Day },
            History = metrics.Live.Counts,
            traffic.Requests,
            Refused = server.Refused.Latest(snapshot.Active.AllowedClients.Contains, 8),
            Ports = server.Ports.Select(port => new { port.Name, Wanted = port.Wanted?.Port, Open = port.Open?.Port, port.Problem, port.Warning }),
            Sites = health.Select(site => DescribeSite(site, now)),
            Notices = Notices.Find(server, now, snapshot, routes, health),
            LogFolder = server.Paths.TrafficLogs,
            ConfigFile = server.Paths.Config,
        };
    }

    private object DescribeSite(SiteHealth health, DateTimeOffset now)
    {
        var (site, states) = health;
        return new
        {
            site.Name,
            Servers = site.Servers.Select(item =>
            {
                var state = states.GetValueOrDefault(item.Address);
                return new
                {
                    item.Address,
                    item.Enabled,
                    State = item.Enabled ? state?.State ?? "unknown" : "off",
                    state?.Problem,
                    Active = state?.Active ?? 0,
                    WindowsSignIn = state?.AsksForWindowsSignIn ?? false,
                };
            }),
            Certificates = site.Hosts.Where(host => host != "*").Select(host => server.Certificates.Find(host) is { } entry
                ? new { Host = host, Found = true, Expires = (DateTime?)entry.Certificate.NotAfter.ToUniversalTime(), Soon = CertificateExpiry.ExpiresSoon(entry, now), entry.Trusted }
                : new { Host = host, Found = false, Expires = (DateTime?)null, Soon = false, Trusted = false }),
        };
    }

    public object Certificates()
    {
        server.Certificates.Refresh();
        var now = time.GetUtcNow();
        var hosts = server.Store.Current.Config.Sites.SelectMany(site => site.Hosts).Where(host => host != "*").Distinct().ToList();
        return new
        {
            server.Certificates.StoreError,
            Items = server.Certificates.All.OrderBy(entry => entry.Certificate.NotAfter).Select(entry => new
            {
                entry.Names,
                Issuer = entry.Certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: true),
                Expires = entry.Certificate.NotAfter.ToUniversalTime(),
                Valid = entry.IsValidAt(now),
                Soon = CertificateExpiry.ExpiresSoon(entry, now),
                entry.Trusted,
                entry.Problem,
                entry.Certificate.Thumbprint,
                UsedFor = hosts.Where(host => server.Certificates.Find(host) == entry),
            }),
        };
    }
}
