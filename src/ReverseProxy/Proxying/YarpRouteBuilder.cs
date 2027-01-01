using System.Net;
using ReverseProxy.Access;
using ReverseProxy.Config;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Health;
using Yarp.ReverseProxy.LoadBalancing;
using Yarp.ReverseProxy.SessionAffinity;

namespace ReverseProxy.Proxying;

/// <summary>Build one YARP cluster per site and one route per host for this activation.</summary>
internal static class YarpRouteBuilder
{
    private const string RevisionKey = "revision";

    public static (IReadOnlyList<RouteConfig> Routes, IReadOnlyList<ClusterConfig> Clusters) Build(
        IReadOnlyList<SiteConfig> sites, string revision) =>
        ([.. sites.SelectMany(site => site.Hosts.Select(host => ToRoute(site, host, revision)))],
         [.. sites.Select(ToCluster)]);

    public static bool Owns(RouteConfig route, string revision) => route.Metadata?.GetValueOrDefault(RevisionKey) == revision;

    private static RouteConfig ToRoute(SiteConfig site, string host, string revision) => new()
    {
        RouteId = $"{site.Name} {host}",
        ClusterId = site.Name,
        // The best host name wins before paths are compared. Without this, "*" with the
        // path /api would beat app.example.com with the path /.
        Order = new HostPattern(host).Order,
        Match = new RouteMatch { Path = site.Path == "/" ? "/{**rest}" : site.Path + "/{**rest}" },
        Metadata = new Dictionary<string, string> { [SiteHostPolicy.HostKey] = host, [RevisionKey] = revision },
        Transforms = site.StripPath ? [new Dictionary<string, string> { ["PathRemovePrefix"] = site.Path }] : null,
    };

    private static ClusterConfig ToCluster(SiteConfig site) => new()
    {
        ClusterId = site.Name,
        Metadata = HealthProbe.Metadata(site),
        LoadBalancingPolicy = site.LoadBalancing switch
        {
            LoadBalancing.LeastBusy => LoadBalancingPolicies.LeastRequests,
            LoadBalancing.FirstAvailable => FirstAvailablePolicy.PolicyName,
            _ => LoadBalancingPolicies.RoundRobin,
        },
        SessionAffinity = !site.StickySessions ? null : new SessionAffinityConfig
        {
            Enabled = true,
            Policy = SessionAffinityConstants.Policies.HashCookie,
            FailurePolicy = SessionAffinityConstants.FailurePolicies.Redistribute,
            AffinityKeyName = CookieName(site.Name),
        },
        HealthCheck = new HealthCheckConfig
        {
            // If every server looks down, try them anyway: a wrong check page must not take a working site offline.
            AvailableDestinationsPolicy = HealthCheckConstants.AvailableDestinations.HealthyOrPanic,
            Active = new ActiveHealthCheckConfig
            {
                Enabled = site.HealthCheck.Enabled,
                Interval = TimeSpan.FromSeconds(site.HealthCheck.IntervalSeconds),
                Timeout = TimeSpan.FromSeconds(Math.Min(5, site.HealthCheck.IntervalSeconds)),
                Policy = ServerHealth.PolicyName,
                Path = site.HealthCheck.Path.Split('?', 2)[0],
                Query = site.HealthCheck.Path.Split('?', 2) is [_, var query] ? "?" + query : null,
            },
            Passive = new PassiveHealthCheckConfig { Enabled = true, Policy = ServerHealth.PolicyName },
        },
        HttpClient = new HttpClientConfig
        {
            // Older files can request the retired exception. Always use platform certificate validation.
            DangerousAcceptAnyServerCertificate = false,
            // Latin-1 maps every byte to one character and back, so unusual header bytes
            // (file names with accents, for example) pass through unchanged.
            RequestHeaderEncoding = "latin1",
            ResponseHeaderEncoding = "latin1",
        },
        HttpRequest = new ForwarderRequestConfig
        {
            ActivityTimeout = TimeSpan.FromSeconds(site.TimeoutSeconds),
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        },
        Destinations = site.Servers.Where(server => server.Enabled).Select((server, i) => (server, i)).ToDictionary(
            item => item.server.Address,
            item => new DestinationConfig
            {
                Address = item.server.Address,
                // Health checks ask for the site's own name, as visitors do. IIS needs it to pick the right site.
                Host = HealthProbe.HostFor(site),
                Metadata = new Dictionary<string, string> { [FirstAvailablePolicy.PositionKey] = item.i.ToString() },
            },
            StringComparer.OrdinalIgnoreCase),
    };

    /// <summary>Each site needs its own cookie, because a browser sends cookies to every site on the same host name.</summary>
    private static string CookieName(string site) =>
        "ProxyServer." + Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(site)))[..8];
}
