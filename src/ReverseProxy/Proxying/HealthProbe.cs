using ReverseProxy.Config;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Health;
using Yarp.ReverseProxy.Model;

namespace ReverseProxy.Proxying;

/// <summary>The dashboard and the periodic check must ask the same backend for the same page.</summary>
internal sealed class HealthProbe : IProbingRequestFactory
{
    private const string HeaderPrefix = "probe-header:";
    private const string Strict = "probe-strict";

    public static string? HostFor(SiteConfig site) => site.SendOriginalHost
        ? site.Hosts.FirstOrDefault(host => !host.StartsWith('*')) : null;

    // These settings are part of the YARP cluster so an edit also triggers an immediate probe.
    public static IReadOnlyDictionary<string, string> Metadata(SiteConfig site)
    {
        var metadata = site.RequestHeaders.ToDictionary(pair => HeaderPrefix + pair.Key, pair => pair.Value);
        metadata[Strict] = site.HealthCheck.RequireSuccess.ToString();
        metadata["probe-host"] = HostFor(site) ?? "";
        // Clearing the legacy exception should immediately recheck the site, even though TLS is always verified.
        metadata["probe-legacy-accept-any-certificate"] = site.AcceptAnyCertificate.ToString();
        return metadata;
    }

    public static bool SamePolicy(ClusterConfig? before, ClusterConfig after) =>
        ReferenceEquals(before, after) ||
        (before is not null && before.HttpClient == after.HttpClient && before.HealthCheck?.Active == after.HealthCheck?.Active &&
         before.Metadata!.Count == after.Metadata!.Count &&
         before.Metadata.All(pair => after.Metadata.GetValueOrDefault(pair.Key) == pair.Value));

    public static bool IsCurrent(HttpResponseMessage? response, ClusterConfig cluster, Exception? error = null) =>
        response is null
            ? error is ProbeFailure failure && SamePolicy(failure.Policy, cluster)
            : response.RequestMessage is ProbeRequest request && SamePolicy(request.Policy, cluster);

    // YARP reports only the exception when a check fails before receiving headers.
    // Carry the original policy through that path without changing ordinary forwarding errors.
    private sealed class ProbeRequest(string url, ClusterConfig? policy) : HttpRequestMessage(HttpMethod.Get, url)
    {
        public ClusterConfig? Policy { get; } = policy;
    }

    internal sealed class ProbeFailure(ClusterConfig policy, Exception cause) : Exception("Health check failed.", cause)
    {
        public ClusterConfig Policy { get; } = policy;
    }

    internal sealed class ProbeHandler(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            request is ProbeRequest { Policy: { } policy }
                ? SendProbeAsync(request, policy, cancellationToken)
                : base.SendAsync(request, cancellationToken);

        private async Task<HttpResponseMessage> SendProbeAsync(HttpRequestMessage request, ClusterConfig policy,
            CancellationToken cancellationToken)
        {
            try
            {
                return await base.SendAsync(request, cancellationToken);
            }
            catch (Exception error)
            {
                throw new ProbeFailure(policy, error);
            }
        }
    }

    public static bool RequireSuccess(ClusterConfig cluster) => cluster.Metadata?[Strict] == bool.TrueString;

    public static bool IsUp(HttpResponseMessage response, bool requireSuccess) =>
        requireSuccess ? response.IsSuccessStatusCode : (int)response.StatusCode < 500;

    public HttpRequestMessage CreateRequest(ClusterModel cluster, DestinationModel destination)
    {
        var check = cluster.Config.HealthCheck!.Active!;
        var server = destination.Config;
        var headers = cluster.Config.Metadata!.Where(pair => pair.Key.StartsWith(HeaderPrefix, StringComparison.Ordinal))
            .Select(pair => KeyValuePair.Create(pair.Key[HeaderPrefix.Length..], pair.Value));
        return Create(server.Address, check.Path + check.Query, server.Host, headers, cluster.Config);
    }

    public static HttpRequestMessage Test(SiteConfig site) =>
        Create(site.Servers[0].Address, site.HealthCheck.Path, HostFor(site), site.RequestHeaders);

    private static HttpRequestMessage Create(string address, string path, string? host,
        IEnumerable<KeyValuePair<string, string>> headers, ClusterConfig? policy = null)
    {
        var request = new ProbeRequest(address + path, policy);
        request.Headers.Host = host;
        foreach (var (name, value) in headers)
        {
            // Only use the validated, explicitly configured site headers. Never copy a visitor's headers.
            request.Headers.TryAddWithoutValidation(name, value);
        }

        if (!request.Headers.Contains("User-Agent"))
        {
            request.Headers.UserAgent.ParseAdd("HyProxy (Active Health Check)");
        }

        return request;
    }
}
