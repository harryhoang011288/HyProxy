using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using ReverseProxy.Access;
using ReverseProxy.Config;
using ReverseProxy.Traffic;
using ReverseProxy.Waf;
using Yarp.ReverseProxy.Model;

namespace ReverseProxy.Proxying;

/// <summary>Collects, while a request is handled, what the traffic log will say about it.</summary>
internal sealed class RequestNote(ConfigSnapshot snapshot)
{
    /// <summary>Captured for one routing attempt. Fixed once access rules accept the route.</summary>
    public ConfigSnapshot Snapshot { get; } = snapshot;
    public SiteConfig Settings { get; set; } = null!; // Assigned by routing before rules or transforms run.

    /// <summary>Set when the proxy itself decided the outcome; null when the request went to a server.</summary>
    public TrafficResult? Result { get; set; }

    public string Detail { get; set; } = "";
    public TrafficDenial? DenialReason { get; set; }
    public WafMatch? Finding { get; set; }

    /// <summary>Detection-only check against bytes read while forwarding an unknown-length body.</summary>
    public int DetectBodyLimit { get; set; }
    public string Site { get; set; } = "";
    public string Server { get; set; } = "";

    /// <summary>The direct peer's country for access checks and traffic reporting.</summary>
    public string? Country { get; set; }

    /// <summary>The path as the rules see it.</summary>
    public RequestPath Path { get; set; }

    /// <summary>Health changes visible when this particular forwarding attempt began.</summary>
    public long HealthVersion { get; set; }

    /// <summary>The servers that the rules allow for this request, whether up or down.</summary>
    public IReadOnlyList<DestinationState> Candidates { get; set; } = [];

    /// <summary>An explanation to show the visitor, unless the response has already started.</summary>
    public (string Title, string Text)? Page { get; set; }

    public static RequestNote Of(HttpContext context) => context.Features.GetRequiredFeature<RequestNote>();
}
