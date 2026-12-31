using System.Text.Json.Serialization;

namespace ReverseProxy.Traffic;

/// <summary>What became of a request.</summary>
[JsonConverter(typeof(TrafficResultConverter))]
public enum TrafficResult
{
    /// <summary>Passed to a server, which answered.</summary>
    Forwarded,

    /// <summary>Sent to the https:// address.</summary>
    Redirected,

    /// <summary>Stopped by a rule, country check, rate limit or WAF policy.</summary>
    Blocked,

    /// <summary>Not connected at all: the address is not in the list of allowed clients.</summary>
    Refused,

    /// <summary>No site has this host name and path.</summary>
    NoSite,

    /// <summary>The server could not be reached or failed while answering.</summary>
    ServerError,

    /// <summary>The visitor closed the connection before the answer was complete.</summary>
    VisitorLeft,

    /// <summary>A settings change interrupted routing before dispatch. The proxy returned 503.</summary>
    Reloading,
}

internal sealed class TrafficResultConverter() : JsonStringEnumConverter<TrafficResult>(System.Text.Json.JsonNamingPolicy.CamelCase);

/// <summary>The proxy policy that denied access. An HTTP error from a backend is not a policy denial.</summary>
[JsonConverter(typeof(TrafficDenialConverter))]
public enum TrafficDenial
{
    AddressList,
    GlobalCountry,
    SiteCountry,
    AccessRule,
    RateLimit,
    Waf,
}

internal sealed class TrafficDenialConverter() : JsonStringEnumConverter<TrafficDenial>(System.Text.Json.JsonNamingPolicy.CamelCase);

/// <summary>One line of the traffic log.</summary>
public sealed record TrafficRecord
{
    /// <summary>Counts up from 1 since the start; lets the admin page ask for what is new.</summary>
    public long Id { get; init; }

    public required DateTimeOffset Time { get; init; }
    public required string Client { get; init; }
    public string? Country { get; init; }
    public string Method { get; init; } = "";
    public string Scheme { get; init; } = "";
    public string Host { get; init; } = "";
    public string Path { get; init; } = "";
    public int Status { get; init; }
    public required TrafficResult Result { get; init; }
    public TrafficDenial? DenialReason { get; init; }

    /// <summary>First matched check. Detection leaves the actual forwarding result and denial reason intact.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WafRule { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? WafScore { get; init; }

    /// <summary>Use the settings that inspected this request, including when it finished after a reload.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WafVersion { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? WafThreshold { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public IReadOnlyList<string>? WafContributors { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool WafContributorsTruncated { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? WafFailureCategory { get; init; }

    public string Site { get; init; } = "";
    public string Server { get; init; } = "";

    /// <summary>Size of the request body in bytes.</summary>
    public long Received { get; init; }

    /// <summary>Size of the response body in bytes.</summary>
    public long Sent { get; init; }

    public double Milliseconds { get; init; }

    /// <summary>The rule that blocked it, or what went wrong.</summary>
    public string Detail { get; init; } = "";

    /// <summary>True when Detail holds the name of the rule that denied access.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool BlockedByRule => DenialReason == TrafficDenial.AccessRule;
}
