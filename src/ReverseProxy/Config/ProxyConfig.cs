using System.Text.Json;
using System.Text.Json.Serialization;

namespace ReverseProxy.Config;

/// <summary>Everything in config.json. The admin page edits this same file.</summary>
public sealed record ProxyConfig
{
    public ListenSettings Listen { get; init; } = new();

    /// <summary>
    /// The only addresses that may connect: single addresses, CIDR blocks or from-to ranges.
    /// A new installation lets in nobody but the server itself.
    /// </summary>
    public IReadOnlyList<string> AllowedClients { get; init; } = ["127.0.0.1", "::1"];

    /// <summary>Named selections shared by global and per-site country checks.</summary>
    public IReadOnlyList<CountryGroupConfig> CountryGroups { get; init; } = [];

    /// <summary>Require a known country on the trusted list in addition to the client address and site rules.</summary>
    public bool RequireTrustedCountry { get; init; }

    /// <summary>Two-letter country codes. Switching the filter off keeps the selection.</summary>
    public IReadOnlyList<string> TrustedCountries { get; init; } = [];

    /// <summary>Group names whose countries are added to the direct selection.</summary>
    public IReadOnlyList<string> TrustedCountryGroups { get; init; } = [];

    /// <summary>The default firewall policy. Older configurations omit it and keep inspection off.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public WafSettings? Waf { get; init; }

    public IReadOnlyList<SiteConfig> Sites { get; init; } = [];

    /// <summary>Checked from top to bottom; the first match decides. No match means allowed.</summary>
    public IReadOnlyList<RuleConfig> Rules { get; init; } = [];

    public LogSettings Log { get; init; } = new();
}

public sealed record CountryGroupConfig
{
    public string Name { get; init; } = "";
    public IReadOnlyList<string> Countries { get; init; } = [];
}

public sealed record ListenSettings
{
    /// <summary>"*" for every address of this server, or one of its IP addresses.</summary>
    public string Address { get; init; } = "*";

    /// <summary>Null turns HTTP off.</summary>
    public int? HttpPort { get; init; } = 80;

    /// <summary>Null turns HTTPS off.</summary>
    public int? HttpsPort { get; init; } = 443;

    /// <summary>The admin page's port. It always listens on localhost only.</summary>
    public int AdminPort { get; init; } = 9900;
}

public sealed record SiteConfig
{
    public string Name { get; init; } = "";

    /// <summary>Host names, "*.example.com" for all subdomains, or "*" for any name.</summary>
    public IReadOnlyList<string> Hosts { get; init; } = [];

    /// <summary>Only requests under this path belong to the site.</summary>
    public string Path { get; init; } = "/";

    /// <summary>Removes <see cref="Path"/> from the request before it is passed on.</summary>
    public bool StripPath { get; init; }

    public bool RedirectToHttps { get; init; }

    /// <summary>Require a trusted country for this site in addition to any proxy-wide country restriction.</summary>
    public bool RequireTrustedCountry { get; init; }

    /// <summary>Two-letter country codes for this site. Switching the filter off keeps the selection.</summary>
    public IReadOnlyList<string> TrustedCountries { get; init; } = [];

    /// <summary>Group names whose countries are added to this site's direct selection.</summary>
    public IReadOnlyList<string> TrustedCountryGroups { get; init; } = [];

    public IReadOnlyList<ServerConfig> Servers { get; init; } = [];

    public LoadBalancing LoadBalancing { get; init; } = LoadBalancing.RoundRobin;

    /// <summary>Keeps each visitor on the same server by means of a cookie.</summary>
    public bool StickySessions { get; init; }

    /// <summary>Passes on the host name the visitor used, instead of the server's own name.</summary>
    public bool SendOriginalHost { get; init; } = true;

    /// <summary>Legacy setting retained to warn administrators until they resave the site. Never disables TLS validation.</summary>
    public bool AcceptAnyCertificate { get; init; }

    /// <summary>How long a request or WebSocket may go without any data moving.</summary>
    public int TimeoutSeconds { get; init; } = 100;

    /// <summary>Per client address and site. Zero disables the limit.</summary>
    public int RequestsPerMinute { get; init; }

    /// <summary>Omit to inherit the global policy. A site policy replaces it in full, including Off.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public WafSettings? Waf { get; init; }

    public IReadOnlyDictionary<string, string> RequestHeaders { get; init; } = new Dictionary<string, string>();
    public IReadOnlyDictionary<string, string> ResponseHeaders { get; init; } = new Dictionary<string, string>();

    public HealthCheckSettings HealthCheck { get; init; } = new();
}

public enum WafMode
{
    Off,
    Detect,
    Block,
}

/// <summary>Empty lists and zero byte limits leave those checks disabled.</summary>
public sealed record WafSettings
{
    [JsonConverter(typeof(ModeConverter))]
    public WafMode Mode { get; init; } = WafMode.Detect;
    public IReadOnlyList<string> AllowedMethods { get; init; } = [];
    public IReadOnlyList<string> BlockedPaths { get; init; } = [];
    public IReadOnlyList<string> BlockedQueryNames { get; init; } = [];
    public IReadOnlyList<string> BlockedHeaderNames { get; init; } = [];
    public int MaxBodyBytes { get; init; }
    public int MaxHeaderBytes { get; init; }
    public int MaxUrlBytes { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public WafAdvancedSettings? Advanced { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public WafProtectionSettings? Protection { get; init; }

    // JsonStringEnumConverter accepts combined names such as "off,block" as Block.
    private sealed class ModeConverter : JsonConverter<WafMode>
    {
        public override WafMode Read(ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options)
        {
            var name = reader.TokenType == JsonTokenType.String ? reader.GetString() : null;
            return name?.ToLowerInvariant() switch
            {
                "off" => WafMode.Off,
                "detect" => WafMode.Detect,
                "block" => WafMode.Block,
                _ => throw new JsonException("Choose one WAF mode (off, detect or block)."),
            };
        }

        public override void Write(Utf8JsonWriter writer, WafMode value, JsonSerializerOptions options) =>
            writer.WriteStringValue(JsonNamingPolicy.CamelCase.ConvertName(value.ToString()));
    }
}

public sealed record ServerConfig
{
    public string Address { get; init; } = "";

    /// <summary>False takes the server out of use without deleting it, for example during maintenance.</summary>
    public bool Enabled { get; init; } = true;
}

public enum LoadBalancing
{
    /// <summary>Each server in turn.</summary>
    RoundRobin,

    /// <summary>The server with the fewest requests in progress.</summary>
    LeastBusy,

    /// <summary>Always the first server that is up; the others are standbys.</summary>
    FirstAvailable,
}

public sealed record HealthCheckSettings
{
    public bool Enabled { get; init; } = true;
    public string Path { get; init; } = "/";
    public int IntervalSeconds { get; init; } = 10;

    /// <summary>
    /// False: any answer below 500 counts as up, so a login page or redirect is fine.
    /// True: only 200 to 299 counts.
    /// </summary>
    public bool RequireSuccess { get; init; }
}

public sealed record RuleConfig
{
    public string Name { get; init; } = "";
    public bool Enabled { get; init; } = true;
    public RuleAction Action { get; init; } = RuleAction.Block;

    // An empty list means "any". All conditions that are filled in must match.
    public IReadOnlyList<string> Clients { get; init; } = [];
    public IReadOnlyList<string> Sites { get; init; } = [];
    public IReadOnlyList<string> Paths { get; init; } = [];
    public IReadOnlyList<string> Servers { get; init; } = [];
}

public enum RuleAction
{
    Block,
    Allow,
}

public sealed record LogSettings
{
    public bool Enabled { get; init; } = true;

    /// <summary>Include query parameter names in CSV files only. Never record the values.</summary>
    public bool QueryStrings { get; init; }

    public int KeepDays { get; init; } = 30;
    public int MaxTotalMegabytes { get; init; } = 5000;
}
