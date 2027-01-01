using System.Collections.Frozen;
using System.Net;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Access;
using ReverseProxy.Proxying;
using ReverseProxy.Traffic;
using ReverseProxy.Waf;
using Yarp.ReverseProxy.Configuration;

namespace ReverseProxy.Config;

internal sealed record AccessPreview(bool Allowed, string Message, string? Country)
{
    // Offline verification compares structured reasons without changing the dashboard JSON.
    internal TrafficDenial? Denial { get; init; }
}

/// <summary>Expand group references once per checked configuration. A null set means the check is off.</summary>
internal sealed class CountrySelections
{
    private readonly Dictionary<string, FrozenSet<string>> _sites;

    public CountrySelections(ProxyConfig config)
    {
        var groups = config.CountryGroups.ToDictionary(group => group.Name, group => group.Countries, StringComparer.OrdinalIgnoreCase);
        FrozenSet<string> Expand(IReadOnlyList<string> direct, IReadOnlyList<string> names) =>
            direct.Concat(names.SelectMany(name => groups[name])).ToFrozenSet(StringComparer.Ordinal);

        Global = config.RequireTrustedCountry ? Expand(config.TrustedCountries, config.TrustedCountryGroups) : null;
        _sites = config.Sites.Where(site => site.RequireTrustedCountry).ToDictionary(
            site => site.Name, site => Expand(site.TrustedCountries, site.TrustedCountryGroups), StringComparer.OrdinalIgnoreCase);
    }

    public FrozenSet<string>? Global { get; }
    public FrozenSet<string>? ForSite(SiteConfig site) => _sites.GetValueOrDefault(site.Name);

    /// <summary>A site can narrow the global list. Neither check overrides the other.</summary>
    public IReadOnlyCollection<string>? Effective(SiteConfig site)
    {
        var local = ForSite(site);
        return local is not null && Global is not null ? local.Intersect(Global).ToArray() : local ?? Global;
    }
}

/// <summary>A checked config, converted to what the proxy needs for each request.</summary>
public sealed class ActiveConfig
{
    private readonly Dictionary<string, SiteConfig> _sites;
    private readonly CountrySelections _countries;
    private readonly RequestInspector? _globalInspector;
    private readonly Dictionary<string, RequestInspector?> _siteInspectors;
    private readonly Lazy<IReadOnlyList<string>> _countryWarnings;
    // A restored version has the same content hash but a different routing lifetime.
    internal string Revision { get; } = Guid.NewGuid().ToString("N");

    public ActiveConfig(ProxyConfig config)
    {
        AllowedClients = AddressList.Parse(config.AllowedClients);
        _countries = new CountrySelections(config);
        _globalInspector = RequestInspector.Create(config.Waf);
        _siteInspectors = config.Sites.Where(site => site.Waf is not null).ToDictionary(
            site => site.Name, site => RequestInspector.Create(site.Waf), StringComparer.OrdinalIgnoreCase);
        _countryWarnings = new(() => FindCountryWarnings(config));
        Rules = new RuleSet(config.Rules);
        _sites = config.Sites.ToDictionary(site => site.Name, StringComparer.OrdinalIgnoreCase);
        (Routes, Clusters) = YarpRouteBuilder.Build(config.Sites, Revision);
    }

    internal RequestInspector? InspectorFor(SiteConfig site) => site.Waf is null ? _globalInspector : _siteInspectors[site.Name];

    public AddressList AllowedClients { get; }
    public RuleSet Rules { get; }
    public IReadOnlyList<RouteConfig> Routes { get; }
    public IReadOnlyList<ClusterConfig> Clusters { get; }

    // Inspect networks only for admin diagnostics, once for a given snapshot. Traffic never waits on this work.
    internal IReadOnlyList<string> CountryWarnings => _countryWarnings.Value;

    private IReadOnlyList<string> FindCountryWarnings(ProxyConfig config)
    {
        var warnings = new List<string>();
        var wanted = new HashSet<string>(StringComparer.Ordinal);
        var checks = new List<(string Site, IReadOnlyCollection<string> Countries)>();
        foreach (var site in config.Sites)
        {
            if (_countries.Effective(site) is not { } countries)
            {
                continue;
            }

            if (countries.Count == 0)
            {
                warnings.Add($"{site.Name} is inaccessible. Its trusted countries and the global list have no countries in common.");
                continue;
            }

            checks.Add((site.Name, countries));
            wanted.UnionWith(countries);
        }

        if (wanted.Count > 0)
        {
            var reachable = CountryDatabase.Reachable(config.AllowedClients, wanted);
            foreach (var (site, countries) in checks)
            {
                if (!reachable.Overlaps(countries))
                {
                    warnings.Add($"{site} is inaccessible. No allowed IP address maps to a trusted country for this site.");
                }
            }
        }

        return warnings;
    }

    /// <summary>Check the global list before routing, then the matched site's list before redirects or rules.</summary>
    internal string? CountryDenial(string? country, SiteConfig? site = null)
    {
        var trusted = site is null ? _countries.Global : _countries.ForSite(site);
        if (trusted is null || (country is not null && trusted.Contains(country)))
        {
            return null;
        }

        var scope = site is null ? "" : $" for site \"{site.Name}\"";
        return country is null
            ? $"Only trusted countries are allowed{scope} and this address has no known country."
            : $"Country {country} is outside the trusted list{scope}.";
    }

    public SiteConfig? FindSite(string? name) => name is null ? null : _sites.GetValueOrDefault(name);

    /// <summary>The site a URL belongs to. The web server's own routing decides for real traffic; this is for the access test.</summary>
    public SiteConfig? MatchSite(string host, string path)
    {
        host = HostPattern.CanonicalHost(host);
        return (from site in _sites.Values
         from pattern in site.Hosts.Select(text => new HostPattern(text))
         where pattern.Matches(host) && new PathPattern(site.Path).Matches(path)
         orderby pattern.Order, site.Path.Length descending
         select site).FirstOrDefault();
    }

    // The route table and the store are published separately. Never combine an old route with new policies.
    internal bool Owns(RouteConfig route) => YarpRouteBuilder.Owns(route, Revision);

    internal SiteConfig? SiteFor(string name, RequestPath path) =>
        FindSite(name) is { } site && new PathPattern(site.Path).Matches(path.Lenient) ? site : null;

    internal SiteConfig? MatchPreviewSite(Uri url, out RequestPath path)
    {
        path = RequestPath.From(PathString.FromUriComponent(url.AbsolutePath).Value ?? "/", url.AbsolutePath);
        return MatchSite(url.Host, path.Literal) is { } match ? SiteFor(match.Name, path) : null;
    }

    /// <summary>Apply the same path boundary and destination checks as the live proxy, without sending traffic.</summary>
    internal AccessPreview PreviewAccess(IPAddress client, Uri url)
    {
        client = AddressRange.Normalize(client);
        // Show the location even when testing an address before adding it to the allowed list.
        var country = CountryDatabase.Find(client);
        if (!AllowedClients.Contains(client))
        {
            return new(false, $"{client} is not in the list of allowed addresses, so it can't connect at all.", country) { Denial = TrafficDenial.AddressList };
        }

        if (CountryDenial(country) is { } denial)
        {
            return new(false, denial, country) { Denial = TrafficDenial.GlobalCountry };
        }

        if (MatchPreviewSite(url, out var path) is not { } site)
        {
            return new(false, $"No site is set up for {url.Host}{url.AbsolutePath}.", country);
        }

        if (CountryDenial(country, site) is { } siteDenial)
        {
            return new(false, siteDenial, country) { Denial = TrafficDenial.SiteCountry };
        }

        var servers = site.Servers.Where(server => server.Enabled).Select(server => server.Address).ToArray();
        if (servers.Length == 0)
        {
            return new(false, $"All servers of the site \"{site.Name}\" are switched off.", country);
        }

        var (result, allowed) = Rules.CheckServers(client, site.Name, path, servers, static address => address);
        if (!result.Allowed)
        {
            return new(false, $"The rule \"{result.Rule}\" blocks it.", country) { Denial = TrafficDenial.AccessRule };
        }

        var by = result.Rule is { } rule ? $"The rule \"{rule}\" allows it" : "No rule blocks it";
        var which = allowed.Count == servers.Length ? "" : $", but only on {string.Join(" and ", allowed)}";
        var firewall = InspectorFor(site) is { } inspector
            ? " This preview does not evaluate the WAF." + (inspector.Blocking ? " A real request may still be blocked." : "")
            : "";
        return new(true, $"{by}{which}. It goes to the site \"{site.Name}\".{firewall}", country);
    }
}
