using ReverseProxy.Access;

namespace ReverseProxy.Config;

public sealed partial class ConfigCheck
{
    private SiteConfig CheckSite(SiteConfig site, string field, ListenSettings listen)
    {
        var name = site.Name.Trim();
        if (name.Length is 0 or > 60)
        {
            Problem($"{field}.name", "Give the site a name of up to 60 characters.");
        }

        if (site.Hosts.Count == 0)
        {
            Problem($"{field}.hosts", "Enter at least one host name, such as intranet.example.com.");
        }

        if (site.Servers.Count == 0)
        {
            Problem($"{field}.servers", "Add at least one server to send requests to.");
        }

        if (!Enum.IsDefined(site.LoadBalancing))
        {
            Problem($"{field}.loadBalancing", "Choose roundRobin, leastBusy or firstAvailable.");
        }

        if (site.TimeoutSeconds is < 1 or > 86400)
        {
            Problem($"{field}.timeoutSeconds", "The timeout must be from 1 to 86400 seconds (24 hours).");
        }

        if (site.RedirectToHttps && listen.HttpsPort is null)
        {
            Problem($"{field}.redirectToHttps", "HTTPS is turned off in the settings, so visitors can't be redirected to it.");
        }

        if (site.RequestsPerMinute is < 0 or > 1_000_000)
        {
            Problem($"{field}.requestsPerMinute", "Use 0 for unlimited or 1 to 1000000 requests per minute.");
        }

        CheckHeaders(site.RequestHeaders, $"{field}.requestHeaders");
        CheckHeaders(site.ResponseHeaders, $"{field}.responseHeaders");
        var path = CheckSitePath(site.Path, $"{field}.path");
        var servers = site.Servers.Select((server, i) =>
            CheckServer(server ?? new ServerConfig(), $"{field}.servers[{i}]", listen)).ToList();
        foreach (var (server, i) in servers.Select((server, i) => (server, i)))
        {
            if (servers.Take(i).Any(earlier => Same(earlier.Address, server.Address)))
            {
                Problem($"{field}.servers[{i}].address", "This server is already in the list.");
            }
        }

        return site with
        {
            Name = name,
            Hosts = [.. site.Hosts.Select((host, i) => CheckHost(host, $"{field}.hosts[{i}]")).Distinct()],
            Path = path,
            StripPath = site.StripPath && path != "/",
            TrustedCountries = CheckCountries(site.TrustedCountries, site.RequireTrustedCountry && site.TrustedCountryGroups.Count == 0, $"{field}.trustedCountries"),
            TrustedCountryGroups = CheckCountryGroupNames(site.TrustedCountryGroups, $"{field}.trustedCountryGroups"),
            Waf = CheckWaf(site.Waf, $"{field}.waf"),
            Servers = servers,
            HealthCheck = CheckHealth(site.HealthCheck, $"{field}.healthCheck"),
        };
    }

    private string CheckHost(string? host, string field)
    {
        host = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (host == "*")
        {
            return host;
        }

        if (host.Contains("://") || host.Contains('/') || host.Contains(':'))
        {
            Problem(field, $"Enter only the host name, without http://, a port or a path: {SuggestHost(host)}");
            return host;
        }

        var wildcard = host.StartsWith("*.", StringComparison.Ordinal);
        var name = HostPattern.CanonicalHost(wildcard ? host[2..] : host);

        var valid = name.Length is > 0 and <= 253 && name.Split('.').All(label =>
            label.Length is > 0 and <= 63 && label.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'));
        if (!valid)
        {
            Problem(field, $"\"{host}\" is not a host name. Use a name such as intranet.example.com, *.example.com, or * for any name.");
            return host;
        }

        return wildcard ? "*." + name : name;
    }

    private static string SuggestHost(string text)
    {
        var name = text[(text.IndexOf("://", StringComparison.Ordinal) is >= 0 and var i ? i + 3 : 0)..];
        return name.Split('/', ':')[0];
    }

    private string CheckSitePath(string path, string field)
    {
        path = "/" + path.Trim().Trim('/');
        // A route must match both interpretations of its own prefix, just like a live request.
        if (!path.All(c => char.IsLetterOrDigit(c) || PathCharacters.Contains(c))
            || RequestPath.From(path, path).Lenient != path)
        {
            Problem(field, "Enter a path such as / or /app. Avoid empty segments, trailing dots, semicolons, spaces, backslashes, *, ? and %.");
        }

        return path;
    }

    private HealthCheckSettings CheckHealth(HealthCheckSettings health, string field)
    {
        var path = "/" + health.Path.Trim().TrimStart('/');
        if (!Uri.TryCreate("http://server" + path, UriKind.Absolute, out var uri) || uri.Fragment.Length > 0 || path.Contains(' '))
        {
            Problem($"{field}.path", "Enter the page to check, such as / or /health.");
        }

        if (health.IntervalSeconds is < 2 or > 3600)
        {
            Problem($"{field}.intervalSeconds", "Check every 2 to 3600 seconds.");
        }

        return health with { Path = path };
    }

    private void FindDuplicateSites(List<SiteConfig> sites)
    {
        for (var i = 0; i < sites.Count; i++)
        {
            foreach (var earlier in sites.Take(i))
            {
                if (sites[i].Name.Length > 0 && Same(earlier.Name, sites[i].Name))
                {
                    Problem($"sites[{i}].name", $"Another site is already called \"{earlier.Name}\".");
                }

                var shared = earlier.Hosts.Intersect(sites[i].Hosts).FirstOrDefault();
                if (shared is not null && Same(earlier.Path, sites[i].Path))
                {
                    Problem($"sites[{i}].hosts", $"\"{earlier.Name}\" already uses {shared} with the path {earlier.Path}. Change the host name or the path.");
                }
            }
        }
    }
}
