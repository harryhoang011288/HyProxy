using System.Net;
using ReverseProxy.Access;

namespace ReverseProxy.Config;

/// <param name="Field">Where the problem is, for example "sites[0].hosts[1]". The admin page marks that field.</param>
/// <param name="Message">What to change, in plain words.</param>
public sealed record ConfigProblem(string Field, string Message);

/// <summary>
/// Tidies a config (spaces, upper case, missing http://) and finds everything that is wrong with it.
/// A config with problems is never put to use.
/// </summary>
public sealed partial class ConfigCheck
{
    private const string PathCharacters = "-._~!$&'()+,;=:@/";
    private readonly List<ConfigProblem> _problems = [];
    private readonly HashSet<string> _countryGroupNames = new(StringComparer.OrdinalIgnoreCase);

    private ConfigCheck()
    {
    }

    /// <summary>Read normalized settings without creating routes, inspectors or other runtime state.</summary>
    internal static bool TryRead(ReadOnlySpan<byte> bytes, out ProxyConfig tidy, out string error)
    {
        if (!ConfigJson.TryRead(bytes, out tidy, out error)) return false;
        var (config, problems) = Run(tidy);
        if (problems.Count != 0)
        {
            error = string.Join(" ", problems.Select(problem => $"{problem.Field}: {problem.Message}"));
            return false;
        }

        tidy = config;
        return true;
    }

    public static (ProxyConfig Config, IReadOnlyList<ConfigProblem> Problems) Run(ProxyConfig config)
    {
        var check = new ConfigCheck();
        var tidy = check.Check(config);
        return (tidy, check._problems);
    }

    private void Problem(string field, string message) => _problems.Add(new ConfigProblem(field, message));

    private ProxyConfig Check(ProxyConfig config)
    {
        var listen = CheckListen(config.Listen);
        var groups = config.CountryGroups.Select((group, i) =>
            CheckCountryGroup(group ?? new CountryGroupConfig(), $"countryGroups[{i}]")).ToList();
        var sites = config.Sites.Select((site, i) => CheckSite(site ?? new SiteConfig(), $"sites[{i}]", listen)).ToList();
        FindDuplicateSites(sites);

        return config with
        {
            Listen = listen,
            AllowedClients = CheckAddresses(config.AllowedClients, "allowedClients"),
            CountryGroups = groups,
            TrustedCountries = CheckCountries(config.TrustedCountries, config.RequireTrustedCountry && config.TrustedCountryGroups.Count == 0, "trustedCountries"),
            TrustedCountryGroups = CheckCountryGroupNames(config.TrustedCountryGroups, "trustedCountryGroups"),
            Waf = CheckWaf(config.Waf, "waf"),
            Sites = sites,
            Rules = [.. config.Rules.Select((rule, i) => CheckRule(rule ?? new RuleConfig(), $"rules[{i}]", sites))],
            Log = CheckLog(config.Log),
        };
    }

    private ListenSettings CheckListen(ListenSettings listen)
    {
        var address = listen.Address.Trim();
        // IPAddress alone also takes "1" for 0.0.0.1, and AddressRange alone also takes whole ranges.
        if (address != "*" && !(IPAddress.TryParse(address, out _) && AddressRange.TryParse(address, out var single, out _) && single.Text == address))
        {
            Problem("listen.address", "Enter one of this server's IP addresses, or * for all of them.");
        }

        listen = listen with
        {
            Address = address,
            HttpPort = listen.HttpPort is 0 ? null : listen.HttpPort,
            HttpsPort = listen.HttpsPort is 0 ? null : listen.HttpsPort,
        };

        CheckPort(listen.HttpPort, "listen.httpPort");
        CheckPort(listen.HttpsPort, "listen.httpsPort");
        CheckPort(listen.AdminPort, "listen.adminPort");

        if (listen.HttpPort is null && listen.HttpsPort is null)
        {
            Problem("listen.httpPort", "Turn on HTTP, HTTPS or both. Without either, the proxy can't receive any traffic.");
        }

        if (listen.HttpPort is not null && listen.HttpPort == listen.HttpsPort)
        {
            Problem("listen.httpsPort", "HTTP and HTTPS need different ports.");
        }

        if (listen.AdminPort == listen.HttpPort || listen.AdminPort == listen.HttpsPort)
        {
            Problem(listen.AdminPort == listen.HttpPort ? "listen.httpPort" : "listen.httpsPort",
                $"Port {listen.AdminPort} is used by the admin page. Choose another one.");
        }

        return listen;
    }

    private void CheckPort(int? port, string field)
    {
        if (port is < 1 or > 65535)
        {
            Problem(field, "A port is a number from 1 to 65535.");
        }
    }

    private IReadOnlyList<string> CheckAddresses(IReadOnlyList<string> entries, string field)
    {
        var tidy = new List<string>();
        for (var i = 0; i < entries.Count; i++)
        {
            if (AddressRange.TryParse(entries[i], out var range, out var error))
            {
                tidy.Add(range.Text);
            }
            else
            {
                Problem($"{field}[{i}]", error);
                tidy.Add(entries[i] ?? "");
            }
        }

        return [.. tidy.Distinct()];
    }

    private CountryGroupConfig CheckCountryGroup(CountryGroupConfig group, string field)
    {
        var name = group.Name.Trim();
        if (name.Length is 0 or > 60)
        {
            Problem($"{field}.name", "Give the country group a name of up to 60 characters.");
        }
        else if (!_countryGroupNames.Add(name))
        {
            Problem($"{field}.name", $"Another country group is already called \"{name}\".");
        }

        return group with { Name = name, Countries = CheckCountries(group.Countries, true, $"{field}.countries") };
    }

    private IReadOnlyList<string> CheckCountryGroupNames(IReadOnlyList<string> entries, string field)
    {
        var tidy = new List<string>();
        for (var i = 0; i < entries.Count; i++)
        {
            var name = entries[i]?.Trim() ?? "";
            if (!_countryGroupNames.TryGetValue(name, out var actual))
            {
                Problem($"{field}[{i}]", $"The country group \"{name}\" does not exist.");
            }

            tidy.Add(actual ?? name);
        }

        return [.. tidy.Distinct()];
    }

    private IReadOnlyList<string> CheckCountries(IReadOnlyList<string> entries, bool required, string field)
    {
        if (entries.Count == 0)
        {
            if (required)
            {
                Problem(field, "Select at least one trusted country.");
            }

            return [];
        }

        var tidy = new List<string>();
        for (var i = 0; i < entries.Count; i++)
        {
            var code = entries[i]?.Trim() ?? "";
            if (!CountryDatabase.IsSupported(code))
            {
                Problem($"{field}[{i}]", "Choose a supported two-letter country code, such as US or GB.");
            }

            tidy.Add(code.ToUpperInvariant());
        }

        return [.. tidy.Distinct()];
    }

    private LogSettings CheckLog(LogSettings log)
    {
        if (log.KeepDays is < 1 or > 3650)
        {
            Problem("log.keepDays", "Keep logs for 1 to 3650 days.");
        }

        if (log.MaxTotalMegabytes is < 10 or > 1_000_000)
        {
            Problem("log.maxTotalMegabytes", "The limit must be from 10 to 1000000 MB.");
        }

        return log;
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}
