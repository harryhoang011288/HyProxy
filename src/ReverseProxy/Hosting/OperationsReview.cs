using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.VisualBasic.FileIO;
using ReverseProxy.Access;
using ReverseProxy.Admin;
using ReverseProxy.Config;
using ReverseProxy.Traffic;

namespace ReverseProxy.Hosting;

/// <summary>Compare local files and a closed traffic sample against an independently reviewed, node-specific plan.</summary>
internal static class OperationsReview
{
    private sealed record Plan
    {
        public required string ConfigSha256 { get; init; }
        public required string CountrySha256 { get; init; }
        public required string[] Administrators { get; init; }
        public required SitePlan[] Sites { get; init; }
    }

    private sealed record SitePlan
    {
        public required string Name { get; init; }
        public required int RequestsPerMinute { get; init; }
        public required int ProxyCount { get; init; }
        public required int ClientsPerAddress { get; init; }
        public required int RequestsPerClient { get; init; }
        public required int MaxReload503sPerMinute { get; init; }
        public long? GroupCeiling { get; init; }
        public string? Exception { get; init; }

        public bool Valid() => !string.IsNullOrWhiteSpace(Name) && ProxyCount > 0 && ClientsPerAddress > 0 &&
            RequestsPerClient > 0 && MaxReload503sPerMinute >= 0 && (RequestsPerMinute switch
            {
                0 => !string.IsNullOrWhiteSpace(Exception) && GroupCeiling is null,
                > 0 and <= 1_000_000 => Exception is null && GroupCeiling > 0,
                _ => false,
            });
    }

    private sealed class Sample
    {
        public long Rows;
        public long Throttled;
        public long Reloads;
        public long Backend503s;
        public readonly Dictionary<long, long> ReloadsByMinute = [];
    }

    public static int Run(AppPaths paths, string planFile, string trafficDirectory)
    {
        try
        {
            var plan = JsonSerializer.Deserialize<Plan>(File.ReadAllText(planFile), ConfigJson.Options);
            if (plan is null || !IsHash(plan.ConfigSha256) || !IsHash(plan.CountrySha256) ||
                plan.Administrators.Length == 0 || plan.Administrators.Any(name => name is null || !AdminAccounts.Valid(name)
                    || AdminAccounts.Normalize(name) == AdminAccounts.Owner) ||
                plan.Administrators.Distinct(StringComparer.OrdinalIgnoreCase).Count() != plan.Administrators.Length ||
                plan.Sites.Length == 0 || plan.Sites.Any(site => site is null || !site.Valid()) ||
                plan.Sites.DistinctBy(site => site.Name, StringComparer.OrdinalIgnoreCase).Count() != plan.Sites.Length)
            {
                return Fail("Invalid plan. Check fingerprints, named administrators, site quotas, exceptions and budgets.");
            }

            var bytes = File.ReadAllBytes(paths.Config);
            if (!ConfigSnapshot.TryRead(bytes, out var snapshot, out _)) { return Fail("Invalid settings. Run check first."); }
            var sites = snapshot.Config.Sites.ToDictionary(site => site.Name, StringComparer.OrdinalIgnoreCase);
            if (sites.Count != plan.Sites.Length || plan.Sites.Any(site => !sites.ContainsKey(site.Name)))
            {
                return Fail("The plan must cover every configured site exactly once.");
            }

            using var country = CountryFile.Open(paths);
            var configMatches = Convert.ToHexString(SHA256.HashData(bytes)).Equals(plan.ConfigSha256, StringComparison.OrdinalIgnoreCase);
            var countryMatches = country.Version.Problem is null &&
                plan.CountrySha256.Equals(country.Version.Sha256, StringComparison.OrdinalIgnoreCase);
            var administratorsMatch = new AdminAccounts(new AdminPassword(paths)).MatchesRoster(plan.Administrators);

            var samples = sites.Keys.ToDictionary(name => name, _ => new Sample(), StringComparer.OrdinalIgnoreCase);
            var unmatched = ReadTraffic(trafficDirectory, samples);
            var results = plan.Sites.Select((approval, index) =>
            {
                var site = sites[approval.Name];
                var sample = samples[approval.Name];
                var peak = sample.ReloadsByMinute.Values.DefaultIfEmpty().Max();
                var demand = (long)approval.ClientsPerAddress * approval.RequestsPerClient;
                long? groupLimit = site.RequestsPerMinute == 0 ? null : (long)site.RequestsPerMinute * approval.ProxyCount;
                var quotaMatches = approval.RequestsPerMinute == site.RequestsPerMinute;
                var capacityOk = groupLimit is null || (site.RequestsPerMinute >= demand && groupLimit <= approval.GroupCeiling);
                var covered = sample.Rows > 0 || !site.Servers.Any(server => server.Enabled);
                var withinBudget = peak <= approval.MaxReload503sPerMinute;
                return new
                {
                    planRow = index + 1, covered, quotaMatches, capacityOk, demand, groupLimit,
                    exception = approval.Exception is not null, throttled = sample.Throttled, backend503s = sample.Backend503s,
                    reload503s = sample.Reloads, peakReload503sPerMinute = peak, withinBudget,
                    passed = covered && quotaMatches && capacityOk && withinBudget,
                };
            }).ToArray();
            var passed = configMatches && countryMatches && administratorsMatch && unmatched == 0 && results.All(result => result.passed);
            Console.WriteLine(JsonSerializer.Serialize(new
            {
                passed, configMatches, countryMatches, administratorsMatch, unattributedReload503s = unmatched, sites = results,
            }));
            return passed ? 0 : 1;
        }
        catch (Exception ex) when (ex is JsonException or IOException or InvalidDataException or UnauthorizedAccessException
            or ArgumentException or MalformedLineException)
        {
            // File paths, raw CSV rows, settings and account names have no place in an alert.
            return Fail("Cannot review local files. Check the plan, permissions and traffic format.");
        }
    }

    private static bool IsHash(string value) => value.Length == 64 && value.All(char.IsAsciiHexDigit);

    private static long ReadTraffic(string folder, Dictionary<string, Sample> sites)
    {
        var header = TrafficLog.Header.Split(',');
        int Column(string name) => Array.IndexOf(header, name);
        var time = Column("time");
        var offset = Column("utc_offset");
        var site = Column("site");
        var result = Column("result");
        var status = Column("status");
        var server = Column("server");
        var reason = Column("denial_reason");
        var detail = Column("detail");
        var results = Enum.GetNames<TrafficResult>().Select(JsonNamingPolicy.CamelCase.ConvertName).ToHashSet();
        long unmatched = 0;
        long rows = 0;
        foreach (var file in Directory.EnumerateFiles(folder, "traffic-*.csv"))
        {
            using var input = File.OpenText(file);
            if (input.ReadLine() != TrafficLog.Header) { throw new InvalidDataException(); }
            using var parser = new TextFieldParser(input) { TrimWhiteSpace = false };
            parser.SetDelimiters(",");
            while (parser.ReadFields() is { } row)
            {
                if (row.Length != header.Length || !results.Contains(row[result]) ||
                    !(row[status].Length == 3 && row[status][0] is >= '1' and <= '5' && row[status].All(char.IsAsciiDigit)
                      || row[status] == "" && row[result] is "refused" or "visitorLeft") ||
                    (row[reason] == "rateLimit" && (row[result] != "blocked" || row[status] != "429")) ||
                    !DateTimeOffset.TryParseExact($"{row[time]} {row[offset]}", "yyyy-MM-dd HH:mm:ss.fff zzz",
                        CultureInfo.InvariantCulture, DateTimeStyles.None, out var started))
                {
                    throw new InvalidDataException();
                }

                rows++;
                sites.TryGetValue(row[site], out var sample);
                if (sample is not null)
                {
                    sample.Rows++;
                    if (row[reason] == "rateLimit") { sample.Throttled++; }
                    if (row[result] == "forwarded" && row[status] == "503") { sample.Backend503s++; }
                }

                // Older files with the current header used a generic result and a fixed proxy detail.
                if (row[result] != "reloading" && !(row[result] == "serverError" && row[detail] == "Site settings changed during routing"))
                {
                    continue;
                }
                if (row[status] != "503" || row[server] != "" || row[reason] != "") { throw new InvalidDataException(); }
                if (sample is null)
                {
                    unmatched++;
                    continue;
                }

                // Completion order can differ from request order. Combine all parts before comparing a minute's budget.
                var minute = started.ToUnixTimeSeconds() / 60;
                sample.Reloads++;
                sample.ReloadsByMinute[minute] = sample.ReloadsByMinute.GetValueOrDefault(minute) + 1;
            }
        }
        if (rows == 0) { throw new InvalidDataException(); }
        return unmatched;
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}
