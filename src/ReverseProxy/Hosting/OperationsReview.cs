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

    public static int Run(AppPaths paths, string planFile, string trafficDirectory, bool strictSample = false)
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
            if (!ConfigCheck.TryRead(bytes, out var config, out _)) { return Fail("Invalid settings. Run check first."); }
            var sites = config.Sites.ToDictionary(site => site.Name, StringComparer.OrdinalIgnoreCase);
            if (sites.Count != plan.Sites.Length || plan.Sites.Any(site => !sites.ContainsKey(site.Name)))
            {
                return Fail("The plan must cover every configured site exactly once.");
            }

            using var country = CountryFile.Open(paths);
            var configMatches = Convert.ToHexString(SHA256.HashData(bytes)).Equals(plan.ConfigSha256, StringComparison.OrdinalIgnoreCase);
            var countryMatches = country.Version.Problem is null &&
                plan.CountrySha256.Equals(country.Version.Sha256, StringComparison.OrdinalIgnoreCase);
            var administratorProblem = new AdminAccounts(new AdminPassword(paths)).RosterProblem(plan.Administrators);
            var administratorsMatch = administratorProblem is null;

            var samples = sites.Keys.ToDictionary(name => name, _ => new Sample(), StringComparer.OrdinalIgnoreCase);
            if (ReadTraffic(trafficDirectory, samples, strictSample, out var unmatched) is { } problem)
            {
                return Fail(problem);
            }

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
            var report = JsonSerializer.SerializeToNode(new
            {
                passed, configMatches, countryMatches, administratorsMatch, unattributedReload503s = unmatched, sites = results,
            })!;
            if (administratorProblem is not null) { report["administratorProblem"] = administratorProblem; }
            Console.WriteLine(report.ToJsonString());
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

    private static string? ReadTraffic(string folder, Dictionary<string, Sample> sites, bool strict, out long unmatched)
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
        unmatched = 0;
        long rows = 0;
        var directory = new DirectoryInfo(folder);
        if (strict && (directory.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            return "Strict sample requires an unlinked traffic directory.";
        }

        var entries = strict ? directory.EnumerateFileSystemInfos() : directory.EnumerateFiles("traffic-*.csv");
        var fingerprints = strict ? new HashSet<string>(StringComparer.Ordinal) : null;
        foreach (var entry in entries)
        {
            if (strict && (entry.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return "Strict sample contains a linked entry.";
            }
            if (strict && (entry is not FileInfo || !TrafficLog.TryGetPart(entry.Name, out _)))
            {
                return "Strict sample contains a noncanonical traffic file or directory.";
            }

            // In strict mode, fingerprint the exact bytes consumed by the parser in one pass.
            using var file = File.OpenRead(entry.FullName);
            using var hash = strict ? SHA256.Create() : null;
            using var input = new StreamReader(hash is null ? file : new CryptoStream(file, hash, CryptoStreamMode.Read));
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
                if (strict && sample is null && row[site].Length > 0)
                {
                    return "Strict sample contains an unexpected site. Check the node and settings revision.";
                }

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
                var minute = started.UtcTicks / TimeSpan.TicksPerMinute;
                sample.Reloads++;
                sample.ReloadsByMinute[minute] = sample.ReloadsByMinute.GetValueOrDefault(minute) + 1;
            }

            // Identical files are ambiguous. Never merge or deduplicate individual requests.
            if (fingerprints is not null && !fingerprints.Add(Convert.ToHexString(hash!.Hash!)))
            {
                return "Strict sample is ambiguous. Two complete traffic files have identical contents.";
            }
        }
        if (rows == 0) { throw new InvalidDataException(); }
        return null;
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}
