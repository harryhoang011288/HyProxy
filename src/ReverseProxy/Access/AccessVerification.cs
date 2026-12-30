using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.VisualBasic.FileIO;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;

namespace ReverseProxy.Access;

/// <summary>Compare selected lines from a closed staging log with the operator's expectations and the dashboard policy.</summary>
internal static class AccessVerification
{
    private sealed record Expectation
    {
        public required int Line { get; init; }
        public required string Site { get; init; }
        public required string Client { get; init; }
        public required string Url { get; init; }
        public required bool Allowed { get; init; }
    }

    public static int Run(AppPaths paths, string casesFile, string trafficFile)
    {
        try
        {
            var bytes = File.ReadAllBytes(paths.Config);
            if (!ConfigJson.TryRead(bytes, out var settings, out _)) { return Fail("Cannot read configuration. Run check first."); }
            var (config, problems) = ConfigCheck.Run(settings);
            if (problems.Count != 0) { return Fail("Invalid configuration. Run check first."); }
            CountryDatabase.Configure(paths);
            if (CountryDatabase.Version.Problem is not null) { return Fail("Cannot verify the country database."); }

            var active = new ActiveConfig(config);
            var sites = config.Sites.Where(site => site.Servers.Any(server => server.Enabled)).ToArray();
            var cases = JsonSerializer.Deserialize<Expectation[]>(File.ReadAllText(casesFile), ConfigJson.Options);
            if (cases is not { Length: > 0 } || cases.Any(item => item is null || item.Line < 2) ||
                cases.Select(item => item.Line).Distinct().Count() != cases.Length)
            {
                return Fail("Supply distinct traffic line numbers starting at 2.");
            }

            // HyProxy writes one physical line per request. Stream past unrelated rows without parsing or retaining them.
            using var log = File.OpenText(trafficFile);
            if (log.ReadLine() != TrafficLog.Header) { return Fail("Expected a current HyProxy traffic CSV header."); }
            var header = TrafficLog.Header.Split(',');
            var allowed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var denied = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var number = 1;
            foreach (var item in cases.OrderBy(item => item.Line))
            {
                string? row;
                do
                {
                    row = log.ReadLine();
                    if (row is null) { return Fail($"Missing traffic line {item.Line}."); }
                    number++;
                } while (number < item.Line);

                using var parser = new TextFieldParser(new StringReader(row)) { TrimWhiteSpace = false };
                parser.SetDelimiters(",");
                var fields = parser.ReadFields();
                if (fields?.Length != header.Length) { return Fail($"Malformed traffic line {number}."); }
                var record = header.Zip(fields).ToDictionary();
                if (Mismatch(item, record, active, config.Listen) is { } problem)
                {
                    return Fail($"Traffic line {number}: {problem}");
                }
                (item.Allowed ? allowed : denied).Add(item.Site);
            }

            var missing = sites.Count(site => !allowed.Contains(site.Name) || !denied.Contains(site.Name));
            if (sites.Length == 0 || missing > 0)
            {
                return Fail($"Require an allow and a denial for each enabled site. Incomplete sites: {missing}.");
            }

            Console.WriteLine(JsonSerializer.Serialize(new
            {
                sites = sites.Length, cases = cases.Length, allowed = cases.Count(item => item.Allowed),
                denied = cases.Count(item => !item.Allowed), configSha256 = Convert.ToHexStringLower(SHA256.HashData(bytes)),
                countrySha256 = CountryDatabase.Version.Sha256,
            }));
            return 0;
        }
        catch (Exception ex) when (ex is JsonException or MalformedLineException or IOException or UnauthorizedAccessException or ArgumentException)
        {
            // Input errors can include credentials, traffic data or private file names.
            return Fail("Unable to read the settings, cases or traffic CSV. Check the input format and permissions.");
        }
    }

    private static string? Mismatch(Expectation item, Dictionary<string, string> row, ActiveConfig active, ListenSettings listen)
    {
        if (!AddressRange.TryParseAddress(item.Client, out var expected) ||
            !AddressRange.TryParseAddress(row["client"], out var peer) || !expected.Equals(peer))
        {
            return "The observed direct client differs from the expected address.";
        }

        if (!Uri.TryCreate(item.Url, UriKind.Absolute, out var url) || url.Scheme is not ("http" or "https") ||
            url.UserInfo != "" || url.Query != "" || url.Fragment != "" ||
            url.Port != (url.Scheme == "https" ? listen.HttpsPort : listen.HttpPort) ||
            row["scheme"] != url.Scheme || !MatchesAuthority(row["host"], url) ||
            row["path"] != PathString.FromUriComponent(url.AbsolutePath).ToUriComponent() || row["method"] != "GET")
        {
            return "Expected a matching GET on a configured listener, without query or fragment.";
        }

        var site = active.MatchPreviewSite(url, out var path);
        if (site is null || !string.Equals(site.Name, item.Site, StringComparison.OrdinalIgnoreCase) ||
            !site.Servers.Any(server => server.Enabled))
        {
            return "The configured route does not match the intended site.";
        }
        var preview = active.PreviewAccess(peer, url);
        if (preview.Allowed != item.Allowed || row["country"] != (preview.Country ?? ""))
        {
            return "The current access preview or country differs from the staging evidence.";
        }
        if (url.Scheme == "http" && site.RedirectToHttps && (item.Allowed || preview.Denial == TrafficDenial.AccessRule))
        {
            return "Verify the final HTTPS URL after redirection.";
        }
        if (item.Allowed)
        {
            var server = row["server"];
            return row["site"] == site.Name && row["result"] == "forwarded" && row["denial_reason"] == "" &&
                int.TryParse(row["status"], out var status) && status is >= 200 and < 300 &&
                site.Servers.Any(s => s.Enabled && s.Address == server) && active.Rules.Check(peer, site.Name, path, server).Allowed
                ? null : "Expected a successful response from a permitted destination.";
        }

        // The logged rule is the first block in YARP's destination order, which can differ from configuration order.
        if (preview.Denial == TrafficDenial.AccessRule && !site.Servers.Any(s => s.Enabled &&
            active.Rules.Check(peer, site.Name, path, s.Address).Rule == row["detail"]))
        {
            return "The logged blocking rule differs from the current rules.";
        }

        // Global denials precede routing. A refusal before HTTP carries no URL and cannot be attributed to a site.
        return preview.Denial is { } reason && row["denial_reason"] == JsonNamingPolicy.CamelCase.ConvertName(reason.ToString()) &&
            row["result"] == (reason == TrafficDenial.AddressList ? "refused" : "blocked") &&
            row["site"] == (reason is TrafficDenial.GlobalCountry or TrafficDenial.AddressList ? "" : site.Name) &&
            row["status"] == "403" && row["server"] == ""
            ? null : "Expected the matching proxy policy denial without backend dispatch.";
    }

    private static bool MatchesAuthority(string authority, Uri url)
    {
        // ASP.NET can log the Unicode spelling, and a Host header can include the default port.
        var host = new HostString(authority).Host;
        var canonical = HostPattern.CanonicalHost(host);
        return canonical.Length > 0 && canonical.Equals(HostPattern.CanonicalHost(url.Host), StringComparison.OrdinalIgnoreCase)
            && ((url.IsDefaultPort && authority == host) || authority == $"{host}:{url.Port}");
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}
