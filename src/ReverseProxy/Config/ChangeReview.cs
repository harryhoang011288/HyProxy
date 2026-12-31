using System.Security.Cryptography;
using System.Text.Json;

namespace ReverseProxy.Config;

/// <summary>Bind an admin confirmation to the validated candidate as well as the active version.</summary>
internal sealed record ChangeReview(bool Preview, string? ReviewedVersion, bool Replacement)
{
    public bool NeedsConfirmation(ProxyConfig before, ProxyConfig after) =>
        Replacement ? Describe(before, after).Any() : NewlyUnavailable(before, after).Any();

    public static IEnumerable<string> NewlyUnavailable(ProxyConfig before, ProxyConfig after)
    {
        if (!after.RequireTrustedCountry)
        {
            yield break;
        }

        var oldLists = new CountrySelections(before);
        var newLists = new CountrySelections(after);
        var previous = before.Sites.Where(site => oldLists.Effective(site) is { Count: 0 }).Select(site => site.Name)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var site in after.Sites)
        {
            if (!previous.Contains(site.Name) && newLists.Effective(site) is { Count: 0 })
            {
                yield return site.Name;
            }
        }
    }

    private static string Codes(IEnumerable<string> codes) => string.Join(", ", codes.Order(StringComparer.Ordinal));

    public static IEnumerable<AccessChange> DescribeGroups(ProxyConfig before, ProxyConfig after)
    {
        var oldGroups = before.CountryGroups.ToDictionary(group => group.Name, StringComparer.Ordinal);
        foreach (var group in after.CountryGroups)
        {
            oldGroups.Remove(group.Name, out var previous);
            var oldCodes = previous is null ? "Group absent" : Codes(previous.Countries);
            var newCodes = Codes(group.Countries);
            if (oldCodes != newCodes)
            {
                yield return new($"Country group · {group.Name}", oldCodes, newCodes);
            }
        }

        foreach (var group in oldGroups.Values)
        {
            yield return new($"Country group · {group.Name}", Codes(group.Countries), "Group absent");
        }
    }

    // A group edit can affect multiple websites even if none of their individual references changed.
    public static IEnumerable<AccessChange> DescribeCountries(ProxyConfig before, ProxyConfig after)
    {
        static string Selection(IReadOnlyList<string> direct, IReadOnlyList<string> names, IReadOnlySet<string>? expanded)
        {
            var text = Codes(direct);
            if (names.Count > 0)
            {
                var groups = names.Order(StringComparer.Ordinal).Select(name => JsonSerializer.Serialize(name, ConfigJson.Options));
                text = $"Groups {string.Join(", ", groups)}" + (text.Length > 0 ? $" · Direct {text}" : "");
                if (expanded is not null)
                {
                    text += $" · Combined {Codes(expanded)}";
                }
            }

            return expanded is not null ? text : text.Length == 0 ? "Off" : $"Off · Saved selection {text}";
        }

        foreach (var change in DescribeGroups(before, after))
        {
            yield return change;
        }

        var oldLists = new CountrySelections(before);
        var newLists = new CountrySelections(after);
        var global = Selection(before.TrustedCountries, before.TrustedCountryGroups, oldLists.Global);
        var nextGlobal = Selection(after.TrustedCountries, after.TrustedCountryGroups, newLists.Global);
        if (global != nextGlobal)
        {
            yield return new("Global trusted countries", global, nextGlobal);
        }

        static string SiteSelection(SiteConfig site, CountrySelections lists) =>
            Selection(site.TrustedCountries, site.TrustedCountryGroups, lists.ForSite(site));

        var oldSites = before.Sites.ToDictionary(site => site.Name, StringComparer.OrdinalIgnoreCase);
        foreach (var site in after.Sites)
        {
            oldSites.Remove(site.Name, out var previous);
            var old = previous is null ? "Site absent" : SiteSelection(previous, oldLists);
            var current = SiteSelection(site, newLists);
            if (old != current && (previous is not null || current != "Off"))
            {
                yield return new($"{site.Name} · Trusted countries", old, current);
            }
        }

        foreach (var site in oldSites.Values)
        {
            var old = SiteSelection(site, oldLists);
            if (old != "Off")
            {
                yield return new($"{site.Name} · Trusted countries", old, "Site absent");
            }
        }
    }

    // Show the global lists once, even when a change affects many inheriting sites.
    public static IEnumerable<AccessChange> DescribeWaf(ProxyConfig before, ProxyConfig after)
    {
        static string Policy(WafSettings? policy)
        {
            if (policy is null)
            {
                return "Off (no policy)";
            }

            var parts = new List<string> { policy.Mode.ToString() };
            Add("Allowed methods", policy.AllowedMethods);
            Add("Blocked paths", policy.BlockedPaths);
            Add("Blocked query names", policy.BlockedQueryNames);
            Add("Blocked header names", policy.BlockedHeaderNames);
            if (policy.MaxBodyBytes > 0) parts.Add($"Body up to {policy.MaxBodyBytes} bytes");
            if (policy.MaxHeaderBytes > 0) parts.Add($"Headers up to {policy.MaxHeaderBytes} bytes");
            if (policy.MaxUrlBytes > 0) parts.Add($"URL up to {policy.MaxUrlBytes} bytes");
            if (policy.Protection is { } protection)
            {
                var digest = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(protection)))[..16];
                parts.Add($"Protection {protection.Revision} ({digest}), {protection.ThreatNetworks.Count} networks, {protection.BotAgents.Count} bot patterns, missing agent {protection.MatchMissingAgent}");
                Add("Patches", [.. protection.Patches.Select(p =>
                    $"{p.Id} ({p.Method} {p.Path}{(p.ExpiresUtc is { } expiry ? $" until {expiry:O}" : "")})")]);
                if (protection.TemporaryBlock is { } block)
                {
                    parts.Add($"Block for {block.DurationSeconds}s after {block.Strikes} blocks in {block.WindowSeconds}s");
                }
            }

            if (policy.Advanced is { } advanced)
            {
                // Distinguish literal-only changes without copying a rule's configured text into the audit.
                var digest = Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(advanced)))[..16];
                parts.Add($"Advanced {digest}, CRS {(advanced.CoreRuleSet ? "on" : "off")}, body {advanced.InspectionBytes} bytes, threshold {advanced.Threshold}");
                Add("Rules", [.. advanced.Rules.Select(r => $"{r.Id} ({r.Target}, {r.Score}, {r.Method} {r.Path})")]);
                Add("Exclusions", [.. advanced.Exclusions.Select(e => $"{e.RuleId} on {e.Path}")]);
            }
            return string.Join(" · ", parts);

            void Add(string name, IReadOnlyList<string> values)
            {
                if (values.Count > 0)
                {
                    parts.Add($"{name} {string.Join(", ", values)}");
                }
            }
        }

        var oldGlobal = Policy(before.Waf);
        var newGlobal = Policy(after.Waf);
        if (oldGlobal != newGlobal)
        {
            yield return new("Global WAF", oldGlobal, newGlobal);
        }

        string Effective(SiteConfig? site, WafSettings? global, string version)
        {
            if (site is null)
            {
                return "Site absent";
            }

            if (site.Waf is not null)
            {
                return $"Override · {Policy(site.Waf)}";
            }

            var suffix = oldGlobal == newGlobal ? "" : $" ({version})";
            return $"Inherit global · {global?.Mode ?? WafMode.Off}{suffix}";
        }

        var oldSites = before.Sites.ToDictionary(site => site.Name, StringComparer.OrdinalIgnoreCase);
        var newSites = after.Sites.ToDictionary(site => site.Name, StringComparer.OrdinalIgnoreCase);
        foreach (var name in oldSites.Keys.Union(newSites.Keys, StringComparer.OrdinalIgnoreCase))
        {
            var old = oldSites.GetValueOrDefault(name);
            var site = newSites.GetValueOrDefault(name);
            if ((old?.Waf ?? before.Waf) is null && (site?.Waf ?? after.Waf) is null)
            {
                continue;
            }

            var previous = Effective(old, before.Waf, "previous policy");
            var current = Effective(site, after.Waf, "new policy");
            if (previous != current)
            {
                yield return new($"{name} · WAF", previous, current);
            }
        }
    }

    // Summarize access only. Never put header values, credentials or the full backup into a preview.
    public static IEnumerable<AccessChange> Describe(ProxyConfig before, ProxyConfig after)
    {
        static string List(IEnumerable<string> entries) => string.Join(", ", entries);
        static string Route(SiteConfig site) => List(site.Hosts.Select(host => host + site.Path));
        static string Servers(SiteConfig site) => List(site.Servers.Where(server => server.Enabled).Select(server => server.Address));

        // A single path can itself contain a comma and space. Compare the fields before formatting.
        static bool SameRule(RuleConfig a, RuleConfig b) =>
            a.Name == b.Name && a.Enabled == b.Enabled && a.Action == b.Action &&
            a.Clients.SequenceEqual(b.Clients) && a.Sites.SequenceEqual(b.Sites) &&
            a.Paths.SequenceEqual(b.Paths) && a.Servers.SequenceEqual(b.Servers);

        static string Rule(RuleConfig? rule)
        {
            if (rule is null) return "No rule";
            static string Quote(string value) => JsonSerializer.Serialize(value, ConfigJson.Options);

            var conditions = new List<string>();
            Add("Clients", rule.Clients);
            Add("Sites", rule.Sites);
            Add("Paths", rule.Paths);
            Add("Servers", rule.Servers);
            var action = rule.Enabled ? rule.Action.ToString() : $"{rule.Action} (off)";
            return $"{Quote(rule.Name)} · {action} · {(conditions.Count == 0 ? "All requests" : string.Join(" · ", conditions))}";

            void Add(string label, IReadOnlyList<string> entries)
            {
                if (entries.Count > 0)
                {
                    conditions.Add($"{label} {List(entries.Select(Quote))}");
                }
            }
        }

        if (!before.AllowedClients.SequenceEqual(after.AllowedClients))
        {
            yield return new("Allowed IP addresses", List(before.AllowedClients), List(after.AllowedClients));
        }

        foreach (var change in DescribeCountries(before, after))
        {
            yield return change;
        }

        foreach (var change in DescribeWaf(before, after))
        {
            yield return change;
        }

        var oldSites = before.Sites.ToDictionary(site => site.Name, StringComparer.OrdinalIgnoreCase);
        foreach (var site in after.Sites)
        {
            oldSites.Remove(site.Name, out var previous);
            if (previous is null || !previous.Hosts.SequenceEqual(site.Hosts) || previous.Path != site.Path)
            {
                yield return new($"{site.Name} · Addresses", previous is null ? "Site absent" : Route(previous), Route(site));
            }

            var oldServers = previous is null ? "Site absent" : Servers(previous);
            var newServers = Servers(site);
            if (oldServers != newServers)
            {
                yield return new($"{site.Name} · Enabled servers", oldServers, newServers);
            }
        }

        foreach (var site in oldSites.Values)
        {
            yield return new($"{site.Name} · Site removed", Route(site), "Site absent");
        }

        for (var i = 0; i < Math.Max(before.Rules.Count, after.Rules.Count); i++)
        {
            var oldRule = i < before.Rules.Count ? before.Rules[i] : null;
            var newRule = i < after.Rules.Count ? after.Rules[i] : null;
            if (oldRule is null || newRule is null || !SameRule(oldRule, newRule))
            {
                yield return new($"Access rule {i + 1}", Rule(oldRule), Rule(newRule));
            }
        }
    }
}

internal sealed record AccessChange(string Name, string Before, string After);
