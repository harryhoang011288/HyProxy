namespace ReverseProxy.Config;

/// <summary>Rule names are display labels. The preview and audit count positions, including moves.</summary>
internal static class RuleChanges
{
    public static IEnumerable<(int Index, RuleConfig? Before, RuleConfig? After)> Positions(
        IReadOnlyList<RuleConfig> before, IReadOnlyList<RuleConfig> after)
    {
        for (var i = 0; i < Math.Max(before.Count, after.Count); i++)
        {
            var oldRule = i < before.Count ? before[i] : null;
            var newRule = i < after.Count ? after[i] : null;
            if (oldRule is null || newRule is null || !SameRule(oldRule, newRule))
            {
                yield return (i, oldRule, newRule);
            }
        }
    }

    // Match moves before edits. Otherwise removing the first of two namesakes can consume
    // the surviving rule as an edit. Each old occurrence can match at most one new rule.
    public static IEnumerable<(string Name, string Action)> ByName(
        IReadOnlyList<RuleConfig> before, IReadOnlyList<RuleConfig> after)
    {
        var remaining = new Dictionary<string, List<RuleConfig>>();
        var pending = new List<RuleConfig>();
        foreach (var (_, oldRule, newRule) in Positions(before, after))
        {
            if (oldRule is not null)
            {
                if (!remaining.TryGetValue(oldRule.Name, out var group))
                {
                    group = [];
                    remaining.Add(oldRule.Name, group);
                }
                group.Add(oldRule);
            }
            if (newRule is not null) pending.Add(newRule);
        }

        var unmatched = new List<string>();
        foreach (var rule in pending)
        {
            if (remaining.TryGetValue(rule.Name, out var group))
            {
                var match = group.FindIndex(old => SameRule(old, rule));
                if (match >= 0)
                {
                    group.RemoveAt(match);
                    continue;
                }
            }
            unmatched.Add(rule.Name);
        }

        foreach (var name in unmatched)
        {
            if (remaining.TryGetValue(name, out var group) && group.Count > 0)
            {
                group.RemoveAt(group.Count - 1);
                yield return (name, "changed");
            }
            else
            {
                yield return (name, "added");
            }
        }
        foreach (var (name, group) in remaining)
        {
            foreach (var _ in group) yield return (name, "removed");
        }
    }

    // A single path can itself contain a comma and space. Compare fields before formatting.
    private static bool SameRule(RuleConfig a, RuleConfig b) =>
        a.Name == b.Name && a.Enabled == b.Enabled && a.Action == b.Action &&
        a.Clients.SequenceEqual(b.Clients) && a.Sites.SequenceEqual(b.Sites) &&
        a.Paths.SequenceEqual(b.Paths) && a.Servers.SequenceEqual(b.Servers);
}
