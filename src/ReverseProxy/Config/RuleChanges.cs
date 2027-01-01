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
            if (oldRule is null || newRule is null || !ByValue.Equals(oldRule, newRule))
            {
                yield return (i, oldRule, newRule);
            }
        }
    }

    // Cancel moves by value before pairing edits by name. A rule may occur more than once.
    public static IEnumerable<(string Name, int Added, int Removed, int Edited)> ByName(
        IReadOnlyList<RuleConfig> before, IReadOnlyList<RuleConfig> after)
    {
        var counts = new Dictionary<RuleConfig, int>(ByValue);
        foreach (var (_, oldRule, newRule) in Positions(before, after))
        {
            if (oldRule is not null) counts[oldRule] = counts.GetValueOrDefault(oldRule) - 1;
            if (newRule is not null) counts[newRule] = counts.GetValueOrDefault(newRule) + 1;
        }

        foreach (var group in counts.GroupBy(pair => pair.Key.Name))
        {
            var removed = group.Sum(pair => Math.Max(0, -pair.Value));
            var added = group.Sum(pair => Math.Max(0, pair.Value));
            var edited = Math.Min(removed, added);
            yield return (group.Key, added - edited, removed - edited, edited);
        }
    }

    // A single path can contain a comma and space. Compare fields before formatting.
    private static readonly EqualityComparer<RuleConfig> ByValue = EqualityComparer<RuleConfig>.Create(
        (a, b) => a == b || a is not null && b is not null &&
            a.Name == b.Name && a.Enabled == b.Enabled && a.Action == b.Action &&
            a.Clients.SequenceEqual(b.Clients) && a.Sites.SequenceEqual(b.Sites) &&
            a.Paths.SequenceEqual(b.Paths) && a.Servers.SequenceEqual(b.Servers),
        rule =>
        {
            var hash = new HashCode();
            hash.Add(rule.Name);
            hash.Add(rule.Enabled);
            hash.Add(rule.Action);
            foreach (var entry in rule.Clients) hash.Add(entry);
            foreach (var entry in rule.Sites) hash.Add(entry);
            foreach (var entry in rule.Paths) hash.Add(entry);
            foreach (var entry in rule.Servers) hash.Add(entry);
            return hash.ToHashCode();
        });
}
