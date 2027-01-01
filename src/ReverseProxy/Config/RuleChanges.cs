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
        IReadOnlyList<RuleConfig> before, IReadOnlyList<RuleConfig> after, out bool orderChanged)
    {
        var counts = new Dictionary<RuleConfig, int>(ByValue);
        var inPlace = before.Count;
        foreach (var (_, oldRule, newRule) in Positions(before, after))
        {
            if (oldRule is not null)
            {
                counts[oldRule] = counts.GetValueOrDefault(oldRule) - 1;
                inPlace--;
            }
            if (newRule is not null) counts[newRule] = counts.GetValueOrDefault(newRule) + 1;
        }

        var retained = before.Count - counts.Values.Sum(delta => Math.Max(0, -delta));
        orderChanged = retained > 1 && inPlace < retained && !SameOrder(before, after, counts, retained);
        return counts.GroupBy(pair => pair.Key.Name).Select(group =>
        {
            var removed = group.Sum(pair => Math.Max(0, -pair.Value));
            var added = group.Sum(pair => Math.Max(0, pair.Value));
            var edited = Math.Min(removed, added);
            return (group.Key, added - edited, removed - edited, edited);
        });
    }

    // Can all retained occurrences be matched in order? An extra copy can appear anywhere,
    // so pairing the first copy on each side would report spurious moves on insertion.
    private static bool SameOrder(IReadOnlyList<RuleConfig> before, IReadOnlyList<RuleConfig> after,
        Dictionary<RuleConfig, int> counts, int retained)
    {
        // Match the prefix, skipping only surplus entries. When both sides have
        // a surplus at once, either skip may be right. Resolve that suffix below.
        int left = 0, right = 0;
        while (left < before.Count && right < after.Count)
        {
            if (ByValue.Equals(before[left], after[right]))
            {
                left++;
                right++;
                if (--retained == 0) return true;
                continue;
            }

            var canRemove = counts.GetValueOrDefault(before[left]) < 0;
            var canAdd = counts.GetValueOrDefault(after[right]) > 0;
            if (canRemove && canAdd) return MatchSuffix(before, left, after, right, retained);
            if (canRemove) left++;
            else if (canAdd) right++;
            else return false;
        }
        return false;
    }

    private static bool MatchSuffix(IReadOnlyList<RuleConfig> before, int left, IReadOnlyList<RuleConfig> after, int right,
        int retained)
    {
        // Unshared values cannot contribute to order, even between identical copies.
        var originals = before.Skip(left).ToHashSet(ByValue);
        var positions = new Dictionary<RuleConfig, Occurrences>(ByValue);
        for (int i = right, index = 0; i < after.Count; i++)
        {
            var rule = after[i];
            if (!originals.Contains(rule)) continue;
            if (!positions.TryGetValue(rule, out var matches)) positions[rule] = matches = new();
            matches.After.Add(index++);
        }

        for (int i = left, index = 0; i < before.Count; i++)
        {
            if (positions.TryGetValue(before[i], out var matches)) matches.Before.Add(index++);
        }

        // Longest increasing subsequence of matching positions. Keep the earliest possible
        // end for each length. Visit alternatives backwards to use each old entry only once.
        var ends = new List<int>(retained);
        for (; left < before.Count; left++)
        {
            var rule = before[left];
            if (!positions.TryGetValue(rule, out var matches)) continue;
            var ordinal = matches.Seen++;
            var delta = matches.After.Count - matches.Before.Count;
            // If all surplus-side copies form one run, retaining the first copies
            // is equivalent to any other choice. Avoid comparing every pair.
            var longer = delta > 0 ? matches.After : matches.Before;
            if (longer[^1] - longer[0] + 1 == longer.Count) delta = 0;
            // Only surplus copies can shift the ordinal. Equal multiplicities give one match.
            var first = Math.Max(0, ordinal + Math.Min(0, delta));
            var last = Math.Min(matches.After.Count - 1, ordinal + Math.Max(0, delta));
            for (var i = last; i >= first; i--)
            {
                var position = matches.After[i];
                var index = ends.BinarySearch(position);
                if (index >= 0) continue;
                var length = ~index + 1;
                if (length == retained) return true;
                if (length > ends.Count) ends.Add(position);
                else ends[length - 1] = position;
            }
        }
        return false;
    }

    private sealed class Occurrences
    {
        public List<int> Before { get; } = [];
        public List<int> After { get; } = [];
        public int Seen;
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
