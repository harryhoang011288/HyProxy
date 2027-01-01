using System.Text.Json;
using ReverseProxy.Config;

namespace ReverseProxy.Admin;

/// <summary>Only fixed labels, counts and validated version identifiers belong in the summary.</summary>
internal static class SettingsAudit
{
    public const string Export = "Prepared settings export";
    private const string Separator = " · ";

    public static string Describe(string action, ConfigSnapshot previous, ConfigSnapshot current, int countries, int waf)
    {
        var before = previous.Config;
        var after = current.Config;
        var parts = new List<string> { action, $"Version {previous.Version} → {current.Version}" };
        void Include(string label, int count)
        {
            if (count > 0) parts.Add($"{label} ({count})");
        }

        Include("Listener fields", Count(before.Listen.Address != after.Listen.Address,
            before.Listen.HttpPort != after.Listen.HttpPort, before.Listen.HttpsPort != after.Listen.HttpsPort,
            before.Listen.AdminPort != after.Listen.AdminPort));
        Include("Logging fields", Count(before.Log.Enabled != after.Log.Enabled,
            before.Log.QueryStrings != after.Log.QueryStrings, before.Log.KeepDays != after.Log.KeepDays,
            before.Log.MaxTotalMegabytes != after.Log.MaxTotalMegabytes));
        Include("Allowed clients", ChangedPositions(before.AllowedClients, after.AllowedClients));
        Include("Access rules", RuleChanges.Positions(before.Rules, after.Rules).Count());
        Include("Sites", ChangedPositions(before.Sites, after.Sites));
        Include("Country changes", countries);
        Include("WAF changes", waf);
        return string.Join(Separator, parts);
    }

    public static string Prepared(string version) => $"{Export}{Separator}Version {version}";

    // Older binaries reject unknown fields in the audit file. Keep a readable action on disk
    // and the original action label in the API, including when history predates these details.
    public static (string Action, string? Details) Split(string stored)
    {
        var start = stored.IndexOf(Separator + "Version ", StringComparison.Ordinal);
        if (start > 0 && stored[..start] is "Saved settings" or "Imported settings" or "Restored settings from a backup" or Export)
        {
            return (stored[..start], stored[(start + Separator.Length)..]);
        }

        return (stored, null);
    }

    private static int Count(params ReadOnlySpan<bool> fields) => fields.Count(true);

    // Reordering matters for matching. Compare corresponding entries by value, never by list identity.
    private static int ChangedPositions<T>(IReadOnlyList<T> before, IReadOnlyList<T> after)
    {
        var count = Math.Abs(before.Count - after.Count);
        for (var i = 0; i < Math.Min(before.Count, after.Count); i++)
        {
            if (EqualityComparer<T>.Default.Equals(before[i], after[i])) continue;
            if (!JsonSerializer.SerializeToUtf8Bytes(before[i], ConfigJson.Options).AsSpan()
                .SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(after[i], ConfigJson.Options)))
            {
                count++;
            }
        }
        return count;
    }
}
