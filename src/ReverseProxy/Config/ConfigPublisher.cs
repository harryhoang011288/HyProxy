using System.Text.Json;
using Microsoft.Extensions.Logging;
using ReverseProxy.Hosting;

namespace ReverseProxy.Config;

/// <summary>Commits enqueue under the store lock. Only one caller delivers them, outside that lock.</summary>
internal sealed class ConfigPublisher(ILogger log)
{
    private readonly Queue<(ConfigSnapshot Before, ConfigSnapshot After, string Where)> _queue = new();
    private readonly Lock _gate = new();
    private bool _delivering;

    public event Action<ConfigSnapshot>? Changed;

    public void Enqueue(ConfigSnapshot before, ConfigSnapshot after, string where)
    {
        lock (_gate)
        {
            _queue.Enqueue((before, after, where));
        }
    }

    public void Deliver()
    {
        lock (_gate)
        {
            if (_delivering)
            {
                return;
            }

            _delivering = true;
        }

        while (true)
        {
            (ConfigSnapshot Before, ConfigSnapshot After, string Where) next;
            lock (_gate)
            {
                if (!_queue.TryDequeue(out next))
                {
                    _delivering = false;
                    return;
                }
            }

            Notify(next.Before, next.After, next.Where);
        }
    }

    // Keep diagnostics inside the fault boundary, including the summary built before logging.
    // Neither a failed change message nor a failed subscriber report can strand the queue.
    private void Notify(ConfigSnapshot before, ConfigSnapshot after, string where)
    {
        AppEvents.TryWrite(() =>
        {
            if (log.IsEnabled(LogLevel.Information))
            {
                log.LogInformation(AppEvents.ConfigChanged,
                    "Settings changed {Where}: {Changes}.", where, Describe(before.Config, after.Config));
            }
        });
        foreach (var handle in Delegate.EnumerateInvocationList(Changed))
        {
            try
            {
                handle(after);
            }
            catch (Exception ex)
            {
                // A failing consumer must not stop other consumers or future reloads.
                AppEvents.TryWrite(() => log.LogError(ex, "A component could not apply settings {Version}.", after.Version));
            }
        }
    }

    /// <summary>A short summary for the event log, such as: site "Intranet" changed, rule "Block admin" added.</summary>
    private static string Describe(ProxyConfig before, ProxyConfig after)
    {
        var changes = new List<string>();
        Compare("site", before.Sites, after.Sites, site => site.Name);
        var rules = RuleChanges.ByName(before.Rules, after.Rules, out var ruleOrder);
        foreach (var (name, added, removed, edited) in rules)
        {
            for (var i = 0; i < edited; i++) changes.Add($"rule \"{name}\" changed");
            for (var i = 0; i < added; i++) changes.Add($"rule \"{name}\" added");
            for (var i = 0; i < removed; i++) changes.Add($"rule \"{name}\" removed");
        }
        Compare("country group", before.CountryGroups, after.CountryGroups, group => group.Name);
        CompareEntries("trusted country groups", before.TrustedCountryGroups, after.TrustedCountryGroups);
        CompareEntries("allowed addresses", before.AllowedClients, after.AllowedClients);
        CompareEntries("trusted countries", before.TrustedCountries, after.TrustedCountries);

        if (before.RequireTrustedCountry != after.RequireTrustedCountry)
        {
            changes.Add(after.RequireTrustedCountry ? "trusted country check enabled" : "trusted country check disabled");
        }

        if (before.Listen != after.Listen)
        {
            changes.Add("ports");
        }

        if (!SameJson(before.Waf, after.Waf))
        {
            changes.Add("global WAF policy");
        }

        if (before.Log != after.Log)
        {
            changes.Add("logging");
        }

        if (ruleOrder && changes.Count > 0) changes.Add("rule order");
        return changes.Count > 0 ? string.Join(", ", changes) : "order only";

        void CompareEntries(string kind, IReadOnlyList<string> old, IReadOnlyList<string> now)
        {
            if (!old.SequenceEqual(now))
            {
                var added = now.Except(old).Select(entry => $"+{entry}");
                var removed = old.Except(now).Select(entry => $"-{entry}");
                changes.Add($"{kind} {string.Join(" ", added.Concat(removed))}".TrimEnd());
            }
        }

        void Compare<T>(string kind, IReadOnlyList<T> old, IReadOnlyList<T> now, Func<T, string> name)
        {
            if (old.Count == 0 && now.Count == 0) return;
            // Site and country group names are unique in validated snapshots. A change
            // of spelling (including case) still appears as an addition and a removal.
            var remaining = old.ToDictionary(name, StringComparer.Ordinal);
            foreach (var item in now)
            {
                var key = name(item);
                if (!remaining.Remove(key, out var match))
                {
                    changes.Add($"{kind} \"{key}\" added");
                }
                else if (!SameJson(match, item))
                {
                    changes.Add($"{kind} \"{key}\" changed");
                }
            }

            if (remaining.Count == 0) return;
            foreach (var item in old)
            {
                var key = name(item);
                if (remaining.ContainsKey(key)) changes.Add($"{kind} \"{key}\" removed");
            }
        }

        static bool SameJson<T>(T a, T b) => ReferenceEquals(a, b) ||
            JsonSerializer.SerializeToUtf8Bytes(a, ConfigJson.Options).AsSpan()
                .SequenceEqual(JsonSerializer.SerializeToUtf8Bytes(b, ConfigJson.Options));
    }
}
