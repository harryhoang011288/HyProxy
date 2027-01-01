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
        ConfigLog.TryWrite(() => log.LogInformation(AppEvents.ConfigChanged,
            "Settings changed {Where}: {Changes}.", where, Describe(before.Config, after.Config)));
        foreach (var handle in Delegate.EnumerateInvocationList(Changed))
        {
            try
            {
                handle(after);
            }
            catch (Exception ex)
            {
                // A failing consumer must not stop other consumers or future reloads.
                ConfigLog.TryWrite(() => log.LogError(ex, "A component could not apply settings {Version}.", after.Version));
            }
        }
    }

    /// <summary>A short summary for the event log, such as: site "Intranet" changed, rule "Block admin" added.</summary>
    private static string Describe(ProxyConfig before, ProxyConfig after)
    {
        var changes = new List<string>();
        Compare("site", before.Sites, after.Sites, site => site.Name);
        var beforeRules = changes.Count;
        var rulesDiffer = false;
        foreach (var (name, added, removed, edited) in RuleChanges.ByName(before.Rules, after.Rules))
        {
            rulesDiffer = true;
            for (var i = 0; i < edited; i++) changes.Add($"rule \"{name}\" changed");
            for (var i = 0; i < added; i++) changes.Add($"rule \"{name}\" added");
            for (var i = 0; i < removed; i++) changes.Add($"rule \"{name}\" removed");
        }
        var ruleOrder = rulesDiffer && changes.Count == beforeRules;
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
            foreach (var item in now)
            {
                var match = old.FirstOrDefault(other => name(other) == name(item));
                if (match is null)
                {
                    changes.Add($"{kind} \"{name(item)}\" added");
                }
                else if (!SameJson(match, item))
                {
                    changes.Add($"{kind} \"{name(item)}\" changed");
                }
            }

            changes.AddRange(old.Where(item => now.All(other => name(other) != name(item))).Select(item => $"{kind} \"{name(item)}\" removed"));
        }

        static bool SameJson<T>(T a, T b) => JsonSerializer.Serialize(a, ConfigJson.Options) == JsonSerializer.Serialize(b, ConfigJson.Options);
    }
}
