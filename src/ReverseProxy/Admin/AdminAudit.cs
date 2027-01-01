using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Admin;

/// <summary>The most recent admin actions, kept across restarts. Never records request bodies or session keys.</summary>
internal sealed class AdminAudit(AppPaths paths, TimeProvider time, ILogger<AdminAudit> log)
{
    private const int Limit = 200;
    private readonly string _file = Path.Combine(paths.Data, "admin-audit.json");
    private readonly Lock _lock = new();
    private Entry[]? _latest;
    private bool _failed;

    public Snapshot History()
    {
        lock (_lock)
        {
            return new Snapshot(Load().Select(Display).ToArray(), _failed ? "The audit file could not be read or written. History may be incomplete." : null);
        }
    }

    public void Record(string name, string action, AccessChange[]? countryChanges = null, AccessChange[]? wafChanges = null)
    {
        lock (_lock)
        {
            Entry[] items = [new Entry(time.GetUtcNow(), name, action, countryChanges, wafChanges), .. Load().Take(Limit - 1)];
            if (_latest is null)
            {
                return; // Do not replace an unreadable file with an empty history.
            }

            _latest = items;
            try
            {
                ConfigStore.WriteSafely(_file, JsonSerializer.SerializeToUtf8Bytes(items, ConfigJson.Options));
                _failed = false;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Report(ex);
            }
        }
    }

    private Entry[] Load()
    {
        if (_latest is not null)
        {
            return _latest;
        }

        try
        {
            var bytes = ConfigStore.WhenFree(() => File.ReadAllBytes(_file));
            return _latest = JsonSerializer.Deserialize<Entry[]>(bytes, ConfigJson.Options) ?? throw new JsonException();
        }
        catch (FileNotFoundException)
        {
            return _latest = [];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            Report(ex);
            return [];
        }
    }

    private void Report(Exception ex)
    {
        if (!_failed)
        {
            ConfigLog.TryWrite(() => log.LogError(AppEvents.AuditFailed,
                "Could not read or write admin audit history. Error type {Type}.", ex.GetType().Name));
        }

        _failed = true;
    }

    internal sealed record Entry(DateTimeOffset Time, string Name, string Action, AccessChange[]? CountryChanges = null,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
        AccessChange[]? WafChanges = null);

    private static DisplayEntry Display(Entry item)
    {
        var (action, details) = SettingsAudit.Split(item.Action);
        return new DisplayEntry(item.Time, item.Name, action, item.CountryChanges, item.WafChanges, details);
    }

    internal sealed record DisplayEntry(DateTimeOffset Time, string Name, string Action, AccessChange[]? CountryChanges,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] AccessChange[]? WafChanges,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Details);

    internal sealed record Snapshot(IReadOnlyList<DisplayEntry> Items, string? Problem);
}
