using System.Net;
using ReverseProxy.Access;
using ReverseProxy.Config;

namespace ReverseProxy.Waf;

/// <summary>Per-policy state. A site sharing a global policy still has its own strike counts.</summary>
internal sealed class TemporaryBlocks(WafTemporaryBlock settings)
{
    private const int Capacity = 10_000;
    private readonly Lock _gate = new();
    private readonly Dictionary<Key, Entry> _clients = [];
    private readonly SortedSet<Entry> _expirations = new(Comparer<Entry>.Create((a, b) =>
        (a.Until, a.Id).CompareTo((b.Until, b.Id))));
    private long _nextId;

    public bool IsBlocked(string site, IPAddress client, DateTimeOffset now)
    {
        var key = new Key(site, AddressRange.Normalize(client));
        lock (_gate)
        {
            return Current(key, now)?.Count == settings.Strikes;
        }
    }

    public void Strike(string site, IPAddress client, DateTimeOffset now)
    {
        var key = new Key(site, AddressRange.Normalize(client));
        lock (_gate)
        {
            var entry = Current(key, now);
            if (entry is null)
            {
                // Only one slot is needed. Never evict an active block or penalize an untracked client.
                if (_clients.Count == Capacity)
                {
                    var first = _expirations.Min!;
                    if (first.Until > now)
                    {
                        return;
                    }

                    Remove(first);
                }

                entry = new Entry(key, ++_nextId, now.AddSeconds(settings.WindowSeconds));
                _clients.Add(key, entry);
                _expirations.Add(entry);
                return;
            }

            if (entry.Count == settings.Strikes || ++entry.Count < settings.Strikes)
            {
                return;
            }

            // Reindex only at the threshold. Further strikes cannot move the block deadline.
            _expirations.Remove(entry);
            entry.Until = now.AddSeconds(settings.DurationSeconds);
            _expirations.Add(entry);
        }
    }

    private Entry? Current(Key key, DateTimeOffset now)
    {
        if (!_clients.TryGetValue(key, out var entry) || entry.Until > now)
        {
            return entry;
        }

        Remove(entry);
        return null;
    }

    private void Remove(Entry entry)
    {
        _clients.Remove(entry.Key);
        _expirations.Remove(entry);
    }

    private readonly record struct Key(string Site, IPAddress Client)
    {
        public bool Equals(Key other) => Client.Equals(other.Client) && StringComparer.OrdinalIgnoreCase.Equals(Site, other.Site);
        public override int GetHashCode() => HashCode.Combine(StringComparer.OrdinalIgnoreCase.GetHashCode(Site), Client);
    }

    // The ID breaks ties when many clients share the same deadline.
    private sealed class Entry(Key key, long id, DateTimeOffset until)
    {
        public Key Key { get; } = key;
        public long Id { get; } = id;
        public DateTimeOffset Until { get; set; } = until;
        public int Count { get; set; } = 1;
    }
}
