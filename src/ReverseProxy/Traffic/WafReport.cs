namespace ReverseProxy.Traffic;

/// <summary>One cumulative snapshot. A restart gives the counters a new source ID.</summary>
internal sealed record WafReport(int Version, string Source, DateTimeOffset Started, DateTimeOffset Generated,
    IReadOnlyList<WafReportEntry> Entries);

internal sealed record WafReportEntry(string? Site, string? Rule, long Detections, long Blocks);

/// <summary>Accessed under TrafficMonitor's lock. Never retain a request or its client address here.</summary>
internal sealed class WafCounters
{
    private const int Limit = 256;
    private readonly string _source = Guid.NewGuid().ToString("N");
    private readonly Dictionary<(string Site, string Rule), Counter> _counts = [];
    private readonly Counter _overflow = new();

    public void Add(string site, string rule, bool blocked)
    {
        if (!_counts.TryGetValue((site, rule), out var counter))
        {
            if (_counts.Count == Limit)
            {
                counter = _overflow;
            }
            else
            {
                counter = new();
                _counts.Add((site, rule), counter);
            }
        }

        if (blocked)
        {
            counter.Blocks++;
        }
        else
        {
            counter.Detections++;
        }
    }

    public WafReport Snapshot(DateTimeOffset started, DateTimeOffset generated)
    {
        var entries = new List<WafReportEntry>(_counts.Count + 1);
        foreach (var (key, value) in _counts)
        {
            entries.Add(new(key.Site, key.Rule, value.Detections, value.Blocks));
        }

        if (_overflow.Detections > 0 || _overflow.Blocks > 0)
        {
            entries.Add(new(null, null, _overflow.Detections, _overflow.Blocks));
        }

        return new(1, _source, started, generated, entries);
    }

    private sealed class Counter
    {
        public long Detections;
        public long Blocks;
    }
}
