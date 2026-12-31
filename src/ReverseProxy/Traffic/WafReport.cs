namespace ReverseProxy.Traffic;

/// <summary>One cumulative snapshot. A restart gives the counters a new source ID.</summary>
internal sealed record WafReport(int Version, string Source, DateTimeOffset Started, DateTimeOffset Generated,
    IReadOnlyList<WafReportEntry> Entries);

internal sealed record WafReportEntry(string? Site, string? Rule, long Detections, long Blocks);

/// <summary>Local decisions grouped by the policy in effect when each request was inspected.</summary>
internal sealed record WafTuningReport(string Source, DateTimeOffset Started, DateTimeOffset Generated,
    IReadOnlyList<WafTuningEntry> Entries, long Overflow);

internal sealed record WafTuningEntry(string? Version, string Site, string Rule, int? Threshold, string? FailureCategory,
    long BelowThreshold, long WouldBlock, long Blocks);

/// <summary>Accessed under TrafficMonitor's lock. Never retain a request or its client address here.</summary>
internal sealed class WafCounters
{
    private const int Limit = 256;
    private readonly string _source = Guid.NewGuid().ToString("N");
    private readonly Dictionary<(string Site, string Rule), Counter> _counts = [];
    private readonly Counter _overflow = new();
    private readonly Dictionary<TuningKey, Decisions> _tuning = [];
    private long _tuningOverflow;

    public void Add(TrafficRecord record)
    {
        if (record.WafRule is not { } rule)
        {
            return;
        }

        var blocked = record.DenialReason == TrafficDenial.Waf;
        CountMatch(record.Site, rule, blocked);

        // A new configuration version can fill the tuning table without adding any new site/rule pairs.
        var key = new TuningKey(record.WafVersion, record.Site, rule, record.WafThreshold, record.WafFailureCategory);
        if (!_tuning.TryGetValue(key, out var decisions))
        {
            if (_tuning.Count == Limit)
            {
                _tuningOverflow++;
                return;
            }

            decisions = new();
            _tuning.Add(key, decisions);
        }

        if (blocked)
        {
            decisions.Blocks++;
        }
        else if (record.WafScore < record.WafThreshold)
        {
            decisions.BelowThreshold++;
        }
        else
        {
            decisions.WouldBlock++;
        }
    }

    private void CountMatch(string site, string rule, bool blocked)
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

    public WafTuningReport TuningSnapshot(DateTimeOffset started, DateTimeOffset generated)
    {
        var entries = new List<WafTuningEntry>(_tuning.Count);
        foreach (var (key, value) in _tuning)
        {
            entries.Add(new(key.Version, key.Site, key.Rule, key.Threshold, key.FailureCategory,
                value.BelowThreshold, value.WouldBlock, value.Blocks));
        }

        return new(_source, started, generated, entries, _tuningOverflow);
    }

    private readonly record struct TuningKey(string? Version, string Site, string Rule, int? Threshold, string? FailureCategory);

    private sealed class Decisions
    {
        public long BelowThreshold;
        public long WouldBlock;
        public long Blocks;
    }

    private sealed class Counter
    {
        public long Detections;
        public long Blocks;
    }
}
