using System.Collections.Frozen;
using ReverseProxy.Access;

namespace ReverseProxy.Traffic;

/// <summary>Keeps the latest requests and some counters in memory for the admin page.</summary>
public sealed class TrafficMonitor(TimeProvider time)
{
    private const int Remembered = 1000;
    public const int Slices = 60;
    public const int SecondsPerSlice = 10;

    // Index zero holds unknown addresses. Counters never grow with the number of distinct IPs or sites.
    private static readonly FrozenDictionary<string, int> CountryIndexes = CountryDatabase.Codes
        .Select((code, index) => (code, index)).ToFrozenDictionary(item => item.code, item => item.index + 1);

    private readonly Lock _lock = new();
    private readonly TrafficRecord[] _latest = new TrafficRecord[Remembered];
    private readonly Window _live = new(Slices, SecondsPerSlice);
    private readonly Window _hour = new(60, 60);
    private readonly Window _day = new(96, 15 * 60);
    private readonly WafCounters _waf = new();
    private long _count;
    private int _inProgress;

    public DateTimeOffset Started { get; } = time.GetUtcNow();

    /// <summary>Requests being handled at this moment, including open WebSockets.</summary>
    public int InProgress => Volatile.Read(ref _inProgress);

    public void Begin() => Interlocked.Increment(ref _inProgress);

    public void End() => Interlocked.Decrement(ref _inProgress);

    public TrafficRecord Add(TrafficRecord record)
    {
        lock (_lock)
        {
            record = record with { Id = ++_count };
            _latest[(_count - 1) % Remembered] = record;
            _waf.Add(record);

            var now = time.GetUtcNow().ToUnixTimeSeconds();
            var index = CountryIndex(record.Country);
            _live.Add(record, now, index);
            _hour.Add(record, now, index);
            _day.Add(record, now, index);
            return record;
        }
    }

    internal WafReport SecurityReport()
    {
        lock (_lock)
        {
            return _waf.Snapshot(Started, time.GetUtcNow());
        }
    }

    internal WafTuningReport TuningReport()
    {
        lock (_lock)
        {
            return _waf.TuningSnapshot(Started, time.GetUtcNow());
        }
    }

    private static int CountryIndex(string? country) => country is null ? 0 : CountryIndexes.GetValueOrDefault(country);

    internal void CountUnloggedRefusal(string? country)
    {
        var index = CountryIndex(country);
        lock (_lock)
        {
            var now = time.GetUtcNow().ToUnixTimeSeconds();
            _live.CountRefusal(now, index);
            _hour.CountRefusal(now, index);
            _day.CountRefusal(now, index);
        }
    }

    /// <summary>Requests after the given number, oldest first, but no more than the latest <paramref name="limit"/>.</summary>
    public IReadOnlyList<TrafficRecord> After(long id, int limit)
    {
        lock (_lock)
        {
            var available = Math.Min(Math.Min(_count, Remembered), limit);
            var first = Math.Max(id, _count - available);
            if (first >= _count)
            {
                return [];
            }

            var records = new TrafficRecord[_count - first];
            for (var i = 0; i < records.Length; i++)
            {
                records[i] = _latest[(first + i) % Remembered];
            }

            return records;
        }
    }

    /// <summary>Counts for the last ten minutes, in steps of ten seconds, oldest first.</summary>
    public IReadOnlyList<TrafficCount> History()
    {
        lock (_lock)
        {
            return _live.Read(time.GetUtcNow().ToUnixTimeSeconds()).Counts;
        }
    }

    internal TrafficMetrics Metrics()
    {
        lock (_lock)
        {
            var now = time.GetUtcNow().ToUnixTimeSeconds();
            return new TrafficMetrics(_live.Read(now), _hour.Read(now), _day.Read(now));
        }
    }

    // Fixed-size buckets keep memory use independent of traffic volume.
    private sealed class Window(int size, int seconds)
    {
        private readonly Slice[] _slices = new Slice[size];

        private ref Slice Current(long now)
        {
            var number = now / seconds;
            ref var slice = ref _slices[number % size];
            if (slice.Number != number)
            {
                slice = new Slice { Number = number };
            }

            return ref slice;
        }

        public void CountRefusal(long now, int index) => Current(now).CountCountry(index, denied: true);

        public void Add(TrafficRecord record, long now, int index)
        {
            ref var slice = ref Current(now);
            // Access decisions differ from the chart's delivery outcomes. A backend 500 passed the proxy's checks.
            if (record.Result is TrafficResult.Blocked or TrafficResult.Refused)
            {
                slice.CountCountry(index, denied: true);
            }
            else if (record.Result is TrafficResult.Forwarded or TrafficResult.Redirected)
            {
                slice.CountCountry(index, denied: false);
            }

            switch (record.Result)
            {
                case TrafficResult.Forwarded when record.Status < 500:
                case TrafficResult.Redirected:
                case TrafficResult.VisitorLeft:
                    slice.Ok++;
                    break;
                case TrafficResult.Blocked or TrafficResult.Refused or TrafficResult.NoSite:
                    slice.Blocked++;
                    break;
                case TrafficResult.Reloading:
                    slice.Reloading++;
                    break;
                default:
                    slice.Failed++;
                    break;
            }

            slice.Bytes += record.Received + record.Sent;
            if (record.Method.Length > 0)
            {
                slice.Requests++;
                slice.Duration += record.Milliseconds;
            }
        }

        public TrafficWindow Read(long now)
        {
            var history = new TrafficCount[size];
            var totals = new CountryCounter[CountryIndexes.Count + 1];
            long bytes = 0, requests = 0, reloading = 0;
            double duration = 0;
            for (var i = 0; i < size; i++)
            {
                var number = now / seconds - size + 1 + i;
                var slice = number >= 0 ? _slices[number % size] : default;
                if (slice.Number != number)
                {
                    slice = default;
                }

                history[i] = new TrafficCount(number * seconds, slice.Ok, slice.Blocked, slice.Failed, slice.Reloading);
                bytes += slice.Bytes;
                requests += slice.Requests;
                reloading += slice.Reloading;
                duration += slice.Duration;
                if (slice.Countries is { } countries)
                {
                    for (var j = 0; j < countries.Length; j++)
                    {
                        totals[j].Allowed += countries[j].Allowed;
                        totals[j].Denied += countries[j].Denied;
                    }
                }
            }

            var counts = new List<TrafficCountryCount>();
            for (var i = 0; i < totals.Length; i++)
            {
                if (totals[i].Allowed > 0 || totals[i].Denied > 0)
                {
                    counts.Add(new(i == 0 ? null : CountryDatabase.Codes[i - 1], totals[i].Allowed, totals[i].Denied));
                }
            }

            return new TrafficWindow(history, bytes, requests, reloading, requests == 0 ? 0 : duration / requests, counts);
        }
    }

    private struct Slice
    {
        public long Number, Bytes, Requests;
        public double Duration;
        public int Ok, Blocked, Failed, Reloading;
        public CountryCounter[]? Countries;

        public void CountCountry(int index, bool denied)
        {
            Countries ??= new CountryCounter[CountryIndexes.Count + 1];
            if (denied)
            {
                Countries[index].Denied++;
            }
            else
            {
                Countries[index].Allowed++;
            }
        }
    }

    private struct CountryCounter
    {
        public long Allowed, Denied;
    }
}

internal sealed record TrafficCountryCount(string? Country, long Allowed, long Denied);
internal sealed record TrafficMetrics(TrafficWindow Live, TrafficWindow Hour, TrafficWindow Day);
internal sealed record TrafficWindow(TrafficCount[] Counts, long Bytes, long Requests, long Reloading, double MeanMilliseconds,
    IReadOnlyList<TrafficCountryCount> Countries);

/// <param name="Start">Start of the bucket, in Unix seconds.</param>
public readonly record struct TrafficCount(long Start, int Ok, int Blocked, int Failed, int Reloading = 0);
