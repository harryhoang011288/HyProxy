using System.Collections.Frozen;
using System.Runtime.InteropServices;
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
            return ReadRows(id, limit);
        }
    }

    private IReadOnlyList<TrafficRecord> ReadRows(long id, int limit)
    {
        var available = Math.Min(Math.Min(_count, Remembered), limit);
        var first = Math.Max(id, _count - available);
        if (first >= _count) return [];

        // At most two contiguous ranges, even if the ring wrapped between polls.
        var start = (int)(first % Remembered);
        var records = new TrafficRecord[_count - first];
        var length = Math.Min(records.Length, Remembered - start);
        Array.Copy(_latest, start, records, 0, length);
        if (length < records.Length) Array.Copy(_latest, 0, records, length, records.Length - length);
        return records;
    }

    /// <summary>Counts for the last ten minutes, in steps of ten seconds, oldest first.</summary>
    public IReadOnlyList<TrafficCount> History()
    {
        lock (_lock)
        {
            return _live.Read(time.GetUtcNow().ToUnixTimeSeconds(), []).Counts;
        }
    }

    internal TrafficMetrics Metrics() => Snapshot(0, 0).Metrics;

    /// <summary>Sample completed requests and their counters at a single cutoff.</summary>
    internal TrafficSnapshot Snapshot(long after, int limit)
    {
        // Three fixed country tables (about 12 KiB in total). No state escapes to the next poll.
        var size = CountryIndexes.Count + 1;
        Span<CountryCounter> totals = stackalloc CountryCounter[3 * size];
        totals.Clear();
        var liveCountries = totals[..size];
        var hourCountries = totals.Slice(size, size);
        var dayCountries = totals[(2 * size)..];
        DateTimeOffset now;
        int inProgress;
        IReadOnlyList<TrafficRecord> rows;
        WindowReading live, hour, day;
        lock (_lock)
        {
            now = time.GetUtcNow();
            inProgress = InProgress;
            var seconds = now.ToUnixTimeSeconds();
            live = _live.Read(seconds, liveCountries);
            hour = _hour.Read(seconds, hourCountries);
            day = _day.Read(seconds, dayCountries);
            rows = ReadRows(after, limit);
        }

        var metrics = new TrafficMetrics(live.Describe(liveCountries), hour.Describe(hourCountries), day.Describe(dayCountries));
        return new TrafficSnapshot(now, inProgress, metrics, rows);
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

        public WindowReading Read(long now, Span<CountryCounter> totals)
        {
            var history = new TrafficCount[size];
            long bytes = 0, requests = 0, reloading = 0;
            double duration = 0;
            var oldest = now / seconds - size + 1;
            for (var i = 0; i < size; i++)
            {
                var number = oldest + i;
                if (number < 0 || _slices[number % size].Number != number)
                {
                    history[i] = new TrafficCount(number * seconds, 0, 0, 0);
                    continue;
                }

                ref readonly var slice = ref _slices[number % size];
                history[i] = new TrafficCount(number * seconds, slice.Ok, slice.Blocked, slice.Failed, slice.Reloading);
                bytes += slice.Bytes;
                requests += slice.Requests;
                reloading += slice.Reloading;
                duration += slice.Duration;
                if (!totals.IsEmpty && slice.Countries is { } countries)
                {
                    // Each entry is two longs. Find the nonempty range in bulk on the
                    // read side so completions never need to maintain a separate index.
                    var values = MemoryMarshal.Cast<CountryCounter, long>(countries.AsSpan());
                    var first = values.IndexOfAnyExcept(0L);
                    if (first < 0) continue;
                    var last = values.LastIndexOfAnyExcept(0L) / 2;
                    for (var j = first / 2; j <= last; j++)
                    {
                        ref readonly var country = ref countries[j];
                        totals[j].Allowed += country.Allowed;
                        totals[j].Denied += country.Denied;
                    }
                }
            }

            return new WindowReading(history, bytes, requests, reloading, duration);
        }
    }

    private readonly record struct WindowReading(TrafficCount[] Counts, long Bytes, long Requests, long Reloading, double Duration)
    {
        public TrafficWindow Describe(ReadOnlySpan<CountryCounter> totals)
        {
            List<TrafficCountryCount>? counts = null;
            for (var i = 0; i < totals.Length; i++)
            {
                if (totals[i].Allowed > 0 || totals[i].Denied > 0)
                {
                    (counts ??= []).Add(new(i == 0 ? null : CountryDatabase.Codes[i - 1], totals[i].Allowed, totals[i].Denied));
                }
            }

            return new TrafficWindow(Counts, Bytes, Requests, Reloading, Requests == 0 ? 0 : Duration / Requests,
                counts is null ? [] : counts);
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

internal readonly record struct TrafficSnapshot(DateTimeOffset Now, int InProgress, TrafficMetrics Metrics, IReadOnlyList<TrafficRecord> Requests);
internal sealed record TrafficCountryCount(string? Country, long Allowed, long Denied);
internal sealed record TrafficMetrics(TrafficWindow Live, TrafficWindow Hour, TrafficWindow Day);
internal sealed record TrafficWindow(TrafficCount[] Counts, long Bytes, long Requests, long Reloading, double MeanMilliseconds,
    IReadOnlyList<TrafficCountryCount> Countries);

/// <param name="Start">Start of the bucket, in Unix seconds.</param>
public readonly record struct TrafficCount(long Start, int Ok, int Blocked, int Failed, int Reloading = 0);
