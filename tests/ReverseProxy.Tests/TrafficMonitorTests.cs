using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public class TrafficMonitorTests
{
    private static TrafficRecord Record(TrafficResult result, int status = 200) => new() { Time = DateTimeOffset.UnixEpoch, Client = "", Result = result, Status = status };

    [Fact]
    public void Country_totals_include_both_ends_of_the_table_and_reset_when_a_bucket_is_reused()
    {
        var time = new ManualTime("2026-03-10T12:00:00Z");
        var monitor = new TrafficMonitor(time);
        var row = Record(TrafficResult.Forwarded);
        monitor.Add(row with { Country = "US" });
        monitor.Add(row with { Country = "ZW" });
        monitor.CountUnloggedRefusal(null);
        monitor.Add(row with { Country = "AC" });
        var first = monitor.Snapshot(0, 200).Metrics;
        TrafficCountryCount[] expected = [new(null, 0, 1), new("AC", 1, 0), new("US", 1, 0), new("ZW", 1, 0)];
        Assert.Equal(expected, first.Live.Countries);
        time.Now = time.Now.AddMinutes(10);
        monitor.Add(row with { Country = "DE" });
        var next = monitor.Snapshot(0, 200).Metrics;
        Assert.Equal(new TrafficCountryCount("DE", 1, 0), Assert.Single(next.Live.Countries));
        Assert.Equal(5, next.Hour.Countries.Count);
        Assert.Equal(expected, first.Live.Countries);
    }

    [Fact]
    public async Task A_snapshot_keeps_one_cutoff_for_rows_and_all_windows_during_concurrent_completions()
    {
        var time = new ManualTime("2026-03-10T12:00:00Z");
        var monitor = new TrafficMonitor(time);
        var row = Record(TrafficResult.Forwarded, 503) with { Time = time.Now, Method = "GET", Country = "US" };
        for (var i = 0; i < 1000; i++) monitor.Add(row);
        monitor.Begin();

        // Exactly one completion races each poll. Either can win, but every count must match the last row.
        const int rounds = 32;
        var token = TestContext.Current.CancellationToken;
        using var barrier = new Barrier(2);
        void Meet() => Assert.True(barrier.SignalAndWait(TimeSpan.FromSeconds(10), token));
        var writer = Task.Run(() =>
        {
            for (var i = 0; i < rounds; i++)
            {
                Meet();
                monitor.Add(row);
            }
        }, token);
        var reader = Task.Run(() => Enumerable.Range(0, rounds).Select(_ =>
        {
            Meet();
            return monitor.Snapshot(0, 3);
        }).ToArray(), token);
        await Task.WhenAll(writer, reader);

        // Overwrite the ring and update the same buckets before reading the captured results.
        monitor.End();
        for (var i = 0; i < 1000; i++) monitor.Add(row);
        var snapshots = await reader;
        for (var i = 0; i < rounds; i++)
        {
            var snapshot = snapshots[i];
            Assert.Equal(time.Now, snapshot.Now);
            Assert.Equal(1, snapshot.InProgress);
            var last = snapshot.Requests[^1].Id;
            Assert.InRange(last, 1000L + i, 1001L + i);
            Assert.Equal([last - 2, last - 1, last], snapshot.Requests.Select(request => request.Id));
            foreach (var window in new[] { snapshot.Metrics.Live, snapshot.Metrics.Hour, snapshot.Metrics.Day })
            {
                Assert.Equal(last, window.Requests);
                Assert.Equal(last, window.Counts[^1].Failed);
                Assert.Equal(new TrafficCountryCount("US", last, 0), Assert.Single(window.Countries));
            }
        }
    }

    [Theory]
    [InlineData(0, true, true, true)]
    [InlineData(10, false, true, true)]
    [InlineData(60, false, false, true)]
    [InlineData(1440, false, false, false)]
    public void A_snapshot_reflects_unlogged_refusals_and_idle_expiry_without_new_rows(int minutes, bool live, bool hour, bool day)
    {
        var time = new ManualTime("2026-03-10T12:00:00Z");
        var monitor = new TrafficMonitor(time);
        monitor.Add(Record(TrafficResult.Forwarded) with { Time = time.Now, Method = "GET", Country = "US" });
        var original = monitor.Snapshot(0, 10);
        var after = Assert.Single(original.Requests).Id;
        monitor.CountUnloggedRefusal("US");
        Assert.Equal(new TrafficCountryCount("US", 1, 1), Assert.Single(monitor.Snapshot(after, 10).Metrics.Live.Countries));
        time.Now = time.Now.AddMinutes(minutes);
        var next = monitor.Snapshot(after, 10);
        Assert.Equal(time.Now, next.Now);
        Assert.Empty(next.Requests);
        Assert.Equal(new TrafficCountryCount("US", 1, 0), Assert.Single(original.Metrics.Live.Countries));
        foreach (var (window, active) in new[] { (next.Metrics.Live, live), (next.Metrics.Hour, hour), (next.Metrics.Day, day) })
        {
            Assert.Equal(active ? 1 : 0, window.Requests);
            if (active) Assert.Equal(new TrafficCountryCount("US", 1, 1), Assert.Single(window.Countries));
            else Assert.Empty(window.Countries);
        }
    }

    [Fact]
    public void Gives_the_requests_after_a_number()
    {
        var monitor = new TrafficMonitor(TimeProvider.System);
        Assert.Empty(monitor.After(0, 10));
        for (var i = 0; i < 1500; i++)
        {
            monitor.Add(Record(TrafficResult.Forwarded));
        }

        Assert.Equal([1498, 1499, 1500], monitor.After(1497, 10).Select(record => record.Id));
        Assert.Equal([1499, 1500], monitor.After(0, 2).Select(record => record.Id));
        Assert.Equal(1000, monitor.After(0, 5000).Count);
        Assert.Empty(monitor.After(1500, 10));
        Assert.Empty(monitor.After(9999, 10));
    }

    [Fact]
    public void Counts_the_last_ten_minutes_in_steps_of_ten_seconds()
    {
        var time = new ManualTime("2026-03-10T12:00:05Z");
        var monitor = new TrafficMonitor(time);
        monitor.Add(Record(TrafficResult.Forwarded));
        monitor.Add(Record(TrafficResult.Forwarded, 503));
        monitor.Add(Record(TrafficResult.Refused, 0));
        time.Now = time.Now.AddSeconds(10);
        monitor.Add(Record(TrafficResult.ServerError, 502));

        var history = monitor.History();
        Assert.Equal(60, history.Count);
        Assert.Equal((1, 1, 1), (history[^2].Ok, history[^2].Blocked, history[^2].Failed));
        Assert.Equal((0, 0, 1), (history[^1].Ok, history[^1].Blocked, history[^1].Failed));
        Assert.Equal(10, history[^1].Start - history[^2].Start);

        time.Now = time.Now.AddMinutes(10);
        Assert.All(monitor.History(), slice => Assert.Equal(0, slice.Ok + slice.Blocked + slice.Failed));
    }

    [Fact]
    public void Refused_addresses_are_logged_once_a_minute_and_counted()
    {
        var time = new ManualTime("2026-03-10T12:00:00Z");
        var refused = new RefusedClients(time);
        var address = System.Net.IPAddress.Parse("10.9.9.9");
        Assert.Equal(1, refused.Add(address));
        Assert.Equal(0, refused.Add(address));
        Assert.Equal(0, refused.Add(address));
        time.Now = time.Now.AddMinutes(1);
        Assert.Equal(3, refused.Add(address));

        var entry = Assert.Single(refused.Latest(_ => false, 10));
        Assert.Equal(("10.9.9.9", 4, time.Now), (entry.Address, entry.Attempts, entry.Last));
        Assert.Empty(refused.Latest(_ => true, 10));

        for (var i = 0; i < 1000; i++)
        {
            time.Now = time.Now.AddSeconds(1);
            refused.Add(new System.Net.IPAddress([10, 1, (byte)(i / 256), (byte)i]));
        }

        Assert.Equal(500, refused.Latest(_ => false, 5000).Count);
        Assert.Equal("10.1.3.231", refused.Latest(_ => false, 1).Single().Address);
    }
}
