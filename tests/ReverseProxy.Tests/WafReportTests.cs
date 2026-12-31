using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public sealed class WafReportTests
{
    private static TrafficRecord Detection(string site = "Portal") => new()
    {
        Time = DateTimeOffset.UtcNow,
        Site = site,
        WafRule = "custom.Review",
        Result = TrafficResult.Forwarded,
        Status = 403,
        Client = "192.0.2.4",
        Path = "/private-path",
        Detail = "private-detail",
        Server = "private-server",
    };

    [Fact]
    public void Snapshots_are_cumulative_stable_and_independent_of_the_latest_request_list()
    {
        var clock = new ManualTime("2026-01-01T00:00:00Z");
        var monitor = new TrafficMonitor(clock);
        monitor.Add(Detection());
        var initial = monitor.SecurityReport();
        monitor.Add(Detection() with { Result = TrafficResult.Blocked, DenialReason = TrafficDenial.Waf });
        for (var i = 0; i < 1100; i++)
        {
            monitor.Add(Detection() with { WafRule = null, DenialReason = TrafficDenial.AccessRule, Result = TrafficResult.Blocked });
        }

        clock.Now = clock.Now.AddDays(2);
        var report = monitor.SecurityReport();
        Assert.Equal(initial.Source, report.Source);
        Assert.Equal(initial.Started, report.Started);
        Assert.Equal(clock.Now, report.Generated);
        Assert.Equal(new WafReportEntry("Portal", "custom.Review", 1, 0), Assert.Single(initial.Entries));
        Assert.Equal(new WafReportEntry("Portal", "custom.Review", 1, 1), Assert.Single(report.Entries));
        var restarted = new TrafficMonitor(clock).SecurityReport();
        Assert.NotEqual(report.Source, restarted.Source);
        Assert.Empty(restarted.Entries);
    }

    [Fact]
    public void Extra_pairs_share_a_single_overflow_row_without_losing_existing_counts()
    {
        var monitor = new TrafficMonitor(TimeProvider.System);
        for (var i = 0; i < 260; i++)
        {
            monitor.Add(Detection($"Site{i}"));
        }

        monitor.Add(Detection("Site0"));
        monitor.Add(Detection("Site259") with { DenialReason = TrafficDenial.Waf, Result = TrafficResult.Blocked });
        var rows = monitor.SecurityReport().Entries;
        Assert.Equal(257, rows.Count);
        Assert.Contains(new WafReportEntry("Site0", "custom.Review", 2, 0), rows);
        Assert.Contains(new WafReportEntry(null, null, 4, 1), rows);
        Assert.Equal(261, rows.Sum(row => row.Detections));
    }

    [Fact]
    public void Tuning_counts_one_decision_per_match_using_the_captured_settings()
    {
        var clock = new ManualTime("2026-01-01T00:00:00Z");
        var monitor = new TrafficMonitor(clock);
        const string version = "aaaaaaaaaaaaaaaa";
        var match = Detection() with
        {
            WafVersion = version,
            WafThreshold = 5,
            WafScore = 3,
            WafContributors = ["custom.Review", "custom.Second"],
        };
        monitor.Add(match);
        var initial = monitor.TuningReport();
        monitor.Add(match with { WafScore = 5 }); // The backend returned 403.
        monitor.Add(match with { WafScore = 7, Result = TrafficResult.ServerError, Status = 502 });
        monitor.Add(match with { WafScore = 5, Result = TrafficResult.Blocked, DenialReason = TrafficDenial.Waf });
        monitor.Add(match with { WafVersion = "bbbbbbbbbbbbbbbb" });
        monitor.Add(match with { WafThreshold = 3 });
        monitor.Add(match with { Site = "Other" });
        var limit = Detection() with { WafVersion = version, WafRule = "inspectionLimit" };
        monitor.Add(limit);
        monitor.Add(limit with { WafRule = "bodySize" });
        var failure = limit with { WafRule = "inspectionError" };
        monitor.Add(failure with { WafFailureCategory = "cancelled" });
        monitor.Add(failure with { WafFailureCategory = "timeout" });
        monitor.Add(match with { WafRule = null });

        clock.Now = clock.Now.AddMinutes(1);
        var report = monitor.TuningReport();
        Assert.Equal(monitor.SecurityReport().Source, report.Source);
        Assert.Equal(monitor.Started, report.Started);
        Assert.Equal(clock.Now, report.Generated);
        Assert.Equal(0, report.Overflow);
        var first = new WafTuningEntry(version, "Portal", "custom.Review", 5, null, 1, 0, 0);
        Assert.Equal(first, Assert.Single(initial.Entries));
        Assert.Equal(8, report.Entries.Count);
        Assert.Contains(first with { WouldBlock = 2, Blocks = 1 }, report.Entries);
        Assert.Contains(first with { Version = "bbbbbbbbbbbbbbbb" }, report.Entries);
        Assert.Contains(first with { Threshold = 3, BelowThreshold = 0, WouldBlock = 1 }, report.Entries);
        Assert.Contains(first with { Site = "Other" }, report.Entries);
        var unscored = new WafTuningEntry(version, "Portal", "inspectionLimit", null, null, 0, 1, 0);
        Assert.Contains(unscored, report.Entries);
        Assert.Contains(unscored with { Rule = "bodySize" }, report.Entries);
        Assert.Contains(unscored with { Rule = "inspectionError", FailureCategory = "cancelled" }, report.Entries);
        Assert.Contains(unscored with { Rule = "inspectionError", FailureCategory = "timeout" }, report.Entries);
    }

    [Fact]
    public void Tuning_overflow_counts_requests_without_losing_known_groups_or_affecting_the_version_one_report()
    {
        var monitor = new TrafficMonitor(TimeProvider.System);
        static string Version(int number) => $"{number:x16}";
        for (var i = 0; i < 260; i++)
        {
            monitor.Add(Detection() with { WafVersion = Version(i) });
        }

        var block = Detection() with { Result = TrafficResult.Blocked, DenialReason = TrafficDenial.Waf };
        monitor.Add(block with { WafVersion = Version(0) });
        monitor.Add(block with { WafVersion = Version(259) });
        var report = monitor.TuningReport();
        Assert.Equal(256, report.Entries.Count);
        Assert.Equal(5, report.Overflow);
        Assert.Contains(new WafTuningEntry(Version(0), "Portal", "custom.Review", null, null, 0, 1, 1), report.Entries);
        Assert.Equal(new WafReportEntry("Portal", "custom.Review", 260, 2), Assert.Single(monitor.SecurityReport().Entries));
    }

    [Fact]
    public async Task Only_authenticated_admins_receive_the_aggregate_and_it_excludes_request_details()
    {
        var token = TestContext.Current.CancellationToken;
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig());
        proxy.Server.Monitor.Add(Detection() with { WafVersion = "0123456789abcdef", WafThreshold = 5, WafScore = 3 });
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{proxy.AdminPort}"),
        };
        const string reportPath = "/api/waf/report";
        const string tuningPath = "/api/waf/tuning";
        foreach (var path in new[] { reportPath, tuningPath })
        {
            using var denied = await client.GetAsync(path, token);
            Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        }

        using var login = await client.PostAsJsonAsync("/api/sign-in", new { password = TestProxy.Password }, token);
        var result = await login.Content.ReadFromJsonAsync<JsonElement>(token);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", result.GetProperty("key").GetString());

        async Task<JsonElement> ReadAsync(string path)
        {
            using var answer = await client.GetAsync(path, token);
            Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
            Assert.True(answer.Headers.CacheControl?.NoStore);
            var json = await answer.Content.ReadAsStringAsync(token);
            Assert.DoesNotContain("private-", json);
            Assert.DoesNotContain("192.0.2.4", json);
            return JsonSerializer.Deserialize<JsonElement>(json);
        }

        var report = await ReadAsync(reportPath);
        Assert.Equal(1, report.GetProperty("version").GetInt32());
        Assert.Matches("^[a-f0-9]{32}$", report.GetProperty("source").GetString()!);
        Assert.Equal("custom.Review", report.GetProperty("entries")[0].GetProperty("rule").GetString());
        Assert.False(report.GetProperty("entries")[0].TryGetProperty("threshold", out _));

        var tuning = await ReadAsync(tuningPath);
        Assert.Equal(report.GetProperty("source").GetString(), tuning.GetProperty("source").GetString());
        Assert.Equal(report.GetProperty("started").GetDateTimeOffset(), tuning.GetProperty("started").GetDateTimeOffset());
        Assert.True(tuning.GetProperty("generated").GetDateTimeOffset() >= tuning.GetProperty("started").GetDateTimeOffset());
        Assert.Equal(0, tuning.GetProperty("overflow").GetInt64());
        var entry = Assert.Single(tuning.GetProperty("entries").EnumerateArray());
        Assert.Equal("0123456789abcdef", entry.GetProperty("version").GetString());
        Assert.Equal("Portal", entry.GetProperty("site").GetString());
        Assert.Equal("custom.Review", entry.GetProperty("rule").GetString());
        Assert.Equal(5, entry.GetProperty("threshold").GetInt32());
        Assert.Equal(JsonValueKind.Null, entry.GetProperty("failureCategory").ValueKind);
        Assert.Equal(1, entry.GetProperty("belowThreshold").GetInt64());
        Assert.Equal(0, entry.GetProperty("wouldBlock").GetInt64());
        Assert.Equal(0, entry.GetProperty("blocks").GetInt64());
    }
}
