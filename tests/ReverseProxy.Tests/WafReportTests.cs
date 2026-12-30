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
    public async Task Only_authenticated_admins_receive_the_aggregate_and_it_excludes_request_details()
    {
        var token = TestContext.Current.CancellationToken;
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig());
        proxy.Server.Monitor.Add(Detection());
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{proxy.AdminPort}"),
        };
        const string path = "/api/waf/report";
        using var denied = await client.GetAsync(path, token);
        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        using var login = await client.PostAsJsonAsync("/api/sign-in", new { password = TestProxy.Password }, token);
        var result = await login.Content.ReadFromJsonAsync<JsonElement>(token);
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", result.GetProperty("key").GetString());
        using var answer = await client.GetAsync(path, token);
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        Assert.True(answer.Headers.CacheControl?.NoStore);
        var json = await answer.Content.ReadAsStringAsync(token);
        Assert.DoesNotContain("private-", json);
        Assert.DoesNotContain("192.0.2.4", json);
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        Assert.Equal(1, root.GetProperty("version").GetInt32());
        Assert.Matches("^[a-f0-9]{32}$", root.GetProperty("source").GetString()!);
        Assert.Equal("custom.Review", root.GetProperty("entries")[0].GetProperty("rule").GetString());
    }
}
