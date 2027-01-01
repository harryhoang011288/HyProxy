using ReverseProxy.Admin;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public sealed class RetentionNoticeTests
{
    [Fact]
    public void A_deletion_warning_shows_counts_and_the_last_success_in_UTC()
    {
        var last = new DateTimeOffset(2026, 4, 23, 9, 30, 0, TimeSpan.FromHours(2));
        var warning = Notices.RetentionWarning(new RetentionStatus(2, 741, false, last));
        Assert.Equal(("warning", "settings", "log"), (warning.Level, warning.Page, warning.Section));
        Assert.Contains("2 traffic log files", warning.Text);
        Assert.Contains("741 bytes", warning.Text);
        Assert.Contains("2026-04-23 07:30:00 UTC", warning.Text);
    }

    [Fact]
    public async Task An_unreadable_log_directory_is_reported_even_before_the_first_request()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(), prepare: folder =>
            File.WriteAllText(Path.Combine(folder.FullName, "logs"), "Simulate an inaccessible directory"));
        var server = proxy.Server;
        var log = server.TrafficLog;
        await Eventually.TrueAsync(() => log.Retention.ScanFailed);
        Notice? Warning() => Notices.Find(server, DateTimeOffset.UtcNow).SingleOrDefault(item => item.Section == "log");
        var warning = Assert.IsType<Notice>(Warning());
        Assert.Contains("retention could not be checked", warning.Text);
        Assert.Contains("No successful check", warning.Text);
        Assert.DoesNotContain(proxy.Folder, warning.Text);
        Assert.Null(log.Problem);
        File.Delete(server.Paths.TrafficLogs);
        log.Add(new TrafficRecord { Time = DateTimeOffset.UtcNow, Client = "127.0.0.1", Result = TrafficResult.Forwarded });
        await Eventually.TrueAsync(() => Warning() is null && log.Retention.LastSuccess is not null);
        await proxy.StopAsync();
        Assert.Equal(0, log.WriteFailures);
        var failed = Assert.Single(server.Events.Latest, item => item.Id == AppEvents.RetentionFailed.Id);
        Assert.DoesNotContain(proxy.Folder, failed.Message);
        Assert.Single(server.Events.Latest, item => item.Id == AppEvents.RetentionRecovered.Id);
    }
}
