using ReverseProxy.Admin;

namespace ReverseProxy.Tests;

public class RouteStatusAdminTests
{
    [Fact]
    public async Task A_stale_recovery_copy_warns_until_the_local_poll_repairs_it()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig());
        var server = proxy.Server;
        var obstruction = Directory.CreateDirectory(server.Paths.LastGoodConfig + ".new");
        proxy.Change(config => config with { Log = config.Log with { KeepDays = 14 } });

        Notice? Warning() => Notices.Find(server, DateTimeOffset.UtcNow)
            .SingleOrDefault(notice => notice.Text.Contains("recovery copy"));
        var warning = Assert.IsType<Notice>(Warning());
        Assert.Equal(("warning", "settings", "history"), (warning.Level, warning.Page, warning.Section));
        Assert.Null(server.Store.FileError);

        obstruction.Delete();
        await Eventually.TrueAsync(() => Warning() is null);
        Assert.Equal(server.Store.Export(), File.ReadAllBytes(server.Paths.LastGoodConfig));
    }

    [Fact]
    public async Task Route_notices_distinguish_a_short_update_from_a_stall_or_failure()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig());
        var snapshot = proxy.Server.Store.Current;
        var ready = proxy.Server.Proxy.RouteStatus(snapshot);
        Assert.Equal("ready", ready.State);
        Assert.Equal(snapshot.Active.Revision, ready.CommittedRevision);
        Assert.Equal(ready.CommittedRevision, ready.AppliedRevision);

        Notice? RouteNotice(string state, long pending) =>
            Notices.Find(proxy.Server, DateTimeOffset.UtcNow, snapshot,
                ready with { State = state, PendingMilliseconds = pending })
                .SingleOrDefault(notice => notice.Text.Contains("HTTP 503"));

        Assert.Null(RouteNotice("pending", 999));
        Assert.Equal("warning", RouteNotice("pending", 1000)?.Level);
        Assert.Equal("warning", RouteNotice("retrying", 50)?.Level);
        var failed = RouteNotice("failed", 1500);
        Assert.Equal("error", failed?.Level);
        Assert.Equal("settings", failed?.Page);
        Assert.Equal("routes", failed?.Section);
        Assert.Equal("routes", RouteNotice("retrying", 50)?.Section);
        Assert.Null(RouteNotice("ready", 0));
    }
}
