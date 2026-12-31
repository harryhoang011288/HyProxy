using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Proxying;
using ReverseProxy.Traffic;
using ReverseProxy.Waf;

namespace ReverseProxy.Tests;

public sealed class InspectionHealthTests
{
    [Fact]
    public void Preparation_engine_availability_and_visitor_results_are_independent()
    {
        var health = new InspectionHealth();
        using var slots = new InspectionSlots(1, 1, TimeSpan.FromSeconds(1));
        var queue = slots.Status();
        Assert.Equal(new InspectionStatus(false, "unused", "uninitialized", "none", 0, 0, 0, queue),
            health.Status(false, null, false, queue));
        Assert.Equal("unavailable", health.Status(true, false, false, queue).Engine);
        health.Record("timeout");
        health.Record("engine");
        health.Record("succeeded");
        health.Record("untrusted text");
        Assert.Equal(new InspectionStatus(true, "failed", "ready", "succeeded", 1, 1, 1, queue),
            health.Status(true, false, true, queue));
        Assert.Equal("succeeded", health.Status(true, true, true, queue).Preparation);
    }

    [Theory]
    [InlineData(WafMode.Detect)]
    [InlineData(WafMode.Block)]
    public async Task Cancelled_scoring_redacts_the_record_without_a_policy_decision(WafMode mode)
    {
        using var folder = new TestFolder();
        var config = TestProxy.LoopbackConfig(TestProxy.Site("review", "http://127.0.0.1:8080")) with
        {
            Waf = new() { Mode = mode, Advanced = new(), Protection = new() { Revision = "one", TemporaryBlock = new() { Strikes = 2 } } },
        };
        File.WriteAllBytes(folder.Paths.Config, ConfigJson.Write(config));
        var time = TimeProvider.System;
        using var events = new EventBuffer(time);
        using var logger = LoggerFactory.Create(builder => builder.AddProvider(events));
        using var store = new ConfigStore(folder.Paths, logger.CreateLogger<ConfigStore>());
        Assert.Null(store.FileError);
        var monitor = new TrafficMonitor(time);
        await using var log = new TrafficLog(folder.Paths, store, time, logger.CreateLogger<TrafficLog>());
        var pipeline = new ProxyPipeline(store, monitor, log, new RequestLimit(time), new Port("HTTPS"), time,
            logger.CreateLogger<ProxyPipeline>());
        var context = new DefaultHttpContext { RequestAborted = new CancellationToken(canceled: true) };
        context.Request.Method = "GET";
        context.Request.Path = "/private";
        context.Request.Host = new HostString("review.example.com");
        context.Connection.RemoteIpAddress = System.Net.IPAddress.Loopback;
        await pipeline.RecordAsync(context, request =>
        {
            var note = RequestNote.Of(request);
            note.Settings = note.Snapshot.Config.Sites[0];
            note.Site = note.Settings.Name;
            note.Path = new("/private", "/private");
            return pipeline.InspectRequestAsync(request, _ => throw new InvalidOperationException("Unexpected dispatch."));
        });
        var row = Assert.Single(monitor.After(0, 10));
        Assert.Equal(TrafficResult.VisitorLeft, row.Result);
        Assert.Equal(0, row.Status);
        Assert.Null(row.DenialReason);
        Assert.Equal("cancelled", row.WafFailureCategory);
        Assert.Null(row.WafRule);
        Assert.Equal("/…", row.Path);
        Assert.Empty(row.Host);
        Assert.Empty(monitor.TuningReport().Entries);
        Assert.Empty(monitor.SecurityReport().Entries);
        Assert.DoesNotContain(events.Latest, item => item.Id == AppEvents.WafMatch.Id);
        var blocks = store.Current.Active.InspectorFor(store.Current.Config.Sites[0])!.Protection!.Blocks;
        blocks?.Strike("review", System.Net.IPAddress.Loopback, time.GetUtcNow());
        Assert.False(blocks?.IsBlocked("review", System.Net.IPAddress.Loopback, time.GetUtcNow()) ?? false);
    }
}
