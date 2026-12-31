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
        var queue = slots.Status() with { Waits = 1, TotalWaitMs = 17, MaxWaitMs = 17 };
        Assert.Equal(new InspectionStatus(false, "unused", "uninitialized", "none", 0, 0, 0, queue, 0),
            health.Status(false, null, false, queue));
        Assert.Equal("unavailable", health.Status(true, false, false, queue).Engine);
        health.Record("timeout", TimeSpan.FromSeconds(1));
        health.Record("engine", TimeSpan.FromSeconds(1));
        health.Record("inputLimit", TimeSpan.FromSeconds(1));
        health.Record("invalidUri", TimeSpan.FromSeconds(1));
        health.Record("succeeded", TimeSpan.FromTicks(12_500));
        health.Record("untrusted text", TimeSpan.FromSeconds(1));
        Assert.Equal(new InspectionStatus(true, "failed", "ready", "succeeded", 1, 1, 1, queue, 1.25),
            health.Status(true, false, true, queue));
        Assert.Equal("succeeded", health.Status(true, true, true, queue).Preparation);
    }

    [Fact]
    public async Task Concurrent_completions_keep_count_and_duration_consistent()
    {
        var health = new InspectionHealth();
        using var slots = new InspectionSlots(1, 1, TimeSpan.FromSeconds(1));
        var queue = slots.Status();
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            for (int i = 0; i < 128; i++)
            {
                health.Record("succeeded", TimeSpan.FromTicks(2_500));
                var snapshot = health.Status(true, true, true, queue);
                Assert.Equal(snapshot.Completed * 0.25, snapshot.TotalEvaluationMs);
            }
        }, TestContext.Current.CancellationToken)));
        var total = health.Status(true, true, true, queue);
        Assert.Equal(1024, total.Completed);
        Assert.Equal(256d, total.TotalEvaluationMs);
    }

    [Fact]
    public async Task Successful_visitor_evaluation_increases_the_process_total()
    {
        var config = new ProxyConfig();
        var context = new DefaultHttpContext { RequestAborted = TestContext.Current.CancellationToken };
        context.Request.Method = HttpMethods.Get;
        context.Request.Host = new HostString("books.example");
        context.Request.Path = "/books/new";
        context.Request.Protocol = "HTTP/1.1";
        context.Request.Headers.Accept = "*/*";
        context.Request.Headers.UserAgent = "HyProxy";
        var before = CoreRules.Status(config);
        await CoreRules.EvaluateAsync(context, [], static (_, _) => { });
        var after = CoreRules.Status(config);
        Assert.True(after.Completed > before.Completed);
        Assert.True(after.TotalEvaluationMs > before.TotalEvaluationMs);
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
