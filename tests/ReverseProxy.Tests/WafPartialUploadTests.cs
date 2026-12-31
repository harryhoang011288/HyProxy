using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Proxying;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public sealed class WafPartialUploadTests
{
    private sealed class ChunkedBody : IHttpRequestBodyDetectionFeature
    {
        public bool CanHaveBody => true;
    }

    [Theory]
    [InlineData(8, false)]
    [InlineData(8, true)]
    [InlineData(9, false)]
    [InlineData(9, true)]
    public async Task Detect_decides_once_on_bytes_read_before_an_early_response_or_disconnect(int consumed, bool disconnected)
    {
        using var folder = new TestFolder();
        var config = TestProxy.LoopbackConfig(TestProxy.Site("portal", "http://127.0.0.1:8080")) with
        {
            Waf = new()
            {
                Mode = WafMode.Detect, MaxBodyBytes = 8,
                Advanced = new()
                {
                    CoreRuleSet = false, InspectionBytes = 0, Threshold = 5,
                    Rules = [new() { Id = "Low", Target = "header", Name = "X-Label", Contains = "blue", Score = 1 }],
                },
            },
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
        using var visitor = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var context = new DefaultHttpContext { RequestAborted = visitor.Token };
        context.Request.Method = "POST";
        context.Request.Headers.TransferEncoding = "chunked";
        context.Request.Headers["X-Label"] = "blue";
        context.Features.Set<IHttpRequestBodyDetectionFeature>(new ChunkedBody());
        using var body = new MemoryStream("123456789unread"u8.ToArray());
        context.Request.Body = body;
        var bytes = new byte[consumed];

        await pipeline.RecordAsync(context, request =>
        {
            var note = RequestNote.Of(request);
            note.Settings = note.Snapshot.Config.Sites[0];
            note.Site = note.Settings.Name;
            note.Path = new("/", "/");
            return pipeline.InspectRequestAsync(request, async forwarded =>
            {
                await forwarded.Request.Body.ReadExactlyAsync(bytes, forwarded.RequestAborted);
                if (disconnected) await visitor.CancelAsync();
            });
        });

        Assert.Equal("123456789"u8[..consumed].ToArray(), bytes);
        Assert.Equal(consumed, body.Position);
        var row = Assert.Single(monitor.After(0, 10));
        Assert.Equal(consumed, row.Received);
        Assert.Equal(disconnected ? TrafficResult.VisitorLeft : TrafficResult.Forwarded, row.Result);
        var rule = consumed > 8 ? "bodySize" : "custom.Low";
        Assert.Equal(rule, row.WafRule);
        Assert.Contains(rule, Assert.Single(events.Latest, item => item.Id == AppEvents.WafMatch.Id).Message);
        var entry = Assert.Single(monitor.TuningReport().Entries);
        Assert.Equal(rule, entry.Rule);
        Assert.Equal(consumed > 8 ? 1 : 0, entry.WouldBlock);
        Assert.Equal(consumed > 8 ? 0 : 1, entry.BelowThreshold);
    }
}
