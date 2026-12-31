using System.Net;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public sealed class WafUploadTests
{
    private const string Host = "uploads.example.com";
    private const string Start = "POST /upload HTTP/1.1\r\nHost: uploads.example.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private static ProxyConfig Config(TestBackend backend, WafMode mode, int limit) =>
        TestProxy.LoopbackConfig(TestProxy.Site("uploads", backend.Address) with { HealthCheck = new() { Enabled = false } })
            with { Waf = new() { Mode = mode, MaxBodyBytes = limit } };

    [Theory]
    [InlineData(WafMode.Block, 65537, 65537, 200)]
    [InlineData(WafMode.Block, 65537, 65538, 413)]
    [InlineData(WafMode.Detect, 65537, 65538, 200)]
    [InlineData(WafMode.Block, 0, 65538, 200)]
    public async Task Chunked_uploads_preserve_bytes_and_reject_before_dispatch(WafMode mode, int limit, int length, int status)
    {
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            using var received = new MemoryStream();
            await context.Request.Body.CopyToAsync(received, context.RequestAborted);
            await context.Response.Body.WriteAsync(received.ToArray(), context.RequestAborted);
        });
        await using var proxy = await TestProxy.StartAsync(Config(backend, mode, limit));
        using var visitor = proxy.Client();
        var bytes = new byte[length];
        new Random(42).NextBytes(bytes);
        using var request = new HttpRequestMessage(HttpMethod.Post, proxy.Url(Host)) { Content = new ByteArrayContent(bytes) };
        request.Headers.TransferEncodingChunked = true;
        using var response = await visitor.SendAsync(request, Token);
        Assert.Equal(status, (int)response.StatusCode);
        var row = await proxy.LoggedAsync(_ => true);
        Assert.Equal(length, row.Received);
        Assert.Equal(limit > 0 && length > limit ? "bodySize" : null, row.WafRule);
        if (status == 413)
        {
            Assert.Equal(TrafficDenial.Waf, row.DenialReason);
            Assert.Empty(backend.Requests);
        }
        else
        {
            Assert.Null(row.DenialReason);
            Assert.Single(backend.Requests);
            Assert.Equal(bytes, await response.Content.ReadAsByteArrayAsync(Token));
        }
    }

    [Theory]
    [InlineData(WafMode.Detect, false)]
    [InlineData(WafMode.Detect, true)]
    [InlineData(WafMode.Block, false)]
    [InlineData(WafMode.Block, true)]
    public async Task Size_takes_precedence_over_an_advanced_header_score_once(WafMode mode, bool chunked)
    {
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            using var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body, context.RequestAborted);
            await context.Response.Body.WriteAsync(body.ToArray(), context.RequestAborted);
        });
        var policy = new WafSettings
        {
            Mode = mode,
            MaxBodyBytes = 8,
            Advanced = new()
            {
                CoreRuleSet = false,
                InspectionBytes = 0,
                Threshold = 5,
                Rules = [new() { Id = "Low", Target = "header", Name = "X-Label", Contains = "blue", Score = 1 }],
            },
        };
        await using var proxy = await TestProxy.StartAsync(Config(backend, mode, 8) with { Waf = policy });
        using var client = proxy.Client();
        long last = 0;
        int dispatched = 0;
        foreach (var scored in new[] { false, true })
        {
            foreach (var length in new[] { 7, 8, 9 })
            {
                var bytes = "123456789"u8[..length].ToArray();
                using var request = new HttpRequestMessage(HttpMethod.Post, proxy.Url(Host)) { Content = new ByteArrayContent(bytes) };
                request.Headers.TransferEncodingChunked = chunked;
                if (scored) request.Headers.Add("X-Label", "blue");
                using var response = await client.SendAsync(request, Token);
                var row = await proxy.LoggedAsync(item => item.Id > last);
                last = row.Id;
                bool blocked = mode == WafMode.Block && length > 8;
                Assert.Equal(blocked ? 413 : 200, (int)response.StatusCode);
                Assert.Equal(length > 8 ? "bodySize" : scored ? "custom.Low" : null, row.WafRule);
                Assert.Equal(blocked ? TrafficDenial.Waf : null, row.DenialReason);
                if (!blocked)
                {
                    Assert.Equal(bytes, await response.Content.ReadAsByteArrayAsync(Token));
                    Assert.Equal(length, row.Received);
                    dispatched++;
                }
                Assert.Equal(dispatched, backend.Requests.Count);
            }
        }

        var entries = proxy.Server.Monitor.TuningReport().Entries;
        var size = Assert.Single(entries, entry => entry.Rule == "bodySize");
        Assert.Equal(mode == WafMode.Block ? 2 : 0, size.Blocks);
        Assert.Equal(mode == WafMode.Detect ? 2 : 0, size.WouldBlock);
        Assert.Equal(2, Assert.Single(entries, entry => entry.Rule == "custom.Low").BelowThreshold);
        var events = proxy.Server.Events.Latest.Where(item => item.Id == AppEvents.WafMatch.Id).ToList();
        Assert.Equal(4, events.Count);
        Assert.Equal(2, events.Count(item => item.Message.Contains("bodySize")));
        Assert.DoesNotContain(events, item => item.Message.Contains("blue"));
    }

    [Fact]
    public async Task Detection_streams_an_unfinished_upload_and_keeps_the_original_policy()
    {
        // Send enough data to fill the HTTP transport buffers before waiting for backend progress.
        const int prefix = 64 * 1024;
        var first = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            var buffer = new byte[prefix + 1];
            await context.Request.Body.ReadExactlyAsync(buffer.AsMemory(0, 2), context.RequestAborted);
            first.TrySetResult();
            await context.Request.Body.ReadExactlyAsync(buffer.AsMemory(2), context.RequestAborted);
            await context.Response.Body.WriteAsync(buffer.AsMemory(prefix - 2), context.RequestAborted);
        });
        await using var proxy = await TestProxy.StartAsync(Config(backend, WafMode.Detect, prefix));
        var version = proxy.Server.Store.Current.Version;
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.HttpPort, Token);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(Start + $"{prefix:x}\r\n" + new string('x', prefix - 2) + "ab\r\n"), Token);
        await first.Task.WaitAsync(TimeSpan.FromSeconds(10), Token);
        proxy.Change(config => config with { Waf = null });
        await stream.WriteAsync("1\r\nc\r\n0\r\n\r\n"u8.ToArray(), Token);
        using var reader = new StreamReader(stream);
        Assert.Contains("abc", await reader.ReadToEndAsync(Token).WaitAsync(TimeSpan.FromSeconds(10), Token));
        var record = await proxy.LoggedAsync(row => row.Result == TrafficResult.Forwarded);
        Assert.Equal(prefix + 1, record.Received);
        Assert.Equal("bodySize", record.WafRule);
        Assert.Contains(version, Assert.Single(proxy.Server.Events.Latest, item => item.Id == AppEvents.WafMatch.Id).Message);
    }

    [Fact]
    public async Task An_incomplete_upload_times_out_without_reaching_a_server()
    {
        await using var backend = await TestBackend.StartAsync();
        var config = Config(backend, WafMode.Block, 100);
        await using var proxy = await TestProxy.StartAsync(config with { Sites = [config.Sites[0] with { TimeoutSeconds = 1 }] });
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxy.HttpPort, Token);
        var stream = client.GetStream();
        await stream.WriteAsync(Encoding.ASCII.GetBytes(Start + "1\r\na\r\n"), Token);
        // Read the response before Kestrel's drain timeout resets the unfinished connection.
        using var reader = new StreamReader(stream);
        var status = await reader.ReadLineAsync(Token).AsTask().WaitAsync(TimeSpan.FromSeconds(10), Token);
        Assert.StartsWith("HTTP/1.1 408 ", status);
        var row = await proxy.LoggedAsync(_ => true);
        Assert.Null(row.DenialReason);
        Assert.Null(row.WafRule);
        Assert.Empty(backend.Requests);
    }

    [Fact]
    public async Task A_canceled_upload_never_reaches_a_server()
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await TestProxy.StartAsync(Config(backend, WafMode.Block, 100));
        using (var client = new TcpClient())
        {
            await client.ConnectAsync(IPAddress.Loopback, proxy.HttpPort, Token);
            await client.GetStream().WriteAsync(Encoding.ASCII.GetBytes(Start + "1\r\na\r\n"), Token);
            await Eventually.TrueAsync(() => proxy.Server.Monitor.InProgress > 0);
        }

        var row = await proxy.LoggedAsync(_ => true);
        Assert.Null(row.DenialReason);
        Assert.Null(row.WafRule);
        Assert.Empty(backend.Requests);
    }
}
