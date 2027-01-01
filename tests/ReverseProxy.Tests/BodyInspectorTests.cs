using System.Text;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Config;
using ReverseProxy.Proxying;
using ReverseProxy.Traffic;
using ReverseProxy.Waf;

namespace ReverseProxy.Tests;

public sealed class BodyInspectorTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private static DefaultHttpContext Request(string type, byte[] contents, bool unknown = false) =>
        Request(type, new MemoryStream(contents), unknown ? null : contents.Length);

    private static DefaultHttpContext Request(string type, Stream contents, long? declared)
    {
        var context = new DefaultHttpContext { RequestAborted = Token };
        context.Request.ContentType = type;
        context.Request.Body = contents;
        context.Request.ContentLength = declared;
        return context;
    }

    [Theory]
    [InlineData(WafMode.Detect)]
    [InlineData(WafMode.Block)]
    public async Task Uninspectable_bodies_reach_the_backend_unchanged_only_in_detection_mode(WafMode mode)
    {
        await using var backend = await TestBackend.StartAsync(handler: context =>
            context.Request.Body.CopyToAsync(context.Response.Body, context.RequestAborted));
        var policy = new WafAdvancedSettings
        {
            CoreRuleSet = false,
            InspectionBytes = 64,
            Rules = [new() { Id = "Tag", Target = "body", Contains = "marker" }],
        };
        var site = TestProxy.Site("forms", backend.Address) with { Waf = new() { Mode = mode, Advanced = policy } };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site));
        using var client = proxy.Client();
        var id = 0L;
        async Task CheckAsync(string mediaType, string text, string rule, int status, bool encoded = false)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, proxy.Url("forms.example.com"))
            {
                Content = new StringContent(text, Encoding.UTF8, mediaType),
            };
            request.Headers.TransferEncodingChunked = true;
            if (encoded)
            {
                request.Content.Headers.ContentEncoding.Add("gzip");
            }

            using var response = await client.SendAsync(request, Token);
            var content = await response.Content.ReadAsStringAsync(Token);
            var row = await proxy.LoggedAsync(item => item.Id > id);
            id = row.Id;
            Assert.Equal(rule, row.WafRule);
            Assert.DoesNotContain("private-", row.ToString());
            if (mode == WafMode.Block)
            {
                Assert.Equal(status, (int)response.StatusCode);
                Assert.Equal(TrafficDenial.Waf, row.DenialReason);
                Assert.DoesNotContain("private-", content);
                Assert.Empty(backend.Requests);
            }
            else
            {
                Assert.Equal(200, (int)response.StatusCode);
                Assert.Null(row.DenialReason);
                Assert.Equal(text, content);
                Assert.Equal(Encoding.UTF8.GetByteCount(text), row.Received);
                Assert.Equal(id, backend.Requests.Count);
            }
        }

        await CheckAsync("application/json", "{\"test\":\"private-value\"", "invalidBody", 400);
        await CheckAsync("application/octet-stream", "private-data", "unsupportedBody", 415);
        await CheckAsync("text/plain", "private-data", "unsupportedBody", 415, encoded: true);
        await CheckAsync("text/plain", "private-" + new string('a', 128), "inspectionLimit", 413);
        Assert.False(proxy.HasEvent("private-"));
    }

    [Theory]
    [InlineData("application/json", """{"tag":["one",{"label":"t\u0077o"},"three"],"tag":true,"n":-4,"unused":null}""",
        "tag=one|label=two|tag=three|tag=true|n=-4|unused=null")]
    [InlineData("application/problem+json; charset=utf-8", """["red","blue"]""", "=red|=blue")]
    [InlineData("application/x-www-form-urlencoded", "tag=a+b&%74ag=%2B%25&empty&city=Montr%C3%A9al",
        "tag=a b|tag=+%|empty=|city=Montréal")]
    [InlineData("text/plain", "a\nb", "=a\nb")]
    [InlineData("multipart/form-data; boundary=\"item\"",
        "--item\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nIntro\r\n" +
        "--item\r\nContent-Disposition: form-data; name=\"file\"; filename=\"photo.jpg\"\r\n" +
        "Content-Type: image/jpeg\r\n\r\nprivate bytes\r\n" +
        "--item\r\nContent-Disposition: form-data; name=\"end\"\r\n\r\nDone\r\n--item--\r\n",
        "title=Intro|file=photo.jpg|end=Done")]
    public Task Both_modes_inspect_the_same_fields_and_leave_bytes_unchanged(string type, string text, string expected) =>
        CheckBothModesAsync(type, text, expected);

    [Fact]
    public Task Json_at_the_depth_limit_restores_the_array_name_in_both_modes()
    {
        var json = "{\"outer\":" + new string('[', 30) + "{\"inner\":1},2" + new string(']', 30) + "}";
        return CheckBothModesAsync("application/json", json, "inner=1|outer=2");
    }

    private static async Task CheckBothModesAsync(string type, string text, string expected)
    {
        var body = Encoding.UTF8.GetBytes(text);
        foreach (var detect in new[] { false, true })
        {
            var context = Request(type, body, unknown: true);
            var counter = ByteCounter.Attach(context);
            using var forwarded = new MemoryStream();
            BodyInspection result;
            if (detect)
            {
                using var capture = BodyInspector.StartDetection(context, body.Length, body.Length);
                Assert.Equal(0, counter.Received);
                await context.Request.Body.CopyToAsync(forwarded, Token);
                result = await capture.CompleteAsync();
            }
            else
            {
                result = await BodyInspector.ReadAsync(context, body.Length, body.Length, 10);
                await context.Request.Body.CopyToAsync(forwarded, Token);
            }

            Assert.Null(result.Failure);
            Assert.Equal(expected, string.Join("|", result.Fields.Select(pair => $"{pair.Key}={pair.Value}")));
            Assert.Equal(body, forwarded.ToArray());
            Assert.Equal(body.Length, counter.Received);
            Assert.Null(context.Request.ContentLength);
        }
    }

    private const int Budget = 64 * 1024;
    private const int Fragment = 14 * 1024;
    private const int SmallFragment = 4 * 1024;

    // Four reads fill 56 KiB. Unbounded MemoryStream growth would reserve 112 KiB on the next write.
    private sealed class FragmentedBody(byte[] bytes, int fragment = Fragment) : MemoryStream(bytes)
    {
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            base.ReadAsync(buffer[..Math.Min(buffer.Length, fragment)], cancellationToken);
    }

    private static async Task<(BodyInspection Block, BodyInspection Detect)> InspectFragmentsAsync(byte[] bytes, int? declared)
    {
        var blocking = Request("text/plain", new FragmentedBody(bytes), declared);
        var counter = ByteCounter.Attach(blocking);
        var block = await BodyInspector.ReadAsync(blocking, Budget, 0, 10);
        Assert.Equal(bytes.Length, counter.Received);
        if (block.Failure is null)
        {
            var replay = Assert.IsAssignableFrom<MemoryStream>(blocking.Request.Body);
            Assert.InRange(replay.Capacity, bytes.Length, declared ?? Budget);
            using var forwarded = new MemoryStream();
            await replay.CopyToAsync(forwarded, Token);
            Assert.Equal(bytes, forwarded.ToArray());
            Assert.Equal(bytes.Length, counter.Received);
        }

        var detecting = Request("text/plain", new FragmentedBody(bytes), declared);
        counter = ByteCounter.Attach(detecting);
        using var capture = BodyInspector.StartDetection(detecting, Budget, 0);
        using var streamed = new MemoryStream();
        await detecting.Request.Body.CopyToAsync(streamed, Token);
        var detect = await capture.CompleteAsync();
        Assert.Equal(bytes, streamed.ToArray());
        Assert.Equal(bytes.Length, counter.Received);
        return (block, detect);
    }

    [Theory]
    [InlineData(16 * 1024 - 1, true)]
    [InlineData(16 * 1024, false)]
    [InlineData(16 * 1024 + 1, true)]
    [InlineData(Budget, false)]
    [InlineData(Budget, true)]
    [InlineData(Budget - 37, false)]
    public async Task Fragmented_uploads_preserve_split_utf8_and_count_each_byte_once(int length, bool unknown)
    {
        var text = new string('a', Fragment - 1) + "é" + new string('b', length - Fragment - 1);
        var (block, detect) = await InspectFragmentsAsync(Encoding.UTF8.GetBytes(text), unknown ? null : length);
        foreach (var result in new[] { block, detect })
        {
            Assert.Null(result.Failure);
            Assert.Equal(new KeyValuePair<string, string>("", text), Assert.Single(result.Fields));
        }
    }

    [Theory]
    [InlineData(Fragment + 1, Fragment + 2)]
    [InlineData(Fragment + 2, Fragment + 1)]
    [InlineData(Budget - 1, Budget)]
    [InlineData(Budget, Budget - 1)]
    [InlineData(Budget + 1, Budget)]
    [InlineData(Budget + 1, null)]
    public async Task Fragmented_uploads_reject_length_mismatches_and_prioritize_the_budget(int length, int? declared)
    {
        var (block, detect) = await InspectFragmentsAsync(new byte[length], declared);
        var limit = new WafMatch("inspectionLimit", 413);
        Assert.Equal(length > Budget ? limit : new WafMatch("invalidBody", 400), block.Failure);
        Assert.Equal(length > Budget ? limit : new WafMatch("incompleteBody", 400), detect.Failure);
        Assert.Empty(block.Fields);
        Assert.Empty(detect.Fields);
    }

    [Theory]
    [InlineData(2 * SmallFragment + 3)]
    [InlineData(Budget)]
    public async Task Fragmented_multipart_replays_survive_a_second_inspection_before_forwarding(int length)
    {
        var prefix = "--part\r\nContent-Disposition: form-data; name=\"item\"; filename=\"example.txt\"\r\n\r\n"u8.ToArray();
        var suffix = "\r\n--part--\r\n"u8.ToArray();
        var pending = new List<(HttpRequest Request, ByteCounter Counter, byte[] Bytes)>();
        foreach (var known in new[] { true, false })
        {
            var bytes = new byte[length];
            prefix.CopyTo(bytes, 0);
            for (var i = prefix.Length; i < length - suffix.Length; i++) bytes[i] = (byte)((i + pending.Count) % 251);
            suffix.CopyTo(bytes, length - suffix.Length);
            var context = Request("multipart/form-data; boundary=part", new FragmentedBody(bytes, SmallFragment), known ? length : null);
            var counter = ByteCounter.Attach(context);
            var result = await BodyInspector.ReadAsync(context, Budget, 0, 10);
            Assert.Null(result.Failure);
            Assert.Equal(new KeyValuePair<string, string>("item", "example.txt"), Assert.Single(result.Fields));
            Assert.Equal(known ? (long?)length : null, context.Request.ContentLength);
            Assert.Equal(length, counter.Received);
            pending.Add((context.Request, counter, bytes));
        }

        // Returning a shared buffer at the end of inspection could corrupt the first replay.
        foreach (var (request, counter, bytes) in pending)
        {
            using var forwarded = new MemoryStream();
            await request.Body.CopyToAsync(forwarded, Token);
            Assert.Equal(bytes, forwarded.ToArray());
            Assert.Equal(length, counter.Received);
        }
    }

    [Theory]
    [InlineData(2 * SmallFragment + 3, 0, "inspectionLimit")]
    [InlineData(Budget, 2 * SmallFragment + 3, "bodySize")]
    [InlineData(Budget, 16 * 1024, "bodySize")]
    public async Task Fragmented_preflight_stops_at_the_first_excess_byte(int budget, int maxBody, string rule)
    {
        var context = Request("text/plain", new FragmentedBody(new byte[Budget], SmallFragment), null);
        var counter = ByteCounter.Attach(context);
        var original = context.Request.Body;
        var result = await BodyInspector.ReadAsync(context, budget, maxBody, 10);
        Assert.Equal(new WafMatch(rule, 413), result.Failure);
        Assert.Equal((maxBody == 0 ? budget : maxBody) + 1, counter.Received);
        Assert.Same(original, context.Request.Body);
    }

    [Theory]
    [InlineData(3, 0, "inspectionLimit")]
    [InlineData(3, 8, "inspectionLimit")]
    [InlineData(3, 3, "bodySize")]
    [InlineData(8, 3, "bodySize")]
    public async Task The_tighter_limit_stops_preflight_but_detection_allows_the_entire_upload(int budget, int maxBody, string rule)
    {
        var bytes = "input"u8.ToArray();
        foreach (var unknown in new[] { false, true })
        {
            var blocking = Request("text/plain", bytes, unknown);
            var counter = ByteCounter.Attach(blocking);
            var rejected = await BodyInspector.ReadAsync(blocking, budget, maxBody, 10);
            Assert.Equal(new WafMatch(rule, 413), rejected.Failure);
            Assert.Equal(unknown ? 4 : 0, counter.Received);

            var detecting = Request("text/plain", bytes, unknown);
            var original = detecting.Request.Body;
            using (var capture = BodyInspector.StartDetection(detecting, budget, maxBody))
            {
                using var forwarded = new MemoryStream();
                await detecting.Request.Body.CopyToAsync(forwarded, Token);
                Assert.Equal(bytes, forwarded.ToArray());
                Assert.Equal(rejected.Failure, (await capture.CompleteAsync()).Failure);
            }

            Assert.Same(original, detecting.Request.Body);
            Assert.True(original.CanRead);
        }
    }

    [Theory]
    [InlineData(null)]
    [InlineData(long.MaxValue)]
    public async Task Detection_keeps_counting_an_oversized_stream_after_discarding_the_prefix(long? declared)
    {
        var bytes = new byte[3 * Fragment];
        var context = Request("text/plain", new FragmentedBody(bytes), declared);
        var counter = ByteCounter.Attach(context);
        using var capture = BodyInspector.StartDetection(context, Fragment, Fragment * 2);
        using var forwarded = new MemoryStream();
        await context.Request.Body.CopyToAsync(forwarded, Token);
        Assert.Equal(bytes, forwarded.ToArray());
        Assert.Equal(bytes.Length, counter.Received);
        var result = await capture.CompleteAsync();
        Assert.Equal(WafMatch.BodySize, result.Failure);
        Assert.Empty(result.Fields);
    }

    [Fact]
    public async Task An_early_backend_reply_leaves_incomplete_detection_without_reading_the_rest()
    {
        foreach (var unknown in new[] { false, true })
        {
            var context = Request("text/plain", "unfinished"u8.ToArray(), unknown);
            var counter = ByteCounter.Attach(context);
            using var capture = BodyInspector.StartDetection(context, 12, 0);
            await context.Request.Body.ReadExactlyAsync(new byte[3], Token);
            Assert.Equal(0, await context.Request.Body.ReadAsync(Memory<byte>.Empty, Token));
            Assert.Equal("incompleteBody", (await capture.CompleteAsync()).Failure?.Rule);
            Assert.Equal(3, counter.Received);
        }
    }

    [Theory]
    [InlineData("application/json", """{"color":"blue","count":""", "invalidBody")]
    [InlineData("application/x-www-form-urlencoded", "a=one&b=%", "invalidBody")]
    [InlineData("application/x-www-form-urlencoded", "a=%FF", "invalidBody")]
    [InlineData("multipart/form-data", "blank", "invalidBody")]
    [InlineData("multipart/form-data; boundary=part", "--part\r\n", "invalidBody")]
    [InlineData("text/plain; charset=utf-16", "hello", "unsupportedBody")]
    [InlineData("application/octet-stream", "data", "unsupportedBody")]
    public async Task Parse_failures_never_return_partial_fields(string type, string text, string reason)
    {
        var context = Request(type, Encoding.UTF8.GetBytes(text));
        var result = await BodyInspector.ReadAsync(context, 4096, 0, 10);
        Assert.Equal(reason, result.Failure?.Rule);
        Assert.Empty(result.Fields);
    }

    [Fact]
    public async Task Excessive_nesting_fields_and_field_names_have_bounded_results()
    {
        var tooDeep = new string('[', 33) + "1" + new string(']', 33);
        var tooMany = "[" + string.Join(',', Enumerable.Repeat("true", 257)) + "]";
        var tooLong = "{\"" + new string('x', 257) + "\":true}";
        foreach (var json in new[] { tooDeep, tooMany, tooLong })
        {
            var context = Request("application/json", Encoding.UTF8.GetBytes(json));
            var result = await BodyInspector.ReadAsync(context, 4096, 0, 10);
            Assert.Equal("inspectionLimit", result.Failure?.Rule);
            Assert.Empty(result.Fields);
        }
    }

    private sealed class PausedBody(byte[] bytes) : MemoryStream(bytes)
    {
        public TaskCompletionSource Waiting { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Resume { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Position < SmallFragment)
            {
                return await base.ReadAsync(buffer[..Math.Min(buffer.Length, SmallFragment - (int)Position)], cancellationToken);
            }

            Waiting.TrySetResult();
            await Resume.Task.WaitAsync(cancellationToken);
            return await base.ReadAsync(buffer, cancellationToken);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Cancellation_during_a_pending_read_keeps_partial_bytes_out_of_replay(bool known)
    {
        using var aborted = CancellationTokenSource.CreateLinkedTokenSource(Token);
        using var source = new PausedBody(new byte[Budget]);
        var context = Request("text/plain", source, known ? Budget : null);
        context.RequestAborted = aborted.Token;
        var counter = ByteCounter.Attach(context);
        var original = context.Request.Body;
        var inspection = BodyInspector.ReadAsync(context, Budget, 0, 10).AsTask();
        await source.Waiting.Task.WaitAsync(TimeSpan.FromSeconds(5), Token);
        aborted.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => inspection.WaitAsync(TimeSpan.FromSeconds(5), Token));
        Assert.Same(original, context.Request.Body);
        Assert.True(source.CanRead);
        Assert.Equal(SmallFragment, counter.Received);
    }

    [Fact]
    public async Task A_late_detection_read_finishes_after_the_backend_reply_and_capture_cleanup()
    {
        var bytes = Encoding.UTF8.GetBytes(new string('a', SmallFragment) + "tail");
        using var source = new PausedBody(bytes);
        var context = Request("text/plain", source, null);
        var counter = ByteCounter.Attach(context);
        var original = context.Request.Body;
        var forwarded = new byte[bytes.Length];
        Task<int> pending;
        try
        {
            using var capture = BodyInspector.StartDetection(context, Budget, 0);
            await context.Request.Body.ReadExactlyAsync(forwarded.AsMemory(0, SmallFragment), Token);
            pending = context.Request.Body.ReadAsync(forwarded.AsMemory(SmallFragment), Token).AsTask();
            await source.Waiting.Task.WaitAsync(TimeSpan.FromSeconds(5), Token);
            var result = await capture.CompleteAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5), Token);
            Assert.Equal("incompleteBody", result.Failure?.Rule);
            Assert.Equal(SmallFragment, counter.Received);
        }
        finally
        {
            source.Resume.TrySetResult();
        }

        Assert.Same(original, context.Request.Body);
        Assert.Equal(bytes.Length - SmallFragment, await pending.WaitAsync(TimeSpan.FromSeconds(5), Token));
        Assert.Equal(bytes, forwarded);
        Assert.Equal(bytes.Length, counter.Received);
    }

    [Fact]
    public async Task An_aborted_request_is_never_authorized_by_a_partial_read()
    {
        var context = Request("text/plain", "hello"u8.ToArray());
        context.RequestAborted = new CancellationToken(canceled: true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => BodyInspector.ReadAsync(context, 8, 0, 10).AsTask());
        Assert.Equal(0, context.Request.Body.Position);
    }
}
