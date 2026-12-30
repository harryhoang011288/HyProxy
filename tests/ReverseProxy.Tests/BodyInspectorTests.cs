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

    private static DefaultHttpContext Request(string type, byte[] contents, bool unknown = false)
    {
        var context = new DefaultHttpContext { RequestAborted = Token };
        context.Request.ContentType = type;
        context.Request.Body = new MemoryStream(contents);
        context.Request.ContentLength = unknown ? null : contents.Length;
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
    public async Task Both_modes_inspect_the_same_fields_and_leave_bytes_unchanged(string type, string text, string expected)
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

    [Fact]
    public async Task An_aborted_request_is_never_authorized_by_a_partial_read()
    {
        var context = Request("text/plain", "hello"u8.ToArray());
        context.RequestAborted = new CancellationToken(canceled: true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => BodyInspector.ReadAsync(context, 8, 0, 10).AsTask());
        Assert.Equal(0, context.Request.Body.Position);
    }
}
