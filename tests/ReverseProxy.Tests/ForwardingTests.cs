using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Config;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public class ForwardingTests
{
    private const string Host = "intranet.example.com";
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private static Task<TestProxy> StartProxyAsync(TestBackend backend, Func<SiteConfig, SiteConfig>? change = null, Func<ProxyConfig, ProxyConfig>? changeAll = null)
    {
        var site = TestProxy.Site("intranet", backend.Address);
        var config = TestProxy.Config(change?.Invoke(site) ?? site);
        return TestProxy.StartAsync(changeAll?.Invoke(config) ?? config);
    }

    [Fact]
    public async Task The_server_learns_who_asked_and_visitors_can_not_lie_about_it()
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await StartProxyAsync(backend, changeAll: config => config with { AllowedClients = ["127.0.0.0/8"] });
        using var client = proxy.Client(from: "127.0.0.7");
        using var request = new HttpRequestMessage(HttpMethod.Get, proxy.Url(Host));
        request.Headers.Add("X-Forwarded-For", "10.6.6.6");
        request.Headers.Add("X-Forwarded-Proto", "https");
        request.Headers.Add("X-Forwarded-Host", "evil.example.org");
        request.Headers.Add("X-Original-URL", "/admin");
        request.Headers.Add("X-Rewrite-URL", "/admin");
        await client.SendAsync(request, Token);

        var received = backend.Requests.Single();
        Assert.Equal($"{Host}:{proxy.HttpPort}", received.Host);
        Assert.Equal("127.0.0.7", received.Headers["X-Forwarded-For"]);
        Assert.Equal("http", received.Headers["X-Forwarded-Proto"]);
        Assert.Equal($"{Host}:{proxy.HttpPort}", received.Headers["X-Forwarded-Host"]);
        Assert.DoesNotContain("X-Original-URL", received.Headers.Keys);
        Assert.DoesNotContain("X-Rewrite-URL", received.Headers.Keys);
    }

    [Fact]
    public async Task The_servers_own_name_can_be_sent_instead_and_changing_that_works_at_once()
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await StartProxyAsync(backend);
        using var client = proxy.Client();
        await client.GetAsync(proxy.Url(Host), Token);
        proxy.Change(config => config with { Sites = [config.Sites[0] with { SendOriginalHost = false }] });
        await client.GetAsync(proxy.Url(Host), Token);
        Assert.Equal([$"{Host}:{proxy.HttpPort}", $"127.0.0.1:{backend.Port}"], backend.Requests.Select(request => request.Host));
    }

    [Theory]
    [InlineData("/a%2Fb/c%20d?x=%2F&y=a+b&z=%C3%BC")]
    [InlineData("/%7Euser/%5Bx%5D")]
    [InlineData("/a//b/")]
    [InlineData("/a/.hidden/b..c")]
    [InlineData("/x?")]
    [InlineData("/x?a=1?b=/../c")]
    [InlineData("/B%c3%bccher")]
    public async Task The_address_arrives_exactly_as_the_visitor_sent_it(string target)
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await StartProxyAsync(backend);
        Assert.StartsWith("HTTP/1.1 200", await RawHttp.SendAsync(proxy.HttpPort, $"GET {target} HTTP/1.1\r\nHost: {Host}\r\nConnection: close\r\n\r\n"));
        Assert.Equal(target, backend.Requests.Single().Target);
    }

    [Theory]
    [InlineData("/a/../b", "/b")]
    [InlineData("/a/./b?c=../d", "/a/b?c=../d")]
    public async Task Paths_with_dots_arrive_cleaned_up(string sent, string received)
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await StartProxyAsync(backend);
        await RawHttp.SendAsync(proxy.HttpPort, $"GET {sent} HTTP/1.1\r\nHost: {Host}\r\nConnection: close\r\n\r\n");
        Assert.Equal(received, backend.Requests.Single().Target);
    }

    [Fact]
    public async Task Answers_pass_through_unchanged()
    {
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            var response = context.Response;
            response.StatusCode = 418;
            response.Headers.Location = "http://somewhere.example.com/";
            response.Headers.Append("Set-Cookie", "a=1; path=/");
            response.Headers.Append("Set-Cookie", "b=2; path=/; httponly");
            response.Headers.ContentEncoding = "gzip"; // Not really; the proxy must not look inside.
            response.Headers.Server = "Microsoft-IIS/10.0";
            await response.WriteAsync("as it is");
        });
        await using var proxy = await StartProxyAsync(backend);
        using var client = proxy.Client(cookies: false);
        using var response = await client.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(418, (int)response.StatusCode);
        Assert.Equal("http://somewhere.example.com/", response.Headers.Location?.ToString());
        Assert.Equal(["a=1; path=/", "b=2; path=/; httponly"], response.Headers.GetValues("Set-Cookie"));
        Assert.Equal(["gzip"], response.Content.Headers.ContentEncoding);
        Assert.Equal("Microsoft-IIS/10.0", response.Headers.Server.ToString());
        Assert.Equal("as it is", await response.Content.ReadAsStringAsync(Token));

        // The proxy must not keep one visitor's cookies and hand them to the server for the next one.
        await client.GetAsync(proxy.Url(Host), Token);
        Assert.DoesNotContain("Cookie", backend.Requests.Last().Headers.Keys);
    }

    [Fact]
    public async Task Header_values_with_accents_survive_in_both_directions()
    {
        // The raw UTF-8 bytes of "Bücher.pdf", which is what many web applications send.
        var name = Encoding.Latin1.GetString(Encoding.UTF8.GetBytes("Bücher.pdf"));
        using var backend = new RawServer($"HTTP/1.1 200 OK\r\nX-File: {name}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address)));
        var response = await RawHttp.SendAsync(proxy.HttpPort, $"GET /download HTTP/1.1\r\nHost: {Host}\r\nX-File: {name}\r\nConnection: close\r\n\r\n");
        Assert.Contains($"X-File: {name}\r\n", response);
        // RawServer also records health probes to /, which can arrive after the visitor.
        var visitor = Assert.Single(backend.Requests, request => request.StartsWith("GET /download ", StringComparison.Ordinal));
        Assert.Contains($"X-File: {name}\r\n", visitor);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Big_uploads_and_downloads_arrive_complete(bool https)
    {
        using var certificates = new TestCertificates();
        var host = TestCertificates.UniqueName();
        certificates.Add([host]);
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            using var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body);
            await context.Response.Body.WriteAsync(body.ToArray());
        });
        await using var proxy = await StartProxyAsync(backend, site => site with { Hosts = [host] });
        using var client = proxy.Client();
        var data = RandomNumberGenerator.GetBytes(40_000_000); // Kestrel's own limit would be 30 MB.
        using var request = new HttpRequestMessage(HttpMethod.Post, https ? proxy.SecureUrl(host) : proxy.Url(host))
        {
            Content = new ByteArrayContent(data),
            Version = https ? HttpVersion.Version20 : HttpVersion.Version11,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        using var response = await client.SendAsync(request, Token);
        Assert.Equal(SHA256.HashData(data), SHA256.HashData(await response.Content.ReadAsByteArrayAsync(Token)));
        var record = await proxy.LoggedAsync(record => record.Method == "POST");
        Assert.Equal((data.Length, data.Length, https ? "https" : "http"), (record.Received, record.Sent, record.Scheme));
    }

    [Fact]
    public async Task Data_is_passed_on_as_it_comes()
    {
        var goOn = new TaskCompletionSource();
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            context.Response.ContentType = "text/event-stream";
            await context.Response.WriteAsync("data: first\n\n");
            await context.Response.Body.FlushAsync();
            await goOn.Task;
            await context.Response.WriteAsync("data: second\n\n");
        });
        await using var proxy = await StartProxyAsync(backend);
        using var client = proxy.Client();
        using var stream = await client.GetStreamAsync(proxy.Url(Host), Token);
        using var reader = new StreamReader(stream);
        Assert.Equal("data: first", await reader.ReadLineAsync(Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), Token));
        goOn.SetResult();
        Assert.Equal("\ndata: second\n\n", await reader.ReadToEndAsync(Token));
    }

    [Theory]
    [InlineData("HEAD", 200)]
    [InlineData("GET", 204)]
    [InlineData("GET", 304)]
    [InlineData("DELETE", 200)]
    [InlineData("PROPFIND", 207)]
    public async Task Other_methods_and_answers_without_content_work(string method, int status)
    {
        await using var backend = await TestBackend.StartAsync(handler: context =>
        {
            context.Response.StatusCode = status;
            return Task.CompletedTask;
        });
        await using var proxy = await StartProxyAsync(backend);
        using var client = proxy.Client();
        for (var i = 0; i < 2; i++) // The second one shows that the connection is still usable.
        {
            using var response = await client.SendAsync(new HttpRequestMessage(new HttpMethod(method), proxy.Url(Host)), Token);
            Assert.Equal(status, (int)response.StatusCode);
        }

        Assert.All(backend.Requests, request => Assert.Equal(method, request.Method));
    }

    [Theory]
    [InlineData(null)]
    [InlineData(WafMode.Detect)]
    [InlineData(WafMode.Block)]
    public async Task WebSockets_work_and_their_traffic_is_counted(WafMode? mode)
    {
        await using var backend = await TestBackend.StartAsync(handler: EchoAsync);
        await using var proxy = await StartProxyAsync(backend);
        if (mode is { } active)
        {
            // Only the handshake is HTTP. WebSocket frames must not trigger the one-byte upload limit.
            proxy.Change(config => config with { Waf = new() { Mode = active, MaxBodyBytes = 1 } });
        }

        using var socket = new ClientWebSocket();
        await socket.ConnectAsync(new Uri(proxy.Url(Host, "/chat").Replace("http://", "ws://")), new HttpMessageInvoker(proxy.Handler()), Token);
        Assert.Equal("hello", await SayAsync(socket, "hello"));
        Assert.Equal(1, proxy.Server.Monitor.InProgress);
        await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "", Token);

        var record = await proxy.LoggedAsync(_ => true);
        Assert.Equal("/chat", record.Path);
        Assert.Null(record.WafRule);
        Assert.Equal((101, TrafficResult.Forwarded), (record.Status, record.Result));
        Assert.InRange(record.Received, 11, 40); // "hello" with its frame, and the closing frame
        Assert.InRange(record.Sent, 7, 40);
        Assert.Equal(0, proxy.Server.Monitor.InProgress);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(WafMode.Detect)]
    [InlineData(WafMode.Block)]
    public async Task WebSockets_work_over_http2(WafMode? mode)
    {
        using var certificates = new TestCertificates();
        var host = TestCertificates.UniqueName();
        certificates.Add([host]);
        await using var backend = await TestBackend.StartAsync(handler: EchoAsync);
        await using var proxy = await StartProxyAsync(backend, site => site with { Hosts = [host] });
        if (mode is { } active)
        {
            // Only the handshake is HTTP. WebSocket frames must not trigger the one-byte upload limit.
            proxy.Change(config => config with { Waf = new() { Mode = active, MaxBodyBytes = 1 } });
        }

        using var socket = new ClientWebSocket();
        socket.Options.HttpVersion = HttpVersion.Version20;
        socket.Options.HttpVersionPolicy = HttpVersionPolicy.RequestVersionExact;
        await socket.ConnectAsync(new Uri(proxy.SecureUrl(host, "/chat").Replace("https://", "wss://")), new HttpMessageInvoker(proxy.Handler()), Token);
        Assert.Equal("hello", await SayAsync(socket, "hello"));
        await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "", Token);
        var record = await proxy.LoggedAsync(_ => true);
        Assert.Equal("/chat", record.Path);
        Assert.Null(record.WafRule);
        Assert.Equal(TrafficResult.Forwarded, record.Result);
        Assert.InRange(record.Received, 11, 40);
    }

    [Fact]
    public async Task A_server_that_does_not_answer_in_time_is_reported()
    {
        await using var backend = await TestBackend.StartAsync(handler: context => Task.Delay(-1, context.RequestAborted));
        await using var proxy = await StartProxyAsync(backend, site => site with { TimeoutSeconds = 1 });
        using var client = proxy.Client();
        using var response = await client.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(HttpStatusCode.GatewayTimeout, response.StatusCode);
        Assert.Contains("taking too long", await response.Content.ReadAsStringAsync(Token));
        var record = await proxy.LoggedAsync(_ => true);
        Assert.Equal((TrafficResult.ServerError, "The server took too long to answer", 504), (record.Result, record.Detail, record.Status));
    }

    [Fact]
    public async Task A_visitor_who_leaves_early_is_not_counted_as_a_server_error()
    {
        var arrived = new TaskCompletionSource();
        await using var backend = await TestBackend.StartAsync(handler: context =>
        {
            arrived.SetResult();
            return Task.Delay(-1, context.RequestAborted);
        });
        await using var proxy = await StartProxyAsync(backend);
        using var client = proxy.Client();
        using var leave = new CancellationTokenSource();
        var request = client.GetAsync(proxy.Url(Host), leave.Token);
        await arrived.Task;
        await leave.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request);
        var record = await proxy.LoggedAsync(_ => true);
        Assert.Equal((TrafficResult.VisitorLeft, 0), (record.Result, record.Status));
    }

    [Fact]
    public async Task Requests_that_go_in_circles_are_stopped()
    {
        TestProxy proxy = null!;
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            // Stands in for a second proxy or a DNS name that leads back here.
            using var client = proxy.Client();
            using var request = new HttpRequestMessage(HttpMethod.Get, proxy.Url(Host));
            request.Headers.Add("X-ReverseProxy-Id", context.Request.Headers["X-ReverseProxy-Id"].ToString());
            using var response = await client.SendAsync(request);
            context.Response.StatusCode = (int)response.StatusCode;
            await context.Response.WriteAsync(await response.Content.ReadAsStringAsync());
        });
        proxy = await StartProxyAsync(backend);
        await using var _ = proxy;
        using var client = proxy.Client();
        using var response = await client.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(508, (int)response.StatusCode);
        Assert.Single(backend.Requests);
        Assert.True(proxy.HasEvent("leads to the proxy itself"));
    }

    [Theory]
    [InlineData(false, true, null)]
    [InlineData(true, false, "/x")]
    [InlineData(true, true, "/x?color&token&color&api_key")]
    public async Task Only_opted_in_csv_files_get_parameter_names_and_values_are_never_recorded(bool enabled, bool queries, string? csvPath)
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address));
        await using var proxy = await TestProxy.StartAsync(config with { Log = new() { Enabled = enabled, QueryStrings = queries } });
        using var client = proxy.Client();
        const string target = "/x?color=blue&token=secret&color=green&api_key=private&bareSecret&=hidden";
        await client.GetStringAsync(proxy.Url(Host, target), Token);
        Assert.Equal(target, Assert.Single(backend.Requests).Target);
        Assert.Equal("/x", (await proxy.LoggedAsync(_ => true)).Path);

        await proxy.StopAsync();
        var folder = proxy.Server.Paths.TrafficLogs;
        if (csvPath is null)
        {
            Assert.False(Directory.Exists(folder));
            return;
        }

        var csv = await File.ReadAllTextAsync(Assert.Single(Directory.GetFiles(folder, "traffic-*.csv")), Token);
        Assert.Contains($",{csvPath},200,", csv);
        Assert.DoesNotContain("secret", csv, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("private", csv);
    }

    [Fact]
    public async Task Stopping_lets_open_requests_finish()
    {
        var arrived = new TaskCompletionSource();
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            arrived.SetResult();
            await Task.Delay(500);
            await context.Response.WriteAsync("finished");
        });
        await using var proxy = await StartProxyAsync(backend);
        using var client = proxy.Client();
        var request = client.GetStringAsync(proxy.Url(Host), Token);
        await arrived.Task;
        await proxy.StopAsync();
        Assert.Equal("finished", await request);
    }

    private static async Task EchoAsync(HttpContext context)
    {
        using var socket = await context.WebSockets.AcceptWebSocketAsync();
        var buffer = new byte[1024];
        while (true)
        {
            var result = await socket.ReceiveAsync(buffer, CancellationToken.None);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                await socket.CloseAsync(WebSocketCloseStatus.NormalClosure, "", CancellationToken.None);
                return;
            }

            await socket.SendAsync(buffer.AsMemory(0, result.Count), result.MessageType, result.EndOfMessage, CancellationToken.None);
        }
    }

    private static async Task<string> SayAsync(ClientWebSocket socket, string text)
    {
        await socket.SendAsync(Encoding.UTF8.GetBytes(text), WebSocketMessageType.Text, true, Token);
        var buffer = new byte[1024];
        var result = await socket.ReceiveAsync(buffer, Token).WaitAsync(TimeSpan.FromSeconds(10), Token);
        return Encoding.UTF8.GetString(buffer, 0, result.Count);
    }
}
