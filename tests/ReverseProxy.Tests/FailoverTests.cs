using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Proxying;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public class FailoverTests
{
    private const string Host = "intranet.example.com";
    private static readonly HealthCheckSettings NoChecks = new() { Enabled = false };
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Visitors_do_not_notice_when_a_server_goes_away(bool healthChecks)
    {
        await using var one = await TestBackend.StartAsync("one");
        await using var two = await TestBackend.StartAsync("two");
        var site = TestProxy.Site("intranet", one.Address, two.Address);
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(healthChecks ? site : site with { HealthCheck = NoChecks }));
        using var client = proxy.Client();
        Assert.Contains("one", await Servers.AskAsync(client, proxy.Url(Host), 4));

        await one.StopAsync();
        Assert.All(await Servers.AskAsync(client, proxy.Url(Host), 10), answer => Assert.Equal("two", answer));
        Assert.Equal("down", Servers.StateOf(proxy, one.Address));
        Assert.Equal("Connection refused: nothing is listening on that port", proxy.Server.Proxy.ServersOf("intranet")[one.Address].Problem);
        Assert.True(proxy.HasEvent($"Server {one.Address} of site intranet is down. Connection refused"));

        // While it is known to be down, requests don't waste time on it.
        Assert.Contains(proxy.Server.Monitor.After(0, 100), record => record.Server == two.Address);
        Assert.DoesNotContain(proxy.Server.Monitor.After(0, 100), record => record.Result == TrafficResult.ServerError);

        await one.RestartAsync();
        await Eventually.TrueAsync(() => client.GetStringAsync(proxy.Url(Host)).Result == "one", seconds: 30);
        await Eventually.TrueAsync(() => proxy.HasEvent($"Server {one.Address} of site intranet is up again"), seconds: 5);
        Assert.NotEqual("down", Servers.StateOf(proxy, one.Address));
        Assert.Single(proxy.Server.Events.Latest, item => item.Id == AppEvents.ServerUp.Id && item.Message.Contains(one.Address));
    }

    [Fact]
    public async Task Throwing_health_and_retry_loggers_cannot_prevent_the_first_failover()
    {
        await using var backup = await TestBackend.StartAsync("backup");
        var offline = $"http://127.0.0.1:{TestPorts.Next()}";
        var site = TestProxy.Site("intranet", offline, backup.Address) with { LoadBalancing = LoadBalancing.FirstAvailable, HealthCheck = NoChecks };
        var down = EventObserver.Failing(AppEvents.ServerDown);
        var retry = EventObserver.Failing(default);
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site), configureLogging: logging => logging
            .AddProvider(down).AddProvider(retry)
            .AddFilter<EventObserver>(null, LogLevel.None)
            .AddFilter<EventObserver>(typeof(ServerHealth).FullName, LogLevel.Information)
            .AddFilter<EventObserver>(typeof(ServerRetry).FullName, LogLevel.Debug));
        using var client = proxy.Client();

        Assert.Equal("backup", await client.GetStringAsync(proxy.Url(Host), Token));
        Assert.Single(backup.Requests);
        Assert.Equal("down", Servers.StateOf(proxy, offline));
        Assert.Equal(1, down.Count);
        Assert.Equal(1, retry.Count);
    }

    [Fact]
    public async Task The_first_successful_fallback_restores_server_health_once_without_active_checks()
    {
        await using var backend = await TestBackend.StartAsync();
        var site = TestProxy.Site("intranet", backend.Address) with { HealthCheck = NoChecks };
        var up = EventObserver.Failing(AppEvents.ServerUp);
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site), configureLogging: logging => logging.AddProvider(up));
        using var client = proxy.Client();
        ServerState State() => proxy.Server.Proxy.ServersOf(site.Name)[backend.Address];

        await backend.StopAsync();
        using var failed = await client.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(HttpStatusCode.BadGateway, failed.StatusCode);
        await proxy.LoggedAsync(row => row.Result == TrafficResult.ServerError);
        var down = State();
        Assert.Equal("down", down.State);
        Assert.Equal("Connection refused: nothing is listening on that port", down.Problem);
        Assert.Single(proxy.Server.Events.Latest, item => item.Id == AppEvents.ServerDown.Id);
        Assert.DoesNotContain(proxy.Server.Events.Latest, item => item.Id == AppEvents.ServerUp.Id);

        await backend.RestartAsync();
        foreach (var path in new[] { "/fallback", "/again" })
        {
            Assert.Equal(backend.Name, await client.GetStringAsync(proxy.Url(Host, path), Token));
            // Traffic is recorded after the passive health callback, even if the response arrived earlier.
            var row = await proxy.LoggedAsync(record => record.Path == path);
            Assert.Equal(TrafficResult.Forwarded, row.Result);
            Assert.Equal(backend.Address, row.Server);
            var recovered = State();
            Assert.Equal("up", recovered.State);
            Assert.Null(recovered.Problem);
            var recovery = Assert.Single(proxy.Server.Events.Latest, item => item.Id == AppEvents.ServerUp.Id);
            Assert.Contains(backend.Address, recovery.Message);
        }
        Assert.Equal(1, up.Count);
        Assert.Empty(backend.Probes);
    }

    [Fact]
    public async Task Uploads_reach_the_next_server_complete()
    {
        await using var up = await TestBackend.StartAsync("up", async context =>
        {
            using var body = new MemoryStream();
            await context.Request.Body.CopyToAsync(body);
            await context.Response.WriteAsync(body.Length.ToString());
        });
        var down = $"http://127.0.0.1:{TestPorts.Next()}";
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(
            TestProxy.Site("intranet", down, up.Address) with { LoadBalancing = LoadBalancing.FirstAvailable, HealthCheck = NoChecks }));
        using var client = proxy.Client();
        using var response = await client.PostAsync(proxy.Url(Host), new ByteArrayContent(new byte[3_000_000]), Token);
        Assert.Equal("3000000", await response.Content.ReadAsStringAsync(Token));
        Assert.Equal("down", Servers.StateOf(proxy, down));
        Assert.Single(up.Requests);
    }

    [Fact]
    public async Task A_server_that_does_not_even_refuse_the_connection_costs_only_a_few_seconds()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Uses a full queue of waiting connections, which Windows refuses at once.");
        using var silent = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        silent.Bind(new IPEndPoint(IPAddress.Loopback, TestPorts.Next()));
        silent.Listen(0);
        var waiting = Enumerable.Range(0, 4).Select(_ => new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp)).ToList();
        waiting.ForEach(socket => _ = socket.ConnectAsync(silent.LocalEndPoint!));

        await using var up = await TestBackend.StartAsync("up");
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(
            TestProxy.Site("intranet", $"http://{silent.LocalEndPoint}", up.Address) with { LoadBalancing = LoadBalancing.FirstAvailable, HealthCheck = NoChecks }));
        using var client = proxy.Client();
        var started = DateTime.UtcNow;
        using var response = await client.PostAsync(proxy.Url(Host), JsonContent.Create("hello"), Token);
        Assert.Equal("up", await response.Content.ReadAsStringAsync(Token));
        Assert.InRange((DateTime.UtcNow - started).TotalSeconds, 4, 8);
        Assert.Equal("No answer within 5 seconds", proxy.Server.Proxy.ServersOf("intranet")[$"http://{silent.LocalEndPoint}"].Problem);

        started = DateTime.UtcNow;
        Assert.Equal("up", await client.GetStringAsync(proxy.Url(Host), Token));
        Assert.InRange((DateTime.UtcNow - started).TotalSeconds, 0, 2);
        waiting.ForEach(socket => socket.Dispose());
    }

    [Theory]
    [InlineData("GET", "", 200)]
    // The server may have carried these out before it hung up. Doing it twice could be worse than an error.
    [InlineData("POST", "Content-Length: 5\r\n\r\norder", 502)]
    [InlineData("POST", "Content-Length: 0\r\n\r\n", 502)]
    [InlineData("POST", "", 502)] // curl -X POST sends no length at all.
    [InlineData("DELETE", "", 502)]
    public async Task Only_harmless_requests_are_repeated_after_a_server_hung_up(string method, string rest, int status)
    {
        foreach (var crashes in new[] { false, true })
        {
            using var broken = new RawServer("", crashes);
            await using var up = await TestBackend.StartAsync("up");
            await using var proxy = await TestProxy.StartAsync(TestProxy.Config(
                TestProxy.Site("intranet", broken.Address, up.Address) with { LoadBalancing = LoadBalancing.FirstAvailable, HealthCheck = NoChecks }));
            var end = rest.Length > 0 ? rest : "\r\n";
            var answer = await RawHttp.SendAsync(proxy.HttpPort, $"{method} / HTTP/1.1\r\nHost: {Host}\r\nConnection: close\r\n{end}");
            Assert.Equal((crashes, $"HTTP/1.1 {status} "), (crashes, answer[..13]));
            Assert.Equal(status == 200 ? 1 : 0, up.Requests.Count);
            if (method != "GET")
            {
                Assert.Single(broken.Requests);
            }
        }
    }

    [Fact]
    public async Task A_server_that_cuts_every_new_connection_is_recognised()
    {
        using var listener = new TcpListener(IPAddress.Loopback, TestPorts.Next());
        listener.Start();
        var server = Task.Run(async () =>
        {
            while (true)
            {
                using var connection = await listener.AcceptSocketAsync();
                connection.LingerState = new LingerOption(enable: true, seconds: 0);
            }
        }, Token);

        // Depending on the moment, .NET reports this in very different ways.
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false });
        for (var i = 0; i < 300; i++)
        {
            var error = await Assert.ThrowsAnyAsync<Exception>(() => client.GetAsync($"http://{listener.LocalEndpoint}", Token));
            Assert.True(Failure.NeverConnected(error) || Failure.HungUp(error), error.ToString());
            Assert.Equal("The server cut the connection", Failure.Describe(error));
        }

        listener.Stop();
        await Assert.ThrowsAnyAsync<Exception>(() => server);
    }

    [Fact]
    public async Task Error_pages_of_a_server_are_passed_on_and_not_repeated()
    {
        await using var one = await TestBackend.StartAsync("one", context =>
        {
            context.Response.StatusCode = 503;
            return context.Response.WriteAsync("own error page");
        });
        await using var two = await TestBackend.StartAsync("two");
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", one.Address, two.Address) with { LoadBalancing = LoadBalancing.FirstAvailable }));
        using var client = proxy.Client();
        using var response = await client.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("own error page", await response.Content.ReadAsStringAsync(Token));
        Assert.Empty(two.Requests);
        Assert.Equal((TrafficResult.Forwarded, 503, one.Address), await ResultAsync(proxy));
    }

    [Fact]
    public async Task When_everything_is_down_visitors_get_an_explanation_until_a_server_is_back()
    {
        await using var one = await TestBackend.StartAsync("one");
        await using var two = await TestBackend.StartAsync("two");
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", one.Address, two.Address)));
        await one.StopAsync();
        await two.StopAsync();
        using var client = proxy.Client();
        client.DefaultRequestHeaders.Add("Accept", "text/html");
        for (var i = 0; i < 3; i++)
        {
            using var response = await client.GetAsync(proxy.Url(Host), Token);
            Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
            Assert.Contains("<h1>Site not reachable</h1>", await response.Content.ReadAsStringAsync(Token));
        }

        Assert.Equal(TrafficResult.ServerError, (await ResultAsync(proxy)).Result);
        await two.RestartAsync();
        Assert.Equal("two", await client.GetStringAsync(proxy.Url(Host), Token)); // At once, without waiting for a check.
    }

    [Fact]
    public async Task Failover_never_uses_a_server_that_a_rule_forbids()
    {
        await using var open = await TestBackend.StartAsync("open");
        await using var secret = await TestBackend.StartAsync("secret");
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", open.Address, secret.Address)) with
        {
            Rules = [new() { Name = "Not this one", Servers = [secret.Address] }],
        });
        using var client = proxy.Client();
        Assert.All(await Servers.AskAsync(client, proxy.Url(Host), 6), answer => Assert.Equal("open", answer));
        await open.StopAsync();
        using var response = await client.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.Empty(secret.Requests);
    }

    private static async Task<(TrafficResult Result, int Status, string Server)> ResultAsync(TestProxy proxy)
    {
        var record = await proxy.LoggedAsync(_ => true);
        return (record.Result, record.Status, record.Server);
    }
}
