using System.Net;
using System.Net.Sockets;
using ReverseProxy.Admin;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Tests;

public class PortTests
{
    private const string Host = "intranet.example.com";
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    /// <summary>Another program that has the port, on all addresses or on one.</summary>
    private static TcpListener Occupy(int port, IPAddress? address = null)
    {
        var program = address is null ? TcpListener.Create(port) : new TcpListener(address, port);
        program.Start();
        return program;
    }

    private static async Task<string> AskAsync(TestProxy proxy, int port)
    {
        using var client = proxy.Client(); // A new one each time, so no old connection is reused.
        return await client.GetStringAsync($"http://{Host}:{port}/", Token);
    }

    private static string[] Errors(TestProxy proxy) =>
        [.. Notices.Find(proxy.Server, DateTimeOffset.UtcNow).Where(notice => notice.Level == "error").Select(notice => notice.Text)];

    [Fact]
    public async Task A_busy_port_does_not_stop_the_proxy_and_is_taken_when_it_becomes_free()
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.Config(TestProxy.Site("intranet", backend.Address));
        var port = config.Listen.HttpPort!.Value;
        // Keep the reservation across both starts. Rebinding between them races other listeners.
        using var program = Occupy(port);
        await using (var proxy = await TestProxy.StartAsync(config))
        {
            Assert.Null(proxy.Server.Http.Open);
            Assert.NotNull(proxy.Server.Https.Open);
            Assert.NotNull(proxy.Server.AdminPage.Open);
            Assert.Equal([$"Port {port} is already in use by another program. HTTP is not available until this is solved."], Errors(proxy));
            Assert.True(proxy.HasEvent($"HTTP: Port {port} is already in use by another program."));
        }

        await using (var proxy = await TestProxy.StartAsync(config))
        {
            Assert.Null(proxy.Server.Http.Open);
            program.Stop();
            await Eventually.TrueAsync(() => proxy.Server.Http.Open is not null);
            Assert.Equal("backend", await AskAsync(proxy, port));
            Assert.Empty(Errors(proxy));
        }
    }

    [Fact]
    public async Task Another_program_on_one_address_of_the_same_port_is_noticed()
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.Config(TestProxy.Site("intranet", backend.Address));
        using var program = Occupy(config.Listen.HttpPort!.Value, IPAddress.Loopback);
        await using var proxy = await TestProxy.StartAsync(config);

        // Linux refuses to open the port on all addresses then; Windows allows it and splits the visitors up.
        await Eventually.TrueAsync(() => Notices.Find(proxy.Server, DateTimeOffset.UtcNow).Any(notice => notice.Level is "error" or "warning"));
        var notice = Assert.Single(Notices.Find(proxy.Server, DateTimeOffset.UtcNow), notice => notice.Level is "error" or "warning");
        Assert.Contains(proxy.Server.Http.Open is null ? "already in use by another program" : "Another program listens on port", notice.Text);

        program.Stop();
        await Eventually.TrueAsync(() => proxy.Server.Http is { Open: not null, Warning: null });
        Assert.Equal("backend", await AskAsync(proxy, proxy.HttpPort));
    }

    [Fact]
    public async Task Ports_can_be_changed_without_a_restart_and_open_connections_survive()
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", backend.Address)));
        var before = proxy.HttpPort;
        using var visitor = proxy.Client();
        await visitor.GetStringAsync($"http://{Host}:{before}/", Token);

        var after = TestPorts.Next();
        proxy.Change(config => config with { Listen = config.Listen with { HttpPort = after } });
        await Eventually.TrueAsync(() => proxy.Server.Http.Open?.Port == after);
        Assert.Equal("backend", await AskAsync(proxy, after));
        Assert.Equal("backend", await visitor.GetStringAsync($"http://{Host}:{before}/", Token)); // on its old connection
        await Assert.ThrowsAsync<HttpRequestException>(() => AskAsync(proxy, before));
    }

    [Fact]
    public async Task Moving_to_a_busy_port_keeps_the_old_one_until_the_new_one_is_free()
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", backend.Address)));
        var before = proxy.HttpPort;
        var busy = TestPorts.Next();
        using (Occupy(busy))
        {
            proxy.Change(config => config with { Listen = config.Listen with { HttpPort = busy } });
            await Eventually.TrueAsync(() => proxy.Server.Http.Problem is not null);
            Assert.Equal("backend", await AskAsync(proxy, before));
            Assert.Equal([$"Port {busy} is already in use by another program. HTTP is still using port {before}."], Errors(proxy));
        }

        await Eventually.TrueAsync(() => proxy.Server.Http.Open?.Port == busy);
        Assert.Equal("backend", await AskAsync(proxy, busy));
        Assert.Empty(Errors(proxy));
    }

    [Fact]
    public async Task A_redirect_uses_only_an_open_https_listener()
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.Config(TestProxy.Site("intranet", backend.Address) with { RedirectToHttps = true });
        var original = config.Listen.HttpsPort!.Value;
        using var first = Occupy(original);
        await using var proxy = await TestProxy.StartAsync(config);
        using var visitor = proxy.Client();
        var url = proxy.Url(Host, "/dashboard?day=1");
        using var unavailable = await visitor.GetAsync(url, Token);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, unavailable.StatusCode);
        Assert.Null(unavailable.Headers.Location);
        first.Stop();
        await Eventually.TrueAsync(() => proxy.Server.Https.Open?.Port == original);

        var next = TestPorts.Next();
        using var second = Occupy(next);
        proxy.Change(current => current with { Listen = current.Listen with { HttpsPort = next } });
        await Eventually.TrueAsync(() => proxy.Server.Https.Problem is not null);
        using var retained = await visitor.GetAsync(url, Token);
        Assert.Equal(HttpStatusCode.TemporaryRedirect, retained.StatusCode);
        Assert.Equal($"https://{Host}:{original}/dashboard?day=1", retained.Headers.Location?.AbsoluteUri);
        second.Stop();
        await Eventually.TrueAsync(() => proxy.Server.Https.Open?.Port == next);
        using var moved = await visitor.GetAsync(url, Token);
        Assert.Equal(next, moved.Headers.Location?.Port);
        Assert.Empty(backend.Requests);
    }

    [Fact]
    public async Task A_partial_address_move_does_not_redirect_to_another_machine_interface()
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.Config(TestProxy.Site("intranet", backend.Address) with { RedirectToHttps = true });
        await using var proxy = await TestProxy.StartAsync(config with { Listen = config.Listen with { Address = "127.0.0.2" } });
        var next = TestPorts.Next();
        using var busy = Occupy(next, IPAddress.Loopback);
        proxy.Change(current => current with { Listen = current.Listen with { Address = "127.0.0.1", HttpsPort = next } });
        await Eventually.TrueAsync(() => Equals(proxy.Server.Http.Open?.Address, IPAddress.Loopback) &&
            proxy.Server.Https.Problem is not null);
        Assert.Equal(IPAddress.Parse("127.0.0.2"), proxy.Server.Https.Open?.Address);
        using var visitor = proxy.Client();
        using var response = await visitor.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task Http_and_https_can_trade_ports_without_waiting_for_each_other()
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", backend.Address)));
        var http = proxy.HttpPort;
        var https = proxy.HttpsPort;
        proxy.Change(config => config with { Listen = config.Listen with { HttpPort = https, HttpsPort = http } });
        await Eventually.TrueAsync(() => proxy.Server.Http.Open?.Port == https && proxy.Server.Https.Open?.Port == http);
        Assert.Equal("backend", await AskAsync(proxy, https));
        Assert.Empty(Errors(proxy));
    }

    [Fact]
    public async Task The_address_can_be_changed_while_the_port_stays_the_same()
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", backend.Address)));
        var port = proxy.HttpPort;
        proxy.Change(config => config with { Listen = config.Listen with { Address = "127.0.0.1" } });
        await Eventually.TrueAsync(() => Equals(proxy.Server.Http.Open?.Address, IPAddress.Loopback));
        Assert.Equal("backend", await AskAsync(proxy, port));

        // An address this computer doesn't have. The proxy goes back to the one that worked.
        proxy.Change(config => config with { Listen = config.Listen with { Address = "192.0.2.1" } });
        await Eventually.TrueAsync(() => proxy.Server.Http.Problem is not null && proxy.Server.Http.Open is not null);
        Assert.Contains("192.0.2.1 is not an address of this server.", proxy.Server.Http.Problem);
        Assert.Equal("backend", await AskAsync(proxy, port));

        proxy.Change(config => config with { Listen = config.Listen with { Address = "*" } });
        await Eventually.TrueAsync(() => proxy.Server.Http.Open is { } open && !open.Address.Equals(IPAddress.Loopback));
        Assert.Equal("backend", await AskAsync(proxy, port));
        Assert.Null(proxy.Server.Http.Problem);
    }

    [Fact]
    public async Task Diagnostic_polls_keep_the_restored_listener_until_the_endpoint_changes()
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address));
        await using var proxy = await TestProxy.StartAsync(config);
        var http = proxy.Server.Http;
        var port = proxy.HttpPort;
        var other = IPAddress.Parse("127.0.0.2");
        using (Occupy(port, other))
        {
            proxy.Change(current => current with { Listen = current.Listen with { Address = other.ToString() } });
            await Eventually.TrueAsync(() => http.Problem is not null && Equals(http.Open?.Address, IPAddress.Loopback));
        }

        // The requested address is now free. Retrying the bind on any poll would move the listener.
        await Task.Delay(PortListener.LookInterval * 3, Token);
        Assert.Equal(other, http.Wanted?.Address);
        Assert.Equal(IPAddress.Loopback, http.Open?.Address);
        Assert.NotNull(http.Problem);
        Assert.Equal("backend", await AskAsync(proxy, port));

        var corrected = TestPorts.Next();
        proxy.Change(current => current with { Listen = config.Listen with { HttpPort = corrected } });
        await Eventually.TrueAsync(() => http.Open?.Port == corrected && http.Problem is null);
        Assert.Equal("backend", await AskAsync(proxy, corrected));
    }

    [Fact]
    public async Task Https_can_be_switched_off_and_on()
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", backend.Address)));
        var port = proxy.HttpsPort;
        proxy.Change(config => config with { Listen = config.Listen with { HttpsPort = null } });
        await Eventually.TrueAsync(() => proxy.Server.Https.Open is null);
        using (Occupy(port))
        {
            Assert.Null(proxy.Server.Https.Problem);
        }

        proxy.Change(config => config with { Listen = config.Listen with { HttpsPort = port } });
        await Eventually.TrueAsync(() => proxy.Server.Https.Open?.Port == port);
    }

    [Fact]
    public async Task The_admin_page_can_move_too()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config());
        var port = TestPorts.Next();
        proxy.Change(config => config with { Listen = config.Listen with { AdminPort = port } });
        await Eventually.TrueAsync(() => proxy.AdminPort == port);
        using var client = new HttpClient();
        Assert.Contains("version", await client.GetStringAsync($"http://127.0.0.1:{port}/api/hello", Token));
    }
}
