using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Admin;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public sealed class ServiceLifecycleTests
{
    private const string SiteHost = "intranet.example.com";
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private static ProxyConfig Settings(TestBackend backend) =>
        TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address) with { HealthCheck = new() { Enabled = false } });

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Startup_cancellation_is_a_clean_exit_only_when_the_host_was_asked_to_stop(bool requested)
    {
        var builder = Host.CreateEmptyApplicationBuilder(new());
        builder.Services.AddHostedService(services => new CancelStartup(
            services.GetRequiredService<IHostApplicationLifetime>(), requested));
        var run = CommandLine.RunHostAsync(builder.Build());
        if (requested)
        {
            await run.WaitAsync(TimeSpan.FromSeconds(5), Token);
        }
        else
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => run.WaitAsync(TimeSpan.FromSeconds(5), Token));
        }
    }

    private sealed class CancelStartup(IHostApplicationLifetime lifetime, bool requested) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken)
        {
            if (requested) lifetime.StopApplication();
            cancellationToken.ThrowIfCancellationRequested();
            throw new OperationCanceledException("Unrelated startup cancellation");
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    [Fact]
    public async Task A_stop_during_the_first_bind_releases_partial_startup_without_reporting_ready()
    {
        using var folder = new TestFolder();
        await File.WriteAllBytesAsync(folder.Paths.Config, ConfigJson.Write(TestProxy.LoopbackConfig()), Token);
        using var events = new EventBuffer(TimeProvider.System);
        var observer = new EventObserver(AppEvents.PortOpen);
        using var loggers = LoggerFactory.Create(logging => logging.AddProvider(events).AddProvider(observer));
        await using var server = new ProxyServer(folder.Paths, events, loggers, TimeProvider.System, StoreLocation.CurrentUser);
        Task? stopping = null;
        // Stop inside the first PortOpen event so the overlap does not rely on thread timing.
        observer.OnEvent = () => stopping ??= server.StopAsync(Token);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => server.StartAsync(Token).WaitAsync(TimeSpan.FromSeconds(10), Token));
        Assert.NotNull(stopping);
        await stopping.WaitAsync(TimeSpan.FromSeconds(5), Token);
        Assert.All(server.Ports, port => Assert.Null(port.Open));
        Assert.DoesNotContain(events.Latest, item => item.Id == AppEvents.Started.Id);
        Assert.Single(events.Latest, item => item.Id == AppEvents.Stopped.Id);
    }

    [Fact]
    public async Task A_logging_failure_during_reload_does_not_strand_listeners_or_routes()
    {
        await using var first = await TestBackend.StartAsync("first");
        await using var second = await TestBackend.StartAsync("second");
        using var folder = new TestFolder();
        await File.WriteAllBytesAsync(folder.Paths.Config, ConfigJson.Write(Settings(first)), Token);
        using var events = new EventBuffer(TimeProvider.System);
        var changes = 0;
        var observer = new EventObserver(AppEvents.ConfigChanged)
        {
            OnEvent = () =>
            {
                if (Interlocked.Increment(ref changes) == 1) throw new InvalidOperationException("Test provider failed.");
            },
        };
        using var loggers = LoggerFactory.Create(logging => logging.AddProvider(events).AddProvider(observer));
        await using var server = new ProxyServer(folder.Paths, events, loggers, TimeProvider.System, StoreLocation.CurrentUser);
        await server.StartAsync(Token);
        using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false });
        client.DefaultRequestHeaders.Host = SiteHost;

        foreach (var backend in new[] { second, first })
        {
            var config = Settings(backend);
            var saved = server.Store.Save(config, server.Store.Current.Version);
            Assert.Empty(saved.Problems);
            Assert.False(saved.Outdated);
            await Eventually.TrueAsync(() =>
                server.Http.Open?.Port == config.Listen.HttpPort &&
                server.Https.Open?.Port == config.Listen.HttpsPort &&
                server.AdminPage.Open?.Port == config.Listen.AdminPort &&
                server.Proxy.RouteStatus(saved.Current).State == "ready");
            Assert.Equal(saved.Current.Active.Revision, server.Proxy.RouteStatus(saved.Current).AppliedRevision);
            Assert.Equal(backend.Name, await client.GetStringAsync($"http://{server.Http.Open}/", Token));
        }

        Assert.Equal(2, changes);
    }

    [Fact]
    public async Task A_failing_event_provider_cannot_interrupt_service_shutdown()
    {
        using var folder = new TestFolder();
        await File.WriteAllBytesAsync(folder.Paths.Config, ConfigJson.Write(TestProxy.LoopbackConfig()), Token);
        File.WriteAllText(folder.Paths.TrafficLogs, "temporarily unavailable");
        using var events = new EventBuffer(TimeProvider.System);
        var dropped = EventObserver.Failing(AppEvents.TrafficDropped);
        var stopped = EventObserver.Failing(AppEvents.Stopped);
        using var loggers = LoggerFactory.Create(logging => logging.AddProvider(events).AddProvider(dropped).AddProvider(stopped));
        await using var server = new ProxyServer(folder.Paths, events, loggers, TimeProvider.System, StoreLocation.CurrentUser);
        await server.StartAsync(Token);
        var row = new TrafficRecord { Time = DateTimeOffset.UtcNow, Client = "127.0.0.1", Result = TrafficResult.Forwarded };
        for (var i = 0; i < 51_000; i++) server.TrafficLog.Add(row);

        await server.StopAsync(Token).WaitAsync(TimeSpan.FromSeconds(10), Token);
        Assert.Equal(1, dropped.Count);
        Assert.Equal(1, stopped.Count);
        Assert.All(server.Ports, port => Assert.Null(port.Open));
        Assert.Equal(51_000, server.TrafficLog.Dropped + server.TrafficLog.WriteFailures + server.TrafficLog.Discarded);
    }

    [Fact]
    public async Task A_second_start_cannot_disturb_or_resurrect_a_server()
    {
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig());
        var server = proxy.Server;
        var http = server.Http.Open;
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.StartAsync(Token));
        Assert.NotNull(http);
        Assert.Equal(http, server.Http.Open);
        await proxy.StopAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.StartAsync(Token));
        Assert.All(server.Ports, port => Assert.Null(port.Open));
    }

    [Fact]
    public async Task A_hundred_start_stop_cycles_reuse_the_same_public_and_admin_ports_without_waiting()
    {
        await using var backend = await TestBackend.StartAsync();
        using var folder = new TestFolder();
        var config = Settings(backend);
        await File.WriteAllBytesAsync(folder.Paths.Config, ConfigJson.Write(config), Token);
        new AdminPassword(folder.Paths).Set(TestProxy.Password);
        var http = new IPEndPoint(IPAddress.Loopback, config.Listen.HttpPort!.Value);
        var https = new IPEndPoint(IPAddress.Loopback, config.Listen.HttpsPort!.Value);
        var admin = new IPEndPoint(IPAddress.Loopback, config.Listen.AdminPort);

        // Each restart reads the same files and must bind on the first attempt, before any port retry.
        for (var cycle = 1; cycle <= 100; cycle++)
        {
            await using var server = new ProxyServer(folder.Paths, new EventBuffer(TimeProvider.System),
                NullLoggerFactory.Instance, TimeProvider.System, StoreLocation.CurrentUser);
            await server.StartAsync(Token);
            Assert.Equal(http, server.Http.Open);
            Assert.Equal(https, server.Https.Open);
            Assert.Equal(admin, server.AdminPage.Open);

            using (var client = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false }))
            {
                var hello = await client.GetFromJsonAsync<JsonElement>($"http://{admin}/api/hello", Token);
                Assert.True(hello.GetProperty("passwordSet").GetBoolean());
                using var request = new HttpRequestMessage(HttpMethod.Get, $"http://{http}/cycle/{cycle}");
                request.Headers.Host = SiteHost;
                using var response = await client.SendAsync(request, Token);
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                Assert.Equal(backend.Name, await response.Content.ReadAsStringAsync(Token));
            }

            await server.StopAsync(Token);
            Assert.All(server.Ports, port => Assert.Null(port.Open));
            Assert.Equal($"/cycle/{cycle}", Assert.Single(server.Monitor.After(0, 2)).Path);
        }

        Assert.Equal(Enumerable.Range(1, 100).Select(i => $"/cycle/{i}"), backend.Requests.Select(r => r.Target));
    }

    [Fact]
    public async Task Shutdown_drains_an_active_response_once_and_flushes_its_traffic_record()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            await context.Response.WriteAsync("first ", context.RequestAborted);
            started.TrySetResult();
            await finish.Task.WaitAsync(context.RequestAborted);
            await context.Response.WriteAsync("last", context.RequestAborted);
        });
        await using var proxy = await TestProxy.StartAsync(Settings(backend));
        using var client = proxy.Client();
        var response = client.GetStringAsync(proxy.Url(SiteHost, "/drain"), Token);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task stopping;
        try
        {
            await started.Task.WaitAsync(TimeSpan.FromSeconds(10), Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(10)); // ProxyServer's drain window starts at shutdown.
            stopping = proxy.StopAsync();
            await Eventually.TrueAsync(() => proxy.Server.Http.Open is null, seconds: 5);
            Assert.False(stopping.IsCompleted);
            Assert.Equal(1, proxy.Server.Monitor.InProgress);
        }
        finally
        {
            finish.TrySetResult();
        }

        await Task.WhenAll(response, stopping).WaitAsync(deadline.Token);
        Assert.Equal("first last", await response);
        Assert.Equal("/drain", Assert.Single(backend.Requests).Target);
        Assert.Equal(0, proxy.Server.Monitor.InProgress);
        var row = Assert.Single(proxy.Server.Monitor.After(0, 2));
        Assert.Equal(("/drain", 200, TrafficResult.Forwarded), (row.Path, row.Status, row.Result));
        var file = Assert.Single(Directory.GetFiles(proxy.Server.Paths.TrafficLogs, "traffic-*.csv"));
        var lines = await File.ReadAllLinesAsync(file, Token);
        Assert.Contains(",/drain,200,", Assert.Single(lines.Skip(1)));
    }
}
