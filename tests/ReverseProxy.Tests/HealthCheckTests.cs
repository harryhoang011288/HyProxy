using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Proxying;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Health;
using Yarp.ReverseProxy.Model;

namespace ReverseProxy.Tests;

public class HealthCheckTests
{
    private const string Host = "intranet.example.com";

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public void A_failed_probe_cannot_recover_a_connection_failure(bool retryExpiredBeforeProbe, bool probeFailedDuringRequest)
    {
        var site = TestProxy.Site("intranet", "http://127.0.0.1:8080");
        var config = Assert.Single(new ActiveConfig(TestProxy.Config(site)).Clusters);
        using var client = new HttpMessageInvoker(new SocketsHttpHandler());
        var cluster = new ClusterState(site.Name, new ClusterModel(config, client));
        var (address, settings) = Assert.Single(config.Destinations!);
        var server = new DestinationState(address, new DestinationModel(settings));
        using var request = new HealthProbe().CreateRequest(cluster.Model, server.Model);
        using var success = new HttpResponseMessage { RequestMessage = request };
        using var events = new EventBuffer(TimeProvider.System);
        using var loggers = LoggerFactory.Create(logging => logging.AddProvider(events));
        var health = new ServerHealth(new HealthUpdater(), loggers.CreateLogger<ServerHealth>());
        var refusal = new ConnectionRefused();
        var context = new DefaultHttpContext();
        context.Features.Set(new RequestNote(ConfigSnapshot.Create(TestProxy.Config(site))) { HealthVersion = health.Version });
        context.Features.Set<IForwarderErrorFeature>(refusal);
        void Probe(bool ok) => health.ProbingCompleted(cluster,
            [new DestinationProbingResult(server, ok ? success : null, ok ? null : new HealthProbe.ProbeFailure(config, refusal.Exception))]);

        Probe(true);
        Probe(false); // One missed check alone is tolerated.
        Assert.Equal("up", health.StateOf(cluster, server).State);
        Assert.Empty(events.Latest);
        Probe(true);
        if (probeFailedDuringRequest)
        {
            Probe(false);
            Probe(false);
            Assert.Equal(DestinationHealth.Unhealthy, server.Health.Active);
        }
        health.RequestProxied(context, cluster, server);
        Assert.Equal(DestinationHealth.Unhealthy, server.Health.Passive);
        Probe(true);
        Assert.Equal("down", health.StateOf(cluster, server).State);
        if (retryExpiredBeforeProbe)
        {
            server.Health.Passive = DestinationHealth.Unknown;
        }

        Probe(false);
        server.Health.Passive = DestinationHealth.Unknown;
        Assert.Equal(DestinationHealth.Unhealthy, server.Health.Active);
        Assert.Equal("down", health.StateOf(cluster, server).State);
        Assert.NotNull(health.StateOf(cluster, server).Problem);
        Probe(false);
        Assert.Equal(AppEvents.ServerDown.Id, Assert.Single(events.Latest).Id);

        Probe(true);
        Probe(true);
        Assert.Equal("up", health.StateOf(cluster, server).State);
        Assert.Null(health.StateOf(cluster, server).Problem);
        Assert.Equal([AppEvents.ServerDown.Id, AppEvents.ServerUp.Id], events.Latest.Reverse().Select(item => item.Id));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Older_attempts_cannot_reverse_a_later_outage_or_recovery(bool retryExpired)
    {
        var site = TestProxy.Site("intranet", "http://127.0.0.1:8080") with { HealthCheck = new() { Enabled = false } };
        var snapshot = ConfigSnapshot.Create(TestProxy.Config(site));
        var config = Assert.Single(snapshot.Active.Clusters);
        using var client = new HttpMessageInvoker(new SocketsHttpHandler());
        var cluster = new ClusterState(site.Name, new ClusterModel(config, client));
        var (address, settings) = Assert.Single(config.Destinations!);
        var server = new DestinationState(address, new DestinationModel(settings));
        using var events = new EventBuffer(TimeProvider.System);
        using var loggers = LoggerFactory.Create(logging => logging.AddProvider(events));
        var health = new ServerHealth(new HealthUpdater(), loggers.CreateLogger<ServerHealth>());
        var refusal = new ConnectionRefused();
        DefaultHttpContext Attempt(bool failed = false)
        {
            var context = new DefaultHttpContext();
            context.Features.Set(new RequestNote(snapshot) { HealthVersion = health.Version });
            if (failed)
            {
                context.Features.Set<IForwarderErrorFeature>(refusal);
            }
            return context;
        }

        Assert.Equal("unknown", health.StateOf(cluster, server).State);
        health.RequestProxied(Attempt(), cluster, server);
        Assert.Equal("up", health.StateOf(cluster, server).State);
        Assert.Empty(events.Latest);

        var slowSuccess = Attempt();
        health.RequestProxied(Attempt(failed: true), cluster, server);
        if (retryExpired)
        {
            server.Health.Passive = DestinationHealth.Unknown;
        }
        health.RequestProxied(slowSuccess, cluster, server);
        Assert.Equal("down", health.StateOf(cluster, server).State);
        Assert.Equal(AppEvents.ServerDown.Id, Assert.Single(events.Latest).Id);

        var slowFailure = Attempt(failed: true);
        health.RequestProxied(Attempt(), cluster, server);
        health.RequestProxied(slowFailure, cluster, server);
        health.ProbingCompleted(cluster, [new DestinationProbingResult(server, null, refusal.Exception)]);
        Assert.Equal("up", health.StateOf(cluster, server).State);
        Assert.Null(health.StateOf(cluster, server).Problem);
        Assert.Equal(retryExpired ? DestinationHealth.Unknown : DestinationHealth.Unhealthy, server.Health.Passive);
        Assert.Equal(DestinationHealth.Unknown, server.Health.Active);
        Assert.Equal([AppEvents.ServerDown.Id, AppEvents.ServerUp.Id], events.Latest.Reverse().Select(item => item.Id));

        health.RequestProxied(Attempt(failed: true), cluster, server);
        Assert.Equal("down", health.StateOf(cluster, server).State);
        Assert.Equal(2, events.Latest.Count(item => item.Id == AppEvents.ServerDown.Id));
    }

    [Fact]
    public async Task Switching_checks_off_allows_a_request_to_clear_a_failed_probe()
    {
        await using var backend = await TestBackend.StartAsync();
        backend.HealthStatus = 500;
        var site = TestProxy.Site("intranet", backend.Address) with { HealthCheck = new() { IntervalSeconds = 3600 } };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site));
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, backend.Address) == "down");
        using var client = proxy.Client();
        Assert.Equal(backend.Name, await client.GetStringAsync(proxy.Url(Host), TestContext.Current.CancellationToken));
        await proxy.LoggedAsync(row => row.Server == backend.Address);
        Assert.Equal("down", Servers.StateOf(proxy, backend.Address));

        proxy.Change(settings => settings with { Sites = [site with { HealthCheck = new() { Enabled = false } }] });
        await Eventually.TrueAsync(() => client.GetStringAsync(proxy.Url(Host)).Result == backend.Name &&
            Servers.StateOf(proxy, backend.Address) == "up");
        Assert.Single(proxy.Server.Events.Latest, item => item.Id == AppEvents.ServerUp.Id);
    }

    private sealed class ConnectionRefused : IForwarderErrorFeature
    {
        public ForwarderError Error => ForwarderError.Request;
        public Exception Exception { get; } = new HttpRequestException(HttpRequestError.ConnectionError, "Connection refused");
    }

    // Control when YARP's passive retry period expires without relying on a wall clock.
    private sealed class HealthUpdater : IDestinationHealthUpdater
    {
        public void SetPassive(ClusterState cluster, DestinationState destination, DestinationHealth newHealth, TimeSpan reactivationPeriod) =>
            destination.Health.Passive = newHealth;

        public void SetActive(ClusterState cluster, IEnumerable<NewActiveDestinationHealth> newHealthStates)
        {
            foreach (var update in newHealthStates)
            {
                update.Destination.Health.Active = update.NewActiveHealth;
            }
        }
    }

    [Fact]
    public void A_delayed_success_is_discarded_if_only_the_TLS_policy_changed()
    {
        var site = TestProxy.Site("intranet", "https://127.0.0.1:8443");
        var cluster = Assert.Single(new ActiveConfig(TestProxy.Config(site)).Clusters);
        var previous = cluster with { HttpClient = cluster.HttpClient! with { DangerousAcceptAnyServerCertificate = true } };
        var current = cluster with { HttpClient = cluster.HttpClient! with { DangerousAcceptAnyServerCertificate = false } };
        using var client = new HttpMessageInvoker(new SocketsHttpHandler());
        var destination = new DestinationModel(Assert.Single(cluster.Destinations!).Value);
        using var request = new HealthProbe().CreateRequest(new ClusterModel(previous, client), destination);
        using var success = new HttpResponseMessage { RequestMessage = request };

        // An equivalent reload leaves a pending probe valid. Turning validation back on invalidates it.
        Assert.True(HealthProbe.IsCurrent(success, previous with { HttpClient = previous.HttpClient! with { } }));
        Assert.False(HealthProbe.IsCurrent(success, current));
        Assert.False(HealthProbe.SamePolicy(previous, current));
        using var untagged = new HttpResponseMessage();
        Assert.False(HealthProbe.IsCurrent(untagged, current));
        Assert.False(HealthProbe.IsCurrent(null, current));
    }

    [Fact]
    public async Task Transport_failures_count_only_against_the_policy_that_sent_the_check()
    {
        var token = TestContext.Current.CancellationToken;
        var site = TestProxy.Site("intranet", "http://127.0.0.1:8080");
        var config = Assert.Single(new ActiveConfig(TestProxy.Config(site)).Clusters);
        var transport = new HeldRequests();
        using var client = new HttpMessageInvoker(new HealthProbe.ProbeHandler(transport));
        var cluster = new ClusterState(site.Name, new ClusterModel(config, client));
        var (address, settings) = Assert.Single(config.Destinations!);
        var server = new DestinationState(address, new DestinationModel(settings));
        using var events = new EventBuffer(TimeProvider.System);
        using var loggers = LoggerFactory.Create(logging => logging.AddProvider(events));
        var health = new ServerHealth(new HealthUpdater(), loggers.CreateLogger<ServerHealth>());
        var factory = new HealthProbe();

        async Task<HealthProbe.ProbeFailure> CheckAsync(ClusterModel model)
        {
            using var request = factory.CreateRequest(model, server.Model);
            return await Assert.ThrowsAsync<HealthProbe.ProbeFailure>(() => client.SendAsync(request, token));
        }

        var oldPath = Assert.Single(new ActiveConfig(TestProxy.Config(site with
        {
            HealthCheck = new() { Path = "/previous" }
        })).Clusters);
        var oldTls = config with { HttpClient = config.HttpClient! with { DangerousAcceptAnyServerCertificate = true } };
        var first = CheckAsync(new ClusterModel(oldPath, client));
        var second = CheckAsync(new ClusterModel(oldTls, client));
        using var request = factory.CreateRequest(cluster.Model, server.Model);
        using var success = new HttpResponseMessage { RequestMessage = request };
        health.ProbingCompleted(cluster, [new DestinationProbingResult(server, success, null)]);

        var refusal = new ConnectionRefused().Exception;
        transport.Pending[0].SetException(refusal);
        transport.Pending[1].SetCanceled(token);
        void Fail(Exception error) => health.ProbingCompleted(cluster, [new DestinationProbingResult(server, null, error)]);
        Fail(await first);
        Fail(await second);
        Assert.Equal(DestinationHealth.Healthy, server.Health.Active);
        Assert.Equal("up", health.StateOf(cluster, server).State);
        Assert.Empty(events.Latest);

        var equivalent = CheckAsync(new ClusterModel(config with { }, client));
        transport.Pending[2].SetException(refusal);
        Fail(await equivalent);
        Assert.Equal("up", health.StateOf(cluster, server).State);
        var current = CheckAsync(cluster.Model);
        transport.Pending[3].SetException(new OperationCanceledException());
        Fail(await current);
        Assert.Equal("down", health.StateOf(cluster, server).State);
        Assert.Equal("The check page did not answer in time", health.StateOf(cluster, server).Problem);
        Assert.Equal(AppEvents.ServerDown.Id, Assert.Single(events.Latest).Id);

        using var visitor = new HttpRequestMessage(HttpMethod.Get, address);
        var forwarded = client.SendAsync(visitor, token);
        transport.Pending[4].SetException(refusal);
        Assert.Same(refusal, await Record.ExceptionAsync(() => forwarded));
    }

    private sealed class HeldRequests : HttpMessageHandler
    {
        public List<TaskCompletionSource<HttpResponseMessage>> Pending { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var pending = new TaskCompletionSource<HttpResponseMessage>(TaskCreationOptions.RunContinuationsAsynchronously);
            Pending.Add(pending);
            return pending.Task;
        }
    }

    [Fact]
    public async Task Clearing_the_legacy_certificate_exception_rechecks_health_immediately()
    {
        await using var backend = await TestBackend.StartAsync();
        var site = TestProxy.Site("intranet", backend.Address) with
        {
            AcceptAnyCertificate = true,
            HealthCheck = new() { IntervalSeconds = 3600 },
        };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site));
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, backend.Address) == "up");

        backend.HealthStatus = 500;
        proxy.Change(settings => settings with { Sites = [site with { AcceptAnyCertificate = false }] });
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, backend.Address) == "down");
        Assert.Equal(2, backend.HealthChecks);
    }

    [Fact]
    public async Task The_check_page_decides_which_servers_are_up()
    {
        await using var one = await TestBackend.StartAsync("one");
        await using var two = await TestBackend.StartAsync("two");
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", one.Address, two.Address) with
        {
            HealthCheck = new() { IntervalSeconds = 2, Path = "/health?full=1" },
        }));
        using var client = proxy.Client();
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, one.Address) == "up" && Servers.StateOf(proxy, two.Address) == "up");

        one.HealthStatus = 500;
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, one.Address) == "down");
        Assert.Equal("The check page answered with status 500", proxy.Server.Proxy.ServersOf("intranet")[one.Address].Problem);
        Assert.All(await Servers.AskAsync(client, proxy.Url(Host), 6), answer => Assert.Equal("two", answer));

        one.HealthStatus = 404; // Below 500, so the server itself works.
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, one.Address) == "up");
        Assert.Contains("one", await Servers.AskAsync(client, proxy.Url(Host), 4));

        proxy.Change(config => config with { Sites = [config.Sites[0] with { HealthCheck = config.Sites[0].HealthCheck with { RequireSuccess = true } }] });
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, one.Address) == "down");
    }

    [Fact]
    public async Task Strictness_changes_recheck_immediately_and_fail_over_to_the_healthy_server()
    {
        await using var one = await TestBackend.StartAsync("one");
        await using var two = await TestBackend.StartAsync("two");
        one.HealthStatus = 404;
        var site = TestProxy.Site("intranet", one.Address, two.Address) with
        {
            LoadBalancing = LoadBalancing.FirstAvailable,
            HealthCheck = new() { IntervalSeconds = 3600, RequireSuccess = true },
        };
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(site));
        using var client = proxy.Client();
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, one.Address) == "down" && Servers.StateOf(proxy, two.Address) == "up");
        Assert.All(await Servers.AskAsync(client, proxy.Url(Host), 4), answer => Assert.Equal("two", answer));
        Assert.Empty(one.Requests);

        proxy.Change(config => config with { Sites = [site with { HealthCheck = site.HealthCheck with { RequireSuccess = false } }] });
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, one.Address) == "up");
        Assert.Equal("one", Assert.Single(await Servers.AskAsync(client, proxy.Url(Host), 1)));
        proxy.Change(config => config with { Sites = [site] });
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, one.Address) == "down");
        Assert.Equal("two", Assert.Single(await Servers.AskAsync(client, proxy.Url(Host), 1)));
    }

    [Fact]
    public async Task Probe_headers_and_host_follow_the_site_on_reload()
    {
        await using var backend = await TestBackend.StartAsync();
        var site = TestProxy.Site("intranet", backend.Address + "/base") with
        {
            Hosts = ["*.example.com", Host],
            HealthCheck = new() { IntervalSeconds = 3600, Path = "/ready?full=1" },
            RequestHeaders = new Dictionary<string, string> { ["X-Region"] = "East" },
        };
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(site));
        await Eventually.TrueAsync(() => !backend.Probes.IsEmpty);
        var first = Assert.Single(backend.Probes);
        Assert.Equal((Host, "/base/ready?full=1", "East"), (first.Host, first.Target, first.Headers["X-Region"]));
        using var client = proxy.Client();
        await client.GetStringAsync(proxy.Url(Host), TestContext.Current.CancellationToken);
        Assert.Equal("East", Assert.Single(backend.Requests).Headers["X-Region"]);

        backend.HealthStatus = 500;
        site = site with { RequestHeaders = new Dictionary<string, string> { ["X-Region"] = "West" } };
        proxy.Change(config => config with { Sites = [site] });
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, backend.Address + "/base") == "down");
        Assert.Equal("West", backend.Probes.Last().Headers["X-Region"]);
        backend.HealthStatus = 200;
        proxy.Change(config => config with { Sites = [site with { SendOriginalHost = false }] });
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, backend.Address + "/base") == "up");
        Assert.Equal($"127.0.0.1:{backend.Port}", backend.Probes.Last().Host);
    }

    [Fact]
    public async Task New_and_changed_sites_are_checked_at_once()
    {
        await using var one = await TestBackend.StartAsync("one");
        await using var two = await TestBackend.StartAsync("two");
        var down = $"http://127.0.0.1:{TestPorts.Next()}";
        var rarely = new HealthCheckSettings { IntervalSeconds = 3600 };
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("other", two.Address) with { HealthCheck = rarely }));
        await Eventually.TrueAsync(() => two.HealthChecks == 1);

        var site = TestProxy.Site("intranet", one.Address) with { HealthCheck = rarely };
        proxy.Change(config => config with { Sites = [config.Sites[0], site] });
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, one.Address) == "up");

        proxy.Change(config => config with { Sites = [config.Sites[0], site with { Servers = [.. site.Servers, new() { Address = down }] }] });
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, down) == "down");
        Assert.Equal((2, 1), (one.HealthChecks, two.HealthChecks)); // The other site did not change.
    }
}

/// <summary>Short questions about the servers of the site "intranet".</summary>
internal static class Servers
{
    public static string StateOf(TestProxy proxy, string address) => proxy.Server.Proxy.ServersOf("intranet")[address].State;

    public static async Task<string[]> AskAsync(HttpClient client, string url, int times)
    {
        var answers = new string[times];
        for (var i = 0; i < times; i++)
        {
            answers[i] = await client.GetStringAsync(url, TestContext.Current.CancellationToken);
        }

        return answers;
    }
}
