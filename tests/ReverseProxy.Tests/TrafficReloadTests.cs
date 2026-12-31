using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;
using ReverseProxy.Proxying;
using ReverseProxy.Traffic;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Model;

namespace ReverseProxy.Tests;

[CollectionDefinition(DisableParallelization = true)]
public sealed class TrafficReloadCollection
{
    internal static int Seconds => int.TryParse(Environment.GetEnvironmentVariable("HYPROXY_LOAD_SECONDS"), out var value)
        ? Math.Clamp(value, 3, 300) : 3;

    // A generic 503 (for instance, an unavailable backend) must fail both load tests.
    internal static async Task VerifyReloadAsync(HttpResponseMessage response, CancellationToken token)
    {
        Assert.Equal("Site settings changed. Please try again.\n", await response.Content.ReadAsStringAsync(token));
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    internal static double Percentile(int[] latency, int successes, double fraction)
    {
        var remaining = (int)Math.Ceiling(successes * fraction);
        for (var i = 0; i < latency.Length; i++)
        {
            remaining -= latency[i];
            if (remaining <= 0) return i / 10.0;
        }

        throw new InvalidOperationException("Incomplete latency histogram.");
    }
}

[Collection<TrafficReloadCollection>]
public sealed class TrafficReloadTests(ITestOutputHelper output)
{
    [Fact]
    public async Task A_post_to_a_new_site_waits_for_publication_then_runs_quota_inspection_and_dispatch_once()
    {
        var token = TestContext.Current.CancellationToken;
        await using var backend = await TestBackend.StartAsync(handler: context =>
            context.Request.Body.CopyToAsync(context.Response.Body, context.RequestAborted));
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(), new ManualTime("2026-03-10T12:00:00Z"));
        var store = proxy.Server.Store;
        var monitor = proxy.Server.Monitor;
        using var visitor = proxy.Client();
        var url = proxy.Url("new.example.com", "/api/order");
        var site = TestProxy.Site("new", backend.Address) with
        {
            Path = "/api", StripPath = true, RequestsPerMinute = 1,
            Waf = new() { Mode = WafMode.Detect, BlockedPaths = ["/api"] },
        };

        // Delay delivery of the new site's table while the store already exposes the new settings.
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var resume = new ManualResetEventSlim();
        store.Changed += snapshot =>
        {
            if (snapshot.Config.Sites.Count == 0)
            {
                entered.TrySetResult();
                resume.Wait(TimeSpan.FromSeconds(10), token);
            }
        };
        var change = Task.Run(() => proxy.Change(c => c with { Log = c.Log with { KeepDays = c.Log.KeepDays + 1 } }), token);
        using var body = new StringContent("one order");
        Task<HttpResponseMessage> pending;
        try
        {
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5), token);
            proxy.Change(c => c with { Sites = [site] });
            pending = visitor.PostAsync(url, body, token);
            await Eventually.TrueAsync(() => monitor.InProgress == 1 || pending.IsCompleted);
            Assert.False(pending.IsCompleted);
            Assert.Empty(backend.Requests);
        }
        finally
        {
            resume.Set();
            await change;
        }

        using var response = await pending;
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("one order", await response.Content.ReadAsStringAsync(token));
        var row = await proxy.LoggedAsync(r => r.Site == "new");
        Assert.Equal(store.Current.Version, row.WafVersion);
        Assert.Equal("path", row.WafRule);
        Assert.Equal(9, row.Received);
        Assert.Single(monitor.After(0, 10));
        using var limited = await visitor.GetAsync(url, token);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal("/order", Assert.Single(backend.Requests).Target);
        Assert.Equal(1, Assert.Single(monitor.SecurityReport().Entries).Detections);
        Assert.Equal(0, monitor.Metrics().Live.Reloading);
    }

    [Fact]
    public async Task Reload_responses_are_distinct_from_backend_503s_in_status_and_csv()
    {
        var token = TestContext.Current.CancellationToken;
        var time = new ManualTime("2026-03-10T12:00:00Z");
        await using var backend = await TestBackend.StartAsync(handler: context =>
        {
            context.Response.StatusCode = 503;
            return context.Response.WriteAsync("backend error");
        });
        var site = TestProxy.Site("portal", backend.Address);
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site), time);
        var server = proxy.Server;
        var pipeline = new ProxyPipeline(server.Store, server.Monitor, server.TrafficLog, new RequestLimit(time),
            server.Https, time, NullLogger<ProxyPipeline>.Instance);

        // Trigger each revision check deterministically, before routing and after a known site has been selected.
        foreach (var early in new[] { true, false })
        {
            var context = new DefaultHttpContext();
            context.Request.Method = "GET";
            context.Request.Scheme = "http";
            context.Request.Host = new HostString(site.Hosts[0], proxy.HttpPort);
            context.Request.Path = early ? "/early" : "/late";
            context.Connection.RemoteIpAddress = IPAddress.Loopback;
            await pipeline.RecordAsync(context, request =>
            {
                void Change() => proxy.Change(current => current with { Log = current.Log with { KeepDays = current.Log.KeepDays + 1 } });
                if (early)
                {
                    Change();
                }

                var route = Assert.Single(server.Store.Current.Active.Routes);
                var model = new RouteModel(route, new ClusterState(site.Name), HttpTransformer.Default);
                request.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(model), null));
                return pipeline.FindSiteAsync(request, routed =>
                {
                    Assert.False(early);
                    Change();
                    return pipeline.CheckRulesAsync(routed, _ => throw new InvalidOperationException("Stale rules accepted."));
                });
            });
            Assert.Equal(503, context.Response.StatusCode);
            var row = Assert.Single(server.Monitor.After(0, 1));
            Assert.Equal(TrafficResult.Reloading, row.Result);
            Assert.Equal(early ? "" : site.Name, row.Site);
            Assert.Empty(row.Server);
            Assert.Null(row.DenialReason);
        }

        using var visitor = proxy.Client();
        using var response = await visitor.GetAsync(proxy.Url(site.Hosts[0], "/origin"), token);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("/origin", Assert.Single(backend.Requests).Target);
        Assert.Equal(TrafficResult.Forwarded, (await proxy.LoggedAsync(row => row.Path == "/origin")).Result);

        using var browser = new HttpClient(new SocketsHttpHandler { UseProxy = false }) { BaseAddress = new Uri($"http://127.0.0.1:{proxy.AdminPort}") };
        using var signIn = await browser.PostAsJsonAsync("/api/sign-in", new { password = TestProxy.Password }, token);
        var session = JsonNode.Parse(await signIn.Content.ReadAsStringAsync(token))!;
        browser.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", (string?)session["key"]);
        var live = JsonNode.Parse(await browser.GetStringAsync("/api/live", token))!;
        Assert.Equal(["reloading", "reloading", "forwarded"], live["requests"]!.AsArray().Select(row => (string?)row!["result"]));
        foreach (var period in new[] { "live", "hour", "day" })
        {
            var window = live["metrics"]![period]!;
            Assert.Equal(2, (long)window["reloading"]!);
            var last = (window["counts"] ?? live["history"])!.AsArray()[^1]!;
            Assert.Equal((2, 1), ((int)last["reloading"]!, (int)last["failed"]!));
            Assert.Equal(1, (int)Assert.Single(window["countries"]!.AsArray())!["allowed"]!);
        }

        Assert.Equal(3, server.Monitor.Metrics().Live.Requests);
        time.Now = time.Now.AddMinutes(10);
        Assert.Equal(0, server.Monitor.Metrics().Live.Reloading);
        Assert.Equal(2, server.Monitor.Metrics().Hour.Reloading);

        // A failed retry page that becomes a 500 must not produce a contradictory reloading CSV row.
        var failed = new DefaultHttpContext();
        failed.Request.Method = "GET";
        failed.Request.Path = "/write-failed";
        using var fixedSize = new MemoryStream(Array.Empty<byte>());
        failed.Response.Body = fixedSize;
        var staleRoute = new RouteModel(Assert.Single(server.Store.Current.Active.Routes), new ClusterState(site.Name), HttpTransformer.Default);
        failed.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(staleRoute), null));
        proxy.Change(current => current with { Sites = [] });
        await Assert.ThrowsAsync<NotSupportedException>(() => pipeline.RecordAsync(failed,
            request => pipeline.FindSiteAsync(request, _ => throw new InvalidOperationException("Stale route accepted."))));
        Assert.Equal(0, server.Monitor.Metrics().Live.Reloading);
        await proxy.StopAsync();
        var csv = File.ReadAllLines(Assert.Single(Directory.GetFiles(server.Paths.TrafficLogs, "traffic-*.csv")));
        Assert.Equal(TrafficLog.Header, csv[0]);
        Assert.Contains("/early,503,reloading,,,", csv[1]);
        Assert.Contains("/late,503,reloading,portal,,", csv[2]);
        Assert.Contains($"/origin,503,forwarded,portal,{backend.Address},", csv[3]);
        Assert.Contains("/write-failed,500,serverError,,,", csv[4]);
    }

    // Include the client, proxy, backend and test host in the measurement. Avoid retaining every request.
    [Fact]
    public async Task Sustained_requests_keep_one_policy_during_repeated_reloads()
    {
        var token = TestContext.Current.CancellationToken;
        var seconds = TrafficReloadCollection.Seconds;
        await using var backend = await TestBackend.StartAsync(handler: context =>
            context.Response.WriteAsync(context.Request.Headers["X-Generation"].ToString()));
        backend.RecordRequests = false;
        SiteConfig Site(int generation) => TestProxy.Site("intranet", backend.Address) with
        {
            HealthCheck = new() { Enabled = false },
            RequestHeaders = new Dictionary<string, string> { ["X-Generation"] = generation.ToString() },
            ResponseHeaders = new Dictionary<string, string> { ["X-Generation"] = generation.ToString() },
        };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(Site(0)) with
        {
            Log = new() { Enabled = false },
        });
        using var client = proxy.Client();
        var url = proxy.Url("intranet.example.com");
        Assert.Equal("0", await client.GetStringAsync(url, token));
        var latency = new int[10001]; // Tenths of a millisecond, capped at one second.
        var successes = 0;
        var reloading = 0;
        var lastSeen = 0;
        var startMemory = Environment.WorkingSet;
        var peakMemory = startMemory;
        var timer = Stopwatch.StartNew();
        using var stop = new CancellationTokenSource();
        async Task SendAsync()
        {
            while (!stop.IsCancellationRequested)
            {
                var start = Stopwatch.GetTimestamp();
                using var response = await client.GetAsync(url, token);
                if (response.StatusCode == HttpStatusCode.ServiceUnavailable)
                {
                    // The route and config may be published a moment apart. No request may mix their headers.
                    await TrafficReloadCollection.VerifyReloadAsync(response, token);
                    Interlocked.Increment(ref reloading);
                    continue;
                }

                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                var body = await response.Content.ReadAsStringAsync(token);
                Assert.Equal(body, Assert.Single(response.Headers.GetValues("X-Generation")));
                Volatile.Write(ref lastSeen, int.Parse(body));
                var elapsed = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                Interlocked.Increment(ref latency[Math.Min((int)Math.Ceiling(elapsed * 10), latency.Length - 1)]);
                Interlocked.Increment(ref successes);
            }
        }

        var workers = Task.WhenAll(Enumerable.Range(0, 4).Select(_ => SendAsync()));
        var generation = 0;
        try
        {
            do
            {
                await Task.Delay(250, token);
                generation++;
                proxy.Change(config => config with { Sites = [Site(generation)] });
                await Eventually.TrueAsync(() => Volatile.Read(ref lastSeen) == generation);
                peakMemory = Math.Max(peakMemory, Environment.WorkingSet);
            } while (timer.Elapsed.TotalSeconds < seconds || generation < 3);
        }
        finally
        {
            await stop.CancelAsync();
            await workers;
        }

        timer.Stop();
        var monitor = proxy.Server.Monitor;
        await Eventually.TrueAsync(() => monitor.After(0, 1).Single().Id == successes + reloading + 1); // Includes warmup.
        Assert.Equal(0, reloading);
        Assert.Equal(reloading, monitor.Metrics().Live.Reloading);
        double Percentile(double fraction) => TrafficReloadCollection.Percentile(latency, successes, fraction);

        output.WriteLine($"Loopback: {successes} OK, {reloading} reload responses, {generation} edits, " +
            $"{successes / timer.Elapsed.TotalSeconds:F0} OK/s, p50 {Percentile(.5):F1} ms, p95 {Percentile(.95):F1} ms, " +
            $"test process working set {startMemory / 1048576} MiB at start, {peakMemory / 1048576} MiB sampled peak.");
        Assert.True(successes >= generation);
    }
}
