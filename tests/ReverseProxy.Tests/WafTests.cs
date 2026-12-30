using System.Net;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public sealed class WafTests
{
    private const string Host = "intranet.example.com";
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private static ProxyConfig Config(TestBackend backend, WafSettings? settings) =>
        TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address)) with { Waf = settings };

    [Theory]
    [InlineData(null)]
    [InlineData(WafMode.Off)]
    [InlineData(WafMode.Detect)]
    [InlineData(WafMode.Block)]
    public async Task Method_policy_preserves_backend_responses_and_only_logs_safe_metadata(WafMode? mode)
    {
        // The backend and the firewall both return 403. Only the firewall denial counts as blocked.
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            context.Response.StatusCode = 403;
            await context.Request.Body.CopyToAsync(context.Response.Body, context.RequestAborted);
        });
        var settings = mode is null ? null : new WafSettings { Mode = mode.Value, AllowedMethods = ["GET"] };
        await using var proxy = await TestProxy.StartAsync(Config(backend, settings) with { Log = new() { QueryStrings = true } });
        using var visitor = proxy.Client();
        visitor.DefaultRequestHeaders.Add("X-Trace", "private-header");
        visitor.DefaultRequestHeaders.Add("Cookie", "session=private-cookie");
        var payload = "private-body"u8.ToArray();
        using var body = new ByteArrayContent(payload);
        using var response = await visitor.PostAsync(proxy.Url(Host, "/submit?color=private-query"), body, Token);
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var result = await response.Content.ReadAsStringAsync(Token);
        var record = await proxy.LoggedAsync(_ => true);
        var matched = mode is WafMode.Detect or WafMode.Block;
        var blocked = mode == WafMode.Block;
        Assert.Equal(matched ? "method" : null, record.WafRule);
        Assert.Equal(blocked ? TrafficResult.Blocked : TrafficResult.Forwarded, record.Result);
        Assert.Equal(blocked ? TrafficDenial.Waf : (TrafficDenial?)null, record.DenialReason);
        Assert.Equal(blocked ? 1 : 0, proxy.Server.Monitor.History().Sum(slice => slice.Blocked));
        Assert.Equal(blocked ? "" : backend.Address, record.Server);
        if (blocked)
        {
            Assert.Empty(backend.Requests);
            Assert.DoesNotContain("private-", result);
        }
        else
        {
            var forwarded = Assert.Single(backend.Requests);
            Assert.Equal("/submit?color=private-query", forwarded.Target);
            Assert.Equal("private-header", forwarded.Headers["X-Trace"]);
            Assert.Equal("private-body", result);
            Assert.Equal(payload.Length, record.Received);
        }

        await proxy.StopAsync();
        var csv = string.Join("\n", Directory.GetFiles(proxy.Server.Paths.TrafficLogs, "traffic-*.csv").Select(File.ReadAllText));
        Assert.DoesNotContain("private-", csv);
        Assert.DoesNotContain("private-", record.ToString());
        Assert.False(proxy.HasEvent("private-"));
        var matches = proxy.Server.Events.Latest.Where(entry => entry.Id == AppEvents.WafMatch.Id);
        if (matched)
        {
            var message = Assert.Single(matches).Message;
            Assert.Contains("intranet", message);
            Assert.Contains("method", message);
            Assert.Contains(proxy.Server.Store.Current.Version, message);
            Assert.DoesNotContain("/submit", message);
            Assert.DoesNotContain("/submit", csv);
            Assert.DoesNotContain("/submit", record.Path);
            Assert.Contains(blocked ? "WAF block method" : "WAF detect method", csv);
        }
        else
        {
            Assert.Empty(matches);
            Assert.DoesNotContain("WAF", csv);
            Assert.Contains("/submit?color,", csv);
        }
    }

    [Theory]
    [InlineData("/Catalog", "path")]
    [InlineData("/catalog/items", "path")]
    [InlineData("/catalog%2Fitems", "path")]
    [InlineData("/catalog?hide=1", "path", "X-Hidden")]
    [InlineData("/catalogue", null)]
    [InlineData("/view?color=hide&%68Ide=blue", "queryName")]
    [InlineData("/view?hide", "queryName")]
    [InlineData("/view?bad%=red", "queryEncoding")]
    [InlineData("/view?color=hide&hidden=red", null)]
    [InlineData("/view", "headerName", "x-hidden")]
    [InlineData("/view", null, "X-Hidden-Other")]
    public async Task Path_boundaries_and_decoded_names_leave_unmatched_requests_unchanged(string target, string? rule, string header = "X-Check")
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await TestProxy.StartAsync(Config(backend, new WafSettings
        {
            Mode = WafMode.Block,
            AllowedMethods = ["GET"],
            BlockedPaths = ["/catalog"],
            BlockedQueryNames = ["hide"],
            BlockedHeaderNames = ["X-Hidden"],
        }));
        var answer = await RawHttp.SendAsync(proxy.HttpPort, $"GET {target} HTTP/1.1\r\nHost: {Host}\r\n{header}: private-value\r\nConnection: close\r\n\r\n");
        var record = await proxy.LoggedAsync(_ => true);
        Assert.Equal(rule, record.WafRule);
        if (rule is null)
        {
            Assert.StartsWith("HTTP/1.1 200 ", answer);
            var request = Assert.Single(backend.Requests);
            Assert.Equal(target, request.Target);
            Assert.Equal("private-value", request.Headers[header]);
        }
        else
        {
            Assert.StartsWith("HTTP/1.1 403 ", answer);
            Assert.Equal(TrafficDenial.Waf, record.DenialReason);
            Assert.Empty(backend.Requests);
            Assert.DoesNotContain(target.Split('?')[0], record.Path);
            Assert.Single(proxy.Server.Events.Latest, entry => entry.Id == AppEvents.WafMatch.Id);
            Assert.False(proxy.HasEvent("private-value"));
        }
    }

    [Fact]
    public async Task Size_limits_allow_the_exact_boundary_and_block_one_extra_byte_before_dispatch()
    {
        await using var backend = await TestBackend.StartAsync();
        const string target = "/items?q=1";
        var settings = new WafSettings
        {
            Mode = WafMode.Block,
            MaxUrlBytes = target.Length,
            MaxHeaderBytes = $"Host{Host}ConnectioncloseX-Testabc".Length,
        };
        await using var proxy = await TestProxy.StartAsync(Config(backend, settings));
        Task<string> SendAsync(string path, string value) => RawHttp.SendAsync(proxy.HttpPort,
            $"GET {path} HTTP/1.1\r\nHost: {Host}\r\nX-Test: {value}\r\nConnection: close\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 200 ", await SendAsync(target, "abc"));
        Assert.StartsWith("HTTP/1.1 414 ", await SendAsync(target + "2", "abc"));
        Assert.StartsWith("HTTP/1.1 431 ", await SendAsync(target, "abcd"));
        Assert.Equal("urlSize", (await proxy.LoggedAsync(row => row.Status == 414)).WafRule);
        Assert.Equal("headerSize", (await proxy.LoggedAsync(row => row.Status == 431)).WafRule);

        proxy.Change(config => config with { Waf = new() { Mode = WafMode.Block, MaxBodyBytes = 3 } });
        using var visitor = proxy.Client();
        using var ok = await visitor.PostAsync(proxy.Url(Host), new ByteArrayContent(new byte[3]), Token);
        using var rejected = await visitor.PostAsync(proxy.Url(Host), new ByteArrayContent(new byte[4]), Token);
        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.Equal(413, (int)rejected.StatusCode);
        Assert.Equal("bodySize", (await proxy.LoggedAsync(row => row.Status == 413)).WafRule);
        Assert.Equal(["GET", "POST"], backend.Requests.Select(request => request.Method));
    }

    [Fact]
    public async Task Site_policy_replaces_global_checks_and_explicit_off_only_affects_that_site()
    {
        await using var backend = await TestBackend.StartAsync();
        var local = new WafSettings { Mode = WafMode.Block, BlockedPaths = ["/local"] };
        var config = TestProxy.LoopbackConfig(
            TestProxy.Site("intranet", backend.Address),
            TestProxy.Site("team", backend.Address) with { Waf = local },
            TestProxy.Site("public", backend.Address) with { Waf = local with { Mode = WafMode.Off } });
        await using var proxy = await TestProxy.StartAsync(config with { Waf = new() { Mode = WafMode.Block, AllowedMethods = ["POST"] } });
        using var visitor = proxy.Client();
        using var global = await visitor.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(HttpStatusCode.Forbidden, global.StatusCode);
        Assert.Equal("backend", await visitor.GetStringAsync(proxy.Url("team.example.com"), Token));
        using var restricted = await visitor.GetAsync(proxy.Url("team.example.com", "/local"), Token);
        Assert.Equal(HttpStatusCode.Forbidden, restricted.StatusCode);
        Assert.Equal("backend", await visitor.GetStringAsync(proxy.Url("public.example.com", "/local"), Token));
        Assert.Equal(["/", "/local"], backend.Requests.Select(request => request.Target));
        Assert.Equal("method", (await proxy.LoggedAsync(row => row.Site == "intranet")).WafRule);
        Assert.Equal("path", (await proxy.LoggedAsync(row => row.Site == "team" && row.Status == 403)).WafRule);
        Assert.Null((await proxy.LoggedAsync(row => row.Site == "public")).WafRule);
    }

    [Fact]
    public async Task Earlier_denials_skip_inspection_and_a_waf_block_consumes_one_request()
    {
        await using var backend = await TestBackend.StartAsync();
        var site = TestProxy.Site("intranet", backend.Address) with { RequestsPerMinute = 1 };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site) with
        {
            Rules = [new() { Name = "Private", Paths = ["/restricted"] }],
            Waf = new() { Mode = WafMode.Block, AllowedMethods = ["POST"] },
        }, new ManualTime("2026-03-10T12:00:05Z"));
        using var visitor = proxy.Client();
        using var rule = await visitor.GetAsync(proxy.Url(Host, "/restricted"), Token);
        using var firewall = await visitor.GetAsync(proxy.Url(Host), Token);
        using var limited = await visitor.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(HttpStatusCode.Forbidden, rule.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, firewall.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Null((await proxy.LoggedAsync(row => row.DenialReason == TrafficDenial.AccessRule)).WafRule);
        Assert.Equal("method", (await proxy.LoggedAsync(row => row.DenialReason == TrafficDenial.Waf)).WafRule);
        Assert.Null((await proxy.LoggedAsync(row => row.DenialReason == TrafficDenial.RateLimit)).WafRule);
        Assert.Single(proxy.Server.Events.Latest, entry => entry.Id == AppEvents.WafMatch.Id);
        Assert.Empty(backend.Requests);
    }

    [Fact]
    public async Task Busy_sites_keep_logging_traffic_when_service_events_reach_their_minute_budget()
    {
        var clock = new ManualTime("2026-03-10T12:00:05Z");
        await using var backend = await TestBackend.StartAsync();
        var policy = new WafSettings { Mode = WafMode.Block, BlockedHeaderNames = ["Host"] };
        await using var proxy = await TestProxy.StartAsync(Config(backend, policy), clock);
        using var visitor = proxy.Client();
        async Task BlockAsync()
        {
            using var response = await visitor.GetAsync(proxy.Url(Host), Token);
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        for (var i = 0; i < 61; i++)
        {
            await BlockAsync();
        }

        int Events() => proxy.Server.Events.Latest.Count(entry => entry.Id == AppEvents.WafMatch.Id);
        Assert.Equal(60, Events());
        clock.Now += TimeSpan.FromMinutes(1);
        await BlockAsync();
        Assert.Equal(61, Events());
        await Eventually.TrueAsync(() => proxy.Server.Monitor.After(0, 100).Count == 62);
        Assert.All(proxy.Server.Monitor.After(0, 100), row =>
        {
            Assert.Equal("headerName", row.WafRule);
            Assert.Empty(row.Host);
            Assert.Equal(TrafficDenial.Waf, row.DenialReason);
        });
        Assert.Empty(backend.Requests);
    }

    [Fact]
    public async Task Detection_emits_one_event_across_backend_attempts()
    {
        await using var backend = await TestBackend.StartAsync();
        var down = $"http://127.0.0.1:{TestPorts.Next()}";
        var site = TestProxy.Site("intranet", down, backend.Address) with
        {
            LoadBalancing = LoadBalancing.FirstAvailable,
            HealthCheck = new() { Enabled = false },
            Waf = new() { BlockedPaths = ["/items"] },
        };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site));
        using var visitor = proxy.Client();
        Assert.Equal("backend", await visitor.GetStringAsync(proxy.Url(Host, "/items"), Token));
        Assert.Equal("down", Servers.StateOf(proxy, down));
        Assert.Single(backend.Requests);
        Assert.Equal("path", (await proxy.LoggedAsync(_ => true)).WafRule);
        Assert.Single(proxy.Server.Events.Latest, entry => entry.Id == AppEvents.WafMatch.Id);
    }

    [Fact]
    public async Task Enabling_blocking_does_not_interrupt_a_request_already_forwarding()
    {
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            if (context.Request.Path == "/held")
            {
                started.TrySetResult();
                await finish.Task.WaitAsync(context.RequestAborted);
            }
            await context.Response.WriteAsync("done", context.RequestAborted);
        });
        var policy = new WafSettings { Mode = WafMode.Detect, BlockedQueryNames = ["preview"] };
        await using var proxy = await TestProxy.StartAsync(Config(backend, policy));
        using var visitor = proxy.Client();
        var pending = visitor.GetStringAsync(proxy.Url(Host, "/held?preview=1"), Token);
        try
        {
            await started.Task.WaitAsync(TimeSpan.FromSeconds(10), Token);
            proxy.Change(config => config with { Waf = policy with { Mode = WafMode.Block } });
            using var blocked = await visitor.GetAsync(proxy.Url(Host, "/other?preview=1"), Token);
            Assert.Equal(HttpStatusCode.Forbidden, blocked.StatusCode);
            Assert.False(pending.IsCompleted);
        }
        finally
        {
            finish.TrySetResult();
        }

        Assert.Equal("done", await pending);
        var held = await proxy.LoggedAsync(row => row.Result == TrafficResult.Forwarded);
        Assert.Equal("queryName", held.WafRule);
        Assert.Null(held.DenialReason);
        Assert.Equal("queryName", (await proxy.LoggedAsync(row => row.DenialReason == TrafficDenial.Waf)).WafRule);
        Assert.Equal("/held?preview=1", Assert.Single(backend.Requests).Target);
    }
}
