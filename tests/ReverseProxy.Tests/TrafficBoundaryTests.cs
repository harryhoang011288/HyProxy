using System.Net;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Config;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public sealed class TrafficBoundaryTests
{
    private const string Host = "intranet.example.com";
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Failover_charges_one_request_and_distinguishes_backend_and_proxy_throttling()
    {
        var clock = new ManualTime("2026-03-10T12:00:25Z");
        var offline = $"http://127.0.0.1:{TestPorts.Next()}";
        await using var standby = await TestBackend.StartAsync(handler: context =>
        {
            if (context.Request.Path == "/busy")
            {
                context.Response.StatusCode = 429;
                return context.Response.WriteAsync("backend busy");
            }
            return context.Response.WriteAsync("ready");
        });
        var site = TestProxy.Site("intranet", offline, standby.Address) with
        {
            RequestsPerMinute = 2,
            LoadBalancing = LoadBalancing.FirstAvailable,
            HealthCheck = new() { Enabled = false },
        };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site), clock);
        using var visitor = proxy.Client();

        using var first = await visitor.GetAsync(proxy.Url(Host, "/busy"), Token);
        Assert.Equal(HttpStatusCode.TooManyRequests, first.StatusCode);
        Assert.Equal("backend busy", await first.Content.ReadAsStringAsync(Token));
        Assert.Equal("down", Servers.StateOf(proxy, offline));
        var forwarded = await proxy.LoggedAsync(row => row.Path == "/busy");
        Assert.Equal(TrafficResult.Forwarded, forwarded.Result);
        Assert.Equal(standby.Address, forwarded.Server);
        Assert.Null(forwarded.DenialReason);

        Assert.Equal("ready", await visitor.GetStringAsync(proxy.Url(Host, "/ready"), Token));
        await proxy.LoggedAsync(row => row.Path == "/ready");
        using var limited = await visitor.GetAsync(proxy.Url(Host, "/limited"), Token);
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(35), limited.Headers.RetryAfter?.Delta);
        var blocked = await proxy.LoggedAsync(row => row.Path == "/limited");
        Assert.Equal(TrafficResult.Blocked, blocked.Result);
        Assert.Equal(TrafficDenial.RateLimit, blocked.DenialReason);
        Assert.Empty(blocked.Server);
        Assert.Equal(["/busy", "/ready"], standby.Requests.Select(request => request.Target));
        Assert.Equal(3, proxy.Server.Monitor.Metrics().Live.Requests);
    }

    [Fact]
    public async Task A_sticky_visitor_follows_new_rules_even_when_the_only_eligible_server_fails_its_probe()
    {
        await using var primary = await TestBackend.StartAsync("primary");
        await using var standby = await TestBackend.StartAsync("standby");
        standby.HealthStatus = 503;
        var site = TestProxy.Site("intranet", primary.Address, standby.Address) with
        {
            StickySessions = true,
            LoadBalancing = LoadBalancing.FirstAvailable,
        };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site));
        await Eventually.TrueAsync(() => Servers.StateOf(proxy, primary.Address) == "up" && Servers.StateOf(proxy, standby.Address) == "down");
        using var visitor = proxy.Client(cookies: true);
        using var first = await visitor.GetAsync(proxy.Url(Host, "/before"), Token);
        Assert.Equal("primary", await first.Content.ReadAsStringAsync(Token));
        Assert.True(first.Headers.Contains("Set-Cookie"));

        proxy.Change(config => config with
        {
            Rules = [new() { Name = "Maintenance", Servers = [primary.Address] }],
        });
        var url = new Uri(proxy.Url(Host, "/after"));
        var preview = proxy.Server.Store.Current.Active.PreviewAccess(IPAddress.Loopback, url);
        Assert.True(preview.Allowed);
        Assert.Contains(standby.Address, preview.Message);
        Assert.DoesNotContain(primary.Address, preview.Message);
        Assert.Equal("standby", await visitor.GetStringAsync(url, Token));
        Assert.Equal("/before", Assert.Single(primary.Requests).Target);
        Assert.Equal("/after", Assert.Single(standby.Requests).Target);
        Assert.Equal(standby.Address, (await proxy.LoggedAsync(row => row.Path == "/after")).Server);
    }

    [Fact]
    public async Task Identical_403_responses_preserve_the_decision_and_query_privacy_across_reloads()
    {
        await using var backend = await TestBackend.StartAsync(handler: context =>
        {
            context.Response.StatusCode = 403;
            return Task.CompletedTask;
        });
        var site = TestProxy.Site("intranet", backend.Address) with
        {
            RequireTrustedCountry = true,
            TrustedCountryGroups = ["office"],
        };
        var config = TestProxy.LoopbackConfig(site) with
        {
            CountryGroups = [new() { Name = "Office", Countries = ["CA"] }],
            RequireTrustedCountry = true,
            TrustedCountryGroups = ["OFFICE"],
            Rules = [new() { Name = "Reports", Paths = ["/report"] }],
            Log = new() { QueryStrings = true },
        };
        await using var proxy = await TestProxy.StartAsync(config);
        using var visitor = proxy.Client();
        const string target = "/report?page=private&format.v2=&bare&omit[]=private&sort-by=private";
        var url = new Uri(proxy.Url(Host, target));
        long lastId = 0;

        async Task CheckAsync(TrafficDenial? expected)
        {
            var preview = proxy.Server.Store.Current.Active.PreviewAccess(IPAddress.Loopback, url);
            Assert.Equal(expected is null, preview.Allowed);
            Assert.Equal(expected, preview.Denial);
            using var response = await visitor.GetAsync(url, Token);
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            var row = await proxy.LoggedAsync(item => item.Id > lastId);
            lastId = row.Id;
            Assert.Equal("/report", row.Path);
            Assert.Null(row.Country);
            Assert.Equal(expected, row.DenialReason);
            Assert.Equal(expected == TrafficDenial.GlobalCountry ? "" : site.Name, row.Site);
            Assert.Equal(expected is null ? TrafficResult.Forwarded : TrafficResult.Blocked, row.Result);
            Assert.Equal(expected is null ? backend.Address : "", row.Server);
            if (expected is not null) Assert.Empty(backend.Requests);
        }

        await CheckAsync(TrafficDenial.GlobalCountry);
        proxy.Change(current => current with { RequireTrustedCountry = false });
        await CheckAsync(TrafficDenial.SiteCountry);
        proxy.Change(current => current with { Sites = [site with { RequireTrustedCountry = false }] });
        await CheckAsync(TrafficDenial.AccessRule);
        proxy.Change(current => current with { Rules = [] });
        await CheckAsync(null);
        Assert.Equal(target, Assert.Single(backend.Requests).Target);
        Assert.Equal(new TrafficCountryCount(null, 1, 3), Assert.Single(proxy.Server.Monitor.Metrics().Live.Countries));

        await proxy.StopAsync();
        var rows = Directory.GetFiles(proxy.Server.Paths.TrafficLogs, "traffic-*.csv")
            .SelectMany(file => File.ReadLines(file).Skip(1)).ToArray();
        Assert.Equal(4, rows.Length);
        Assert.All(rows, row => Assert.Contains(",/report?page&format.v2&sort-by,403,", row));
        var reasons = rows.Select(row => row.Split(',')[^1]).Order(StringComparer.Ordinal);
        Assert.Equal(["", "accessRule", "globalCountry", "siteCountry"], reasons);
    }
}
