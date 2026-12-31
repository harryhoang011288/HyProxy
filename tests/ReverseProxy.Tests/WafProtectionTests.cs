using System.Net;
using System.Text;
using ReverseProxy.Config;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public sealed class WafProtectionTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;
    private const string Host = "intranet.example.com";
    private static WafProtectionSettings Update => new()
    {
        Revision = "release-2",
        ThreatNetworks = ["192.0.2.10/24"],
        BotAgents = ["preview-crawler"],
        MatchMissingAgent = true,
        Patches = [new() { Id = "Preview", Path = "/review", Method = "get", ExpiresUtc = new DateTimeOffset(2030, 1, 2, 0, 0, 0, TimeSpan.Zero) }],
        TemporaryBlock = new() { Strikes = 2, WindowSeconds = 5, DurationSeconds = 30 },
    };

    [Theory]
    [InlineData(WafMode.Detect)]
    [InlineData(WafMode.Block)]
    public async Task Only_actual_blocks_accumulate_and_only_for_the_same_site_and_direct_peer(WafMode mode)
    {
        var time = new ManualTime("2030-01-01T00:00:00Z");
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address), TestProxy.Site("other", backend.Address))
            with { Waf = new() { Mode = mode, Protection = Update } };
        await using var proxy = await TestProxy.StartAsync(config, time);
        using var visitor = proxy.Client();
        // A supplied forwarding header can neither move strikes nor implicate a different IP.
        visitor.DefaultRequestHeaders.Add("X-Forwarded-For", "192.0.2.20");
        var blocking = mode == WafMode.Block;
        var id = 0L;
        async Task Check(string? agent, string? expectedRule, string host = Host)
        {
            using var message = new HttpRequestMessage(HttpMethod.Get, proxy.Url(host, "/"));
            if (agent is not null)
            {
                message.Headers.Add("User-Agent", agent);
            }

            using var response = await visitor.SendAsync(message, Token);
            var blocked = blocking && expectedRule is not null;
            Assert.Equal(blocked ? HttpStatusCode.Forbidden : HttpStatusCode.OK, response.StatusCode);
            var row = await proxy.LoggedAsync(record => record.Id > id);
            id = row.Id;
            Assert.Equal(expectedRule, row.WafRule);
            Assert.Equal(blocked ? TrafficDenial.Waf : (TrafficDenial?)null, row.DenialReason);
        }

        await Check("Normal", null);
        await Check("Preview-Crawler/1", "botAgent");
        await Check(null, "missingAgent");
        await Check("Normal", blocking ? "temporaryBlock" : null);
        await Check("Normal", null, "other.example.com");
        time.Now = time.Now.AddSeconds(30);
        await Check("Normal", null);
        Assert.Equal(blocking ? 3 : 6, backend.Requests.Count);
        Assert.False(proxy.HasEvent("Preview-Crawler"));
    }

    [Fact]
    public async Task Identical_saves_and_imports_preserve_temporary_blocks_routes_and_history()
    {
        var time = new ManualTime("2030-01-01T00:00:00Z");
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address))
            with { Waf = new() { Mode = WafMode.Block, Protection = Update } };
        await using var proxy = await TestProxy.StartAsync(config, time);
        using var visitor = proxy.Client();
        var store = proxy.Server.Store;
        var original = store.Current;
        var route = Assert.Single(original.Active.Routes);
        var id = 0L;

        async Task ExpectBlock(string rule)
        {
            using var response = await visitor.GetAsync(proxy.Url(Host), Token);
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            var row = await proxy.LoggedAsync(record => record.Id > id);
            id = row.Id;
            Assert.Equal(TrafficDenial.Waf, row.DenialReason);
            Assert.Equal(rule, row.WafRule);
        }

        async Task ExpectUnchanged(SaveResult result)
        {
            Assert.False(result.Outdated);
            Assert.Empty(result.Problems);
            Assert.Same(original, result.Current);
            Assert.True(store.Current.Active.Owns(route));
            Assert.Empty(store.History());
            await ExpectBlock("temporaryBlock");
        }

        await ExpectBlock("missingAgent");
        await ExpectBlock("missingAgent");
        visitor.DefaultRequestHeaders.Add("User-Agent", "Normal");
        await ExpectBlock("temporaryBlock");
        await ExpectUnchanged(store.Save(original.Config, original.Version));
        await ExpectUnchanged(store.Import(Encoding.UTF8.GetString(store.Export()), original.Version));
        Assert.Empty(backend.Requests);

        proxy.Change(current => current with { Waf = null });
        Assert.False(store.Current.Active.Owns(route));
        Assert.Single(store.History());
        Assert.Equal(backend.Name, await visitor.GetStringAsync(proxy.Url(Host), Token));
        Assert.Single(backend.Requests);
    }

    [Fact]
    public async Task Scoped_patch_expires_and_feed_changes_and_rollback_take_effect_on_the_next_request()
    {
        var time = new ManualTime("2030-01-01T23:59:59Z");
        await using var backend = await TestBackend.StartAsync();
        var protection = Update with { MatchMissingAgent = false };
        var initial = new WafSettings { Mode = WafMode.Block, Protection = protection };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address)) with { Waf = initial }, time);
        using var visitor = proxy.Client();
        async Task Check(string path, HttpStatusCode expected)
        {
            using var response = await visitor.GetAsync(proxy.Url(Host, path), Token);
            Assert.Equal(expected, response.StatusCode);
        }

        await Check("/review/item", HttpStatusCode.Forbidden);
        await proxy.LoggedAsync(record => record.WafRule == "patch.Preview");
        await Check("/reviews", HttpStatusCode.OK);
        using var post = await visitor.PostAsync(proxy.Url(Host, "/review"), null, Token);
        Assert.Equal(HttpStatusCode.OK, post.StatusCode);
        time.Now = time.Now.AddSeconds(1);
        await Check("/review/item", HttpStatusCode.OK);
        var newFeed = protection with { Revision = "release-3", ThreatNetworks = ["127.0.0.0/8"] };
        proxy.Change(config => config with { Waf = initial with { Protection = newFeed } });
        await Check("/", HttpStatusCode.Forbidden);
        await Check("/", HttpStatusCode.Forbidden);
        await Check("/", HttpStatusCode.Forbidden);
        await proxy.LoggedAsync(record => record.WafRule == "threatNetwork");
        await proxy.LoggedAsync(record => record.WafRule == "temporaryBlock");
        proxy.Change(config => config with { Waf = initial });
        await Check("/", HttpStatusCode.OK);
        Assert.Equal(4, backend.Requests.Count);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"revision":"test","botAgents":[null]}""")]
    [InlineData("""{"revision":"test","threatNetworks":["unknown"]}""")]
    [InlineData("""{"revision":"test","patches":[null]}""")]
    [InlineData("""{"revision":"test","patches":[{"id":"Check","path":"/","expiresUtc":"2031-01-01T00:00:00"}]}""")]
    [InlineData("""{"revision":"test","patches":[{"id":"Check","path":"/x/../y"}]}""")]
    [InlineData("""{"revision":"test","temporaryBlock":{"strikes":1}}""")]
    [InlineData("""{"revision":"test","temporaryBlock":{"durationSeconds":86401}}""")]
    public void Invalid_update_cannot_activate(string protection) =>
        Assert.False(ConfigSnapshot.TryRead(Encoding.UTF8.GetBytes("{\"waf\":{\"protection\":" + protection + "}}"), out _, out _));

    [Fact]
    public void Feed_replacement_is_visible_in_review_without_disclosing_indicators()
    {
        var current = new ProxyConfig { Waf = new() { Protection = Update } };
        var changed = current with { Waf = new() { Protection = Update with { ThreatNetworks = ["198.51.100.0/24"] } } };
        var change = Assert.Single(ChangeReview.DescribeWaf(current, changed)).ToString();
        Assert.Contains("release-2", change);
        Assert.DoesNotContain("preview-crawler", change);
        Assert.DoesNotContain("198.51.100", change);
        Assert.DoesNotContain("192.0.2", change);
    }
}
