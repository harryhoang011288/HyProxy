using System.Net;
using System.Text;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Access;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;
using ReverseProxy.Waf;

namespace ReverseProxy.Tests;

public sealed class AdvancedWafTests
{
    private const string Host = "intranet.example.com";
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private static WafAdvancedSettings Policy => new()
    {
        CoreRuleSet = false,
        Rules =
        [
            new() { Id = "Color", Method = "post", Path = "/catalog", Target = "query", Name = "color", Contains = "private-blue", Score = 2 },
            new() { Id = "Preview", Target = "body", Name = "flag", Contains = "private-preview", Score = 3 },
            new() { Id = "Flag", Target = "header", Name = "X-Flag", Contains = "private-test", Score = 1 },
        ],
    };

    [Fact]
    public void Only_effective_site_policies_require_core_rule_preparation()
    {
        var site = TestProxy.Site("intranet", "http://127.0.0.1:8080");
        var global = new WafSettings { Mode = WafMode.Block, Advanced = new() };
        var config = new ProxyConfig { Waf = global };
        Assert.False(CoreRules.Required(config));
        Assert.True(CoreRules.Required(config with { Sites = [site] }));
        Assert.False(CoreRules.Required(config with
        {
            Sites = [site with { Waf = global with { Mode = WafMode.Off } },
                     site with { Name = "basic", Waf = new() },
                     site with { Name = "custom", Waf = new() { Advanced = Policy } }],
        }));
        Assert.True(CoreRules.Required(new ProxyConfig { Sites = [site with { Waf = new() { Advanced = new() } }] }));
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/products/new")]
    [InlineData("/catalog/today")]
    public async Task Preparation_is_invisible_and_the_first_burst_is_inspected_once_per_request(string path)
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address)) with
        {
            Waf = new() { Mode = WafMode.Block, Advanced = Policy with { CoreRuleSet = true } },
        };
        await using var proxy = await TestProxy.StartAsync(config);
        var monitor = proxy.Server.Monitor;
        Assert.Empty(backend.Requests);
        Assert.Empty(monitor.After(0, 100));
        Assert.Empty(monitor.SecurityReport().Entries);
        using var visitor = proxy.Client();
        visitor.DefaultRequestHeaders.Add("X-Flag", "private-test");
        var url = proxy.Url(Host, path);
        await Task.WhenAll(Enumerable.Range(0, 24).Select(async _ =>
        {
            using var response = await visitor.GetAsync(url, Token);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }));

        await proxy.LoggedAsync(row => row.Id == 24);
        Assert.Equal(24, backend.Requests.Count);
        Assert.All(backend.Requests, request => Assert.Equal(path, request.Target));
        var entry = Assert.Single(monitor.TuningReport().Entries);
        Assert.Equal("custom.Flag", entry.Rule);
        Assert.Equal(24, entry.BelowThreshold);
        Assert.Equal(0, entry.Blocks);
    }

    [Fact]
    public async Task First_mixed_get_burst_blocks_only_core_rule_matches_before_dispatch()
    {
        await using var backend = await TestBackend.StartAsync();
        var config = TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address)) with
        {
            Waf = new() { Mode = WafMode.Block, Advanced = new() { CoreRuleSet = true, Threshold = 5 } },
        };
        await using var proxy = await TestProxy.StartAsync(config);
        using var visitor = proxy.Client();
        visitor.DefaultRequestHeaders.Add("User-Agent", "HyProxy test");
        visitor.DefaultRequestHeaders.Add("Accept", "*/*");

        // Pair each clean GET with the same target plus the CRS 942100 fixture from CoreRulesTests.
        var targets = Enumerable.Range(1, 12).Select(page => $"/products/new?page={page}").ToArray();
        var match = "&text=" + Uri.EscapeDataString("SELECT title FROM books WHERE published=1");
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var requests = Enumerable.Range(0, targets.Length * 2).Select(async index =>
        {
            var blocked = index % 2 == 1;
            var target = targets[index / 2] + (blocked ? match : "");
            await start.Task;
            using var response = await visitor.GetAsync(proxy.Url(Host, target), Token);
            Assert.Equal(blocked ? HttpStatusCode.Forbidden : HttpStatusCode.OK, response.StatusCode);
        }).ToArray();
        start.SetResult();
        await Task.WhenAll(requests);

        await proxy.LoggedAsync(row => row.Id == requests.Length);
        Assert.Equal(targets.Order(), backend.Requests.Select(request => request.Target).Order());
        Assert.Equal(new WafReportEntry("intranet", "crs.942100", 0, targets.Length),
            Assert.Single(proxy.Server.Monitor.SecurityReport().Entries));
    }

    [Fact]
    public async Task A_delayed_body_detection_and_a_site_override_are_counted_against_their_own_versions()
    {
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            await context.Request.Body.CopyToAsync(Stream.Null, context.RequestAborted);
            received.TrySetResult();
            await release.Task.WaitAsync(context.RequestAborted);
            context.Response.StatusCode = 403;
        });
        var site = TestProxy.Site("intranet", backend.Address) with { HealthCheck = new() { Enabled = false } };
        var inherited = new WafSettings { Mode = WafMode.Detect, Advanced = Policy with { Threshold = 3 } };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site) with { Waf = inherited });
        using var client = proxy.Client();
        var monitor = proxy.Server.Monitor;
        var original = proxy.Server.Store.Current.Version;
        async Task SubmitAsync()
        {
            using var body = new StringContent("""{"flag":"private-preview"}""", Encoding.UTF8, "application/json");
            using var response = await client.PostAsync(proxy.Url(Host), body, Token);
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }

        // Detection scores the body after forwarding. The second request completes first.
        var pending = SubmitAsync();
        string changed;
        try
        {
            await received.Task.WaitAsync(TimeSpan.FromSeconds(10), Token);
            var trial = site with { Waf = inherited with { Mode = WafMode.Block } };
            proxy.Change(current => current with { Sites = [trial] });
            changed = proxy.Server.Store.Current.Version;
            await SubmitAsync();
            var denied = await proxy.LoggedAsync(row => row.DenialReason == TrafficDenial.Waf);
            Assert.Equal(changed, denied.WafVersion);
            Assert.Single(backend.Requests);
            Assert.Equal(new WafReportEntry("intranet", "custom.Preview", 0, 1), Assert.Single(monitor.SecurityReport().Entries));
        }
        finally
        {
            release.TrySetResult();
        }

        await pending;
        var held = await proxy.LoggedAsync(row => row.Result == TrafficResult.Forwarded);
        Assert.Equal(original, held.WafVersion);
        proxy.Change(current => current with { Sites = [site] });
        Assert.Equal(original, proxy.Server.Store.Current.Version);
        await SubmitAsync();
        await proxy.LoggedAsync(row => row.Id > held.Id);
        Assert.Equal(2, backend.Requests.Count);
        Assert.Equal(new WafReportEntry("intranet", "custom.Preview", 2, 1), Assert.Single(monitor.SecurityReport().Entries));
        var groups = monitor.TuningReport().Entries;
        Assert.Equal(2, groups.Count);
        Assert.Contains(new WafTuningEntry(original, "intranet", "custom.Preview", 3, null, 0, 2, 0), groups);
        Assert.Contains(new WafTuningEntry(changed, "intranet", "custom.Preview", 3, null, 0, 0, 1), groups);
    }

    [Theory]
    [InlineData(WafMode.Detect, 6, false)]
    [InlineData(WafMode.Detect, 7, false)]
    [InlineData(WafMode.Block, 7, false)]
    [InlineData(WafMode.Block, 6, true)]
    public async Task Distinct_scores_control_dispatch_without_exposing_inputs(WafMode mode, int threshold, bool blocked)
    {
        await using var backend = await TestBackend.StartAsync(handler: context =>
            context.Request.Body.CopyToAsync(context.Response.Body, context.RequestAborted));
        var config = TestProxy.LoopbackConfig(TestProxy.Site("intranet", backend.Address)) with
        {
            Waf = new() { Mode = mode, Advanced = Policy with { Threshold = threshold } },
            Log = new() { QueryStrings = true },
        };
        await using var proxy = await TestProxy.StartAsync(config);
        using var client = proxy.Client();
        client.DefaultRequestHeaders.Add("x-flag", "private-test");
        const string json = """{"item":{"flag":["private-preview","PRIVATE-PREVIEW"]}}""";
        using var body = new StringContent(json, Encoding.UTF8, "application/json");
        using var response = await client.PostAsync(proxy.Url(Host, "/catalog/items?color=private-%62lue&color=private-blue"), body, Token);
        var content = await response.Content.ReadAsStringAsync(Token);
        Assert.Equal(blocked ? HttpStatusCode.Forbidden : HttpStatusCode.OK, response.StatusCode);
        if (blocked)
        {
            Assert.Empty(backend.Requests);
            Assert.DoesNotContain("private-", content);
        }
        else
        {
            Assert.Single(backend.Requests);
            Assert.Equal(json, content);
        }

        var record = await proxy.LoggedAsync(_ => true);
        Assert.Equal("…", record.Method);
        Assert.Equal(6, record.WafScore);
        Assert.Equal("custom.Color", record.WafRule);
        Assert.Equal(threshold, record.WafThreshold);
        Assert.Equal(proxy.Server.Store.Current.Version, record.WafVersion);
        Assert.Equal(["custom.Color", "custom.Preview", "custom.Flag"], record.WafContributors);
        Assert.False(record.WafContributorsTruncated);
        Assert.Null(record.WafFailureCategory);
        var row = Assert.Single(proxy.Server.Monitor.TuningReport().Entries);
        Assert.Equal(record.WafVersion, row.Version);
        Assert.Equal("custom.Color", row.Rule);
        Assert.Equal(threshold, row.Threshold);
        Assert.Equal(threshold > 6 ? 1 : 0, row.BelowThreshold);
        Assert.Equal(!blocked && threshold <= 6 ? 1 : 0, row.WouldBlock);
        Assert.Equal(blocked ? 1 : 0, row.Blocks);
        Assert.Equal(blocked ? TrafficDenial.Waf : (TrafficDenial?)null, record.DenialReason);
        Assert.Equal(json.Length, record.Received);
        Assert.DoesNotContain("private-", record.ToString());
        await proxy.StopAsync();
        var csv = string.Join("\n", Directory.GetFiles(proxy.Server.Paths.TrafficLogs, "traffic-*.csv").Select(File.ReadAllText));
        Assert.Contains("custom.Color score 6", csv);
        Assert.DoesNotContain("private-", csv);
        Assert.False(proxy.HasEvent("private-"));
        Assert.Single(proxy.Server.Events.Latest, entry => entry.Id == AppEvents.WafMatch.Id);
    }

    [Theory]
    [InlineData(8, false)]
    [InlineData(9, true)]
    public async Task Contributor_limit_preserves_order_and_full_score_after_exclusions(int count, bool truncated)
    {
        var inspector = new AdvancedInspector(Policy with
        {
            Threshold = 9,
            Rules = [.. Enumerable.Range(0, count + 1).Select(i => new WafCustomRule
            {
                Id = $"Rule{i}", Target = "path", Contains = "private-review", Score = 1,
            })],
            Exclusions = [new() { RuleId = "Rule0", Path = "/private-review" }],
        });
        var result = await inspector.InspectAsync(new DefaultHttpContext(), new("/private-review", "/private-review"), null);
        Assert.NotNull(result);
        var match = result.Value;
        Assert.Equal("custom.Rule1", match.Rule);
        Assert.Equal(Enumerable.Range(1, 8).Select(i => $"custom.Rule{i}"), match.Contributors);
        Assert.Equal(truncated, match.ContributorsTruncated);
        Assert.Equal(count, match.Score);
        Assert.Equal(9, match.Threshold);
        Assert.Equal(count >= 9, inspector.ReachedThreshold(match));
    }

    [Fact]
    public async Task Exclusion_requires_both_path_interpretations_and_preserves_other_checks()
    {
        var inspector = new AdvancedInspector(Policy with
        {
            Rules = [.. Policy.Rules, new() { Id = "File", Target = "path", Contains = "review", Score = 4 }],
            Exclusions = [new() { RuleId = "File", Path = "/review" }],
        });
        var context = new DefaultHttpContext();
        context.Request.Headers["X-Flag"] = "private-test";
        Assert.Equal(1, (await inspector.InspectAsync(context, new RequestPath("/review", "/review"), null))?.Score);
        Assert.Equal(5, (await inspector.InspectAsync(context, new RequestPath("/other", "/review"), null))?.Score);
        Assert.Equal(5, (await inspector.InspectAsync(context, new RequestPath("/review", "/other"), null))?.Score);
        Assert.Equal(5, (await inspector.InspectAsync(context, new RequestPath("/reviews", "/reviews"), null))?.Score);
    }

    [Theory]
    [InlineData("""{"threshold":0}""")]
    [InlineData("""{"inspectionBytes":262145}""")]
    [InlineData("""{"rules":[null]}""")]
    [InlineData("""{"rules":[{"id":"1","target":"path","contains":"test"}]}""")]
    [InlineData("""{"rules":[{"id":"Check","target":"header","contains":"test","name":"not valid"}]}""")]
    [InlineData("""{"rules":[{"id":"Test","target":"path","contains":"a"},{"id":"Test","target":"path","contains":"b"}]}""")]
    [InlineData("""{"inspectionBytes":0,"rules":[{"id":"Test","target":"body","contains":"a"}]}""")]
    [InlineData("""{"exclusions":[null]}""")]
    [InlineData("""{"exclusions":[{"ruleId":"method","path":"/"}]}""")]
    [InlineData("""{"exclusions":[{"ruleId":"942100"}]}""")]
    [InlineData("""{"exclusions":[{"ruleId":"942100","path":"/a/../b"}]}""")]
    public void Invalid_advanced_settings_cannot_activate(string advanced) =>
        Assert.False(ConfigSnapshot.TryRead(Encoding.UTF8.GetBytes("{\"waf\":{\"advanced\":" + advanced + "}}"), out _, out _));

    [Fact]
    public async Task Cancellation_during_scoring_reports_incomplete_instead_of_throwing_into_the_forwarder()
    {
        var inspector = new AdvancedInspector(new());
        var context = new DefaultHttpContext { RequestAborted = new CancellationToken(canceled: true) };
        var match = await inspector.InspectAsync(context, new RequestPath("/", "/"), new BodyInspection([]));
        Assert.Equal(new WafMatch("inspectionError", 503, FailureCategory: "cancelled"), match);
    }

    [Fact]
    public async Task Incomplete_core_inspection_discards_earlier_custom_scores_and_contributors()
    {
        var inspector = new AdvancedInspector(Policy with { CoreRuleSet = true });
        var context = new DefaultHttpContext();
        context.Request.Headers["X-Flag"] = "private-test";
        var body = new BodyInspection([.. Enumerable.Repeat(new KeyValuePair<string, string>("flag", "private-preview"), 257)]);
        var match = await inspector.InspectAsync(context, new("/", "/"), body);
        Assert.Equal(new WafMatch("inspectionError", 503, FailureCategory: "inputLimit"), match);
    }

    [Fact]
    public void Audit_distinguishes_literal_edits_without_copying_them()
    {
        var before = new ProxyConfig { Waf = new() { Advanced = Policy } };
        var after = before with { Waf = new() { Advanced = Policy with { Rules = [Policy.Rules[0] with { Contains = "private-green" }, .. Policy.Rules.Skip(1)] } } };
        var change = Assert.Single(ChangeReview.DescribeWaf(before, after));
        Assert.DoesNotContain("private-", change.ToString());
        Assert.Contains("Color", change.ToString());
    }
}
