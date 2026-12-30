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

    [Theory]
    [InlineData(WafMode.Detect, 6, false)]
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

    [Fact]
    public void Exclusion_requires_both_path_interpretations_and_preserves_other_checks()
    {
        var inspector = new AdvancedInspector(Policy with
        {
            Rules = [.. Policy.Rules, new() { Id = "File", Target = "path", Contains = "review", Score = 4 }],
            Exclusions = [new() { RuleId = "File", Path = "/review" }],
        });
        var context = new DefaultHttpContext();
        context.Request.Headers["X-Flag"] = "private-test";
        Assert.Equal(1, inspector.Inspect(context, new RequestPath("/review", "/review"), null)?.Score);
        Assert.Equal(5, inspector.Inspect(context, new RequestPath("/other", "/review"), null)?.Score);
        Assert.Equal(5, inspector.Inspect(context, new RequestPath("/review", "/other"), null)?.Score);
        Assert.Equal(5, inspector.Inspect(context, new RequestPath("/reviews", "/reviews"), null)?.Score);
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
    public void Cancellation_during_scoring_reports_incomplete_instead_of_throwing_into_the_forwarder()
    {
        var inspector = new AdvancedInspector(new());
        var context = new DefaultHttpContext { RequestAborted = new CancellationToken(canceled: true) };
        var match = inspector.Inspect(context, new RequestPath("/", "/"), new BodyInspection([]));
        Assert.Equal("inspectionError", match?.Rule);
        Assert.Null(match?.Score);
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
