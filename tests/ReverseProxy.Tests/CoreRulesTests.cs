using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using ReverseProxy.Waf;

namespace ReverseProxy.Tests;

/// <summary>Feed sample text straight to the embedded engine, without a listener or a backend.</summary>
public class CoreRulesTests
{
    private static DefaultHttpContext Request(string target = "/books")
    {
        var context = new DefaultHttpContext();
        context.Request.Method = "GET";
        context.Request.Protocol = "HTTP/1.1";
        context.Request.Host = new HostString("books.example.com");
        context.Request.Headers.UserAgent = "HyProxy test";
        context.Request.Headers.Accept = "*/*";
        context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget = target;
        return context;
    }

    private static Dictionary<string, int> Matches(HttpContext context, params KeyValuePair<string, string>[] fields)
    {
        var scores = new Dictionary<string, int>();
        CoreRules.Evaluate(context, fields, scores.Add);
        return scores;
    }

    [Theory]
    [InlineData("SELECT title FROM books WHERE published=1", "942100")]
    [InlineData("<script>/* sample */</script>", "941110")]
    [InlineData("../../../../fictional.txt", "930110")]
    [InlineData("; echo sample", "932235")]
    public void Each_inbound_signature_scores_once_even_if_more_than_one_field_matches(string example, string signature)
    {
        var scores = Matches(Request(), new("first", example), new("second", example));
        Assert.Equal(5, scores[signature]);
        Assert.All(scores, pair =>
        {
            Assert.Matches("^[0-9]{6}$", pair.Key);
            Assert.InRange(pair.Value, 2, 5);
        });
        Assert.DoesNotContain("949110", scores.Keys); // CRS threshold reporting must not add another score.
    }

    [Fact]
    public void Raw_request_targets_are_inspected_without_accepting_configuration_from_the_request()
    {
        var context = Request("/books?text=" + Uri.EscapeDataString("SELECT title FROM books WHERE published=1"));
        context.Request.Headers["X-CRS-Mode"] = "off";
        context.Request.Headers["X-CRS-Test"] = "1";
        var scores = Matches(context);
        Assert.Equal(5, scores["942100"]);
        Assert.Equal("off", context.Request.Headers["X-CRS-Mode"]);
    }

    [Fact]
    public void A_scoped_exclusion_removes_only_its_signature_from_the_threshold_decision()
    {
        var inspector = new AdvancedInspector(new()
        {
            CoreRuleSet = true,
            Exclusions = [new() { RuleId = "942100", Path = "/books" }],
        });
        var body = new BodyInspection([new("text", "SELECT title FROM books WHERE published=1")]);
        Assert.Null(inspector.Inspect(Request(), new("/books", "/books"), body));
        var other = inspector.Inspect(Request("/reviews"), new("/reviews", "/reviews"), body);
        Assert.NotNull(other);
        Assert.Equal("crs.942100", other.Value.Rule);
        Assert.Equal(5, other.Value.Score);
        Assert.Equal(5, other.Value.Threshold);
        Assert.Equal(["crs.942100"], other.Value.Contributors);
        Assert.False(other.Value.ContributorsTruncated);
        Assert.True(inspector.ReachedThreshold(other.Value));
    }

    [Fact]
    public void Clean_fields_generate_no_setup_or_cross_request_matches_and_leave_the_body_unread()
    {
        var context = Request("/books?page=2");
        using var original = new MemoryStream("private-body"u8.ToArray());
        context.Request.Body = original;
        Assert.Empty(Matches(context, new KeyValuePair<string, string>("title", "Café au lait")));
        Assert.Same(original, context.Request.Body);
        Assert.Equal(0, original.Position);
        Assert.False(context.Response.HasStarted);
    }

    [Fact]
    public void Incomplete_inspections_report_no_partial_findings_or_private_values()
    {
        var extra = Enumerable.Repeat(new KeyValuePair<string, string>("a", "private"), 257).ToArray();
        var query = "/books?" + string.Join('&', Enumerable.Repeat("a=private", 257));
        var results = new Dictionary<string, int>();
        CheckLimit(Request(), extra);
        CheckLimit(Request(query), []);
        CheckLimit(Request(), [new("private", new string('é', 131072))]);
        Assert.Empty(results);

        void CheckLimit(HttpContext context, IReadOnlyList<KeyValuePair<string, string>> fields)
        {
            var error = Assert.Throws<CoreRules.IncompleteException>(() => CoreRules.Evaluate(context, fields, results.Add));
            Assert.Equal("inputLimit", error.Category);
            Assert.DoesNotContain("private", error.Message);
            Assert.Null(error.InnerException);
        }
    }

    [Theory]
    [InlineData(true, "timeout")]
    [InlineData(false, "engine")]
    public void Failed_evaluation_reports_only_a_fixed_category(bool timedOut, string category)
    {
        // Simulate an exception in the synchronous evaluation without timing a regex.
        Exception failure = timedOut ? new TimeoutException("private-value") : new InvalidOperationException("private-value");
        var error = Assert.Throws<CoreRules.IncompleteException>(() => CoreRules.Evaluate(Request(),
            [new("text", "SELECT title FROM books WHERE published=1")], (_, _) => throw failure));
        Assert.Equal(category, error.Category);
        Assert.DoesNotContain("private-value", error.Message);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public void Cancellation_ends_inspection_before_emitting_a_result()
    {
        var context = Request();
        context.RequestAborted = new CancellationToken(canceled: true);
        Assert.Throws<OperationCanceledException>(() => Matches(context));
    }
}
