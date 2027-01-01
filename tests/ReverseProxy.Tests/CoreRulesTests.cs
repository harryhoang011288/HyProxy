using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Pondhawk.Waf;
using ReverseProxy.Waf;

namespace ReverseProxy.Tests;

/// <summary>Feed sample text straight to the embedded engine, without a listener or a backend.</summary>
public class CoreRulesTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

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

    private static async Task<Dictionary<string, int>> MatchesAsync(HttpContext context, params KeyValuePair<string, string>[] fields)
    {
        var scores = new Dictionary<string, int>();
        await CoreRules.EvaluateAsync(context, fields, scores.Add);
        return scores;
    }

    [Fact]
    public void Prepared_lookups_preserve_original_names_order_chain_and_exceptions()
    {
        const string rules = """
            SecRule REQUEST_HEADERS:X-Tag "@streq blue" "id:1,phase:1,pass,chain"
            SecRule TX:FiXeD "@streq yes" "t:none"
            SecRule REQUEST_HEADERS:X-Tag|!REQUEST_HEADERS:x-tag "@streq blue" "id:2,phase:1,pass"
            SecRule &REQUEST_HEADERS:X-Tag "@eq 2" "id:3,phase:1,pass"
            SecRule REQUEST_HEADERS:/^X-Tag$/ "@streq blue" "id:4,phase:1,pass"
            SecRule ARGS:Tag "@streq blue" "id:5,phase:1,pass"
            """;
        var original = WafEngine.FromDirectives(rules);
        var prepared = WafEngine.FromDirectives(rules);
        var untouched = prepared.Rules.Skip(2).Select(rule => rule.Variables.Single()).ToArray();
        CoreRules.PrepareLookups(prepared.Rules);

        Assert.Equal("x-tag", prepared.Rules[0].Variables.Single().KeyString);
        Assert.Equal("fixed", prepared.Rules[0].Chain!.Variables.Single().KeyString);
        Assert.Equal(untouched, prepared.Rules.Skip(2).Select(rule => rule.Variables.Single()));
        var matches = Inspect(prepared);
        Assert.Equal(Inspect(original), matches);
        Assert.Contains((1, "x-TaG", "blue"), matches);
        Assert.Contains((1, "X-tAG", "blue"), matches);
        Assert.Contains((1, "FiXed", "yes"), matches);
        Assert.DoesNotContain(matches, m => m.Id == 2);
        Assert.Contains((3, "X-Tag", "2"), matches);

        static (int Id, string Key, string Value)[] Inspect(WafEngine engine)
        {
            using var tx = engine.NewTransaction();
            tx.ProcessUri("/books?Tag=blue", "GET", "HTTP/1.1");
            tx.AddRequestHeader("x-TaG", "blue");
            tx.AddRequestHeader("X-tAG", "blue");
            tx.Variables.Tx.Set("FiXed", "yes");
            tx.ProcessRequestHeaders();
            return tx.MatchedRules.SelectMany(rule => rule.Matches.Select(m =>
                (rule.Rule.Id, m.Match.Key, m.Match.Value))).ToArray();
        }
    }

    [Theory]
    [InlineData("SELECT title FROM books WHERE published=1", "942100")]
    [InlineData("<script>/* sample */</script>", "941110")]
    [InlineData("../../../../fictional.txt", "930110")]
    [InlineData("; echo sample", "932235")]
    public async Task Each_inbound_signature_scores_once_even_if_more_than_one_field_matches(string example, string signature)
    {
        var scores = await MatchesAsync(Request(), new("first", example), new("second", example));
        Assert.Equal(5, scores[signature]);
        Assert.All(scores, pair =>
        {
            Assert.Matches("^[0-9]{6}$", pair.Key);
            Assert.InRange(pair.Value, 2, 5);
        });
        Assert.DoesNotContain("949110", scores.Keys); // CRS threshold reporting must not add another score.
    }

    [Theory]
    [InlineData("name=%xx")]
    [InlineData("n%=ok")]
    [InlineData(null)]
    public async Task Crs_only_queries_keep_encoding_and_field_limits_without_a_decoded_copy(string? invalid)
    {
        var query = invalid ?? string.Join('&', Enumerable.Repeat("n=1", 257));
        var context = Request("/books?" + query);
        context.Request.QueryString = new QueryString("?" + query);
        var inspector = new AdvancedInspector(new() { CoreRuleSet = true });
        var result = await inspector.InspectAsync(context, new("/books", "/books"), null);
        Assert.Equal(invalid is null ? "inspectionLimit" : "queryEncoding", result?.Rule);
    }

    [Fact]
    public async Task Raw_request_targets_are_inspected_without_accepting_configuration_from_the_request()
    {
        var context = Request("/books?text=" + Uri.EscapeDataString("SELECT title FROM books WHERE published=1"));
        context.Request.Headers["X-CRS-Mode"] = "off";
        context.Request.Headers["X-CRS-Test"] = "1";
        var scores = await MatchesAsync(context);
        Assert.Equal(5, scores["942100"]);
        Assert.Equal("off", context.Request.Headers["X-CRS-Mode"]);
    }

    [Fact]
    public async Task A_scoped_exclusion_removes_only_its_signature_from_the_threshold_decision()
    {
        var inspector = new AdvancedInspector(new()
        {
            CoreRuleSet = true,
            Exclusions = [new() { RuleId = "942100", Path = "/books" }],
        });
        var body = new BodyInspection([new("text", "SELECT title FROM books WHERE published=1")]);
        Assert.Null(await inspector.InspectAsync(Request(), new("/books", "/books"), body));
        var other = await inspector.InspectAsync(Request("/reviews"), new("/reviews", "/reviews"), body);
        Assert.NotNull(other);
        Assert.Equal("crs.942100", other.Value.Rule);
        Assert.Equal(5, other.Value.Score);
        Assert.Equal(5, other.Value.Threshold);
        Assert.Equal(["crs.942100"], other.Value.Contributors);
        Assert.False(other.Value.ContributorsTruncated);
        Assert.True(inspector.ReachedThreshold(other.Value));
    }

    [Fact]
    public async Task Clean_fields_generate_no_setup_or_cross_request_matches_and_leave_the_body_unread()
    {
        var context = Request("/books?page=2");
        using var original = new MemoryStream("private-body"u8.ToArray());
        context.Request.Body = original;
        Assert.Empty(await MatchesAsync(context, new KeyValuePair<string, string>("title", "Café au lait")));
        Assert.Same(original, context.Request.Body);
        Assert.Equal(0, original.Position);
        Assert.False(context.Response.HasStarted);
    }

    [Fact]
    public async Task Incomplete_inspections_report_no_partial_findings_or_private_values()
    {
        var extra = Enumerable.Repeat(new KeyValuePair<string, string>("a", "private"), 257).ToArray();
        var query = "/books?" + string.Join('&', Enumerable.Repeat("a=private", 257));
        var results = new Dictionary<string, int>();
        await CheckLimitAsync(Request(), extra);
        await CheckLimitAsync(Request(query), []);
        await CheckLimitAsync(Request(), [new("private", new string('é', 131072))]);
        Assert.Empty(results);

        async Task CheckLimitAsync(HttpContext context, IReadOnlyList<KeyValuePair<string, string>> fields)
        {
            var error = await Assert.ThrowsAsync<CoreRules.IncompleteException>(
                () => CoreRules.EvaluateAsync(context, fields, results.Add).AsTask());
            Assert.Equal("inputLimit", error.Category);
            Assert.DoesNotContain("private", error.Message);
            Assert.Null(error.InnerException);
        }
    }

    [Theory]
    [InlineData(true, "timeout")]
    [InlineData(false, "engine")]
    public async Task Failed_evaluation_reports_only_a_fixed_category(bool timedOut, string category)
    {
        // Simulate an exception in the synchronous evaluation without timing a regex.
        Exception failure = timedOut ? new TimeoutException("private-value") : new InvalidOperationException("private-value");
        var error = await Assert.ThrowsAsync<CoreRules.IncompleteException>(() => CoreRules.EvaluateAsync(Request(),
            [new("text", "SELECT title FROM books WHERE published=1")], (_, _) => throw failure).AsTask());
        Assert.Equal(category, error.Category);
        Assert.DoesNotContain("private-value", error.Message);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task Engine_cancellation_without_a_visitor_abort_is_an_incomplete_inspection()
    {
        var error = await Assert.ThrowsAsync<CoreRules.IncompleteException>(() => CoreRules.EvaluateAsync(Request(),
            [new("text", "SELECT title FROM books WHERE published=1")],
            (_, _) => throw new OperationCanceledException("private-value")).AsTask());
        Assert.Equal("engine", error.Category);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task Cancellation_ends_inspection_before_emitting_a_result()
    {
        var context = Request();
        context.RequestAborted = new CancellationToken(canceled: true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => MatchesAsync(context));
    }

    [Fact]
    public async Task A_full_queue_reports_busy_and_keeps_the_existing_waiter()
    {
        using var slots = new InspectionSlots(1, 1, TimeSpan.FromSeconds(30));
        Task<RateLimitLease> waiting;
        using (var active = await slots.EnterAsync(Token))
        {
            Assert.True(active.IsAcquired);
            waiting = slots.EnterAsync(Token).AsTask();
            Assert.False(waiting.IsCompleted);
            var error = await Assert.ThrowsAsync<CoreRules.IncompleteException>(
                () => slots.EnterAsync(Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), Token));
            Assert.Equal("busy", error.Category);
            Assert.False(waiting.IsCompleted);
        }

        using var next = await waiting.WaitAsync(TimeSpan.FromSeconds(5), Token);
        Assert.True(next.IsAcquired);
    }

    [Fact]
    public async Task A_cancelled_waiter_frees_the_queue_without_releasing_the_active_slot()
    {
        using var slots = new InspectionSlots(1, 1, TimeSpan.FromSeconds(30));
        using var visitor = CancellationTokenSource.CreateLinkedTokenSource(Token);
        Task<RateLimitLease> replacement;
        using (var active = await slots.EnterAsync(Token))
        {
            var waiting = slots.EnterAsync(visitor.Token).AsTask();
            Assert.False(waiting.IsCompleted);
            await visitor.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting.WaitAsync(TimeSpan.FromSeconds(5), Token));
            replacement = slots.EnterAsync(Token).AsTask();
            Assert.False(replacement.IsCompleted);
        }

        using var next = await replacement.WaitAsync(TimeSpan.FromSeconds(5), Token);
        Assert.True(next.IsAcquired);
    }

    [Fact]
    public async Task A_queue_deadline_reports_busy_and_leaves_the_permit_reusable()
    {
        using var slots = new InspectionSlots(1, 1, TimeSpan.FromMilliseconds(100));
        using (var active = await slots.EnterAsync(Token))
        {
            var error = await Assert.ThrowsAsync<CoreRules.IncompleteException>(
                () => slots.EnterAsync(Token).AsTask().WaitAsync(TimeSpan.FromSeconds(5), Token));
            Assert.Equal("busy", error.Category);
            Assert.Null(error.InnerException);
        }

        using var next = await slots.EnterAsync(Token);
        Assert.True(next.IsAcquired);
    }
}
