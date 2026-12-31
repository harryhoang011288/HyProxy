using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using ReverseProxy.Access;
using ReverseProxy.Config;

namespace ReverseProxy.Waf;

/// <summary>Score distinct signatures once. Exclusions affect a single signature and never weaken basic checks.</summary>
internal sealed class AdvancedInspector(WafAdvancedSettings policy)
{
    private const int MaxContributors = 8;
    private readonly (WafCustomRule Rule, PathPattern Scope)[] _rules =
        [.. policy.Rules.Select(rule => (rule, new PathPattern(rule.Path)))];
    private readonly (string Id, PathPattern Scope)[] _exclusions =
        [.. policy.Exclusions.Select(item => (item.RuleId, new PathPattern(item.Path)))];

    private readonly bool _queryRules = policy.Rules.Any(rule => rule.Target == "query");

    public int Budget => policy.InspectionBytes;
    public bool ReachedThreshold(WafMatch match) => match.Score is null || match.Score >= policy.Threshold;

    public async ValueTask<WafMatch?> InspectAsync(HttpContext context, RequestPath path, BodyInspection? body)
    {
        if (body?.Failure is { } failure)
        {
            return failure;
        }

        var request = context.Request;
        var fields = body?.Fields ?? [];
        var score = 0;
        List<string>? contributors = null;
        var truncated = false;
        List<KeyValuePair<string, string>>? query = null;
        if (request.QueryString.HasValue && (policy.CoreRuleSet || _queryRules))
        {
            int count = 0;
            foreach (var pair in new QueryStringEnumerable(request.QueryString.Value))
            {
                if (++count > 256)
                {
                    return new("inspectionLimit", StatusCodes.Status414UriTooLong);
                }

                if (!RequestInspector.ValidEscapes(pair.EncodedName.Span) || !RequestInspector.ValidEscapes(pair.EncodedValue.Span))
                {
                    return new("queryEncoding", StatusCodes.Status400BadRequest);
                }

                // CRS reads the raw target. Only custom rules need another decoded copy.
                if (_queryRules)
                {
                    (query ??= []).Add(new(pair.DecodeName().ToString(), pair.DecodeValue().ToString()));
                }
            }
        }

        foreach (var (rule, scope) in _rules)
        {
            if (rule.Method.Length > 0 && rule.Method != request.Method
                || !scope.Matches(path.Literal) && !scope.Matches(path.Lenient))
            {
                continue;
            }

            var matched = rule.Target switch
            {
                "path" => Contains(path.Literal) || Contains(path.Lenient),
                "query" => query is not null && query.Any(pair => Named(pair.Key) && Contains(pair.Value)),
                "header" => request.Headers.Any(pair => Named(pair.Key) && pair.Value.Any(Contains)),
                "body" => fields.Any(pair => Named(pair.Key) && Contains(pair.Value)),
                _ => false,
            };
            if (matched)
            {
                Add(rule.Id, rule.Score);
            }

            bool Named(string name) => rule.Name.Length == 0 || rule.Name.Equals(name, StringComparison.OrdinalIgnoreCase);
            bool Contains(string? value) => value?.Contains(rule.Contains, StringComparison.OrdinalIgnoreCase) == true;
        }

        if (policy.CoreRuleSet)
        {
            try
            {
                await CoreRules.EvaluateAsync(context, fields, Add);
            }
            catch (OperationCanceledException) when (context.RequestAborted.IsCancellationRequested)
            {
                // The visitor can leave between a complete capture and scoring. Preserve the forwarding result.
                return new("inspectionError", StatusCodes.Status503ServiceUnavailable, FailureCategory: "cancelled");
            }
            catch (CoreRules.IncompleteException error)
            {
                // No partial scores and no library exception text in traffic or responses.
                return new("inspectionError", StatusCodes.Status503ServiceUnavailable, FailureCategory: error.Category);
            }
        }

        return contributors is null ? null : new(contributors[0], Score: score, Threshold: policy.Threshold,
            Contributors: contributors.AsReadOnly(), ContributorsTruncated: truncated);

        void Add(string id, int points)
        {
            if (_exclusions.Any(e => e.Id == id && e.Scope.Matches(path.Literal) && e.Scope.Matches(path.Lenient)))
            {
                return;
            }

            // Validation ensures unique custom IDs and CoreRules emits each signature once.
            // Keep scoring after the evidence list fills, in the original evaluation order.
            score += points;
            contributors ??= [];
            if (contributors.Count == MaxContributors)
            {
                truncated = true;
                return;
            }

            contributors.Add(char.IsAsciiDigit(id[0]) ? $"crs.{id}" : $"custom.{id}");
        }
    }
}
