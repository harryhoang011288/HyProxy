using System.Diagnostics;
using System.Globalization;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Pondhawk.Waf;
using Pondhawk.Waf.Collections;
using Pondhawk.Waf.CoreRuleSet;
using Pondhawk.Waf.Rules;
using Pondhawk.Waf.Text;
using ReverseProxy.Config;

namespace ReverseProxy.Waf;

/// <summary>Run the embedded OWASP CRS request phases. HyProxy owns policy, scoring and reporting.</summary>
internal static class CoreRules
{
    private const int MaxFields = 256;
    private const int MaxFieldBytes = 256 * 1024;
    private static readonly Lazy<WafEngine> Engine = new(Build);
    private static readonly Lazy<bool> Prepared = new(WarmUp);
    private static readonly InspectionHealth Health = new();
    private static readonly InspectionSlots Slots = new(Math.Clamp(Environment.ProcessorCount, 4, 16),
        queueLimit: 32, wait: TimeSpan.FromSeconds(1));

    // Pondhawk calls the timeout hook synchronously on the evaluating thread. Its engine counters
    // are shared, so inspecting them here could attribute a timeout to an unrelated request.
    [ThreadStatic]
    private static bool _timedOut;

    private static WafEngine Build()
    {
        var builder = new WafBuilder(CoreRuleSetFiles.FileSystem)
        {
            CompileRegexesAtLoad = false,
            RegexTimeout = TimeSpan.FromMilliseconds(50),
        };
        builder.Config.RegexTimeoutCallback = static _ => _timedOut = true;
        builder.AddDirectives(CoreRuleSetFiles.BaseDirectives);
        builder.AddDirectives(CoreRuleSetFiles.RuleDirectives);
        builder.AddDirectives($"""
            SecRuleEngine DetectionOnly
            SecAuditEngine Off
            SecRequestBodyAccess Off
            SecResponseBodyAccess Off
            SecArgumentsLimit {MaxFields}
            """);
        var engine = builder.Build();
        PrepareLookups(engine.Rules);
        return engine;
    }

    // Pondhawk's MapCollection folds literal lookup keys on every FindString and emits the
    // original stored key. Fold only these fixed selectors before sharing the engine. Counts
    // can emit the selector itself as the match name, so their spelling must stay intact.
    internal static void PrepareLookups(IReadOnlyList<Rule> rules)
    {
        foreach (var root in rules)
        {
            for (var rule = root; rule is not null; rule = rule.Chain)
            {
                var variables = rule.Variables;
                for (var i = 0; i < variables.Count; i++)
                {
                    var selector = variables[i];
                    if (selector.Variable is not (Variable.Tx or Variable.RequestHeaders)
                        || selector.IsCount || selector.KeyRegex is not null)
                    {
                        continue;
                    }

                    var key = ByteString.ToLowerAscii(selector.KeyString);
                    if (key == selector.KeyString) continue;

                    var lookup = new RuleVariable(selector.Variable, key, null, false);
                    lookup.Exceptions.AddRange(selector.Exceptions);
                    variables[i] = lookup;
                }
            }
        }
    }

    internal static bool Required(ProxyConfig config) => config.Sites.Any(site =>
        (site.Waf ?? config.Waf) is { Mode: WafMode.Detect or WafMode.Block, Advanced.CoreRuleSet: true });

    // The admin poll must never trigger preparation or evaluate the lazy engine.
    public static InspectionStatus Status(ProxyConfig config) =>
        Health.Status(Required(config), Prepared.IsValueCreated ? Prepared.Value : null, Engine.IsValueCreated, Slots.Status());

    // Only server construction overlaps preparation with other work. Configuration changes
    // still wait synchronously before publishing a snapshot that first enables inspection.
    public static Task PrepareForStartupAsync(ProxyConfig config, ILogger log) =>
        Prepared.IsValueCreated || !Required(config) ? Task.CompletedTask : Task.Run(() => Prepare(config, log));

    public static void Prepare(ProxyConfig config, ILogger log)
    {
        // A startup failure must leave the admin available. Keep the policy active so the normal
        // incomplete-inspection decision still applies to each request, including after a reload.
        // Report only the initial attempt. Its result says nothing about later request outcomes.
        if (!Prepared.IsValueCreated && Required(config) && !Prepared.Value)
        {
            log.LogError("Core Rule Set preparation failed. Check inspection errors before accepting traffic.");
        }
    }

    private static bool WarmUp()
    {
        // Exercise lazy rule initialization with a private transaction, outside the request pipeline.
        var context = new DefaultHttpContext();
        context.Request.Method = HttpMethods.Get;
        context.Request.Host = new HostString("warmup.example");
        // A bare slash leaves path rules cold until visitors contend for the inspection slots.
        context.Request.Path = "/products/new";
        context.Request.Protocol = "HTTP/1.1";
        context.Request.Headers.Accept = "*/*";
        context.Request.Headers.UserAgent = "HyProxy";
        try
        {
            Evaluate(context, [], static (_, _) => { });
            return true;
        }
        catch (IncompleteException)
        {
            return false;
        }
    }

    public static async ValueTask EvaluateAsync(HttpContext context,
        IReadOnlyList<KeyValuePair<string, string>> bodyFields, Action<string, int> add)
    {
        context.RequestAborted.ThrowIfCancellationRequested();
        if (bodyFields.Count > MaxFields)
        {
            throw new IncompleteException("inputLimit");
        }

        using var lease = await Slots.EnterAsync(context.RequestAborted);
        context.RequestAborted.ThrowIfCancellationRequested();
        try
        {
            long started = Stopwatch.GetTimestamp();
            Evaluate(context, bodyFields, add);
            Health.Record("succeeded", Stopwatch.GetElapsedTime(started));
        }
        catch (IncompleteException failure)
        {
            Health.Record(failure.Category);
            throw;
        }
    }

    // Keep the timeout callback and all transaction processing on the same thread.
    private static void Evaluate(HttpContext context, IReadOnlyList<KeyValuePair<string, string>> bodyFields, Action<string, int> add)
    {
        try
        {
            _timedOut = false;
            using var tx = Engine.Value.NewTransaction();
            var connection = context.Connection;
            tx.ProcessConnection(connection.RemoteIpAddress?.ToString() ?? "", connection.RemotePort,
                connection.LocalIpAddress?.ToString() ?? "", connection.LocalPort);
            var request = context.Request;
            tx.SetServerName(request.Host.Host);
            var raw = context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget;
            tx.ProcessUri(ByteString.FromUtf16(string.IsNullOrEmpty(raw) ? request.GetEncodedPathAndQuery() : raw),
                request.Method, request.Protocol);
            foreach (var (name, values) in request.Headers)
            {
                foreach (var value in values)
                {
                    // Kestrel already decodes header bytes as Latin-1, the engine's byte-string format.
                    tx.AddRequestHeader(name, value ?? "");
                }
            }

            context.RequestAborted.ThrowIfCancellationRequested();
            tx.ProcessRequestHeaders();
            CheckComplete(tx);

            // HyProxy has already parsed and bounded the body. Supplying only its decoded fields
            // avoids a second read, temporary files and running two parsers over the same input.
            var remaining = MaxFieldBytes;
            foreach (var (key, value) in bodyFields)
            {
                remaining -= Encoding.UTF8.GetByteCount(key) + Encoding.UTF8.GetByteCount(value);
                if (remaining < 0)
                {
                    throw new IncompleteException("inputLimit");
                }

                tx.AddPostRequestArgument(ByteString.FromUtf16(key), ByteString.FromUtf16(value));
            }

            context.RequestAborted.ThrowIfCancellationRequested();
            tx.ProcessRequestBody();
            CheckComplete(tx);
            context.RequestAborted.ThrowIfCancellationRequested();
            HashSet<int>? seen = null;
            foreach (var match in tx.MatchedRules)
            {
                // Exclude setup, control and threshold rules. A single signature can match multiple fields.
                var rule = match.Rule;
                if (rule.Log && rule.Id is >= 910000 and < 949000 && (seen ??= []).Add(rule.Id))
                {
                    var score = rule.Severity switch
                    {
                        Severity.Critical => 5,
                        Severity.Error => 4,
                        Severity.Warning => 3,
                        Severity.Notice => 2,
                        _ => throw new IncompleteException("engine"),
                    };
                    add(rule.Id.ToString(CultureInfo.InvariantCulture), score);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not IncompleteException
            && (ex is not OperationCanceledException || !context.RequestAborted.IsCancellationRequested))
        {
            // Engine errors can include request material. Keep it out of logs and responses.
            throw new IncompleteException(_timedOut || ex is TimeoutException ? "timeout" : "engine");
        }
    }

    private static void CheckComplete(Transaction tx)
    {
        if (_timedOut)
        {
            throw new IncompleteException("timeout");
        }

        if (tx.Variables.ArgumentsLimitReached.Value == "1")
        {
            throw new IncompleteException("inputLimit");
        }

        if (tx.Variables.UriParseError.Value == "1")
        {
            throw new IncompleteException("invalidUri");
        }
    }

    internal sealed class IncompleteException(string category) : InvalidOperationException("Core Rule Set inspection was incomplete.")
    {
        public string Category { get; } = category;
    }
}
