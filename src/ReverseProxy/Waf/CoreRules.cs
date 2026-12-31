using System.Globalization;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Http.Features;
using Pondhawk.Waf;
using Pondhawk.Waf.CoreRuleSet;
using Pondhawk.Waf.Rules;
using Pondhawk.Waf.Text;

namespace ReverseProxy.Waf;

/// <summary>Run the embedded OWASP CRS request phases. HyProxy owns policy, scoring and reporting.</summary>
internal static class CoreRules
{
    private const int MaxFields = 256;
    private const int MaxFieldBytes = 256 * 1024;
    private static readonly Lazy<WafEngine> Engine = new(Build);
    private static readonly SemaphoreSlim Slots = new(Math.Clamp(Environment.ProcessorCount, 4, 16));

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
        return builder.Build();
    }

    public static void Evaluate(HttpContext context, IReadOnlyList<KeyValuePair<string, string>> bodyFields, Action<string, int> add)
    {
        context.RequestAborted.ThrowIfCancellationRequested();
        if (bodyFields.Count > MaxFields)
        {
            throw new IncompleteException("inputLimit");
        }

        if (!Slots.Wait(0))
        {
            throw new IncompleteException("busy");
        }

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
            var seen = new HashSet<int>();
            foreach (var match in tx.MatchedRules)
            {
                // Exclude setup, control and threshold rules. A single signature can match multiple fields.
                var rule = match.Rule;
                if (rule.Log && rule.Id is >= 910000 and < 949000 && seen.Add(rule.Id))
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
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException and not IncompleteException)
        {
            // Engine errors can include request material. Keep it out of logs and responses.
            throw new IncompleteException(_timedOut || ex is TimeoutException ? "timeout" : "engine");
        }
        finally
        {
            Slots.Release();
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
