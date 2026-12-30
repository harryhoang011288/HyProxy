using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;
using ReverseProxy.Waf;

namespace ReverseProxy.Proxying;

internal sealed partial class ProxyPipeline
{
    private readonly Lock _wafEventLock = new();
    private long _wafMinute;
    private int _wafEvents;

    public Task InspectRequestAsync(HttpContext context, RequestDelegate next)
    {
        var note = RequestNote.Of(context);
        var inspector = note.Snapshot.Active.InspectorFor(note.Settings);
        if (inspector is null)
        {
            return next(context);
        }

        if (inspector.Inspect(context.Request, note.Path) is { } match)
        {
            RecordMatch(note, match, inspector.Blocking);
            return inspector.Blocking ? Reject(context, match) : next(context);
        }

        if (inspector.BodyLimit > 0 && context.Request.ContentLength is null
            && context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true
            && context.Features.Get<IHttpExtendedConnectFeature>()?.IsExtendedConnect != true)
        {
            if (inspector.Blocking)
            {
                return CheckUploadAsync(context, next, note, inspector.BodyLimit);
            }

            // Observe the normal forwarding stream. A detection must never delay dispatch for a body read.
            note.DetectBodyLimit = inspector.BodyLimit;
        }

        return next(context);
    }

    private async Task CheckUploadAsync(HttpContext context, RequestDelegate next, RequestNote note, int limit)
    {
        bool exceeded;
        try
        {
            exceeded = await BodyLimit.ExceededAsync(context.Request, limit, note.Settings.TimeoutSeconds, context.RequestAborted);
            context.RequestAborted.ThrowIfCancellationRequested();
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or UnauthorizedAccessException)
        {
            // A partial read cannot authorize a request. Never expose a parser message or temporary path.
            if (context.RequestAborted.IsCancellationRequested)
            {
                note.Result = TrafficResult.VisitorLeft;
                return;
            }

            var status = ex switch
            {
                BadHttpRequestException bad => bad.StatusCode,
                OperationCanceledException => StatusCodes.Status408RequestTimeout,
                _ => StatusCodes.Status503ServiceUnavailable,
            };
            await Stop(context, status, TrafficResult.ServerError, "WAF could not check upload size",
                "Request not forwarded", "The upload size could not be checked.");
            return;
        }

        if (exceeded)
        {
            RecordMatch(note, WafMatch.BodySize, blocking: true);
            await Reject(context, WafMatch.BodySize);
            return;
        }

        await next(context);
    }

    private static Task Reject(HttpContext context, WafMatch match) =>
        Stop(context, match.Status, TrafficResult.Blocked, "", "Access blocked",
            "The request was blocked by the website's security policy.", TrafficDenial.Waf);

    private void RecordMatch(RequestNote note, WafMatch match, bool blocking)
    {
        note.WafRule = match.Rule;

        // Keep per-request evidence in Traffic. Bound writes to the Windows Application log on busy sites.
        var minute = time.GetUtcNow().ToUnixTimeSeconds() / 60;
        lock (_wafEventLock)
        {
            if (_wafMinute != minute)
            {
                _wafMinute = minute;
                _wafEvents = 0;
            }

            if (_wafEvents >= 60)
            {
                return;
            }

            _wafEvents++;
        }

        log.LogWarning(AppEvents.WafMatch, "WAF {Action} {Rule} on {Site} (settings {Version}).",
            blocking ? "block" : "detect", match.Rule, JsonSerializer.Serialize(note.Site), note.Snapshot.Version);
    }
}
