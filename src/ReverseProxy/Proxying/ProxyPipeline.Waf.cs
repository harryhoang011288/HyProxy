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

        var first = inspector.Protection?.Inspect(context.Request, note.Path, note.Site, ClientOf(context), time.GetUtcNow())
            ?? inspector.Inspect(context.Request, note.Path);
        if (first is { } match)
        {
            RecordMatch(note, match, inspector.Blocking);
            return inspector.Blocking ? Reject(context, inspector, match) : next(context);
        }

        var canReadBody = context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true
            && context.Features.Get<IHttpExtendedConnectFeature>()?.IsExtendedConnect != true;
        if (canReadBody && inspector.Advanced is { Budget: > 0 } advanced)
        {
            return inspector.Blocking
                ? CheckUploadAsync(context, next, note, inspector)
                : ObserveUploadAsync(context, next, note, inspector.BodyLimit, advanced);
        }

        if (canReadBody && inspector.BodyLimit > 0 && context.Request.ContentLength is null)
        {
            if (inspector.Blocking)
            {
                return CheckUploadAsync(context, next, note, inspector);
            }

            note.DetectBodyLimit = inspector.BodyLimit;
        }

        return DecideAsync(context, next, note, inspector, null);
    }

    private async Task ObserveUploadAsync(HttpContext context, RequestDelegate next, RequestNote note, int limit, AdvancedInspector advanced)
    {
        // Observe the normal forwarding stream. Never hold up dispatch waiting for a body in detection mode.
        using var capture = BodyInspector.StartDetection(context, advanced.Budget, limit);
        try
        {
            await next(context);
        }
        finally
        {
            if (await advanced.InspectAsync(context, note.Path, await capture.CompleteAsync()) is { } match)
            {
                RecordMatch(note, match, blocking: false);
            }
        }
    }

    private async Task DecideAsync(HttpContext context, RequestDelegate next, RequestNote note, RequestInspector inspector, BodyInspection? body)
    {
        if (inspector.Advanced is { } advanced && await advanced.InspectAsync(context, note.Path, body) is { } match)
        {
            if (context.RequestAborted.IsCancellationRequested)
            {
                if (match.FailureCategory == "cancelled") note.Finding = match;
                note.Result = TrafficResult.VisitorLeft;
                return;
            }

            if (note.DetectBodyLimit > 0)
            {
                // Provisional until the usual forwarding reads establish whether the size limit wins.
                note.Finding = match;
                await next(context);
                return;
            }

            var block = inspector.Blocking && advanced.ReachedThreshold(match);
            RecordMatch(note, match, block);
            if (block)
            {
                await Reject(context, inspector, match);
                return;
            }
        }

        await next(context);
    }

    private async Task CheckUploadAsync(HttpContext context, RequestDelegate next, RequestNote note, RequestInspector inspector)
    {
        BodyInspection? body = null;
        try
        {
            if (inspector.Advanced is { Budget: > 0 } advanced)
            {
                body = await BodyInspector.ReadAsync(context, advanced.Budget, inspector.BodyLimit, note.Settings.TimeoutSeconds);
            }
            else if (await BodyLimit.ExceededAsync(context.Request, inspector.BodyLimit, note.Settings.TimeoutSeconds, context.RequestAborted))
            {
                RecordMatch(note, WafMatch.BodySize, blocking: true);
                await Reject(context, inspector, WafMatch.BodySize);
                return;
            }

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

        await DecideAsync(context, next, note, inspector, body);
    }

    private Task Reject(HttpContext context, RequestInspector inspector, WafMatch match)
    {
        // Count a strike once at the actual denial. A hit during a ban cannot prolong it.
        if (match.Rule is not ("temporaryBlock" or "inspectionError"))
        {
            inspector.Protection?.Blocks?.Strike(RequestNote.Of(context).Site, ClientOf(context), time.GetUtcNow());
        }

        return Stop(context, match.Status, TrafficResult.Blocked, "", "Access blocked",
            "The request was blocked by the website's security policy.", TrafficDenial.Waf);
    }

    private void RecordMatch(RequestNote note, WafMatch match, bool blocking)
    {
        note.Finding = match;
        // A disconnect during post-forward scoring has no policy decision or security event.
        if (match.FailureCategory == "cancelled") return;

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

        log.LogWarning(AppEvents.WafMatch, "WAF {Action} {Rule}{Score} on {Site} (settings {Version}).",
            blocking ? "block" : "detect", match.Rule, match.Score is int score ? $" score {score}" : "",
            JsonSerializer.Serialize(note.Site), note.Snapshot.Version);
    }
}
