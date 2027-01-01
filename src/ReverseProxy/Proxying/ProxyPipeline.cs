using System.Diagnostics;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using ReverseProxy.Access;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;
using ReverseProxy.Waf;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Model;

namespace ReverseProxy.Proxying;

/// <summary>The steps every request goes through, in the order in which <see cref="ProxyApp"/> adds them.</summary>
internal sealed partial class ProxyPipeline(ConfigStore store, TrafficMonitor monitor, TrafficLog trafficLog, RequestLimit limit, Port https, TimeProvider time, ILogger<ProxyPipeline> log,
    RouteReadiness? readiness = null)
{
    /// <summary>Marks requests this proxy has sent, so it notices when one comes back to it.</summary>
    public const string LoopHeader = "X-ReverseProxy-Id";

    private DateTimeOffset _lastLoopReport = DateTimeOffset.MinValue;

    public string InstanceId { get; } = Guid.NewGuid().ToString("N");

    /// <summary>Outermost step: measures the request and writes it to the log, whatever happens inside.</summary>
    public async Task RecordAsync(HttpContext context, RequestDelegate next)
    {
        var started = Stopwatch.GetTimestamp();
        var startTime = time.GetLocalNow();
        var bytes = ByteCounter.Attach(context);
        context.Features.Set(new RequestNote(store.Current));
        monitor.Begin();
        try
        {
            await RouteAsync(context, next);
            var note = RequestNote.Of(context);
            var error = context.Features.Get<IForwarderErrorFeature>();
            if (note.Result is null)
            {
                Judge(context, note, error);
            }

            if (note.Page is { } page && !context.Response.HasStarted && !context.RequestAborted.IsCancellationRequested)
            {
                await ErrorPage.WriteAsync(context, page.Title, page.Text);
            }
        }
        catch (Exception ex)
        {
            var note = RequestNote.Of(context);
            note.Detail = ex.Message;
            if (!context.Response.HasStarted)
            {
                context.Response.StatusCode = StatusCodes.Status500InternalServerError;
                if (note.Result == TrafficResult.Reloading)
                {
                    // Writing the retry page failed before a 503 could be sent.
                    note.Result = TrafficResult.ServerError;
                }
            }

            throw;
        }
        finally
        {
            monitor.End();
            var note = RequestNote.Of(context);
            if (note.DetectBodyLimit > 0)
            {
                // Use only observed bytes, including when the backend replied before the upload finished.
                var decision = bytes.Received > note.DetectBodyLimit ? WafMatch.BodySize : note.Finding;
                if (decision is { } match)
                {
                    RecordMatch(note, match, blocking: false);
                }
            }

            // Keep the dashboard's history path-only, including requests finishing across a reload.
            var record = monitor.Add(new TrafficRecord
            {
                Time = startTime,
                Client = ClientOf(context).ToString(),
                Country = note.Country,
                Method = note.Finding is null ? context.Request.Method : "…",
                Scheme = context.Request.Scheme,
                Host = note.Finding is null ? context.Request.Host.Value ?? "" : "",
                Path = note.Finding is null ? context.Request.Path.ToUriComponent() : "/…",
                // Retain redaction and the cancellation category, but no decision for either WAF report.
                WafRule = note.Finding?.FailureCategory == "cancelled" ? null : note.Finding?.Rule,
                WafScore = note.Finding?.Score,
                WafVersion = note.Finding is null ? null : note.Snapshot.Version,
                WafThreshold = note.Finding?.Threshold,
                WafContributors = note.Finding?.Contributors,
                WafContributorsTruncated = note.Finding?.ContributorsTruncated ?? false,
                WafFailureCategory = note.Finding?.FailureCategory,
                // If the visitor left before the answer began, no status was ever sent.
                Status = note.Result == TrafficResult.VisitorLeft && !context.Response.HasStarted ? 0 : context.Response.StatusCode,
                Result = note.Result ?? TrafficResult.ServerError,
                Site = note.Site,
                Server = note.Server,
                Received = bytes.Received,
                Sent = bytes.Sent,
                Milliseconds = Stopwatch.GetElapsedTime(started).TotalMilliseconds,
                // An exception from forwarding can contain request text. Keep only the WAF rule ID on matches.
                Detail = note.Finding is null ? note.Detail : "",
                DenialReason = note.DenialReason,
            });
            var settings = note.Snapshot.Config.Log;
            if (note.Finding is null && settings.Enabled && settings.QueryStrings && context.Request.QueryString.HasValue)
            {
                record = record with { Path = WithParameterNames(record.Path, context.Request.QueryString) };
            }

            trafficLog.Add(record, settings.Enabled);
        }
    }

    private async Task RouteAsync(HttpContext context, RequestDelegate next)
    {
        var note = RequestNote.Of(context);
        await next(context);
        if (note.Result != TrafficResult.Reloading || context.Response.HasStarted)
        {
            return;
        }

        // Only the pre-dispatch revision guards can request a rematch. No quota, inspection,
        // body read or backend attempt has happened. Never interpret an HTTP status as a retry.
        if (readiness is not null)
        {
            using var budget = CancellationTokenSource.CreateLinkedTokenSource(context.RequestAborted);
            budget.CancelAfter(TimeSpan.FromSeconds(1));
            for (var attempt = 0; attempt < 3; attempt++)
            {
                ConfigSnapshot? snapshot;
                try
                {
                    snapshot = await readiness.WaitAsync(store, budget.Token);
                }
                catch (OperationCanceledException) when (budget.IsCancellationRequested)
                {
                    break;
                }

                if (snapshot is null || budget.IsCancellationRequested)
                {
                    break;
                }

                // Re-enter from the direct-peer and global checks, including on a reused connection.
                // Keep the outer traffic record, byte counters and original request stream intact.
                context.SetEndpoint(null);
                context.Request.RouteValues.Clear();
                context.Features.Set<IReverseProxyFeature>(null);
                note = new RequestNote(snapshot);
                context.Features.Set(note);
                await next(context);
                if (note.Result != TrafficResult.Reloading || context.Response.HasStarted)
                {
                    return;
                }
            }
        }

        if (context.RequestAborted.IsCancellationRequested)
        {
            note.Result = TrafficResult.VisitorLeft;
            return;
        }

        await Stop(context, StatusCodes.Status503ServiceUnavailable, TrafficResult.Reloading, "Site settings changed during routing",
            "Site settings changed", "Please try again.");
    }

    // Values and bare query fragments can carry credentials. Only keep simple parameter names
    // from name=value pairs, without decoding or changing the request sent to the backend.
    private static string WithParameterNames(string path, QueryString query)
    {
        var result = new StringBuilder(path);
        var parameters = query.Value.AsSpan(1);
        foreach (var range in parameters.Split('&'))
        {
            var pair = parameters[range];
            var equals = pair.IndexOf('=');
            if (equals <= 0 || pair[..equals].ContainsAnyExcept("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"))
            {
                continue;
            }

            result.Append(result.Length == path.Length ? '?' : '&').Append(pair[..equals]);
        }

        return result.ToString();
    }

    /// <summary>
    /// New connections from addresses outside the list never get this far (see <see cref="ProxyApp"/>).
    /// This catches connections that were already open when an address was taken off the list.
    /// </summary>
    public Task CheckAddressAsync(HttpContext context, RequestDelegate next)
    {
        var note = RequestNote.Of(context);
        var client = ClientOf(context);
        note.Country = CountryDatabase.Find(client);
        if (!note.Snapshot.Active.AllowedClients.Contains(client))
        {
            context.Response.Headers.Connection = "close";
            return Stop(context, StatusCodes.Status403Forbidden, TrafficResult.Refused, "Not in the list of allowed addresses",
                "No access", $"Your address {client} is not allowed to use this proxy.", TrafficDenial.AddressList);
        }

        // Check the direct peer on every request, including reused connections, before redirects or routing.
        if (note.Snapshot.Active.CountryDenial(note.Country) is { } denial)
        {
            return BlockCountry(context, denial, TrafficDenial.GlobalCountry);
        }

        // Apply revocations on reused connections immediately, even when YARP has no ready table.
        // An empty or stale table could otherwise turn a newly added site into a false 404.
        return readiness is not null && !readiness.IsReady(note.Snapshot) ? Rematch(note) : next(context);
    }

    private static Task BlockCountry(HttpContext context, string denial, TrafficDenial reason) =>
        Stop(context, StatusCodes.Status403Forbidden, TrafficResult.Blocked, denial,
            "Access blocked", "Access from your location is blocked by the network administrator.", reason);

    /// <summary>Finds the site. Requests for an unknown name and requests that go in circles end here.</summary>
    public Task FindSiteAsync(HttpContext context, RequestDelegate next)
    {
        var note = RequestNote.Of(context);
        note.Path = RequestPath.From(context.Request.Path.Value ?? "", context.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget);
        var active = note.Snapshot.Active;
        var route = context.GetEndpoint()?.Metadata.GetMetadata<RouteModel>();
        if (!ReferenceEquals(store.Current, note.Snapshot) || (route is not null && !active.Owns(route.Config)))
        {
            return Rematch(note);
        }

        note.Site = route?.Cluster?.ClusterId ?? "";
        if (active.SiteFor(note.Site, note.Path) is not { } site)
        {
            note.Site = "";
            return Stop(context, StatusCodes.Status404NotFound, TrafficResult.NoSite, "",
                "No site here", $"No site is set up for {context.Request.Host}{context.Request.Path}.");
        }

        note.Settings = site;
        if (site.RequireTrustedCountry && active.CountryDenial(note.Country, site) is { } denial)
        {
            return BlockCountry(context, denial, TrafficDenial.SiteCountry);
        }

        if (context.Request.Headers[LoopHeader] == InstanceId)
        {
            ReportLoop(context, site);
            return Stop(context, StatusCodes.Status508LoopDetected, TrafficResult.ServerError, "The request came back to the proxy: a server address of this site leads to the proxy itself",
                "Request loop", "A server address of this site leads back to the proxy itself. The administrator needs to correct it.");
        }

        if (site.RedirectToHttps && !context.Request.IsHttps)
        {
            if (https.OpenAt(context.Connection.LocalIpAddress) is not { } port)
            {
                return Stop(context, StatusCodes.Status503ServiceUnavailable, TrafficResult.ServerError,
                    "HTTPS is not listening", "HTTPS unavailable", "Please try again later.");
            }

            var host = port == 443 ? new HostString(context.Request.Host.Host) : new HostString(context.Request.Host.Host, port);
            // 307 keeps the method and body, and browsers don't remember it if the setting is changed back.
            context.Response.StatusCode = StatusCodes.Status307TemporaryRedirect;
            context.Response.Headers.Location = UriHelper.BuildAbsolute("https", host, context.Request.PathBase, context.Request.Path, context.Request.QueryString);
            note.Result = TrafficResult.Redirected;
            return Task.CompletedTask;
        }

        return next(context);
    }

    /// <summary>Applies the allow/block rules, server by server.</summary>
    public Task CheckRulesAsync(HttpContext context, RequestDelegate next)
    {
        var note = RequestNote.Of(context);
        if (!ReferenceEquals(store.Current, note.Snapshot))
        {
            // YARP may have selected a new set of destinations since this request was routed.
            return Rematch(note);
        }

        var proxy = context.GetReverseProxyFeature();
        var rules = note.Snapshot.Active.Rules;
        var (result, allowed) = rules.CheckServers(ClientOf(context), note.Site, note.Path,
            proxy.AllDestinations, static server => server.DestinationId);
        if (!result.Allowed)
        {
            return Stop(context, StatusCodes.Status403Forbidden, TrafficResult.Blocked, result.Rule ?? "", "Access blocked",
                "This page is blocked by a rule of the network administrator.", TrafficDenial.AccessRule);
        }

        note.Candidates = allowed;
        if (allowed.Count != proxy.AllDestinations.Count)
        {
            // When health checks kept the original sequence, the rule filter already did the intersection.
            var available = proxy.AvailableDestinations;
            if (ReferenceEquals(available, proxy.AllDestinations) || available.SequenceEqual(proxy.AllDestinations))
            {
                proxy.AvailableDestinations = allowed;
            }
            else
            {
                DestinationState[] healthy = [.. available.Where(allowed.Contains)];
                proxy.AvailableDestinations = healthy.Length > 0 ? healthy : allowed;
            }
        }

        return next(context);
    }

    public Task LimitRequestsAsync(HttpContext context, RequestDelegate next)
    {
        var site = RequestNote.Of(context).Settings;
        if (site.RequestsPerMinute == 0 || limit.Admit(site, ClientOf(context), out var seconds))
        {
            return next(context);
        }

        context.Response.Headers.RetryAfter = seconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return Stop(context, StatusCodes.Status429TooManyRequests, TrafficResult.Blocked, "Request limit reached",
            "Too many requests", $"Please try again in {seconds} seconds.", TrafficDenial.RateLimit);
    }

    private static Task Rematch(RequestNote note)
    {
        note.Result = TrafficResult.Reloading;
        return Task.CompletedTask;
    }

    public static IPAddress ClientOf(HttpContext context) =>
        AddressRange.Normalize(context.Connection.RemoteIpAddress ?? IPAddress.None);

    /// <summary>Works out what happened to a request that was sent to a server.</summary>
    private static void Judge(HttpContext context, RequestNote note, IForwarderErrorFeature? error)
    {
        note.Server = context.Features.Get<IReverseProxyFeature>()?.ProxiedDestination?.DestinationId ?? "";
        if (error is null)
        {
            note.Result = context.RequestAborted.IsCancellationRequested ? TrafficResult.VisitorLeft : TrafficResult.Forwarded;
            return;
        }

        if (Failure.ByVisitor(error.Error) || context.RequestAborted.IsCancellationRequested)
        {
            note.Result = TrafficResult.VisitorLeft;
            return;
        }

        note.Result = TrafficResult.ServerError;
        switch (error.Error)
        {
            case ForwarderError.NoAvailableDestinations:
                note.Detail = "All servers of this site are switched off";
                note.Page = ("Site not available", "This site is switched off at the moment. Please try again later.");
                break;
            case ForwarderError.UpgradeActivityTimeout:
                note.Result = TrafficResult.Forwarded;
                note.Detail = "Closed because no data was sent for as long as the site's timeout";
                break;
            case ForwarderError.RequestTimedOut when !Failure.NeverConnected(error.Exception):
                note.Detail = "The server took too long to answer";
                note.Page = ("The site is taking too long", "The server behind this site did not answer in time. Please try again later.");
                break;
            default:
                note.Detail = Failure.Describe(error.Exception);
                note.Page = ("Site not reachable", "The server behind this site can't be reached at the moment. Please try again later.");
                break;
        }
    }

    private static Task Stop(HttpContext context, int status, TrafficResult result, string detail, string title, string text,
        TrafficDenial? denialReason = null)
    {
        var note = RequestNote.Of(context);
        note.DenialReason = denialReason;
        (note.Result, note.Detail, note.Page) = (result, detail, (title, text));
        context.Response.StatusCode = status;
        return Task.CompletedTask;
    }

    private void ReportLoop(HttpContext context, SiteConfig site)
    {
        var now = time.GetUtcNow();
        if (now - _lastLoopReport > TimeSpan.FromMinutes(1))
        {
            _lastLoopReport = now;
            log.LogError(AppEvents.RequestLoop,
                "A request for {Host} came back to the proxy. One of the server addresses of site {Site} leads to the proxy itself.",
                context.Request.Host, site.Name);
        }
    }
}
