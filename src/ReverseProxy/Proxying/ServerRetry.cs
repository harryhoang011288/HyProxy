using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using ReverseProxy.Hosting;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Model;

namespace ReverseProxy.Proxying;

/// <summary>Retries only eligible failures, using the destinations approved by the access rules.</summary>
internal sealed class ServerRetry(ILogger<ServerRetry> log, ServerHealth health)
{
    private const int MaxAttempts = 3;

    /// <summary>
    /// If a server can't be reached, sends the request to another one. The visitor only notices a short delay.
    /// </summary>
    public Task TryServersAsync(HttpContext context, RequestDelegate next)
    {
        if (WindowsSignIn.IsScheme(context.Request.Headers.Authorization))
        {
            WindowsSignIn.Refuse(context);
            return Task.CompletedTask;
        }

        if (!ChangesNothing(context.Request.Method) && !HasBody(context))
        {
            // When a server hangs up, HttpClient by itself sends a request without content again, up to three
            // times. That must not happen to one that may change something. Naming the length prevents it.
            context.Request.ContentLength = 0;
        }

        var note = RequestNote.Of(context);
        if (note.Candidates.Count <= 1)
        {
            // No second choice. Skip the collections needed to reset affinity and exclude previous attempts.
            note.HealthVersion = health.Version;
            return next(context);
        }

        return TryAlternativesAsync(context, next, note);
    }

    private async Task TryAlternativesAsync(HttpContext context, RequestDelegate next, RequestNote note)
    {
        var candidates = note.Candidates;
        var proxy = context.GetReverseProxyFeature();
        var available = proxy.AvailableDestinations;
        var itemsBefore = context.Items.Keys.ToArray();
        var tried = new List<DestinationState>(MaxAttempts);
        while (true)
        {
            note.HealthVersion = health.Version;
            await next(context);
            if (proxy.ProxiedDestination is not { } server)
            {
                return;
            }

            tried.Add(server);
            if (tried.Count == MaxAttempts || context.Response.HasStarted || context.RequestAborted.IsCancellationRequested
                || !IsSafeToRepeat(context.Features.Get<IForwarderErrorFeature>(), context.Request.Method, HasBody(context)))
            {
                return;
            }

            DestinationState[] untried = [.. candidates.Except(tried)];
            if (untried.Length == 0)
            {
                return;
            }

            LogRetry(server.DestinationId);

            // Start over with a clean response. YARP also notes the sticky session in Items; forget
            // that too, so the visitor gets a cookie for the server that answers now.
            context.Response.Clear();
            context.Features.Set<IForwarderErrorFeature>(null);
            foreach (var key in context.Items.Keys.Except(itemsBefore).ToArray())
            {
                context.Items.Remove(key);
            }

            proxy.ProxiedDestination = null;
            proxy.AvailableDestinations = OrAll([.. available.Except(tried)], untried);
        }
    }

    private void LogRetry(string server) =>
        AppEvents.TryWrite(() => log.LogDebug("{Server} failed; trying another server.", server));

    private static IReadOnlyList<DestinationState> OrAll(DestinationState[] preferred, IReadOnlyList<DestinationState> all) =>
        preferred.Length > 0 ? preferred : all;

    internal static bool IsSafeToRepeat(IForwarderErrorFeature? error, string method, bool hasBody)
    {
        if (error is not { Error: ForwarderError.Request or ForwarderError.RequestTimedOut })
        {
            return false;
        }

        if (Failure.NeverConnected(error.Exception))
        {
            return true;
        }

        // The server hung up without an answer. It may have done the work, so only repeat requests that change nothing.
        return Failure.HungUp(error.Exception) && ChangesNothing(method) && !hasBody;
    }

    /// <summary>True for methods that only read, so sending such a request twice does no harm.</summary>
    private static bool ChangesNothing(string method) =>
        HttpMethods.IsGet(method) || HttpMethods.IsHead(method) || HttpMethods.IsOptions(method) || HttpMethods.IsTrace(method) || HttpMethods.IsConnect(method);

    private static bool HasBody(HttpContext context) => context.Features.Get<IHttpRequestBodyDetectionFeature>()?.CanHaveBody == true;
}
