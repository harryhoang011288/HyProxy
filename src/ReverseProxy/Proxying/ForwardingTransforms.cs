using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ReverseProxy.Hosting;
using Yarp.ReverseProxy.Transforms;
using Yarp.ReverseProxy.Transforms.Builder;

namespace ReverseProxy.Proxying;

internal static class ForwardingTransforms
{
    public static void Apply(TransformBuilderContext builder)
    {
        var pipeline = builder.Services.GetRequiredService<ProxyPipeline>();
        var health = builder.Services.GetRequiredService<ServerHealth>();
        var log = builder.Services.GetRequiredService<ILogger<ProxyApp>>();

        // Some frameworks believe these headers over the real path, which would get around the rules.
        builder.AddRequestHeaderRemove("X-Original-URL");
        builder.AddRequestHeaderRemove("X-Rewrite-URL");
        builder.AddRequestHeader(ProxyPipeline.LoopHeader, pipeline.InstanceId, append: false);

        // Copy the visitor's Host header, then drop it again for sites that want the server's own name. Deciding
        // this per request means a changed setting works at once; YARP rebuilds transforms only when a route changes.
        builder.AddOriginalHost(true);
        builder.AddRequestTransform(context =>
        {
            var site = RequestNote.Of(context.HttpContext).Settings;
            if (!site.SendOriginalHost)
            {
                context.ProxyRequest.Headers.Host = null;
            }

            foreach (var (name, value) in site.RequestHeaders)
            {
                var headers = context.ProxyRequest.Headers;
                headers.Remove(name);
                if (!headers.TryAddWithoutValidation(name, value))
                {
                    throw new InvalidOperationException($"Invalid request header '{name}'.");
                }
            }

            KeepOriginalUrl(context, site.StripPath ? site.Path : "");
            return ValueTask.CompletedTask;
        });

        builder.AddResponseTransform(context =>
        {
            var http = context.HttpContext;
            var note = RequestNote.Of(http);
            if (context.ProxyResponse is not null)
            {
                foreach (var (name, value) in note.Settings.ResponseHeaders)
                {
                    http.Response.Headers[name] = value;
                }
            }

            if (context.ProxyResponse is not { StatusCode: HttpStatusCode.Unauthorized } response || !WindowsSignIn.IsRequestedBy(response.Headers))
            {
                return ValueTask.CompletedTask;
            }

            if (http.GetReverseProxyFeature().ProxiedDestination is { } server && health.NoteWindowsSignIn(server))
            {
                log.LogWarning(AppEvents.WindowsSignIn, "Site {Site} asks for Windows sign-in (NTLM or Kerberos), which can't pass through the proxy.", note.Site);
            }

            var others = WindowsSignIn.WithoutWindowsSchemes(response.Headers);
            http.Response.Headers.WWWAuthenticate = others;
            if (others.Count > 0)
            {
                return ValueTask.CompletedTask; // The visitor can still sign in another way, such as with a password.
            }

            context.SuppressResponseBody = true;
            http.Response.Headers.Clear();
            note.Server = http.GetReverseProxyFeature().ProxiedDestination?.DestinationId ?? "";
            WindowsSignIn.Refuse(http);
            return ValueTask.CompletedTask;
        });
    }

    /// <summary>
    /// Passes the URL on exactly as the visitor sent it. YARP would rebuild it and turn %2F into %252F,
    /// which IIS rejects. Paths with ".." are left to YARP, which sends the cleaned-up form that the rules have checked.
    /// </summary>
    private static void KeepOriginalUrl(RequestTransformContext context, string prefixToRemove)
    {
        var target = context.HttpContext.Features.GetRequiredFeature<IHttpRequestFeature>().RawTarget;
        if (!target.StartsWith('/') || target.Contains('#') || HasDotSegments(target))
        {
            return;
        }

        if (prefixToRemove.Length > 0)
        {
            var end = prefixToRemove.Length;
            if (!target.StartsWith(prefixToRemove, StringComparison.OrdinalIgnoreCase) || (target.Length > end && target[end] is not ('/' or '?')))
            {
                return; // The prefix was written with %-codes, so it can't simply be cut off.
            }

            target = target[end..];
            target = target.StartsWith('/') ? target : "/" + target;
        }

        context.ProxyRequest.RequestUri = new Uri(context.DestinationPrefix.TrimEnd('/') + target,
            new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
    }

    private static bool HasDotSegments(string target)
    {
        var path = target.Split('?', 2)[0];
        return (path.Contains("/.") || path.Contains('%') || path.Contains('\\'))
            && path.Replace('\\', '/').Split('/').Any(part => Uri.UnescapeDataString(part) is "." or "..");
    }
}
