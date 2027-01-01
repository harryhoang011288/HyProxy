using System.Diagnostics;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using ReverseProxy.Access;
using ReverseProxy.Config;
using ReverseProxy.Proxying;

namespace ReverseProxy.Admin;

internal sealed class DiagnosticsApi(ConfigStore store)
{
    public void Map(RouteGroupBuilder routes)
    {
        routes.MapPost("/test-server", TestServerAsync);
        routes.MapPost("/test-access", TestAccess);
        routes.MapPost("/test-site-access", TestSiteAccess);
        routes.MapGet("/countries", () => new { CountryDatabase.Codes, CountryDatabase.Version.Updated, CountryDatabase.Version });
    }

    private static IResult Invalid(IReadOnlyList<ConfigProblem> problems) =>
        Results.BadRequest(new { problems[0].Message, problems });

    /// <summary>Asks a server for a page, the same way the proxy would.</summary>
    private async Task<IResult> TestServerAsync(TestServerRequest request, CancellationToken cancellationToken)
    {
        if (request.AcceptAnyCertificate)
        {
            return Results.Json(new { Ok = false, Message = "HyProxy always verifies HTTPS certificates. Remove the legacy acceptAnyCertificate option and test again." }, ConfigJson.Options);
        }

        // Reuse the normal checks, so the answer matches what saving would say.
        var site = new SiteConfig
        {
            Name = "test",
            Hosts = request.Hosts is { Count: > 0 } ? request.Hosts : [request.Host.Length > 0 ? request.Host : "*"],
            SendOriginalHost = request.SendOriginalHost,
            RequestHeaders = request.RequestHeaders ?? new Dictionary<string, string>(),
            Servers = [new ServerConfig { Address = request.Address }],
            HealthCheck = new HealthCheckSettings { Path = request.Path, RequireSuccess = request.RequireSuccess },
        };
        var (tidy, problems) = ConfigCheck.Run(store.Current.Config with { Sites = [site], Rules = [] });
        if (problems.FirstOrDefault(problem => problem.Field.StartsWith("sites", StringComparison.Ordinal)) is { } invalid)
        {
            return Results.Json(new { Ok = false, invalid.Message }, ConfigJson.Options);
        }

        using var handler = new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false, UseCookies = false };
        ProxyApp.ConfigureClient(handler);

        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
        using var message = HealthProbe.Test(tidy.Sites[0]);

        var started = Stopwatch.GetTimestamp();
        try
        {
            using var response = await client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            var status = (int)response.StatusCode;
            var answered = $"It answered with status {status} in {Stopwatch.GetElapsedTime(started).TotalMilliseconds:0} ms.";
            if (WindowsSignIn.IsRequestedBy(response.Headers))
            {
                return Results.Json(new { Ok = false, Message = $"{answered} It asks for Windows sign-in (NTLM or Kerberos), which can't pass through this proxy." }, ConfigJson.Options);
            }

            var ok = HealthProbe.IsUp(response, request.RequireSuccess);
            return Results.Json(new { Ok = ok, Message = ok ? answered : $"{answered} This status fails the health check." }, ConfigJson.Options);
        }
        catch (Exception ex) when (ex is HttpRequestException or OperationCanceledException && !cancellationToken.IsCancellationRequested)
        {
            return Results.Json(new { Ok = false, Message = Failure.Describe(ex) + "." }, ConfigJson.Options);
        }
    }

    /// <summary>Explains whether a client could open a URL, and what decides it.</summary>
    private IResult TestAccess(TestAccessRequest request) =>
        PreviewAccess(store.Current.Active, request.Client, request.Url);

    /// <summary>Checks the editor's draft, including its updated rule references, without publishing it.</summary>
    private IResult TestSiteAccess(TestSiteAccessRequest request)
    {
        if (request.BasedOn != store.Current.Version)
        {
            return Results.Conflict(new { Message = "The settings have changed. Reopen the site editor and check access again." });
        }

        var (config, problems) = ConfigCheck.Run(request.Config);
        if (problems.Count > 0)
        {
            return Invalid(problems);
        }

        if (request.SiteIndex < 0 || request.SiteIndex >= config.Sites.Count)
        {
            return Invalid([new("siteIndex", "Choose a site in the draft settings.")]);
        }

        return PreviewAccess(new ActiveConfig(config), request.Client, request.Url, config.Sites[request.SiteIndex]);
    }

    private static IResult PreviewAccess(ActiveConfig active, string clientText, string urlText, SiteConfig? expected = null)
    {
        IResult InputError(string field, string message) =>
            expected is null ? Results.BadRequest(new { message }) : Invalid([new(field, message)]);

        if (!AddressRange.TryParseAddress(clientText.Trim(), out var client))
        {
            return InputError("client", "Enter the client's IP address, such as 10.0.0.25.");
        }

        var text = urlText.Trim();
        if (!Uri.TryCreate(text.Contains("://") ? text : "http://" + text, UriKind.Absolute, out var url) || url.Scheme is not ("http" or "https"))
        {
            return InputError("url", "Enter an address, such as http://intranet.example.com/admin.");
        }

        if (expected is not null)
        {
            var match = active.MatchPreviewSite(url, out _);
            if (match != expected)
            {
                var reason = match is null ? "No site matches this address." : $"This address belongs to the site \"{match.Name}\".";
                return InputError("url", $"{reason} Enter an address for \"{expected.Name}\".");
            }
        }

        return Results.Json(active.PreviewAccess(client, url), ConfigJson.Options);
    }

    private sealed record TestServerRequest(string Address, string Host = "", string Path = "/", bool AcceptAnyCertificate = false,
        IReadOnlyList<string>? Hosts = null, bool SendOriginalHost = true, bool RequireSuccess = false,
        IReadOnlyDictionary<string, string>? RequestHeaders = null);

    private sealed record TestAccessRequest(string Client, string Url);
    private sealed record TestSiteAccessRequest(string Client, string Url, ProxyConfig Config, string BasedOn, int SiteIndex);
}
