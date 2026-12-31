using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;
using ReverseProxy.Traffic;

namespace ReverseProxy.Proxying;

/// <summary>
/// NTLM and Kerberos ("Negotiate") sign a user in once per network connection. This proxy shares its
/// connections to a server between visitors, so passing such a sign-in on could let one visitor act
/// as another. It is therefore stopped here, with an explanation.
/// </summary>
internal static class WindowsSignIn
{
    public static void Refuse(HttpContext context)
    {
        var note = RequestNote.Of(context);
        context.Response.StatusCode = StatusCodes.Status502BadGateway;
        note.Result = TrafficResult.ServerError;
        note.Detail = "Windows sign-in (NTLM or Kerberos) can't pass through the proxy";
        note.Page = ("Windows sign-in is not supported",
            "This site asks for Windows sign-in (NTLM or Kerberos), which can't pass through this proxy. Please tell the administrator.");
    }

    public static bool IsScheme(string? headerValue) =>
        headerValue is not null
        && (headerValue.StartsWith("NTLM", StringComparison.OrdinalIgnoreCase) || headerValue.StartsWith("Negotiate", StringComparison.OrdinalIgnoreCase));

    private static bool IsWindowsChallenge(AuthenticationHeaderValue challenge) =>
        challenge.Scheme.Equals("NTLM", StringComparison.OrdinalIgnoreCase) ||
        challenge.Scheme.Equals("Negotiate", StringComparison.OrdinalIgnoreCase);

    public static bool IsRequestedBy(HttpResponseHeaders headers) =>
        headers.WwwAuthenticate.Any(IsWindowsChallenge);

    // Use the parsed challenges, including multiple schemes on one line and quoted commas.
    public static StringValues WithoutWindowsSchemes(HttpResponseHeaders headers) =>
        new([.. headers.WwwAuthenticate.Where(challenge => !IsWindowsChallenge(challenge))
            .Select(challenge => challenge.ToString())]);
}
