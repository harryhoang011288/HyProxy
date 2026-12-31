using System.Net;
using System.Net.Http.Headers;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Admin;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public class WindowsSignInTests
{
    private const string Host = "intranet.example.com";
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    private static Task<TestBackend> StartAsync(params string[] schemes) => TestBackend.StartAsync(handler: context =>
    {
        context.Response.StatusCode = 401;
        foreach (var scheme in schemes)
        {
            context.Response.Headers.Append("WWW-Authenticate", scheme);
        }

        return context.Response.WriteAsync("IIS says no");
    });

    private static Task<TestProxy> StartProxyAsync(TestBackend backend) => TestProxy.StartAsync(TestProxy.Config(
        TestProxy.Site("intranet", backend.Address) with { HealthCheck = new() { Enabled = false } }));

    [Theory]
    [InlineData("Negotiate", "NTLM")]
    [InlineData("Negotiate, NTLM")]
    public async Task A_site_with_windows_sign_in_gets_an_explanation_and_is_pointed_out_to_the_administrator(params string[] challenges)
    {
        await using var backend = await StartAsync(challenges);
        await using var proxy = await StartProxyAsync(backend);
        using var client = proxy.Client();
        for (var i = 0; i < 2; i++)
        {
            using var response = await client.GetAsync(proxy.Url(Host), Token);
            var page = await response.Content.ReadAsStringAsync(Token);
            Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
            Assert.Empty(response.Headers.WwwAuthenticate); // Otherwise the browser would keep asking for a password.
            Assert.Contains("Windows sign-in is not supported", page);
            Assert.DoesNotContain("IIS says no", page);
        }

        var record = await proxy.LoggedAsync(_ => true);
        Assert.Equal((TrafficResult.ServerError, backend.Address), (record.Result, record.Server));
        Assert.Single(proxy.Server.Events.Latest, item => item.Id == AppEvents.WindowsSignIn.Id);
        Assert.True(proxy.Server.Proxy.ServersOf("intranet")[backend.Address].AsksForWindowsSignIn);
        Assert.Contains(Notices.Find(proxy.Server, DateTimeOffset.UtcNow), notice => notice.Text.Contains("Windows sign-in"));
    }

    [Fact]
    public async Task Other_ways_to_sign_in_stay_available()
    {
        await using var backend = await StartAsync("Negotiate", "NTLM", "Basic realm=\"intranet\"");
        await using var proxy = await StartProxyAsync(backend);
        using var client = proxy.Client();
        using var response = await client.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Basic realm=\"intranet\"", Assert.Single(response.Headers.WwwAuthenticate).ToString());
        Assert.Equal("IIS says no", await response.Content.ReadAsStringAsync(Token));

        using var request = new HttpRequestMessage(HttpMethod.Get, proxy.Url(Host)) { Headers = { Authorization = new AuthenticationHeaderValue("Basic", "dTpw") } };
        await client.SendAsync(request, Token);
        Assert.Equal("Basic dTpw", backend.Requests.Last().Headers["Authorization"]);
    }

    [Theory]
    [InlineData("Negotiate, Basic realm=\"intranet\"")]
    [InlineData("Basic realm=\"intranet\", Negotiate")]
    [InlineData("ntlm, Basic realm=\"intranet\", NEGOTIATE")]
    public async Task Combined_challenges_keep_basic_regardless_of_order(string challenges)
    {
        await using var backend = await StartAsync(challenges);
        await using var proxy = await StartProxyAsync(backend);
        using var client = proxy.Client();
        using var response = await client.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Basic realm=\"intranet\"", Assert.Single(response.Headers.WwwAuthenticate).ToString());
        Assert.Equal("IIS says no", await response.Content.ReadAsStringAsync(Token));
    }

    [Fact]
    public async Task Quoted_commas_and_distinct_schemes_survive_filtering_across_lines()
    {
        await using var backend = await StartAsync("Basic realm=\"staff, guests\", NTLM", "Negotiate, Bearer", "NegotiateOther");
        await using var proxy = await StartProxyAsync(backend);
        using var client = proxy.Client();
        using var response = await client.GetAsync(proxy.Url(Host), Token);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(["Basic realm=\"staff, guests\"", "Bearer", "NegotiateOther"],
            response.Headers.WwwAuthenticate.Select(challenge => challenge.ToString()));
    }

    [Theory]
    [InlineData("NTLM TlRMTVNTUAABAAAA")]
    [InlineData("negotiate YIIabc")]
    public async Task Windows_credentials_never_reach_a_shared_connection(string credentials)
    {
        await using var backend = await TestBackend.StartAsync();
        await using var proxy = await StartProxyAsync(backend);
        var response = await RawHttp.SendAsync(proxy.HttpPort, $"GET / HTTP/1.1\r\nHost: {Host}\r\nAuthorization: {credentials}\r\nConnection: close\r\n\r\n");
        Assert.StartsWith("HTTP/1.1 502", response);
        Assert.Empty(backend.Requests);
    }

    [Fact]
    public async Task The_regular_check_notices_it_before_any_visitor_does()
    {
        using var backend = new RawServer("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        await using var proxy = await TestProxy.StartAsync(TestProxy.Config(TestProxy.Site("intranet", backend.Address)));
        await Eventually.TrueAsync(() => proxy.Server.Proxy.ServersOf("intranet")[backend.Address] is { AsksForWindowsSignIn: true, State: "up" });
    }
}
