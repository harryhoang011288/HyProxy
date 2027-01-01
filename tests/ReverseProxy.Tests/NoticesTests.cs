using System.Net;
using System.Text.Json;
using ReverseProxy.Admin;
using ReverseProxy.Config;

namespace ReverseProxy.Tests;

public sealed class NoticesTests
{
    [Fact]
    public async Task Server_details_and_notices_share_one_health_read_even_when_serialization_is_delayed()
    {
        await using var backend = await TestBackend.StartAsync(handler: context =>
        {
            context.Response.StatusCode = 401;
            context.Response.Headers.WWWAuthenticate = "NTLM";
            return Task.CompletedTask;
        });
        var site = TestProxy.Site("intranet", backend.Address) with { HealthCheck = new() { Enabled = false } };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(site));
        var status = new StatusApi(proxy.Server, TimeProvider.System);
        var before = status.Live();

        using var client = proxy.Client();
        using var response = await client.GetAsync(proxy.Url("intranet.example.com"), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);

        // The first payload must stay consistent even though the backend challenge is now known.
        AssertSignIn(before, false);
        AssertSignIn(status.Live(), true);

        static void AssertSignIn(object payload, bool expected)
        {
            var json = JsonSerializer.SerializeToElement(payload, ConfigJson.Options);
            var server = json.GetProperty("sites")[0].GetProperty("servers")[0];
            Assert.Equal(expected, server.GetProperty("windowsSignIn").GetBoolean());
            var notices = json.GetProperty("notices").EnumerateArray();
            Assert.Equal(expected, notices.Any(item => item.GetProperty("text").GetString()!.Contains("Windows sign-in")));
        }
    }
}
