using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using ReverseProxy.Hosting;

namespace ReverseProxy.Admin;

/// <summary>The authenticated API alongside account and session management.</summary>
internal sealed class AdminApi(ProxyServer server, TimeProvider time, AccountApi accounts)
{
    public const string Prefix = "/api";

    public void Map(RouteGroupBuilder routes)
    {
        accounts.Map(routes);
        new ConfigApi(server.Store, accounts).Map(routes);
        new DiagnosticsApi(server.Store).Map(routes);
        var status = new StatusApi(server, time);
        routes.MapGet("/live", status.Live);
        routes.MapGet("/waf/report", () => server.Monitor.SecurityReport());
        routes.MapGet("/waf/tuning", () => server.Monitor.TuningReport());
        routes.MapGet("/events", () => server.Events.Latest);
        routes.MapGet("/certificates", status.Certificates);
    }
}
