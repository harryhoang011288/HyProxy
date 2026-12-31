using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using ReverseProxy.Hosting;

namespace ReverseProxy.Admin;

/// <summary>The authenticated API alongside account and session management.</summary>
internal sealed class AdminApi(ProxyServer server, TimeProvider time, AccountApi accounts)
{
    public void Map(IEndpointRouteBuilder routes)
    {
        new ConfigApi(server.Store, accounts).Map(routes);
        new DiagnosticsApi(server.Store).Map(routes);
        var status = new StatusApi(server, time);
        routes.MapGet("/api/live", status.Live);
        routes.MapGet("/api/waf/report", () => server.Monitor.SecurityReport());
        routes.MapGet("/api/waf/tuning", () => server.Monitor.TuningReport());
        routes.MapGet("/api/events", () => server.Events.Latest);
        routes.MapGet("/api/certificates", status.Certificates);
    }
}
