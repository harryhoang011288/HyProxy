using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Proxying;
using ReverseProxy.Tls;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public class RouteRecoveryTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Failed_transport_setup_retries_only_the_route_table_and_stops_after_three_retries(bool persistent)
    {
        using var folder = new TestFolder();
        await using var backend = await TestBackend.StartAsync();
        SiteConfig Site(string name) => TestProxy.Site(name, backend.Address) with { HealthCheck = new() { Enabled = false } };
        var local = TestProxy.LoopbackConfig(Site("existing")) with
        {
            Waf = new() { Mode = WafMode.Block, Protection = new() { Revision = "one", TemporaryBlock = new() { Strikes = 2 } } },
        };
        File.WriteAllBytes(folder.Paths.Config, ConfigJson.Write(local));
        var log = NullLogger<ConfigStore>.Instance;
        using var store = new ConfigStore(folder.Paths, log, new ConfigSync(null, null, log));
        Assert.Null(store.FileError);
        var initial = store.Current;
        var time = TimeProvider.System;
        var http = new Port("HTTP");
        http.Set(Port.EndPointFor(local.Listen.Address, local.Listen.HttpPort));
        using var certificates = new CertificateCatalog(StoreLocation.CurrentUser, time, NullLogger<CertificateCatalog>.Instance);
        await using var traffic = new TrafficLog(folder.Paths, store, time, NullLogger<TrafficLog>.Instance);
        var monitor = new TrafficMonitor(time);
        int failures = 0;
        int publications = 0;
        var peer = IPAddress.Parse("192.0.2.1");
        store.Changed += snapshot =>
        {
            if (Interlocked.Increment(ref publications) == 1)
            {
                // Put a temporary block on the newly committed policy before YARP applies it.
                var blocks = snapshot.Active.InspectorFor(snapshot.Config.Sites[0])!.Protection!.Blocks!;
                blocks.Strike("existing", peer, time.GetUtcNow());
                blocks.Strike("existing", peer, time.GetUtcNow());
            }
        };
        await using var app = new ProxyApp(http, new Port("HTTPS"), store, certificates, monitor, traffic,
            new RefusedClients(time), time, NullLoggerFactory.Instance, handler =>
            {
                handler.UseProxy = false;
                if (Volatile.Read(ref publications) == 1 && (persistent || Volatile.Read(ref failures) == 0))
                {
                    Interlocked.Increment(ref failures);
                    throw new InvalidOperationException("private transport detail");
                }
            });
        await app.StartAsync(Token);
        try
        {
            using var client = new HttpClient(new SocketsHttpHandler { UseProxy = false, AllowAutoRedirect = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{http.Open!.Port}/"),
            };
            async Task<HttpStatusCode> VisitAsync(string site)
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, "/");
                request.Headers.Host = $"{site}.example.com";
                using var response = await client.SendAsync(request, Token);
                return response.StatusCode;
            }

            Assert.Equal(HttpStatusCode.OK, await VisitAsync("existing"));
            var edit = store.Save(local with { Sites = [.. local.Sites, Site("added")] }, initial.Version);
            Assert.Empty(edit.Problems);
            Assert.False(edit.Outdated);
            var current = edit.Current;
            await Eventually.TrueAsync(() => app.RouteStatus(current).State == (persistent ? "failed" : "ready"));
            var status = app.RouteStatus(current);
            Assert.Equal(current.Active.Revision, status.CommittedRevision);
            Assert.Equal(persistent ? 4 : 1, Volatile.Read(ref failures));
            Assert.Same(current, store.Current);
            Assert.Equal(1, Volatile.Read(ref publications));
            Assert.Single(store.History());
            Assert.True(current.Active.InspectorFor(current.Config.Sites[0])!.Protection!.Blocks!
                .IsBlocked("existing", peer, time.GetUtcNow()));

            if (persistent)
            {
                Assert.Equal(3, status.Retries);
                Assert.Equal(initial.Active.Revision, status.AppliedRevision);
                Assert.NotNull(status.Failure);
                Assert.DoesNotContain("private transport detail", status.Failure);
                Assert.Same(current, store.Save(current.Config, current.Version).Current);
                store.LookForChanges();
                Assert.Equal(HttpStatusCode.ServiceUnavailable, await VisitAsync("existing"));
                Assert.Equal(HttpStatusCode.ServiceUnavailable, await VisitAsync("added"));
                Assert.Single(backend.Requests);
                Assert.Equal(4, Volatile.Read(ref failures));
                Assert.Equal(1, Volatile.Read(ref publications));

                var next = store.Save(current.Config with { Log = current.Config.Log with { KeepDays = current.Config.Log.KeepDays + 1 } }, current.Version);
                Assert.Empty(next.Problems);
                Assert.NotEqual(current.Active.Revision, next.Current.Active.Revision);
                current = next.Current;
                await Eventually.TrueAsync(() => app.RouteStatus(current).State == "ready");
            }

            Assert.Equal(current.Active.Revision, app.RouteStatus(current).AppliedRevision);
            Assert.Null(app.RouteStatus(current).Failure);
            Assert.Equal(HttpStatusCode.OK, await VisitAsync("existing"));
            Assert.Equal(HttpStatusCode.OK, await VisitAsync("added"));
            Assert.Equal(3, backend.Requests.Count);
            await Eventually.TrueAsync(() => monitor.Metrics().Live.Requests == (persistent ? 5 : 3));
            Assert.Equal(persistent ? 2 : 0, monitor.Metrics().Live.Reloading);
        }
        finally
        {
            await app.StopAsync(Token);
        }
    }
}
