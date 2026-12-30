using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Proxying;
using ReverseProxy.Tls;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public sealed class SharedHttpsTests(ITestOutputHelper output)
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Two_https_sites_share_a_listener_and_keep_their_backend_identity_and_country_policy()
    {
        // No external DNS, trusted-root installation, HTTP.sys changes or machine certificates.
        var port = Environment.GetEnvironmentVariable("HYPROXY_TEST_PORT_443") == "1" ? 443 : TestPorts.Next();
        var portal = TestCertificates.UniqueName("portal");
        var payroll = TestCertificates.UniqueName("payroll");
        using var certificates = new TestCertificates();
        var first = certificates.Add([portal], daysAgo: 60);
        var second = certificates.Add([payroll]);
        var firstAddress = IPAddress.Parse("127.0.0.2");
        var secondAddress = IPAddress.Parse("127.0.0.3");
        var iisPortal = Environment.GetEnvironmentVariable("HYPROXY_IIS_PORTAL_PORT");
        var iisPayroll = Environment.GetEnvironmentVariable("HYPROXY_IIS_PAYROLL_PORT");
        Assert.Equal(iisPortal is null, iisPayroll is null);
        await using var portalOrigin = iisPortal is null ? await TestBackend.StartAsync("portal") : null;
        await using var payrollOrigin = iisPayroll is null ? await TestBackend.StartAsync("payroll") : null;
        var firstSni = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondSni = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var portalTls = await TlsEndpointAsync(firstAddress, port, first, portalOrigin?.Port ?? int.Parse(iisPortal!), firstSni);
        await using var payrollTls = await TlsEndpointAsync(secondAddress, port, second, payrollOrigin?.Port ?? int.Parse(iisPayroll!), secondSni);

        SiteConfig Site(string name, string host) => TestProxy.Site(name, $"https://{name}.vm.test:{port}") with
        {
            Hosts = [host],
            HealthCheck = new() { Path = "/ready.txt", RequireSuccess = true, IntervalSeconds = 3600 },
        };
        var one = Site("portal", portal);
        var two = Site("payroll", payroll);
        using var directory = new TestFolder();
        var config = TestProxy.LoopbackConfig(one, two);
        config = config with { Listen = config.Listen with { HttpPort = null, HttpsPort = port } };
        await File.WriteAllBytesAsync(directory.Paths.Config, ConfigJson.Write(config), Token);
        using var store = new ConfigStore(directory.Paths, NullLogger<ConfigStore>.Instance);
        Assert.Null(store.FileError);
        var time = TimeProvider.System;
        var https = new Port("HTTPS");
        https.Set(Port.EndPointFor(config.Listen.Address, port));
        using var catalog = new CertificateCatalog(StoreLocation.CurrentUser, time, NullLogger<CertificateCatalog>.Instance);
        var monitor = new TrafficMonitor(time);
        await using var log = new TrafficLog(directory.Paths, store, time, NullLogger<TrafficLog>.Instance);
        await using var app = new ProxyApp(new Port("HTTP"), https, store, catalog, monitor, log, new RefusedClients(time),
            time, NullLoggerFactory.Instance, handler =>
            {
                handler.UseProxy = false;
                handler.SslOptions.CertificateChainPolicy = Trust(first, second);
                handler.ConnectCallback = (context, token) => ConnectAsync(context.DnsEndPoint.Host switch
                {
                    "portal.vm.test" => firstAddress,
                    "payroll.vm.test" => secondAddress,
                    _ => throw new InvalidOperationException("Unexpected destination"),
                }, context.DnsEndPoint.Port, token);
            });

        await app.StartAsync(Token);
        try
        {
            Assert.Equal(port, https.Open?.Port);
            await Eventually.TrueAsync(() => Healthy("portal") && Healthy("payroll"));
            Assert.Equal(portal, await firstSni.Task.WaitAsync(TimeSpan.FromSeconds(5), Token));
            Assert.Equal(payroll, await secondSni.Task.WaitAsync(TimeSpan.FromSeconds(5), Token));
            // Reuse both TLS connections. The direct loopback peer has no known country,
            // even if a visitor supplies an address in the trusted country.
            using var browser = Browser(first);
            browser.DefaultRequestHeaders.Add("X-Forwarded-For", "1.0.0.1");
            await CheckSitesAsync(browser);
            Save(one, two with { RequireTrustedCountry = true, TrustedCountries = ["AU"] });
            await CheckSitesAsync(browser, denied: "payroll");
            Save(one with { RequireTrustedCountry = true, TrustedCountries = ["AU"] }, two);
            await CheckSitesAsync(browser, denied: "portal");
            Save(one, two);
            await CheckSitesAsync(browser);
            if (payrollOrigin is not null && portalOrigin is not null)
            {
                foreach (var (origin, host) in new[] { (portalOrigin, portal), (payrollOrigin, payroll) })
                {
                    Assert.Equal(3, origin.Requests.Count);
                    Assert.Equal(host, origin.Probes.First().Host);
                    Assert.All(origin.Requests, request =>
                    {
                        Assert.Equal(new Uri(Url(host)).Authority, request.Host);
                        Assert.Equal(IPAddress.Loopback.ToString(), request.Headers["X-Forwarded-For"]);
                        Assert.Equal("https", request.Headers["X-Forwarded-Proto"]);
                    });
                }
            }

            // Only the frontend rotates. Each fresh client trusts just the expected pair
            // of self-signed leaves, while both backend certificates stay unchanged.
            var renewed = certificates.Add([portal]);
            catalog.Refresh();
            using (var rotated = Browser(renewed))
            {
                await CheckSitesAsync(rotated);
            }
            certificates.Remove(renewed);
            catalog.Refresh();
            using (var restored = Browser(first))
            {
                await CheckSitesAsync(restored);
            }

            // Misroute payroll to the portal VM. Both leaf certificates are trusted, but the
            // hostname mismatch must take the probe down and prevent the other site answering.
            Save(one, two with { Servers = one.Servers });
            await Eventually.TrueAsync(() => app.ServersOf("payroll").Values.SingleOrDefault()?.State == "down");
            using var wrong = await browser.GetAsync(Url(payroll), Token);
            Assert.Equal(HttpStatusCode.BadGateway, wrong.StatusCode);
            await Eventually.TrueAsync(() => monitor.After(0, 10).Any(row =>
                row.Site == "payroll" && row.Detail.StartsWith("HTTPS problem: ", StringComparison.Ordinal)));
            Save(one, two);
            await Eventually.TrueAsync(() => Healthy("payroll"));
            Assert.Equal("payroll", await browser.GetStringAsync(Url(payroll), Token));
            output.WriteLine($"HTTPS port {port} on three loopback IPs, two {(iisPortal is null ? "test" : "IIS Express")} origins. " +
                "Both sites verified for peer access, denial and restoration. Frontend renewal and rollback, " +
                "backend health checks, wrong-name rejection and recovery verified.");
        }
        finally
        {
            await app.StopAsync(CancellationToken.None);
        }

        bool Healthy(string name) => app.ServersOf(name).Values.SingleOrDefault()?.State == "up";
        string Url(string host) => $"https://{host}:{port}/ready.txt";

        HttpClient Browser(X509Certificate2 portalCertificate) => new(new SocketsHttpHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
            SslOptions = { CertificateChainPolicy = Trust(portalCertificate, second), AllowTlsResume = false },
            ConnectCallback = (context, token) => ConnectAsync(IPAddress.Loopback, context.DnsEndPoint.Port, token),
        }) { Timeout = TimeSpan.FromSeconds(10) };

        Task CheckSitesAsync(HttpClient client, string? denied = null) => Task.WhenAll(
            CheckSiteAsync(client, one, denied != one.Name), CheckSiteAsync(client, two, denied != two.Name));

        async Task CheckSiteAsync(HttpClient client, SiteConfig site, bool allowed)
        {
            var url = new Uri(Url(site.Hosts[0]));
            var preview = store.Current.Active.PreviewAccess(IPAddress.Loopback, url);
            Assert.Equal(allowed, preview.Allowed);
            Assert.Null(preview.Country);
            var after = monitor.After(0, 1).SingleOrDefault()?.Id ?? 0;
            using var response = await client.GetAsync(url, Token);
            Assert.Equal(allowed ? HttpStatusCode.OK : HttpStatusCode.Forbidden, response.StatusCode);
            await Eventually.TrueAsync(() => monitor.After(after, 2).Any(row => row.Site == site.Name));
            var row = Assert.Single(monitor.After(after, 2), row => row.Site == site.Name);
            Assert.Equal(url.Authority, row.Host);
            Assert.Equal(IPAddress.Loopback.ToString(), row.Client);
            Assert.Equal(preview.Country, row.Country);
            Assert.Equal((int)response.StatusCode, row.Status);
            if (allowed)
            {
                Assert.Equal(site.Name, await response.Content.ReadAsStringAsync(Token));
                Assert.Equal(TrafficResult.Forwarded, row.Result);
                Assert.Null(row.DenialReason);
                // The configured origins have no path. HTTPS omits the default port in traffic records.
                var expectedServer = new Uri(site.Servers[0].Address).GetLeftPart(UriPartial.Authority);
                Assert.Equal(expectedServer, row.Server);
            }
            else
            {
                Assert.Equal(TrafficResult.Blocked, row.Result);
                Assert.Equal(TrafficDenial.SiteCountry, row.DenialReason);
                Assert.Equal(preview.Message, row.Detail);
                Assert.Empty(row.Server);
            }
        }

        void Save(SiteConfig portalSite, SiteConfig payrollSite)
        {
            var result = store.Save(config with { Sites = [portalSite, payrollSite] }, store.Current.Version);
            Assert.False(result.Outdated);
            Assert.Empty(result.Problems);
        }
    }

    private static X509ChainPolicy Trust(X509Certificate2 first, X509Certificate2 second) => new()
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustStore = { first, second },
        DisableCertificateDownloads = true,
        RevocationMode = X509RevocationMode.NoCheck,
    };

    private static async ValueTask<Stream> ConnectAsync(IPAddress address, int port, CancellationToken cancellation)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(address, port, cancellation);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    // Terminate each backend's TLS in the test process and pass HTTP/1.1 bytes unchanged
    // to its own loopback site. IIS Express needs no system-wide certificate binding.
    private static async Task<WebApplication> TlsEndpointAsync(IPAddress address, int port, X509Certificate2 certificate,
        int origin, TaskCompletionSource<string?> firstSni)
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseKestrelCore().UseKestrelHttpsConfiguration().ConfigureKestrel(options =>
            options.Listen(address, port, listener =>
            {
                listener.Protocols = HttpProtocols.Http1;
                listener.UseHttps(options => options.ServerCertificateSelector = (_, host) =>
                {
                    firstSni.TrySetResult(host);
                    return certificate;
                });
                listener.Run(async connection =>
                {
                    using var stop = CancellationTokenSource.CreateLinkedTokenSource(connection.ConnectionClosed);
                    await using var server = await ConnectAsync(IPAddress.Loopback, origin, stop.Token);
                    var send = connection.Transport.Input.CopyToAsync(server, stop.Token);
                    var receive = server.CopyToAsync(connection.Transport.Output.AsStream(), stop.Token);
                    await Task.WhenAny(send, receive);
                    await stop.CancelAsync();
                    try
                    {
                        await Task.WhenAll(send, receive);
                    }
                    catch (OperationCanceledException) when (stop.IsCancellationRequested)
                    {
                        // One end closed the connection.
                    }
                });
            }));
        var endpoint = builder.Build();
        try
        {
            await endpoint.StartAsync(Token);
            return endpoint;
        }
        catch
        {
            await endpoint.DisposeAsync();
            throw;
        }
    }
}
