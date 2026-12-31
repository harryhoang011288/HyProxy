using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Proxying;
using ReverseProxy.Tls;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

public class CountryRecoveryTests
{
    private static CancellationToken Token => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_follower_keeps_restrictions_through_an_interrupted_update_and_applies_a_reviewed_rollback()
    {
        using var source = new TestFolder();
        using var edge = new TestFolder();
        using var shared = new TestFolder();
        await using var backend = await TestBackend.StartAsync();
        var portal = TestProxy.Site("portal", backend.Address) with { HealthCheck = new() { Enabled = false } };
        var payroll = TestProxy.Site("payroll", backend.Address) with
        {
            HealthCheck = new() { Enabled = false }, RequireTrustedCountry = true, TrustedCountryGroups = ["Office"],
        };
        var baseline = TestProxy.LoopbackConfig(portal, payroll) with
        {
            AllowedClients = ["127.0.0.1", "8.8.8.8", "1.0.0.1"],
            CountryGroups = [new() { Name = "Company", Countries = ["AU", "US"] }, new() { Name = "Office", Countries = ["US"] }],
            TrustedCountryGroups = ["Company"],
        };
        var restricted = baseline with
        {
            CountryGroups = [baseline.CountryGroups[0], new() { Name = "Office", Countries = ["AU"] }],
            RequireTrustedCountry = true,
            Sites = [portal with { RequireTrustedCountry = true, TrustedCountryGroups = ["Office"] }, payroll],
        };
        var local = TestProxy.LoopbackConfig();
        File.WriteAllBytes(source.Paths.Config, ConfigJson.Write(baseline));
        File.WriteAllBytes(edge.Paths.Config, ConfigJson.Write(local));
        var log = NullLogger<ConfigStore>.Instance;
        var manifest = Path.Combine(shared.Path, "hyproxy.country.json");
        var settings = Path.Combine(shared.Path, "hyproxy.settings.json");
        string backup, original, originalEdge, locked, lockedEdge;
        byte[] earlierManifest;

        // Drive the same checks as the two watchers, controlling exactly when each machine polls.
        using (var publish = new ConfigSync("publisher", shared.Path, log))
        using (var follow = new ConfigSync("follower", shared.Path, log))
        using (var publisher = new ConfigStore(source.Paths, log, publish))
        using (var follower = new ConfigStore(edge.Paths, log, follow))
        {
            publish.Check(publisher, Token);
            follow.Check(follower, Token);
            Assert.True(follower.SyncStatus.CountryDatabaseVerified);
            Assert.Equal(local.Listen, follower.Current.Config.Listen);
            original = publisher.Current.Version;
            originalEdge = follower.Current.Version;
            earlierManifest = File.ReadAllBytes(manifest);
            CheckPayroll(follower, usAllowed: true);

            var save = publisher.Save(restricted, original);
            Assert.Empty(save.Problems);
            Assert.False(save.Outdated);
            backup = Assert.Single(publisher.History()).Id;
            publish.Check(publisher, Token);
            follow.Check(follower, Token);
            Assert.True(follower.SyncStatus.CountryDatabaseVerified);
            locked = publisher.Current.Version;
            lockedEdge = follower.Current.Version;
            Assert.NotEqual(originalEdge, lockedEdge);
            CheckPayroll(follower, usAllowed: false);
        }

        // Restart with dangling group references on the publisher, a missing follower cache
        // and two shared files from different revisions. Both machines need their own safety copy.
        var damaged = ConfigJson.Write(restricted with { CountryGroups = [] });
        File.WriteAllBytes(source.Paths.Config, damaged);
        File.Delete(edge.Paths.Config);
        File.WriteAllBytes(manifest, earlierManifest);
        using var primary = new ConfigSync("publisher", shared.Path, log);
        using var replica = new ConfigSync("follower", shared.Path, log);
        using var recovered = new ConfigStore(source.Paths, log, primary);
        using var cached = new ConfigStore(edge.Paths, log, replica);
        Assert.NotNull(recovered.FileError);
        Assert.NotNull(cached.FileError);
        Assert.Equal(locked, recovered.Current.Version);
        Assert.Equal(lockedEdge, cached.Current.Version);
        Assert.Equal(local.Listen, cached.Current.Config.Listen);
        primary.Check(recovered, Token);
        Assert.NotNull(primary.Status.Problem);
        Assert.Equal(earlierManifest, File.ReadAllBytes(manifest));
        Assert.Equal(recovered.Export(), File.ReadAllBytes(settings));
        replica.Check(cached, Token);
        Assert.Contains("different updates", replica.Status.Problem);
        Assert.False(replica.Status.CountryDatabaseVerified);
        Assert.False(File.Exists(edge.Paths.Config));
        CheckPayroll(cached, usAllowed: false);

        // Use the real public middleware with the recovered follower store and a loopback-only HTTP listener.
        var time = TimeProvider.System;
        var http = new Port("HTTP");
        http.Set(Port.EndPointFor(local.Listen.Address, local.Listen.HttpPort));
        using var certificates = new CertificateCatalog(StoreLocation.CurrentUser, time, NullLogger<CertificateCatalog>.Instance);
        await using var traffic = new TrafficLog(edge.Paths, cached, time, NullLogger<TrafficLog>.Instance);
        await using var app = new ProxyApp(http, new Port("HTTPS"), cached, certificates, new TrafficMonitor(time), traffic,
            new RefusedClients(time), time, NullLoggerFactory.Instance);
        await app.StartAsync(Token);
        try
        {
            Assert.Equal(local.Listen.HttpPort, http.Open?.Port);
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

            Assert.Equal(HttpStatusCode.Forbidden, await VisitAsync("portal"));
            Assert.Equal(HttpStatusCode.Forbidden, await VisitAsync("payroll"));
            Assert.NotEmpty(cached.Restore(cached.History()[0].Id, lockedEdge).Problems);
            RestoreReviewedBackup(recovered, source, backup, original, locked, damaged);
            Assert.Equal(HttpStatusCode.Forbidden, await VisitAsync("portal"));
            Assert.Empty(backend.Requests);

            primary.Check(recovered, Token);
            Assert.Null(primary.Status.Problem);
            replica.Check(cached, Token);
            Assert.Null(replica.Status.Problem);
            Assert.True(replica.Status.CountryDatabaseVerified);
            Assert.Null(cached.FileError);
            Assert.Equal(originalEdge, cached.Current.Version);
            Assert.Equal(local.Listen, cached.Current.Config.Listen);
            Assert.Equal(cached.Export(), File.ReadAllBytes(edge.Paths.Config));
            Assert.Equal(cached.Export(), File.ReadAllBytes(edge.Paths.LastGoodConfig));
            CheckPayroll(cached, usAllowed: true);
            Assert.Equal(HttpStatusCode.OK, await VisitAsync("portal"));
            Assert.Equal(HttpStatusCode.Forbidden, await VisitAsync("payroll"));
            Assert.Single(backend.Requests);
        }
        finally
        {
            await app.StopAsync(Token);
        }
    }

    private static void CheckPayroll(ConfigStore store, bool usAllowed)
    {
        var active = store.Current.Active;
        var payroll = new Uri("https://payroll.example.com/");
        Assert.Equal(usAllowed, active.PreviewAccess(IPAddress.Parse("8.8.8.8"), payroll).Allowed);
        Assert.Equal(!usAllowed, active.PreviewAccess(IPAddress.Parse("1.0.0.1"), payroll).Allowed);
        Assert.False(active.PreviewAccess(IPAddress.Loopback, payroll).Allowed);
    }

    private static void RestoreReviewedBackup(ConfigStore publisher, TestFolder source, string backup, string original,
        string locked, byte[] damaged)
    {
        var current = publisher.Current;
        var preview = publisher.Restore(backup, locked, new(Preview: true, ReviewedVersion: null, Replacement: true));
        var proposal = Assert.IsType<ConfigSnapshot>(preview.Proposed);
        Assert.Equal(original, proposal.Version);
        var unconfirmed = publisher.Restore(backup, locked, new(false, null, true));
        Assert.Equal(proposal.Version, unconfirmed.Proposed?.Version);
        var confirmation = new ChangeReview(false, proposal.Version, true);
        Assert.True(publisher.Restore(backup, original, confirmation).Outdated);

        var file = Path.Combine(source.Paths.Backups, backup);
        var target = File.ReadAllBytes(file);
        File.WriteAllBytes(file, publisher.Export());
        Assert.True(publisher.Restore(backup, locked, confirmation).Outdated);
        Assert.Same(current, publisher.Current);
        Assert.Equal(damaged, File.ReadAllBytes(source.Paths.Config));
        Assert.Single(publisher.History());

        File.WriteAllBytes(file, target);
        var restored = publisher.Restore(backup, locked, confirmation);
        Assert.False(restored.Outdated);
        Assert.Empty(restored.Problems);
        Assert.Equal(original, publisher.Current.Version);
        Assert.Null(publisher.FileError);
        var history = publisher.History();
        Assert.Equal(3, history.Count);
        Assert.Equal(ConfigJson.Write(current.Config), File.ReadAllBytes(Path.Combine(source.Paths.Backups, history[0].Id)));
        Assert.Equal(damaged, File.ReadAllBytes(Path.Combine(source.Paths.Backups, history[1].Id)));
    }
}
