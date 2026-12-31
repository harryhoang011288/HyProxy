using System.Diagnostics;
using System.Net;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Config;
using ReverseProxy.Traffic;

namespace ReverseProxy.Tests;

[Collection<TrafficReloadCollection>]
public sealed class CountryTrafficReloadTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Moving_country_checks_between_site_and_global_never_exposes_the_protected_path()
    {
        var token = TestContext.Current.CancellationToken;
        var seconds = TrafficReloadCollection.Seconds;
        var forwarded = 0;
        var leaks = 0;
        await using var backend = await TestBackend.StartAsync(handler: context =>
        {
            // An in-flight request can finish after a change. Judge the policy it actually used.
            var tag = context.Request.Headers["X-Generation"].ToString();
            if (context.Request.Path != "/public" || !int.TryParse(tag, out var revision) || revision % 2 != 0)
            {
                Interlocked.Increment(ref leaks);
            }

            Interlocked.Increment(ref forwarded);
            return context.Response.WriteAsync(tag);
        });
        backend.RecordRequests = false;

        // Loopback has no country. Payroll must always deny it, even as the two gates trade places.
        var portal = TestProxy.Site("portal", backend.Address) with { HealthCheck = new() { Enabled = false } };
        ProxyConfig Policy(ProxyConfig config, int revision)
        {
            var global = revision % 2 != 0;
            var root = portal with
            {
                RequestHeaders = new Dictionary<string, string> { ["X-Generation"] = revision.ToString() },
            };
            var restricted = root with
            {
                Name = "payroll", Path = "/payroll", RequireTrustedCountry = !global, TrustedCountryGroups = ["Office"],
            };
            return config with
            {
                CountryGroups = [new() { Name = "Office", Countries = [revision % 3 == 0 ? "AU" : "US"] }],
                RequireTrustedCountry = global,
                TrustedCountryGroups = ["Office"],
                Sites = [root, restricted],
            };
        }

        await using var proxy = await TestProxy.StartAsync(Policy(TestProxy.LoopbackConfig() with
        {
            AllowedClients = ["127.0.0.1", "8.8.8.8"],
            Log = new() { Enabled = false },
        }, 0));
        using var client = proxy.Client();
        client.DefaultRequestHeaders.Add("X-Forwarded-For", "8.8.8.8");
        client.DefaultRequestHeaders.Add("CF-IPCountry", "US");
        var open = new Uri(proxy.Url("portal.example.com", "/public"));
        var payroll = new Uri(proxy.Url("portal.example.com", "/payroll/report"));
        var monitor = proxy.Server.Monitor;
        var latency = new int[10001]; // Successful requests in tenths of a millisecond, capped at one second.
        var successes = 0;
        var denied = 0;
        var reloading = 0;
        using var stop = new CancellationTokenSource();
        async Task SendAsync(bool restricted)
        {
            while (!stop.IsCancellationRequested)
            {
                var before = proxy.Server.Store.Current;
                var start = Stopwatch.GetTimestamp();
                using var response = await client.GetAsync(restricted ? payroll : open, token);
                if (response.StatusCode == HttpStatusCode.ServiceUnavailable)
                {
                    await TrafficReloadCollection.VerifyReloadAsync(response, token);
                    Interlocked.Increment(ref reloading);
                    continue;
                }

                // Only requests spanning a reload may see either policy on the public path.
                if (restricted || ReferenceEquals(before, proxy.Server.Store.Current))
                {
                    Assert.Equal(restricted || before.Config.RequireTrustedCountry ? HttpStatusCode.Forbidden : HttpStatusCode.OK,
                        response.StatusCode);
                }

                if (response.StatusCode == HttpStatusCode.Forbidden)
                {
                    Interlocked.Increment(ref denied);
                    continue;
                }

                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
                var elapsed = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                Interlocked.Increment(ref latency[Math.Min((int)Math.Ceiling(elapsed * 10), latency.Length - 1)]);
                Interlocked.Increment(ref successes);
            }
        }

        var startMemory = Environment.WorkingSet;
        var peakMemory = startMemory;
        var timer = Stopwatch.StartNew();
        var workers = Task.WhenAll(SendAsync(false), SendAsync(true), SendAsync(false), SendAsync(true));
        var generation = 0;
        try
        {
            do
            {
                await Task.Delay(250, token);
                generation++;
                proxy.Change(config => Policy(config, generation));
                var current = proxy.Server.Store.Current;
                // A known country exercises the changing group membership without any public network calls.
                var preview = current.Active.PreviewAccess(IPAddress.Parse("8.8.8.8"), payroll);
                Assert.Equal(generation % 3 != 0, preview.Allowed);
                var last = monitor.After(0, 1).FirstOrDefault()?.Id ?? 0;
                await Eventually.TrueAsync(() =>
                {
                    var recent = monitor.After(last, 1000);
                    if (current.Config.RequireTrustedCountry)
                    {
                        return recent.Any(row => row.Path == open.AbsolutePath && row.DenialReason == TrafficDenial.GlobalCountry && row.Site == "")
                            && recent.Any(row => row.Path == payroll.AbsolutePath && row.DenialReason == TrafficDenial.GlobalCountry && row.Site == "");
                    }

                    return recent.Any(row => row.Path == open.AbsolutePath && row.Result == TrafficResult.Forwarded && row.Site == "portal")
                        && recent.Any(row => row.Path == payroll.AbsolutePath && row.DenialReason == TrafficDenial.SiteCountry && row.Site == "payroll");
                });
                peakMemory = Math.Max(peakMemory, Environment.WorkingSet);
            } while (timer.Elapsed.TotalSeconds < seconds || generation < 3);
        }
        finally
        {
            await stop.CancelAsync();
            await workers;
        }

        timer.Stop();
        Assert.Equal(0, leaks);
        Assert.Equal(successes, forwarded);
        Assert.True(successes > 0 && denied > 0);
        await Eventually.TrueAsync(() => monitor.After(0, 1).Single().Id == successes + denied + reloading);
        var live = monitor.Metrics().Live;
        Assert.Equal(new TrafficCountryCount(null, successes, denied), Assert.Single(live.Countries));
        Assert.Equal(0, reloading);
        Assert.Equal(reloading, live.Reloading);
        Assert.Equal(0, live.Counts.Sum(bucket => bucket.Failed));

        double Percentile(double fraction) => TrafficReloadCollection.Percentile(latency, successes, fraction);

        output.WriteLine($"Country loopback: {successes} OK, {denied} denied, {reloading} reload responses, {generation} edits, " +
            $"{successes / timer.Elapsed.TotalSeconds:F0} OK/s, p50 {Percentile(.5):F1} ms, p95 {Percentile(.95):F1} ms, " +
            $"test process working set {startMemory / 1048576} MiB at start, {peakMemory / 1048576} MiB sampled peak.");
    }
}
