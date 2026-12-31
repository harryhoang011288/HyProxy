using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using ReverseProxy.Config;

namespace ReverseProxy.Tests;

[Collection<TrafficReloadCollection>]
public sealed class HttpsEnduranceTests(ITestOutputHelper output)
{
    [Fact]
    public async Task Pinned_https_clients_keep_one_generation_and_one_dispatch_through_reloads()
    {
        var token = TestContext.Current.CancellationToken;
        bool sustained = Environment.GetEnvironmentVariable("HYPROXY_HTTPS_ENDURANCE") == "1";
        using var certificates = new TestCertificates();
        var host = TestCertificates.UniqueName("reports");
        var certificate = certificates.Add([host]);

        // Four sequential clients, with at least 10 ms between requests. Retain only counts and timings.
        const int limit = 16000;
        var calls = new int[limit];
        var latency = new double[limit];
        await using var backend = await TestBackend.StartAsync(handler: async context =>
        {
            int id = int.Parse(context.Request.Headers["X-Visit"].ToString());
            Interlocked.Increment(ref calls[id]);
            context.Response.Headers["X-Origin-Generation"] = context.Request.Headers["X-Generation"];
            context.Response.Headers["X-Origin-Visit"] = id.ToString();
            if (HttpMethods.IsPost(context.Request.Method))
            {
                context.Response.StatusCode = StatusCodes.Status201Created;
                await context.Request.Body.CopyToAsync(context.Response.Body, context.RequestAborted);
            }
            else
            {
                await context.Response.WriteAsync("reports", context.RequestAborted);
            }
        });
        backend.RecordRequests = false;
        SiteConfig Site(int generation) => TestProxy.Site("reports", backend.Address) with
        {
            Hosts = [host],
            HealthCheck = new() { Enabled = false },
            RequestHeaders = new Dictionary<string, string> { ["X-Generation"] = generation.ToString() },
            ResponseHeaders = new Dictionary<string, string> { ["X-Generation"] = generation.ToString() },
            Waf = new() { Mode = WafMode.Block, Advanced = new() { CoreRuleSet = true } },
        };
        await using var proxy = await TestProxy.StartAsync(TestProxy.LoopbackConfig(Site(0)) with
        {
            Log = new() { Enabled = false },
        });
        var url = proxy.SecureUrl(host, "/reports");
        using var stop = new CancellationTokenSource();
        int requests = 0, uploads = 0, edits = 0;
        int[] observed = [-1, -1, -1, -1];
        async Task VisitAsync(int index)
        {
            using var handler = proxy.Handler();
            handler.SslOptions.RemoteCertificateValidationCallback = (_, presented, _, errors) =>
                (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                && presented is not null && presented.GetRawCertData().AsSpan().SequenceEqual(certificate.RawData);
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
            int round = index;
            while (!stop.IsCancellationRequested)
            {
                int id = Interlocked.Increment(ref requests) - 1;
                Assert.InRange(id, 0, limit - 1);
                bool upload = round++ % 2 == 0;
                var payload = upload ? JsonSerializer.Serialize(new { report = id }) : "reports";
                using var request = new HttpRequestMessage(upload ? HttpMethod.Post : HttpMethod.Get, url);
                request.Headers.Add("X-Visit", id.ToString());
                if (upload)
                {
                    request.Content = new StringContent(payload, Encoding.UTF8, "application/json");
                    Interlocked.Increment(ref uploads);
                }
                long start = Stopwatch.GetTimestamp();
                using var response = await client.SendAsync(request, token);
                Assert.Equal(upload ? HttpStatusCode.Created : HttpStatusCode.OK, response.StatusCode);
                Assert.Equal(payload, await response.Content.ReadAsStringAsync(token));
                latency[id] = Stopwatch.GetElapsedTime(start).TotalMilliseconds;
                Assert.Equal(id.ToString(), Assert.Single(response.Headers.GetValues("X-Origin-Visit")));
                var generation = Assert.Single(response.Headers.GetValues("X-Generation"));
                Assert.Equal(generation, Assert.Single(response.Headers.GetValues("X-Origin-Generation")));
                int current = int.Parse(generation);
                Assert.True(current >= observed[index]);
                Volatile.Write(ref observed[index], current);
                await Task.Delay(10, token);
            }
        }

        var timer = Stopwatch.StartNew();
        var clients = Enumerable.Range(0, observed.Length).Select(VisitAsync).ToArray();
        try
        {
            // Confirm all clients saw the first and each subsequent revision before the next edit.
            do
            {
                await Eventually.TrueAsync(() => clients.Any(task => task.IsCompleted) ||
                    Enumerable.Range(0, observed.Length).All(i => Volatile.Read(ref observed[i]) == edits));
                if (clients.Any(task => task.IsCompleted)) break;
                if (edits >= 2 && timer.Elapsed.TotalSeconds >= (sustained ? 30 : 1)) break;
                await Task.Delay(sustained ? 1000 : 250, token);
                edits++;
                proxy.Change(config => config with { Sites = [Site(edits)] });
            } while (true);
        }
        finally
        {
            await stop.CancelAsync();
            await Task.WhenAll(clients);
        }
        timer.Stop();

        int backendCalls = calls.Sum();
        Assert.Equal(requests, backendCalls);
        Assert.All(calls.Take(requests), count => Assert.Equal(1, count));
        Assert.InRange(uploads, 1, requests - 1);
        var monitor = proxy.Server.Monitor;
        await Eventually.TrueAsync(() => monitor.Metrics().Live.Requests == requests);
        var live = monitor.Metrics().Live;
        Assert.Equal(0, live.Reloading);
        Assert.Empty(monitor.SecurityReport().Entries);
        int failures = live.Counts.Sum(count => count.Failed + count.Blocked + count.Reloading);
        Assert.Equal(0, failures);
        Array.Sort(latency, 0, requests);
        double seconds = timer.Elapsed.TotalSeconds;
        double okRps = requests / seconds;
        double p95Ms = latency[(int)Math.Ceiling(.95 * requests) - 1];
        double p99Ms = latency[(int)Math.Ceiling(.99 * requests) - 1];
        if (sustained)
        {
            Assert.True(okRps >= 20);
            Assert.True(p95Ms <= 250 && p99Ms <= 500);
        }
        output.WriteLine("HTTPS_ENDURANCE " + JsonSerializer.Serialize(new
        {
            seconds, requests, backendCalls, gets = requests - uploads, uploads, edits, p95Ms, p99Ms,
            okRps, failures, reload503s = live.Reloading, clients = clients.Length,
        }));
    }
}
