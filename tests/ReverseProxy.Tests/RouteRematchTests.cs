using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Proxying;
using ReverseProxy.Traffic;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Model;

namespace ReverseProxy.Tests;

/// <summary>Control route publication independently of the settings store, without timers or live listeners.</summary>
public sealed class RouteRematchTests : IAsyncDisposable
{
    private readonly TestFolder _folder = new();
    private readonly ConfigStore _store;
    private readonly RouteReadiness _readiness = new();
    private readonly TrafficMonitor _monitor;
    private readonly TrafficLog _log;
    private readonly ProxyPipeline _pipeline;
    private readonly DefaultHttpContext _context = new();

    public RouteRematchTests()
    {
        var site = TestProxy.Site("portal", "http://127.0.0.1:8080") with
        {
            RequestsPerMinute = 1,
            Waf = new() { Mode = WafMode.Detect, BlockedPaths = ["/submit"] },
        };
        File.WriteAllBytes(_folder.Paths.Config, ConfigJson.Write(TestProxy.LoopbackConfig(site)));
        _store = new ConfigStore(_folder.Paths, NullLogger<ConfigStore>.Instance);
        var time = new ManualTime("2026-03-10T12:00:00Z");
        _monitor = new TrafficMonitor(time);
        _log = new TrafficLog(_folder.Paths, _store, time, NullLogger<TrafficLog>.Instance);
        _pipeline = new ProxyPipeline(_store, _monitor, _log, new RequestLimit(time), new Port("HTTPS"),
            time, NullLogger<ProxyPipeline>.Instance, _readiness);
        _context.Connection.RemoteIpAddress = IPAddress.Loopback;
        _context.Request.Host = new HostString(site.Hosts[0]);
        _context.Request.Method = "POST";
        _context.Request.Scheme = "http";
        _context.Request.Path = "/submit";
        Publish();
    }

    public async ValueTask DisposeAsync()
    {
        await _log.DisposeAsync();
        _store.Dispose();
        _folder.Dispose();
    }

    private void Publish()
    {
        var active = _store.Current.Active;
        var config = new InMemoryConfigProvider(active.Routes, active.Clusters, active.Revision).GetConfig();
        _readiness.ConfigurationApplied([config]);
    }

    private void ChangeAccess(bool revoke)
    {
        var before = _store.Current;
        var changed = before.Config with { AllowedClients = [revoke ? "192.0.2.1" : "127.0.0.1"] };
        Assert.Empty(_store.Save(changed, before.Version).Problems);
        Assert.NotSame(before, _store.Current);
    }

    private static void Match(HttpContext context, ActiveConfig active)
    {
        var route = Assert.Single(active.Routes);
        var model = new RouteModel(route, new ClusterState("portal"), HttpTransformer.Default);
        context.SetEndpoint(new Endpoint(null, new EndpointMetadataCollection(model), null));
        context.Request.RouteValues["rest"] = "submit";
    }

    private TrafficRecord Recorded(TrafficResult result)
    {
        Assert.Equal(0, _monitor.InProgress);
        var row = Assert.Single(_monitor.After(0, 10));
        Assert.Equal(result, row.Result);
        var live = _monitor.Metrics().Live;
        Assert.Equal(1, live.Requests);
        Assert.Equal(result == TrafficResult.Reloading ? 1 : 0, live.Reloading);
        return row;
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public async Task A_rematch_rechecks_access_and_dispatches_at_most_once(bool early, bool revoke)
    {
        using var original = new MemoryStream("original body"u8.ToArray());
        _context.Request.Body = original;
        _context.Request.ContentLength = original.Length;
        var attempts = 0;
        var dispatches = 0;

        await _pipeline.RecordAsync(_context, request =>
        {
            attempts++;
            Assert.Null(request.GetEndpoint());
            Assert.Empty(request.Request.RouteValues);
            Assert.Null(request.Features.Get<IReverseProxyFeature>());
            Assert.Same(_store.Current, RequestNote.Of(request).Snapshot);
            Assert.Equal(0, original.Position);
            return _pipeline.CheckAddressAsync(request, Route);
        });

        Task Route(HttpContext request)
        {
            if (attempts == 1 && early) Change();
            Match(request, _store.Current.Active);
            return _pipeline.FindSiteAsync(request, routed =>
            {
                var destination = new DestinationState("http://127.0.0.1:8080");
                routed.Features.Set<IReverseProxyFeature>(new ReverseProxyFeature
                {
                    AllDestinations = [destination], AvailableDestinations = [destination],
                });
                if (attempts == 1 && !early) Change();
                return _pipeline.CheckRulesAsync(routed, allowed => _pipeline.LimitRequestsAsync(allowed,
                    limited => _pipeline.InspectRequestAsync(limited, Dispatch)));
            });
        }

        void Change()
        {
            ChangeAccess(revoke);
            Publish();
        }

        async Task Dispatch(HttpContext request)
        {
            dispatches++;
            var proxy = request.GetReverseProxyFeature();
            proxy.ProxiedDestination = Assert.Single(proxy.AvailableDestinations);
            using var copy = new MemoryStream();
            await request.Request.Body.CopyToAsync(copy, TestContext.Current.CancellationToken);
            Assert.Equal(original.ToArray(), copy.ToArray());
            request.Response.StatusCode = 503; // A backend 503 must never initiate another rematch.
        }

        Assert.Equal(2, attempts);
        Assert.Equal(revoke ? 0 : 1, dispatches);
        var row = Recorded(revoke ? TrafficResult.Refused : TrafficResult.Forwarded);
        if (revoke)
        {
            Assert.Equal(403, row.Status);
            Assert.Equal(TrafficDenial.AddressList, row.DenialReason);
            Assert.Equal("", row.Site);
            Assert.Equal(0, row.Received);
            Assert.Empty(_monitor.TuningReport().Entries);
        }
        else
        {
            Assert.Equal(503, row.Status);
            Assert.Equal(original.Length, row.Received);
            Assert.Equal(_store.Current.Version, row.WafVersion);
            Assert.Equal(1, Assert.Single(_monitor.TuningReport().Entries).WouldBlock);
        }
    }

    [Fact]
    public async Task A_partial_rule_keeps_healthy_order_and_only_allowed_retry_candidates()
    {
        var site = TestProxy.Site("portal", "http://127.0.0.1:8080", "http://127.0.0.1:8081", "http://127.0.0.1:8082");
        var first = new DestinationState(site.Servers[0].Address);
        var blocked = new DestinationState(site.Servers[1].Address);
        var last = new DestinationState(site.Servers[2].Address);
        var snapshot = _store.Current;
        var config = snapshot.Config with
        {
            Sites = [site],
            Rules = [new() { Name = "Maintenance", Servers = [blocked.DestinationId] }],
        };
        Assert.Empty(_store.Save(config, snapshot.Version).Problems);

        await CheckAsync([first, blocked, last], [first, last], reuseCandidates: true);
        await CheckAsync([last, blocked, first], [last, first]);
        await CheckAsync([blocked, last], [last]);
        await CheckAsync([blocked], [first, last]); // No eligible healthy server, fall back within the rule.

        async Task CheckAsync(DestinationState[] available, DestinationState[] expected, bool reuseCandidates = false)
        {
            var note = new RequestNote(_store.Current) { Site = site.Name, Settings = site, Path = new("/submit", "/submit") };
            var proxy = new ReverseProxyFeature { AllDestinations = [first, blocked, last], AvailableDestinations = available };
            _context.Features.Set(note);
            _context.Features.Set<IReverseProxyFeature>(proxy);
            var dispatched = false;
            await _pipeline.CheckRulesAsync(_context, _ =>
            {
                dispatched = true;
                return Task.CompletedTask;
            });
            Assert.True(dispatched);
            Assert.Collection(note.Candidates, item => Assert.Same(first, item), item => Assert.Same(last, item));
            Assert.Equal(expected.Length, proxy.AvailableDestinations.Count);
            for (var i = 0; i < expected.Length; i++)
            {
                Assert.Same(expected[i], proxy.AvailableDestinations[i]);
            }
            if (reuseCandidates) Assert.Same(note.Candidates, proxy.AvailableDestinations);
        }
    }

    private Task ApplyAddressCheckAsync() => _pipeline.RecordAsync(_context, request =>
        _pipeline.CheckAddressAsync(request, _ => throw new InvalidOperationException("Unpublished route used.")));

    [Fact]
    public async Task A_revoked_peer_on_a_reused_connection_is_refused_while_routes_are_pending()
    {
        ChangeAccess(revoke: true);
        await ApplyAddressCheckAsync();
        var row = Recorded(TrafficResult.Refused);
        Assert.Equal(403, row.Status);
        Assert.Equal(TrafficDenial.AddressList, row.DenialReason);
        Assert.Equal("close", _context.Response.Headers.Connection.ToString());
    }

    [Fact]
    public async Task A_stalled_publication_returns_a_bounded_reload_response()
    {
        ChangeAccess(revoke: false);
        await ApplyAddressCheckAsync().WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        var row = Recorded(TrafficResult.Reloading);
        Assert.Equal(503, row.Status);
        Assert.Empty(row.Site);
        Assert.Equal("no-store", _context.Response.Headers.CacheControl.ToString());
    }

    [Fact]
    public async Task A_visitor_can_leave_while_waiting_for_a_new_route()
    {
        using var visitor = new CancellationTokenSource();
        _context.RequestAborted = visitor.Token;
        ChangeAccess(revoke: false); // Hold the matching route publication.
        var pending = ApplyAddressCheckAsync();
        Assert.False(pending.IsCompleted);
        await visitor.CancelAsync();
        await pending;
        Assert.Equal(0, Recorded(TrafficResult.VisitorLeft).Status);
    }

    [Fact]
    public async Task A_persistently_stale_endpoint_stops_after_three_rematches()
    {
        var stale = _store.Current.Active;
        ChangeAccess(revoke: false);
        Publish();
        var attempts = 0;
        await _pipeline.RecordAsync(_context, request => _pipeline.CheckAddressAsync(request, allowed =>
        {
            Assert.InRange(++attempts, 1, 4);
            Match(allowed, stale);
            return _pipeline.FindSiteAsync(allowed, _ => throw new InvalidOperationException("Stale route used."));
        }));

        Assert.Equal(4, attempts);
        var row = Recorded(TrafficResult.Reloading);
        Assert.Equal(503, row.Status);
        Assert.Equal("", row.Site);
        Assert.Equal("", row.Server);
        Assert.Equal("no-store", _context.Response.Headers.CacheControl.ToString());
        Assert.Empty(_monitor.TuningReport().Entries);
    }
}
