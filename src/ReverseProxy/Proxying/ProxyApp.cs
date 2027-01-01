using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Tls;
using ReverseProxy.Traffic;
using Yarp.ReverseProxy;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Health;
using Yarp.ReverseProxy.LoadBalancing;
using Yarp.ReverseProxy.Model;

namespace ReverseProxy.Proxying;

/// <summary>
/// The web server that visitors talk to. It knows nothing about the admin page,
/// which runs in a web server of its own (<see cref="Admin.AdminApp"/>).
/// </summary>
internal sealed class ProxyApp : IAsyncDisposable
{
    /// <summary>A server that is switched off doesn't refuse connections, it just doesn't answer. Move on quickly.</summary>
    public static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(5);

    private readonly WebApplication _app;
    private readonly RoutePublication _publication;
    private readonly ConfigStore _store;

    public ProxyApp(Port http, Port https, ConfigStore store, CertificateCatalog certificates, TrafficMonitor monitor,
        TrafficLog trafficLog, RefusedClients refused, TimeProvider time, ILoggerFactory loggerFactory,
        Action<SocketsHttpHandler>? configureTransport = null)
    {
        _store = store;
        var active = store.Current.Active;
        var routes = new InMemoryConfigProvider(active.Routes, active.Clusters, active.Revision);
        _publication = new RoutePublication(store, time, next => routes.Update(next.Routes, next.Clusters, next.Revision));
        var readiness = new RouteReadiness();
        readiness.Reported += _publication.Report;

        var builder = EmbeddedWebServer.CreateBuilder(loggerFactory);
        var services = builder.Services;
        services.AddSingleton(store);
        services.AddSingleton(monitor);
        services.AddSingleton(trafficLog);
        services.AddSingleton(time);
        services.AddSingleton(https);
        services.AddSingleton<ProxyPipeline>();
        services.AddSingleton<RequestLimit>();
        services.AddSingleton<ServerRetry>();
        services.AddSingleton<ServerHealth>();
        services.AddSingleton<IProbingRequestFactory, HealthProbe>();
        services.AddSingleton<IActiveHealthCheckPolicy>(provider => provider.GetRequiredService<ServerHealth>());
        services.AddSingleton<IPassiveHealthCheckPolicy>(provider => provider.GetRequiredService<ServerHealth>());
        services.AddSingleton<IClusterChangeListener, CheckChangedSites>();
        services.AddSingleton<ILoadBalancingPolicy, FirstAvailablePolicy>();
        services.AddSingleton<MatcherPolicy, SiteHostPolicy>();
        services.AddSingleton<IProxyConfigProvider>(routes);
        services.AddSingleton(readiness);
        services.AddSingleton<IConfigChangeListener>(provider => provider.GetRequiredService<RouteReadiness>());
        services.Configure<KeyManagementOptions>(options => options.XmlRepository = new KeysInMemory());
        services.AddSingleton<IForwarderHttpClientFactory>(provider =>
            new ProxyClients(provider.GetRequiredService<ILogger<ForwarderHttpClientFactory>>(), configureTransport));
        services.AddReverseProxy().AddTransforms(ForwardingTransforms.Apply);

        var admission = new ConnectionAdmission(store, monitor, trafficLog, refused, time);
        var tls = new CertificateSelection(store, certificates);
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Limits.MaxRequestBodySize = null; // Optional per-site upload limits run after routing.
            kestrel.Limits.MaxRequestLineSize = 16 * 1024;
            kestrel.Limits.MaxRequestHeadersTotalSize = 64 * 1024;
            kestrel.RequestHeaderEncodingSelector = _ => Encoding.Latin1;
            kestrel.ResponseHeaderEncodingSelector = _ => Encoding.Latin1;
            kestrel.Listen(http, listen =>
            {
                listen.Protocols = HttpProtocols.Http1;
                listen.Use(next => connection => admission.AdmitAsync(connection, next, http));
            });
            kestrel.Listen(https, listen =>
            {
                listen.Use(next => connection => admission.AdmitAsync(connection, next, https));
                listen.UseHttps(new TlsHandshakeCallbackOptions { OnConnection = context => ValueTask.FromResult(tls.Select(context.ClientHelloInfo)) });
            });
        });

        _app = builder.Build();
        var pipeline = _app.Services.GetRequiredService<ProxyPipeline>();
        _app.Use(pipeline.RecordAsync);
        _app.Use(pipeline.CheckAddressAsync);
        _app.UseRouting();
        _app.Use(pipeline.FindSiteAsync);
        _app.MapReverseProxy(proxy =>
        {
            proxy.Use(pipeline.CheckRulesAsync);
            proxy.Use(pipeline.LimitRequestsAsync);
            proxy.Use(pipeline.InspectRequestAsync);
            proxy.Use(_app.Services.GetRequiredService<ServerRetry>().TryServersAsync);
            proxy.UseSessionAffinity();
            proxy.UseLoadBalancing();
            proxy.UsePassiveHealthChecks();
        });
    }

    /// <summary>The state of every server of a site, by address.</summary>
    public IReadOnlyDictionary<string, ServerState> ServersOf(string site)
    {
        var health = _app.Services.GetRequiredService<ServerHealth>();
        return _app.Services.GetRequiredService<IProxyStateLookup>().TryGetCluster(site, out var cluster)
            ? cluster.Destinations.ToDictionary(pair => pair.Key, pair => health.StateOf(cluster, pair.Value), StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, ServerState>();
    }

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _store.Changed += _publication.Apply;
        return _app.StartAsync(cancellationToken);
    }

    /// <summary>Stops taking new connections and gives open requests until the token is cancelled to finish.</summary>
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        _store.Changed -= _publication.Apply;
        _publication.Dispose();
        await _app.StopAsync(cancellationToken);
    }

    public ValueTask DisposeAsync()
    {
        _store.Changed -= _publication.Apply;
        _publication.Dispose();
        return _app.DisposeAsync();
    }

    private sealed class ProxyClients(ILogger<ForwarderHttpClientFactory> logger, Action<SocketsHttpHandler>? configureTransport)
        : ForwarderHttpClientFactory(logger)
    {
        protected override void ConfigureHandler(ForwarderHttpClientContext context, SocketsHttpHandler handler)
        {
            base.ConfigureHandler(context, handler);
            ConfigureClient(handler);
            // Integration hosts can supply isolated name resolution and a process-local test trust store.
            configureTransport?.Invoke(handler);
        }

        protected override HttpMessageHandler WrapHandler(ForwarderHttpClientContext context, HttpMessageHandler handler) =>
            new HealthProbe.ProbeHandler(base.WrapHandler(context, handler));
    }

    internal static void ConfigureClient(SocketsHttpHandler handler)
    {
        handler.ConnectTimeout = ConnectTimeout;
        // Look the server's name up again now and then, in case it has moved.
        handler.PooledConnectionLifetime = TimeSpan.FromMinutes(10);
    }

    public RouteStatus RouteStatus(ConfigSnapshot snapshot) => _publication.Status(snapshot);

    /// <summary>
    /// YARP can encrypt sticky-session cookies and creates keys for that at every start. This program uses
    /// the plain kind, so there is no reason to leave keys behind on the disk.
    /// </summary>
    private sealed class KeysInMemory : IXmlRepository
    {
        private readonly List<XElement> _keys = [];

        public IReadOnlyCollection<XElement> GetAllElements() => [.. _keys];

        public void StoreElement(XElement element, string friendlyName) => _keys.Add(element);
    }
}
