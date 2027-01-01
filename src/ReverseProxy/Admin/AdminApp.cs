using System.Reflection;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ReverseProxy.Config;
using ReverseProxy.Hosting;

namespace ReverseProxy.Admin;

/// <summary>The web server behind the admin page. It only ever listens on localhost.</summary>
internal sealed class AdminApp : IAsyncDisposable
{
    private readonly WebApplication _app;

    public AdminApp(ProxyServer server, Port ipv4, Port ipv6, AdminPassword password, TimeProvider time, ILoggerFactory loggerFactory)
    {
        var builder = EmbeddedWebServer.CreateBuilder(loggerFactory);
        builder.Services.Configure<JsonOptions>(options =>
        {
            var source = ConfigJson.Options;
            var target = options.SerializerOptions;
            target.AllowDuplicateProperties = source.AllowDuplicateProperties;
            target.UnmappedMemberHandling = source.UnmappedMemberHandling;
            target.RespectNullableAnnotations = source.RespectNullableAnnotations;
            target.RespectRequiredConstructorParameters = true;
            target.NumberHandling = source.NumberHandling;
            foreach (var converter in source.Converters)
            {
                target.Converters.Add(converter);
            }
        });
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Limits.MaxRequestBodySize = 5 * 1024 * 1024;
            kestrel.Listen(ipv4, _ => { });
            kestrel.Listen(ipv6, _ => { });
        });

        _app = builder.Build();
        var audit = new AdminAudit(server.Paths, time, loggerFactory.CreateLogger<AdminAudit>());
        var accounts = new AccountApi(password, new AdminSessions(password, time), audit, loggerFactory.CreateLogger<AccountApi>());
        _app.Use(async (context, next) =>
        {
            // A website elsewhere could point its own name at 127.0.0.1 to get at this page.
            // The browser then sends that name, not localhost.
            if (context.Request.Host.Host is not ("localhost" or "127.0.0.1" or "[::1]"))
            {
                context.Response.StatusCode = StatusCodes.Status421MisdirectedRequest;
                return;
            }

            var headers = context.Response.Headers;
            headers.ContentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
            headers.XContentTypeOptions = "nosniff";
            headers["Referrer-Policy"] = "no-referrer";
            // Challenge even unknown API paths before routing or binding request bodies.
            if (context.Request.Path.StartsWithSegments(AdminApi.Prefix))
            {
                headers.CacheControl = "no-store";
                if (!accounts.IsAuthorized(context))
                {
                    context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    return;
                }
            }

            await next(context);
        });
        _app.UseRouting();
        new AdminApi(server, time, accounts).Map(_app.MapGroup(AdminApi.Prefix));
        foreach (var (path, file) in LoadFiles())
        {
            _app.MapGet(path, (HttpContext context) => file.SendAsync(context));
        }
    }

    internal IEnumerable<Endpoint> Endpoints => ((IEndpointRouteBuilder)_app).DataSources.SelectMany(source => source.Endpoints);

    public Task StartAsync(CancellationToken cancellationToken) => _app.StartAsync(cancellationToken);

    public Task StopAsync(CancellationToken cancellationToken) => _app.StopAsync(cancellationToken);

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    /// <summary>The page's own files are built into the program.</summary>
    private static IEnumerable<(string Path, EmbeddedFile File)> LoadFiles()
    {
        const string folder = "ui/";
        var assembly = Assembly.GetExecutingAssembly();
        foreach (var name in assembly.GetManifestResourceNames().Where(name => name.StartsWith(folder, StringComparison.Ordinal)))
        {
            using var stream = assembly.GetManifestResourceStream(name)!;
            using var content = new MemoryStream();
            stream.CopyTo(content);
            var file = new EmbeddedFile(content.ToArray(), Path.GetExtension(name) switch
            {
                ".html" => "text/html; charset=utf-8",
                ".js" => "text/javascript; charset=utf-8",
                ".css" => "text/css; charset=utf-8",
                ".txt" => "text/plain; charset=utf-8",
                ".svg" => "image/svg+xml",
                _ => "application/octet-stream",
            });
            yield return (name == "ui/index.html" ? "/" : "/" + name[folder.Length..], file);
        }
    }

    private sealed class EmbeddedFile(byte[] content, string type)
    {
        private readonly string _tag = $"\"{Convert.ToHexStringLower(SHA256.HashData(content))[..16]}\"";

        public Task SendAsync(HttpContext context)
        {
            // The browser asks every time but only downloads again after an update of the program.
            context.Response.Headers.CacheControl = "no-cache";
            context.Response.Headers.ETag = _tag;
            if (context.Request.Headers.IfNoneMatch == _tag)
            {
                context.Response.StatusCode = StatusCodes.Status304NotModified;
                return Task.CompletedTask;
            }

            context.Response.ContentType = type;
            context.Response.ContentLength = content.Length;
            return context.Response.Body.WriteAsync(content).AsTask();
        }
    }
}
