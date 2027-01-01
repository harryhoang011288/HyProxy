using ReverseProxy.Access;
using ReverseProxy.Config;
using ReverseProxy.Hosting;
using ReverseProxy.Proxying;
using ReverseProxy.Tls;
using ReverseProxy.Traffic;

namespace ReverseProxy.Admin;

/// <param name="Level">"error": something doesn't work. "warning": it will, or it might. "info": good to know.</param>
/// <param name="Page">The page of the admin site where it can be fixed, or empty.</param>
public sealed record Notice(string Level, string Text, string Page)
{
    public string? Section { get; init; }
}

/// <summary>Everything that needs the administrator's attention, worst first.</summary>
internal static class Notices
{
    public static IReadOnlyList<Notice> Find(ProxyServer server, DateTimeOffset now, ConfigSnapshot? snapshot = null,
        RouteStatus? routes = null, SiteHealth[]? health = null)
    {
        var errors = new List<Notice>();
        var warnings = new List<Notice>();
        var infos = new List<Notice>();
        snapshot ??= server.Store.Current;
        routes ??= server.Proxy.RouteStatus(snapshot);
        var config = snapshot.Config;
        if (routes.State == "failed")
        {
            errors.Add(new Notice("error", "Route updates failed and automatic retries have stopped. Visitors may receive HTTP 503. Check the route status in Settings.", "settings") { Section = "routes" });
        }
        else if (routes.State == "retrying" || routes is { State: "pending", PendingMilliseconds: >= 1000 })
        {
            warnings.Add(new Notice("warning", "The new routes are still pending. Visitors may receive HTTP 503 until the routes are ready.", "settings") { Section = "routes" });
        }

        if (CountryDatabase.Version.Problem is { } databaseError)
        {
            errors.Add(new Notice("error", databaseError, "settings"));
        }

        warnings.AddRange(snapshot.Active.CountryWarnings.Select(message => new Notice("warning", message, "access")));

        foreach (var port in server.Ports)
        {
            if (port.Problem is { } problem)
            {
                var instead = port.Open is { } open ? $" {port.Name} is still using port {open.Port}." : $" {port.Name} is not available until this is solved.";
                errors.Add(new Notice("error", $"{problem}{instead}", "settings"));
            }
            if (port.Warning is { } warning)
            {
                warnings.Add(new Notice("warning", warning, "settings"));
            }
        }

        if (server.Store.FileError is { } fileError)
        {
            errors.Add(new Notice("error", $"config.json was changed, but can't be used, so the earlier settings stay in force. {fileError}", ""));
        }

        if (server.Store.RecoveryCopyPending)
        {
            warnings.Add(new Notice("warning", "The local recovery copy may be missing or out of date. Check disk space and file permissions. HyProxy will retry automatically.", "settings") { Section = "history" });
        }

        if (server.TrafficLog.Problem is { } logProblem)
        {
            errors.Add(new Notice("error", $"The traffic log can't be written: {logProblem}", "settings"));
        }

        if (server.TrafficLog.Retention is { Problem: true } retention)
        {
            warnings.Add(RetentionWarning(retention));
        }

        if (server.Certificates.StoreError is { } storeError)
        {
            errors.Add(new Notice("error", $"The Windows certificate store can't be read: {storeError}", "certificates"));
        }

        foreach (var (site, states) in health ?? SiteHealth.Capture(server, config))
        {
            if (site.AcceptAnyCertificate)
            {
                warnings.Add(new Notice("warning",
                    $"{site.Name} still has acceptAnyCertificate enabled. HyProxy now verifies every HTTPS backend certificate. Check the servers and save this site to clear the old setting.", "sites"));
            }

            var down = 0;
            var windowsSignIn = false;
            foreach (var state in states.Values)
            {
                if (state.State == "down") down++;
                windowsSignIn |= state.AsksForWindowsSignIn;
            }

            if (down > 0 && down == states.Count)
            {
                errors.Add(new Notice("error", $"{site.Name}: {(down == 1 ? "its server is down" : "all servers are down")}.", "sites"));
            }
            else if (down > 0)
            {
                warnings.Add(new Notice("warning", $"{site.Name}: {down} of {states.Count} servers {(down == 1 ? "is" : "are")} down. The others are taking over.", "sites"));
            }

            if (windowsSignIn)
            {
                warnings.Add(new Notice("warning", $"{site.Name} asks for Windows sign-in (NTLM or Kerberos), which can't pass through this proxy.", "sites"));
            }
        }

        if (config.Listen.HttpsPort is not null)
        {
            var hosts = config.Sites.SelectMany(site => site.Hosts.Where(host => host != "*").Select(host => (Name: host, site.RedirectToHttps)))
                .Select(host => (host.Name, host.RedirectToHttps, Certificate: server.Certificates.Find(host.Name))).ToList();
            errors.AddRange(hosts.Where(host => host.Certificate is null && host.RedirectToHttps).Select(host => host.Name).Distinct()
                .Select(name => new Notice("error", $"Visitors of {name} are sent to HTTPS, but the certificate store has no valid certificate for that name.", "certificates")));
            warnings.AddRange(hosts.Where(host => host.Certificate is not null && CertificateExpiry.ExpiresSoon(host.Certificate, now)).GroupBy(host => host.Certificate!, host => host.Name)
                .Select(group => new Notice("warning", $"The certificate for {string.Join(", ", group.Distinct())} expires on {group.Key.Certificate.NotAfter:yyyy-MM-dd}.", "certificates")));
        }

        if (server.TrafficLog.Dropped > 0)
        {
            warnings.Add(new Notice("warning", $"{server.TrafficLog.Dropped} requests are missing from the traffic log, because the disk could not keep up.", "settings"));
        }

        if (server.TrafficLog.WriteFailures > 0)
        {
            warnings.Add(new Notice("warning", $"{server.TrafficLog.WriteFailures} traffic records could not be confirmed written to disk.", "settings"));
        }

        if (config.Sites.Count > 0 && config.AllowedClients.Count == 0)
        {
            warnings.Add(new Notice("warning", "The allowed IP list is empty. No visitor can connect to any website.", "access"));
        }
        else if (config.Sites.Count > 0 && config.AllowedClients.All(entry => entry is "127.0.0.1" or "::1"))
        {
            infos.Add(new Notice("info", "Only this server itself can connect to the proxy. Add the addresses of your visitors to let them in.", "access"));
        }

        return [.. errors, .. warnings, .. infos];
    }

    internal static Notice RetentionWarning(RetentionStatus status)
    {
        var problem = status.ScanFailed
            ? "Traffic log retention could not be checked. Check the log folder and permissions."
            : $"HyProxy could not delete {status.BlockedFiles} traffic log file{(status.BlockedFiles == 1 ? "" : "s")} ({status.BlockedBytes:N0} bytes). Check file locks and permissions.";
        var last = status.LastSuccess is { } time
            ? $"The last successful check was at {time.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC."
            : "No successful check since startup.";
        return new Notice("warning", $"{problem} {last} HyProxy will retry automatically.", "settings") { Section = "log" };
    }
}
