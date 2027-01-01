# HyProxy architecture

[ReverseProxy.slnx](../ReverseProxy.slnx) contains a .NET application and its test project. HyProxy ships as one self-contained Windows x64 executable. [Program.cs](../src/ReverseProxy/Program.cs) delegates to [CommandLine](../src/ReverseProxy/CommandLine.cs), which selects an offline command or runs the proxy in a console or as a Windows service.

## Two web hosts

[ProxyServer](../src/ReverseProxy/Hosting/ProxyServer.cs) owns both hosts, listener changes and background tasks. It waits for inspection preparation, starts the public proxy and then the dashboard. Shutdown drains the hosts before stopping the watchers and traffic writer. [ServiceLifecycleTests](../tests/ReverseProxy.Tests/ServiceLifecycleTests.cs) cover interrupted startup and shutdown.

- [ProxyApp](../src/ReverseProxy/Proxying/ProxyApp.cs) owns the public HTTP and HTTPS pipeline. Connection admission precedes TLS certificate selection.
- [AdminApp](../src/ReverseProxy/Admin/AdminApp.cs) listens on IPv4 and IPv6 loopback. It checks the Host header and enforces API sessions before routing. Register relative paths on the [admin API group](../src/ReverseProxy/Admin/AdminApi.cs). Only `GET /api/hello` and `POST /api/sign-in` accept anonymous API calls. Update the endpoint inventory in [AdminPageTests](../tests/ReverseProxy.Tests/AdminPageTests.cs) with each route change.

## One visitor request

[ProxyPipeline](../src/ReverseProxy/Proxying/ProxyPipeline.cs) checks the direct peer and global country policy even on reused connections. Routing selects the site. Site country checks, loop detection and HTTPS redirects precede destination filtering by [access rules](../src/ReverseProxy/Access/RuleSet.cs).

A stale routing revision can trigger a [rematch](../tests/ReverseProxy.Tests/RouteRematchTests.cs) only before charging quota, inspecting the request or dispatching it. Rate limiting and [WAF inspection](../src/ReverseProxy/Proxying/ProxyPipeline.Waf.cs) run once. [ServerRetry](../src/ReverseProxy/Proxying/ServerRetry.cs) wraps affinity, balancing and passive health checks for each backend attempt.

[TrafficMonitor](../src/ReverseProxy/Traffic/TrafficMonitor.cs) samples completed rows and counters together. [TrafficLog](../src/ReverseProxy/Traffic/TrafficLog.cs) queues CSV writes separately and counts lost rows. Dashboard rows omit queries. CSV can include permitted parameter names when enabled. Keep WAF findings redacted in both.

## Settings and routing revisions

1. [ConfigCheck](../src/ReverseProxy/Config/ConfigCheck.cs) validates and normalizes settings. Offline operations review can stop here. [ConfigCandidate](../src/ReverseProxy/Config/ConfigSnapshot.cs) computes the content version from the bytes intended for disk.
2. [ConfigStore](../src/ReverseProxy/Config/ConfigStore.cs) reconciles disk edits and checks versions before saving. Identical healthy saves preserve the running policies. Damaged files still need repair. [Followers](sync.md) keep local listeners. Credentials stay local.
3. Before replacing changed settings, the store builds runtime state. [YarpRouteBuilder](../src/ReverseProxy/Proxying/YarpRouteBuilder.cs) translates sites into routes and clusters. [Restoring an older version](../tests/ReverseProxy.Tests/ConfigActivationTests.cs) creates a fresh routing revision.
4. [ConfigPublisher](../src/ReverseProxy/Config/ConfigPublisher.cs) queues changes under the writer lock and notifies listeners and [route publication](../src/ReverseProxy/Proxying/RoutePublication.cs) outside it in commit order. [Rule comparisons](../src/ReverseProxy/Config/RuleChanges.cs) preserve repeated names. The event summarizes edits while previews and audits track changed positions.

## Verification

Use the [development checks](../README.md#development-checks) for both platforms. [verify.ps1](../tests/scripts/verify.ps1) runs individual suites and returns validated TRX counts with `-Suite DotNet -PassThru`. [package.ps1](../scripts/package.ps1) builds the Windows package.

Rebuild after editing [dashboard assets](../src/ReverseProxy/Admin/Ui). Check the served files against the source and run the [browser smoke tests](../tests/ui/smoke.py). The settings audit, rule targets and full navigation journey each use isolated data.

The [local Windows driver](../tests/scripts/verify-windows.ps1) returns the verified test package identity. [CI](../.github/workflows/verify.yml) runs candidate qualification separately, archives the measurement evidence and enforces startup and size limits.

Compare builds using the same [versioned candidate fixtures](../tests/windows-candidate/README.md#versioned-fixtures). The [historical pilot](../tests/windows-pilot/README.md) runs separately from a sparse checkout against pinned application source.
