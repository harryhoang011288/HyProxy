---
name: hyproxy-proxy
description: Change HyProxy's public request handling, including YARP routing, access checks, destination selection, retries, forwarding, backend TLS, traffic recording and query privacy.
---

# Change request handling

Start with `src/ReverseProxy/Proxying/ProxyApp.cs`. Trace one request from connection admission to the backend and back. Identify where the behavior should run once per connection, once per request or once per forwarding attempt.

Follow the live order in `ProxyPipeline`. Check the connection IP, request IP and global country, then route by host and path. Check the site's country list before loop detection and HTTPS redirection. For requests that continue, filter destinations by rule and charge the rate limit once. Each forwarding attempt then applies affinity, balancing and passive health checks.

## Preserve the relevant boundaries

- **Admission and routing.** `ConnectionAdmission` filters addresses before TLS. `ProxyPipeline.CheckAddressAsync` also checks each request so a revoked client on an existing connection loses access. Host specificity takes precedence over path length. Keep `Config/ActiveConfig.PreviewAccess` consistent with the live site and destination decisions.
- **Country checks.** Use the normalized direct peer for country lookup on every request, even when filtering is off. Ignore forwarded client headers. Check the global list after the address check and before routing. In `FindSiteAsync`, check the matched site before redirects and rules. Both active checks must pass. Unknown locations fail each active check. See `$hyproxy-country` for groups, previews and reloads.
- **Access.** Use `Access/RequestPath` and `RuleSet` for the two path interpretations. A block can match either path. An allow must cover both. Keep disabled and rule-blocked servers out of every attempt, including when all eligible servers appear unhealthy.
- **Reload.** Read the request's settings from `RequestNote`. Preserve the route revision check in `FindSiteAsync` and the snapshot check in `CheckRulesAsync`. Bind YARP readiness to the applied `ActiveConfig.Revision`, including an empty route table. A stale selection can restart at the direct-peer check within the shared one-second wait and three-rematch limits. Start with a fresh note, endpoint, route values and proxy feature. Never restart after quota, inspection, body consumption or dispatch. Return 503 if routes cannot be reconciled. Classify that response as `reloading` and count it separately in each traffic window. Leave early mismatches without a site. Keep upstream 503s as `forwarded` and other proxy errors as `serverError`. Once forwarding starts, keep transforms and log preferences on the captured snapshot.
- **Route recovery.** Keep retries of failed route publication in `RoutePublication`, separate from request rematching. Retry only the current route revision, cancel on stop or supersession, and preserve policy state and history. Check Settings and `RouteRecoveryTests` for exhaustion and recovery.
- **Listeners and names.** Redirect only to HTTPS bound on the incoming interface. Test startup, busy ports, partial moves and swaps. Verify that diagnostic polling leaves a restored listener open after a failed same-port move. Simulate a failed sharing check, recovery and an endpoint change. Confirm that redirects honor known conflicts on the current socket and busy ports keep retrying. Compare Unicode and ASCII names through `HostPattern.CanonicalHost`, preview, TLS and live routing.
- **Backend TLS.** Require platform certificate and hostname verification for forwarding, probes and the dashboard server test. Legacy `acceptAnyCertificate` settings remain readable and never relax trust. The test API rejects an explicit request to bypass verification. When the legacy flag changes, discard stale probe results and recheck immediately if enabled.
- **Health.** Keep the dashboard test and YARP request factory together in `HealthProbe`. Include changes of probe identity in cluster settings and test immediate rechecks with a long interval. Exercise failover with a mix of healthy, unhealthy and disabled destinations. Compare active and passive state with events 200 and 201 throughout the outage and recovery. With checks off, verify that a fresh response restores reachability and stale completions leave newer transitions intact. Preserve the YARP retry period even when every server is down.
- **Dispatch.** Rule filtering and rate limiting run outside `ServerRetry`. Affinity, balancing and passive health checks run inside it. Register a new balancing policy in `ProxyApp` and map it in `YarpRouteBuilder.ToCluster`. Select from YARP's eligible destinations.
- **WAF integration.** Use `$hyproxy-waf` for request inspection. Keep `InspectRequestAsync` once per request between `LimitRequestsAsync` and `ServerRetry.TryServersAsync`. Preserve the forwarded bytes and verify that a blocked request reaches no destination.
- **Retries.** Use `ServerRetry.IsSafeToRepeat` and `Failure` to distinguish a failed connection from an uncertain outcome after dispatch. Preserve the body check, cancellation and response-start guards. Reset per-attempt response, error and affinity state before trying another server.
- **Transforms.** Check `ForwardingTransforms` alongside `Config/HeaderValidation.cs` for header changes. Preserve original URL handling, WebSocket upgrades, loop detection and the Windows sign-in refusal.

## Record traffic safely

- In `Proxying/ByteCounter.cs`, count only completed response stream writes. Use `ByteCounterTests` for pending, cancelled and failed writes, and `ForwardingTests` for HTTP and WebSockets. Check allocations on the synchronously completed `ValueTask` path. Byte totals cannot prove that a client received the response.
- Keep dashboard history free of query strings. In `RecordAsync`, use the captured log settings. Only opted-in CSV files may include simple parameter names from `name=value` pairs. Use `WithParameterNames` to omit values and bare fragments. Preserve the query sent to the backend and the spreadsheet formula safeguards in `TrafficLog`.
- Set `TrafficRecord.DenialReason` for address, global country, site country, rule, rate-limit and WAF blocking decisions. Leave it unset for backend errors. Global country denials have no site. Site denials identify the matched site. Record the peer country even when filtering is off and keep unknown locations in traffic totals.

- Check CSV rotation and total retention together with continuous rows and a live budget reduction. Account for buffered UTF-8 bytes and protect unrelated files. Test a missing folder, a locked current part and gaps before the last part. Leave rows queued until opening succeeds. Never replay possible partial writes. Check the shutdown counters and verify the exact row order after recovery.

## Demonstrate the change

Use `TestProxy` and `TestBackend` in `tests/ReverseProxy.Tests`. Assert what reached each backend as well as the client response. For access changes compare the preview with real requests. For retries count backend calls and check the logged outcome. For reloads hold one request open across a change, then send a second request. See `RuntimeTests.cs` for examples.

Use `CountryTests` and `InFlightCountryTests` for reused connections, redirect order and in-flight requests. Check backend trust, name selection and delayed probes with `HttpsTests`, `SharedHttpsTests` and `HealthCheckTests`. Verify query privacy and denial reporting in `ForwardingTests`, `TrafficLogTests` and `TrafficCountryTests`.
