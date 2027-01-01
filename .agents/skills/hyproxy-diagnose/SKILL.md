---
name: hyproxy-diagnose
description: Investigate HyProxy Windows service, port, TLS, access denial, country database, upstream, configuration reload, logging or synchronization problems using read-only local evidence.
---

# Diagnose HyProxy

Start with the symptom, time window and affected instance. Distinguish an installed service from a foreground instance with its own `--data` folder. Run the helper from the repository root on the affected machine, or supply the local data folder to inspect a copy.

```powershell
$diagnose = '.agents/skills/hyproxy-diagnose/scripts/diagnose.ps1'
& $diagnose | ConvertTo-Json -Depth 4
& $diagnose -DataPath 'C:\Cases\ProxyCopy' | ConvertTo-Json -Depth 4
```

The default reads the standard data folder, service status, service-owned listeners and up to 20 recent Application events. `-DataPath` skips the machine checks. Neither mode contacts backends. Add `-ProxyPath` pointing to a **trusted** matching `ReverseProxy.exe` to run its `check` command. This validates the file on disk. Running traffic can still use an earlier configuration. Never execute a binary found inside an untrusted case folder.

The backup summary counts names recognized by `ConfigHistory`. The [traffic log](../../../README.md#traffic-log) summary counts daily files named `traffic-yyyy-MM-dd.csv` with a valid date and numbered parts from `-2.csv` through `-2147483647.csv`, without leading zeros. Both summaries include hidden files, skip file links and report `UnexpectedType` for linked directories. `LatestUtc` is the most recent modification time among the selected files. A name and timestamp cannot establish file integrity or confirm that recent traffic reached disk.

For a local [monitoring check](../../../README.md#collect-events-and-test-the-alert-route), use `& .\scripts\check-monitoring.ps1 -LookbackMinutes 5 | ConvertTo-Json -Depth 4`. A failed or truncated query requires investigation. Use `-TestAlert` only for a synthetic collector report. For [plan comparisons](../../../README.md#review-each-node-against-an-approved-plan) use a trusted matching executable, approved per-node plan and closed CSV parts. Keep credential files on the node.

For `review-operations`, add `--strict-sample` to inspect a dedicated directory of daily files and numbered parts. Check for reparse points, renamed archives, byte-identical files or sites from a different settings revision. Keep repeated requests. Verify coverage across part gaps using the source logs. If `administratorsMatch` is false, distinguish `ownerRecord` and `namedRecord` format or access failures from `rosterMismatch`. Record structure cannot prove a successful sign-in. Report only the category.

## Trace public requests

Compare the **Traffic** result, denial reason and destination with the time of the incident. A forwarded response can carry the same status as a proxy failure. Use the directly connected client address observed by HyProxy. Forwarded headers do not identify the peer for access checks.

1. Check the IP allowlist. HyProxy closes a denied new connection before TLS or HTTP. A revoked address on a reused connection gets 403 (`addressList`). If the client reports “connection refused”, check for a listener on the requested address and port.
2. Check the global country list (`globalCountry`), then host and path selection (404 if unmatched), then the site's country list (`siteCountry`). A country must pass each enabled list, including its groups. Unknown locations, including private and loopback addresses, fail any enabled check with 403.
3. Check for a destination leading back to this proxy (508, event 211), then HTTPS redirects. A redirect requires an open HTTPS listener on the incoming interface.
4. Check the first matching rule per server (403 for `accessRule`), then the per-site, per-IP request limit (429 for `rateLimit`). Check `Retry-After` against the next UTC minute. Clients sharing a peer IP share quota on that proxy.
5. Check the [WAF policy](../../../README.md#web-application-firewall) on the matched site. A site override replaces the global settings. A WAF block has denial reason `waf` and can return 400, 403, 413, 414, 415, 431 or 503. Compare advanced scores with the active threshold. Check incomplete inspection and capacity events separately. For a temporary block, check the direct peer, site and previous denials. Verify patch expiry in UTC and the active protection revision on each node. A detection leaves the forwarding result intact. Compare the Traffic rule ID with event 212, which is limited to 60 matches per minute. Never request the original private payload.

Use **Access → Try it out** to compare current policy with the incident. The preview skips redirects, rate limits, WAF checks and backend health. An Allow rule cannot override a country denial.

## Narrow the cause

| Symptom | Evidence and next check |
| --- | --- |
| Startup failure or port unavailable | Compare listener ports with Settings on this instance. Events 111 and 112 indicate bind failures and shared ports. Without a service process ID the helper reports `NotQueried` for listeners. The admin listener belongs on loopback. |
| Admin page lost contact | A failed bind can leave the previous port active. Compare the last confirmed port with the latest Admin page event 110 and the service-owned loopback listener [on the server](../../../README.md#verify-the-admin-port-after-a-change). Check event 111 for a failed attempt. Verify any SSH tunnel mapping before advising sign-in. A configured port alone cannot establish ownership. |
| Port sharing check failed | Match event 113 to the active wildcard endpoint in Settings. Until the first successful check, redirects to that HTTPS endpoint return 503. Later failures preserve the last known shared addresses. Event 114 confirms the check succeeded again. Check for shared addresses separately and recheck the active endpoint after a port change. |
| 502 | Compare the destination and timestamp with Sites health, events 200/201 and existing backend records. Look for DNS errors, a refused backend connection, certificate name or trust failures, or unsupported Windows sign-in (event 210). Legacy `acceptAnyCertificate` settings leave verification enabled. |
| 503 | Separate `reloading` from forwarded 503 responses. Check for a routing revision change during reload, an unavailable HTTPS listener during redirect, or all destinations switched off. Unhealthy but enabled servers can still receive requests when all eligible servers appear down. |
| TLS or renewal | Compare the requested host with Certificates and events 300 through 302. The service uses Local Computer > Personal. Check validity and key access under the service identity. |
| Stale settings | Check settings events 120/121, heartbeat transitions 122/123 and sync errors or recovery 124/125, dashboard notices and publisher or follower status against [the sync guide](../../../docs/sync.md). A last-good file can keep the proxy running. A manifest or fingerprint mismatch can leave followers serving cached settings with local ports. |
| Country mismatches | Compare the active fingerprints in Settings → Country database on each proxy. A trusted matching `ReverseProxy.exe country-db --data <folder>` reports data for the next start. A damaged override at startup makes all enabled country checks deny access and suspends sync. |
| Missing logs | Check logging settings, write failure 500, queue overflow 501 and retention events 502/503. Check numbered parts and any archive job touching the active file. Copy the active CSV for analysis and leave it in place. Dashboard history resets on restart. |

Use [the operator guide](../../../README.md) for event meanings. Report observed facts, unavailable checks, likely cause and the smallest next step. Keep credentials, raw events, traffic rows, client addresses, request URLs, headers and private configuration out of the report. Older CSV files may contain query values. Use an existing authorized session for dashboard checks. Diagnosis alone does not authorize changing settings or country data, restarting services, testing remote destinations or enrolling certificates.
