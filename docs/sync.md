# Sharing settings between HyProxy servers

By default every server runs independently. To use one source of settings, designate one **publisher** and give each **follower** read-only access to the same folder. Run the same HyProxy release on each machine. Each server still needs its own installation, local data folder and TLS certificates.

## Set up

1. Create a dedicated shared folder that supports exclusive file handles and file replacement. Give the publisher permission to read, create, replace and delete files there. Give followers read access only. Use a UNC path accessible to the actual Windows service identities. Only trusted operators should have write access because the folder controls traffic on every follower.
2. On the publisher, check the local configuration with `ReverseProxy.exe check` first. The publisher requires an explicit `config.json` even on a new machine. Set these two environment variables for the service process and restart it.

   | Variable | Value |
   | --- | --- |
   | `HYPROXY_SYNC_ROLE` | `publisher` |
   | `HYPROXY_SYNC_DIRECTORY` | An absolute folder path, for example `\\fileserver\HyProxy\production` |

3. In the admin page, check **Settings** for synchronization errors. The publisher writes `hyproxy.settings.json` and keeps an exclusive handle on `hyproxy.publisher.lock`. The empty lock file may remain on disk when the publisher stops. Confirm a fresh [publisher heartbeat](#monitor-publisher-health) before admitting traffic.
4. On each follower, verify the local listen address and ports in `config.json`. Before first use, keep it out of the traffic pool until it has received the shared settings. Set the same directory and set `HYPROXY_SYNC_ROLE` to `follower`. Restart the service, confirm the status and verify the sites and rules before sending traffic.
5. Make all shared changes on the publisher. To roll back across the group, restore a backup on the publisher. To return a machine to independent operation, remove both variables and restart with its last locally cached settings.

For a foreground test in PowerShell, prepare a separate local data folder before setting the variables in the launching shell. Both roles need local settings. For a brand new folder, run `init` with the intended listen address and unused ports. Omit that step for existing installations.

```powershell
.\ReverseProxy.exe init --data C:\HyProxyTest --address 127.0.0.1 --http-port 8080 --https-port 8443 --admin-port 9901
$env:HYPROXY_SYNC_ROLE = 'follower'
$env:HYPROXY_SYNC_DIRECTORY = '\\fileserver\HyProxy\production'
.\ReverseProxy.exe --data C:\HyProxyTest
```

Variables set in an interactive shell only affect programs launched from that shell. A missing variable or unknown role when synchronization is configured prevents startup.

## Verify share permissions

On the file server, review both the SMB share and NTFS permissions before connecting followers. Both LocalSystem and the [virtual service account](../README.md#pilot-a-virtual-service-account) normally use the domain computer account for remote access. The virtual account isolates local permissions. Other services using the same computer account can share its network rights. Use separate staging machines for publisher and followers and verify the identity seen by the file server. List all approved additional writers. From a trusted checkout, run this read-only check for a dedicated local share.

```powershell
& .\scripts\check-sync-access.ps1 -ShareName HyProxy -Publisher 'CONTOSO\PROXY01$' -Follower 'CONTOSO\PROXY02$','CONTOSO\PROXY03$' -Operator 'CONTOSO\ProxyAdmins'
```

The check expects direct SMB Change and NTFS Modify for the publisher, and direct Read for each follower. The NTFS grants must cover the folder and inherit to files. It flags unexpected writers and denies for review. LocalSystem and built-in Administrators are trusted. Omit `-Operator` when no additional writers are approved.

Check effective group membership, alternative shares, file-specific permissions and parent delete rights separately. Verify that only the publisher and trusted operators can create, replace or delete settings, manifests and the publisher lock. A successful read from the proxy cannot establish those restrictions. Record the reviewer, date and results for each identity.

## What is shared

The publisher writes a validated JSON export, including sites, server addresses, rules, the client allowlist, country settings, logging options and custom headers. Keep secrets out of custom headers and URLs. Admin accounts and passwords, keys, TLS certificates, logs, audit records and backup files stay local. Each follower substitutes its own `listen` section before validating and saving. For example, a follower must enable HTTPS if a shared site requires HTTPS redirection.

The publisher shares global and site [WAF policies](../README.md#web-application-firewall). A site override replaces the global policy, including when set to Off. Upgrade the entire group before saving WAF fields. Check the effective settings on each follower and verify detection on staging before switching to blocking. Check temporary storage on every machine when limiting uploads. Advanced thresholds, literal rules and exclusions travel with the policy. Keep the embedded CRS version identical across nodes and verify each has enough memory for inspections. Protection revisions, threat networks, bot patterns, virtual patches and temporary-block settings follow the same synchronization path. Keep clocks in sync for patch expiry. Active temporary blocks, counters, traffic records, WAF reports and event limits stay local. Configuration activation resets temporary blocks. Collect JSON reports separately from each node for a combined view. Review the WAF comparison before restoring a backup on the publisher. A backup without these policies can remove protection on every follower.

On the publisher, use *Access → Trusted countries* for the global trusted countries, *Sites → Edit → Trusted countries* for an individual website or *Sites → Apply access settings* for several. The publisher shares `countryGroups` and all global and per-site `requireTrustedCountry`, `trustedCountries` and `trustedCountryGroups` settings. Both active checks must pass. Each proxy uses the directly connected address it sees. Unknown locations, including private IPs, fail every active check. Verify each site's URL with *Access → Try it out* on every machine.

### Country database compatibility

The publisher also writes `hyproxy.country.json` with SHA-256 fingerprints of its active country database and the exact settings export. Database files stay local. Followers check both hashes on every poll, even when settings have not changed. A mismatch, damaged manifest or incomplete update keeps the last valid settings in place. The follower retries and reports the problem in *Settings*. An export without a manifest can be applied only with all country checks disabled in both the local and incoming settings. Settings flags that case as unverified. A proxy with damaged local country data suspends synchronization.

Keep all proxies on the same build and use the [same verified database update](../README.md#verify-and-update-the-country-database) on each. Older executables reject unfamiliar JSON fields. Stage the update everywhere, pause configuration changes and restart the publisher first. Drain and restart followers before returning them to traffic. Check *Settings → Country database* and the follower's synchronization status on each machine. The check controls which new settings can be applied. A follower can serve cached settings with its local database from startup, including during a mismatch or an outage. Rolling back configuration alone leaves the local database unchanged.

The publisher dashboard asks for confirmation before an edit makes the global and site lists disjoint. Review access changes when importing or restoring settings on the publisher. Manual file edits and follower updates run without interactive prompts. Each dashboard warns when the country lists have no overlap or no allowed IP maps to a trusted country. Correct shared settings on the publisher.

Each machine verifies its own HTTPS backend connections. Configure certificate trust on every follower before upgrading. If the dashboard warns about a legacy `acceptAnyCertificate` setting, review the backend and save the site on the publisher to clear it across the group.

Followers reject dashboard edits, imports and restores. To change a follower's local ports, stop the service, edit only `listen` in the local file and restart it. An active follower overwrites changes to its local file on the next successful synchronization.

## Monitor publisher health

Check both **Settings** and the Windows Application event log. A follower can still read and apply the last valid export after the publisher stops. A separate heartbeat lets it report this condition while keeping the existing settings, manifest and cache rules.

The publisher writes `hyproxy.heartbeat.json` after successfully publishing the settings and country database manifest. The file contains a UTC timestamp and the SHA-256 digests of that exact settings export and country database. It refreshes about every 10 seconds, immediately on an export change and after recovery. Give only the publisher and trusted operators write access to this file and its temporary replacement. Keep clocks synchronized. A heartbeat is evidence from a trusted writer. It cannot prove that the proxy accepts traffic.

On each node use the authenticated admin response from `/api/live`. Treat the fields in `sync` separately.

| Field | Meaning |
| --- | --- |
| `problem` | The latest settings synchronization error, or null after a successful check. |
| `countryDatabaseVerified` | On a follower, the latest successful check matched the country database manifest. |
| `settingsSha256` | Digest of the last successfully published or applied export, before a follower substitutes local listeners. Compare this digest across nodes after a successful check. |
| `publisherHeartbeatUtc` | Time of the last valid matching heartbeat, or null until one has been confirmed. |
| `publisherProblem` | Missing, invalid, mismatched, stale or unavailable heartbeat, or null when no problem is known. Check the timestamp too, especially during startup. |

The follower flags a missing or unreadable heartbeat, a different export or country fingerprint, a timestamp more than 5 seconds ahead, or a heartbeat older than 30 seconds. A separate local check also detects a missed deadline while the shared folder is unresponsive. The publisher reports a heartbeat write failure separately from settings publication. During a rolling upgrade older publishers can supply valid settings without a heartbeat. Upgrade the publisher first. A follower accepting an older export without a manifest cannot confirm the heartbeat.

Collect events from the `ReverseProxy` source on each machine. ID 122 reports a publisher health problem and 123 reports a fresh matching heartbeat again. IDs 124 and 125 report settings synchronization failure and recovery separately. Repeated checks of the same unhealthy state do not repeat the alert. Monitor machine and service availability separately so that a stopped node cannot silently stop reporting.

To test on isolated staging, record the matching digests and local ports. Stop only the staging publisher, leaving the export readable. After 30 seconds plus a polling interval, verify ID 122 on the follower, continued access to the cached sites and a successful settings read. Restart the publisher and check ID 123. Make a reviewed change, then confirm matching export and country digests, the expected access decisions and unchanged local ports on every follower. Rehearse a share outage separately and confirm IDs 124 and 125. If the interruption also affects heartbeat checks, both pairs of events may occur.

## Timing and recovery

The publisher and followers check about every two seconds. Changes are eventually visible across the group. Check each follower's status after a change. If a file is unavailable or invalid, a follower continues with its last valid settings and retries. A stopped publisher leaves the latest file available. Successful reads alone do not prove that the publisher is running.

Each machine retries a failed write to its own `config.last-good.json` even when the share is unavailable. A follower keeps its own ports in this copy. Check event 126 for a local recovery warning and 127 for recovery. A successful share update alone cannot confirm that the local copy is current.

If the publisher's local `config.json` is missing or invalid at startup, it uses `config.last-good.json` when available and suspends publication. With no usable copy it starts with empty settings and still leaves the shared file alone. Verify the intended settings before saving them from the admin page, restoring a backup or repairing `config.json`. Publication resumes after validation. Repeated JSON properties and site prefixes with semicolons or segments ending in dots fail validation.

A follower with a missing local file uses its own safety copy to recover the last working sites and listener settings. The next successful synchronization rebuilds its cache. A follower with no valid local copy keeps shared sites offline. Restore a local backup with the correct listener settings and restart that machine.

This setup requires a single trusted publisher and a consistent shared filesystem. It has no automatic leader election, cross-machine transaction or shared rate-limit counters. A stale heartbeat leaves the current policy in effect. Stop the old publisher before designating a replacement and confirm the new publisher has the intended settings. Its local configuration will replace the shared file.
