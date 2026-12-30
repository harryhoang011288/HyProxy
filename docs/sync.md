# Sharing settings between HyProxy servers

By default every server runs independently. To use one source of settings, designate one **publisher** and give each **follower** read-only access to the same folder. Run the same HyProxy release on each machine. Each server still needs its own installation, local data folder and TLS certificates.

## Set up

1. Create a dedicated shared folder that supports exclusive file handles and file replacement. Give the publisher permission to read, create, replace and delete files there. Give followers read access only. Use a UNC path accessible to the actual Windows service identities. Only trusted operators should have write access because the folder controls traffic on every follower.
2. On the publisher, check the local configuration with `ReverseProxy.exe check` first. The publisher requires an explicit `config.json` even on a new machine. Set these two environment variables for the service process and restart it.

   | Variable | Value |
   | --- | --- |
   | `HYPROXY_SYNC_ROLE` | `publisher` |
   | `HYPROXY_SYNC_DIRECTORY` | An absolute folder path, for example `\\fileserver\HyProxy\production` |

3. In the admin page, check **Settings** for synchronization errors. The publisher writes `hyproxy.settings.json` and keeps an exclusive handle on `hyproxy.publisher.lock`. The empty lock file may remain on disk when the publisher stops.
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

On the file server, review both the SMB share and NTFS permissions before connecting followers. A LocalSystem service normally uses the domain computer account for remote access. Use the actual service identities and list all approved additional writers. From a trusted checkout, run this read-only check for a dedicated local share.

```powershell
& .\scripts\check-sync-access.ps1 -ShareName HyProxy -Publisher 'CONTOSO\PROXY01$' -Follower 'CONTOSO\PROXY02$','CONTOSO\PROXY03$' -Operator 'CONTOSO\ProxyAdmins'
```

The check expects direct SMB Change and NTFS Modify for the publisher, and direct Read for each follower. The NTFS grants must cover the folder and inherit to files. It flags unexpected writers and denies for review. LocalSystem and built-in Administrators are trusted. Omit `-Operator` when no additional writers are approved.

Check effective group membership, alternative shares, file-specific permissions and parent delete rights separately. Verify that only the publisher and trusted operators can create, replace or delete settings, manifests and the publisher lock. A successful read from the proxy cannot establish those restrictions. Record the reviewer, date and results for each identity.

## What is shared

The publisher writes a validated JSON export, including sites, server addresses, rules, the client allowlist, country settings, logging options and custom headers. Keep secrets out of custom headers and URLs. Admin accounts and passwords, keys, TLS certificates, logs, audit records and backup files stay local. Each follower substitutes its own `listen` section before validating and saving. For example, a follower must enable HTTPS if a shared site requires HTTPS redirection.

On the publisher, use *Access → Advanced settings* for the global trusted countries, *Sites → Edit → Trusted countries* for an individual website or *Sites → Apply access settings* for several. The publisher shares `countryGroups` and all global and per-site `requireTrustedCountry`, `trustedCountries` and `trustedCountryGroups` settings. Both active checks must pass. Each proxy uses the directly connected address it sees. Unknown locations, including private IPs, fail every active check. Verify each site's URL with *Access → Try it out* on every machine.

### Country database compatibility

The publisher also writes `hyproxy.country.json` with SHA-256 fingerprints of its active country database and the exact settings export. Database files stay local. Followers check both hashes on every poll, even when settings have not changed. A mismatch, damaged manifest or incomplete update keeps the last valid settings in place. The follower retries and reports the problem in *Settings*. An export without a manifest can be applied only with all country checks disabled in both the local and incoming settings. Settings flags that case as unverified. A proxy with damaged local country data suspends synchronization.

Keep all proxies on the same build and use the [same verified database update](../README.md#verify-and-update-the-country-database) on each. Older executables reject unfamiliar JSON fields. Stage the update everywhere, pause configuration changes and restart the publisher first. Drain and restart followers before returning them to traffic. Check *Settings → Country database* and the follower's synchronization status on each machine. The check controls which new settings can be applied. A follower can serve cached settings with its local database from startup, including during a mismatch or an outage. Rolling back configuration alone leaves the local database unchanged.

The publisher dashboard asks for confirmation before an edit makes the global and site lists disjoint. Review access changes when importing or restoring settings on the publisher. Manual file edits and follower updates run without interactive prompts. Each dashboard warns when the country lists have no overlap or no allowed IP maps to a trusted country. Correct shared settings on the publisher.

Each machine verifies its own HTTPS backend connections. Configure certificate trust on every follower before upgrading. If the dashboard warns about a legacy `acceptAnyCertificate` setting, review the backend and save the site on the publisher to clear it across the group.

Followers reject dashboard edits, imports and restores. To change a follower's local ports, stop the service, edit only `listen` in the local file and restart it. An active follower overwrites changes to its local file on the next successful synchronization.

## Timing and recovery

The publisher and followers check about every two seconds. Changes are eventually visible across the group. Check each follower's status after a change. If a file is unavailable or invalid, a follower continues with its last valid settings and retries. A stopped publisher leaves the latest file available. Successful reads alone do not prove that the publisher is running.

If the publisher's local `config.json` is missing or invalid at startup, it uses `config.last-good.json` when available and suspends publication. With no usable copy it starts with empty settings and still leaves the shared file alone. Verify the intended settings before saving them from the admin page, restoring a backup or repairing `config.json`. Publication resumes after validation. Repeated JSON properties and site prefixes with semicolons or segments ending in dots fail validation.

A follower with a missing local file uses its own safety copy to recover the last working sites and listener settings. The next successful synchronization rebuilds its cache. A follower with no valid local copy keeps shared sites offline. Restore a local backup with the correct listener settings and restart that machine.

This setup requires a single trusted publisher and a consistent shared filesystem. It has no automatic leader election, cross-machine transaction, stale-publisher detection or shared rate-limit counters. Stop the old publisher before designating a replacement and confirm the new publisher has the intended settings. Its local configuration will replace the shared file.
