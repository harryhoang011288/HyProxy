# Reverse proxy for Windows Server

Visitors connect to this program, and it passes their requests on to the web servers behind it.

- **Sites**: publishes any number of websites and APIs by host name, over HTTP and HTTPS, including WebSockets.
- **Several servers per site**: shares the requests between them and skips servers that are down.
- **Access** checks the client address, country and ordered rules for sites, paths and servers.
- **[Web application firewall](#web-application-firewall)** detects or blocks requests by method, path, query name, header name and size.
- **Traffic log**: one line per request in a CSV file per day.
- **Admin page**: shows live traffic and changes all settings, which take effect at once.

It is one `.exe` that runs as a Windows service. Nothing else needs to be installed.

## What you need

- Windows Server 2016 or later, 64-bit.
- Microsoft Edge, Chrome or Firefox on that server, for the admin page. Windows Server 2016 and 2019 only come with Internet Explorer, which is too old. If you can't install a browser there, see [Admin page from your own computer](#admin-page-from-your-own-computer).

## Install

1. For promotion, obtain the final ZIP SHA-256 and the signing certificate SHA-256 from an independent approved release record. Use a trusted copy of the matching repository's `scripts` folder outside the six-file ZIP. In Windows PowerShell, check the ZIP before extraction and the extracted files before running package code. Use a fresh staging folder writable only by administrators.

   ```powershell
   $zip = 'C:\Install\HyProxy-1.1.0-win-x64.zip'
   $package = 'C:\Install\ReverseProxy'
   $approved = Read-Host 'Approved final ZIP SHA-256'
   $signer = Read-Host 'Approved signer certificate SHA-256'
   if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $approved) { throw 'Unapproved ZIP' }
   Expand-Archive -LiteralPath $zip -DestinationPath $package -ErrorAction Stop
   $check = & C:\Trusted\HyProxy\scripts\verify-package.ps1 -Promotion -ExpectedSignerSha256 $signer -Archive $zip -ExpectedSha256 $approved -PackageFolder $package
   if ($check.FilesVerified -ne 6 -or $check.SignaturesVerified -ne 4) { throw 'Incomplete verification' }
   ```

   Stop on any error. A checksum downloaded beside the archive alone cannot prove its origin. The installer assumes this independent check passed. Repeat it if the staging folder changes. Require timestamped Authenticode signatures on the executable and all three scripts. The trusted checkout includes `package-signatures.ps1` beside the verifier. See `docs/signing.md` in that checkout for signing and approval. Digest-only verification remains available for development and older package inventory.

2. Open 64-bit Windows PowerShell **as an administrator** in the verified folder.

3. Check existing folder permissions and whether ports 80, 443 and 9900 are free. This changes nothing.

   ```powershell
   powershell -NoProfile -ExecutionPolicy AllSigned -File .\install.ps1 -CheckPorts
   ```

4. For the default LocalSystem installation, use the following command. For an isolated staging pilot, use [the virtual account procedure](#pilot-a-virtual-service-account) instead. After `-Allow`, enter the addresses of your visitors, separated by commas without spaces.

   ```powershell
   powershell -NoProfile -ExecutionPolicy AllSigned -File .\install.ps1 -Allow 10.0.0.0/8,192.168.1.20
   ```

   The script asks for a new admin password. It checks the service and firewall before enabling automatic startup on a new installation.

5. From the verified folder, check the running installation. Open <http://localhost:9900> on the server and sign in as `admin` with the password you chose.

   ```powershell
   powershell -NoProfile -ExecutionPolicy AllSigned -File .\install.ps1 -CheckInstallation
   ```

Other options of `install.ps1`: `-HttpPort`, `-HttpsPort` (0 switches one off), `-AdminPort` and `-Address`.

### Verify the Windows installation

`-CheckInstallation` is read-only. It compares the installed executable, two helper scripts and two guides with the verified folder. It checks the program and data trees, the exact quoted service path, the registered account and the running process path and owner SID. It expects LocalSystem by default or the virtual account when `-VirtualServiceAccount` is specified. Existing custom accounts require separate review. The installer leaves their identity unchanged on upgrade.

The check also verifies public and loopback admin listeners, admin version and password status, and the named firewall rule in active policy. It fails on missing listeners, even when an upgrade tolerated an already busy public port.

- **Permissions.** By default, limit the data tree, including settings, accounts, backups and logs, to LocalSystem and built-in Administrators. The virtual account pilot adds scoped access for one service SID. The program tree can also trust Windows TrustedInstaller and grant others read and execute access. The installer stops on unexpected owners, unsafe grants or links. It preserves existing permissions. Investigate the reported item and check effective access and parent permissions before retrying.
- **Firewall.** The installer scopes the `ReverseProxy` inbound TCP rule to the executable and configured HTTP and HTTPS ports. It narrows a matching legacy all-port rule while preserving address and profile restrictions. It refuses disabled, unrelated or differently scoped port rules. If you change ports in Settings, coordinate the firewall change separately and repeat the check. Keep the admin port out of inbound allow rules.
- **Sign-off.** Record the approved ZIP digest, signer fingerprint, signature checks, service identity, reviewer, date and result per machine. Confirm effective file permissions, listener addresses, firewall profiles, group policy and blocked direct IIS access. Include the [share permissions review](docs/sync.md#verify-share-permissions) for synchronized installations.

### Pilot a virtual service account

Use a clean, isolated Windows staging node with a recovery snapshot. Keep it out of the traffic pool. Check the signed package first. Use the following commands in elevated 64-bit Windows PowerShell from the verified folder. The initial pilot accepts loopback clients only. Stop if any step fails.

```powershell
powershell -NoProfile -ExecutionPolicy AllSigned -File .\install.ps1 -VirtualServiceAccount -CheckPorts
if ($LASTEXITCODE) { throw 'Preflight failed' }
powershell -NoProfile -ExecutionPolicy AllSigned -File .\install.ps1 -VirtualServiceAccount
if ($LASTEXITCODE) { throw 'Pilot installation failed' }
powershell -NoProfile -ExecutionPolicy AllSigned -File .\install.ps1 -VirtualServiceAccount -CheckInstallation
if ($LASTEXITCODE) { throw 'Pilot verification failed' }
```

Windows manages `NT SERVICE\ReverseProxy` without a supplied password. The installer creates a manual service under that identity and checks the registered account, quoted path, process owner SID, listeners and dashboard before enabling automatic startup. Repeat `-VirtualServiceAccount` on every check and upgrade. There is no in-place account conversion. An existing service, program folder or data folder from a different installation requires separate review.

- **Local access.** The pilot gets read and execute access to the program, read and write access on the data root, and permission to replace files and subdirectories within it. Data files receive no execute grant for the service. The service can change settings, accounts, backups and active logs. Keep release artifacts, independent records and recovery copies elsewhere. Check effective group rights, parent permissions, event logging, backup creation and log rotation. Use administrator-owned copies for historical log restriction. The archive tool declines to rewrite a service-writable tree.
- **TLS.** Follow `docs/service-key.md` in the trusted checkout. Grant Read only on each approved frontend private key and use `scripts/check-service-key.ps1 -Thumbprint $approvedThumbprints` to check the grants. Keep enrollment separate. Drain and restart after changing key access, then verify the actual leaf, chain and site response from a fresh client. Repeat after renewal and rollback.
- **Sharing.** If enabled, [verify the staging share](docs/sync.md#verify-share-permissions) under the actual remote identity. Test publication, read-only followers, outage and recovery. Compare settings and country fingerprints and each node's ports. Record when sharing is outside scope.
- **Recovery.** Rehearse a restart and [rollback](#rehearse-a-rollback) using a signed package that supports the pilot and compatible settings. Confirm the same process SID after each start. A failed first installation can leave protected files even if service registration was removed. Preserve evidence, remove any pilot-specific key grants with the PKI owner and restore the clean staging snapshot before retrying. The service SID persists across reinstalls. Review retained permissions before reusing the service name.

### Independent assessment before migration

Agree the scope, time window, restrictions and recovery contacts with an independent reviewer. Use `docs/assessment.md` in the trusted checkout to prepare the handoff. Compare the report with the exact release revision and signed ZIP. Require a passed service pilot or an approved, time-limited exception. Each high-impact finding needs independent retest evidence or a documented owner, safeguards, approval and expiry. Use `scripts/review-assessment.ps1` to reconcile the checklist and report digest. The owner must confirm the actual findings, reviewer independence and release signatures before deciding on migration.

### If IIS or another program uses port 80 or 443

Choose one of these ways.

**Move IIS behind the proxy**, if visitors should reach its sites through the proxy:

1. In IIS Manager, open *Bindings* of each site and change port 80 to a free one, such as 8080. Remove the binding for port 443 or change its port as well.
2. Install the proxy.
3. Add each IIS site to the proxy, with `http://localhost:8080` as its server.

Bind local IIS backends to loopback where possible. Keep port 8080 closed to other machines, including in existing IIS firewall rules.

**Give the proxy an IP address of its own**, if IIS has to stay as it is. In this example, the server has the fixed address 10.0.0.5, and 10.0.0.6 is free:

1. Add the second address. `SkipAsSource` keeps it out of DNS and away from the server's own connections. `Get-NetAdapter` shows the name of your network adapter.

   ```powershell
   New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 10.0.0.6 -PrefixLength 24 -SkipAsSource $true
   ```

2. Limit IIS to the first address and to the server itself. This also applies to everything else that uses the web server built into Windows, such as remote management.

   ```powershell
   netsh http add iplisten ipaddress=10.0.0.5
   ```

   ```powershell
   netsh http add iplisten ipaddress=127.0.0.1
   ```

3. Restart the server.
4. Install the proxy with `-Address 10.0.0.6`.

**Use other ports**, if you only want to try it out: add `-HttpPort 8080 -HttpsPort 8443`. Visitors then have to type the port: `http://intranet.example.com:8080`.

## Publish a site

1. **Check whether the site uses Windows sign-in.** Such sites can't go through this version of the proxy, see [below](#sites-with-windows-sign-in).
2. **Add the site**: on the admin page, choose *Sites*, *Add site*. Enter the name visitors use, such as `intranet.example.com`, and the address of the server behind it, such as `http://10.0.0.11:8080`. *Test* shows whether the proxy can reach it. Run the test again after changing the address or probe settings.
3. **Add its certificate**, for `https://`: on the server, run `certlm.msc` and import the certificate with its private key (`.pfx`) into *Personal*. The proxy finds it by the host name within a minute. Renewed certificates are detected automatically when the service already has key access. For the [virtual account pilot](#pilot-a-virtual-service-account), grant access to the new key and restart after permission changes.
4. **Point the name to the proxy** in DNS.

Give each site a unique name. Two sites can share a host if their paths differ. Names and paths ignore case, so `/Sales` and `/sales/` count as the same path. A Unicode host and its Punycode spelling count as the same host. An exact host such as `shop.example.com` can coexist with `*.example.com` on the same path.

The servers see the proxy's address as the client. The visitor's real address is in the `X-Forwarded-For` header. `X-Forwarded-Proto` and `X-Forwarded-Host` hold the original `http` or `https` and host name. To see visitors' addresses in the IIS log, open *Logging*, *Select Fields* in IIS Manager and add the request header `X-Forwarded-For`.

### HTTPS connections to your servers

HyProxy verifies the certificate of every HTTPS backend when forwarding requests, running health checks and using *Test*. Use a certificate valid for the requested host and issued by a CA that the service trusts on this machine. If you use a private CA, configure trust on every proxy in the group.

Older files with `acceptAnyCertificate: true` still load. This setting no longer disables certificate checks. A dashboard warning remains until you edit and save that site or remove the setting. Saving the site triggers a fresh health check when checks are enabled. Responses from probes using a previous TLS policy are discarded.

### Several IIS VMs on HTTPS port 443

Each VM can keep its own port 443. Point the public names at the HyProxy VM. Create a separate site in HyProxy for each name and use the corresponding IIS VM's **private destination** as its server. A destination that resolves back to HyProxy can create a loop.

| Public website | HyProxy listener | Server in *Sites* | HTTPS binding on the IIS VM |
| --- | --- | --- | --- |
| `portal.example.com` | `10.0.0.5:443` | `https://portal-vm.internal.example.com:443` | `portal.example.com` on VM 1 |
| `payroll.example.com` | `10.0.0.5:443` | `https://payroll-vm.internal.example.com:443` | `payroll.example.com` on VM 2 |

Use your own names and addresses. With `sendOriginalHost` enabled, the backend connection goes to the private destination while the original website name is used for the HTTP Host header and TLS server name. Configure the [IIS HTTPS bindings](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/sites/site/bindings/binding) and backend certificates for those names. HyProxy also needs a matching frontend certificate for each public name. The two hops can use different issuers.

On each separate IIS host, restrict its backend port to the approved proxy addresses as IIS sees them, accounting for NAT and IPv6. For a dedicated single-port rule, run this read-only check locally from the trusted checkout. Substitute the internal rule name and actual addresses.

```powershell
& .\scripts\check-iis-access.ps1 -RuleName 'Portal-From-HyProxy' -Port 443 -ProxyAddress '192.0.2.10','2001:db8::10'
```

The check compares one enabled inbound rule in active policy with the exact list. Confirm that relevant profiles enforce a default inbound block and review other applicable rules and network controls for broader access.

Before changing public DNS, check the following on an isolated staging deployment.

1. Check the frontend certificates in *Certificates*. On each site, choose *Test* and verify the expected health page. Use a different recognizable response for each IIS site. Verify the VM's private name resolves directly to the intended server from HyProxy.
2. Verify both public names against the staging proxy using a test client that can resolve them to its address. Confirm the certificate, site content and destination in *Traffic*. Check that visitors cannot reach the IIS servers directly and bypass HyProxy.
3. Use *Access → Try it out* with representative known, private and unlisted addresses. Verify the client address actually seen by the proxy and confirm the expected country decision on each site.
4. Export settings and check the current backup. Test a change and rollback on staging. Requests already forwarding retain their original policy. A new request crossing a route change can receive HTTP 503 before it reaches IIS. Verify that normal traffic resumes. For synchronized proxies check the database fingerprint, settings and local ports on each follower.

### Check staging access decisions

Before testing, record the expected direct client address after any NAT, the URL, site and intended decision for each case. Include at least one allow and one policy denial per site with enabled servers. Use a safe GET path without credentials, query or fragment. Keep settings and the active country database fixed during the exercise. Check the response content and IIS request records separately.

Save a protected copy of the current CSV after all requests have been flushed. Use one file with the current header. Match each request to its physical line number in a text viewer, counting the header as line 1. Keep the case file private. For example, these two cases cover one site.

```json
[
  {"line":2,"site":"portal","client":"192.0.2.10","url":"https://portal.example.com/ready.txt","allowed":true},
  {"line":3,"site":"portal","client":"192.0.2.11","url":"https://portal.example.com/ready.txt","allowed":false}
]
```

Use the tested executable with an isolated folder containing the matching `config.json` and any active `country-db.bin` override. This command reads local files and sends no requests.

```powershell
.\ReverseProxy.exe verify-access --data C:\Review\snapshot --cases C:\Review\cases.json --traffic C:\Review\traffic.csv
if ($LASTEXITCODE -ne 0) { throw 'Staging evidence needs review.' }
```

Compare the reported settings and database digests with the deployment record. The check compares each selected row's peer, route, country and result with the expected decision and the dashboard preview. A pass requires a 2xx response from an eligible destination or a matching proxy 403 without backend dispatch. Use the final HTTPS URL for redirects. An IIS 403 or a rate limit cannot prove a policy denial. A refusal before HTTP has no site URL, so record it separately. If you lack an attributable denial, keep site verification open. The CSV alone cannot establish when a policy was active or who generated a request.

### Per-site limits and headers

In *Sites → Edit → More settings*, set *Requests per minute per client IP*. Zero (the default) disables limiting. Counts use fixed UTC minutes on each proxy. A client over its limit gets HTTP 429 with `Retry-After`. Clients behind the same NAT share a quota. Backend retries count once. At 100,000 distinct limited site and client pairs in a minute, new pairs must wait until the next minute.

Set request headers sent to backends and response headers returned to visitors, one per line, such as `X-Office: London`. Each replaces the existing value. Use printable ASCII. Transport, forwarding and authentication headers are reserved. Configured request headers also go to automatic and manual health checks. Keep secrets out of headers because the settings appear in exports, backups and synchronized files.

These are optional properties of each site in `config.json`. Existing sites start with no limit and no custom headers.

```json
{
  "requestsPerMinute": 120,
  "requestHeaders": { "X-Office": "London" },
  "responseHeaders": { "X-Frame-Options": "SAMEORIGIN" }
}
```

### Optional Windows certificate enrollment

For an enterprise Windows enrollment policy, use the included `renew-certificate.ps1` with a template approved for the exact server name and Server Authentication. Check its behavior first from an elevated Windows PowerShell session on the server.

```powershell
Set-Location 'C:\Program Files\ReverseProxy'
.\renew-certificate.ps1 -DnsName intranet.example.com -Template ProxyTls -WhatIf
```

Replace the example name and template with values approved by your certificate administrator. To automate, run the same command without `-WhatIf` daily in Windows Task Scheduler for each approved name, under an identity authorized to enroll into the machine store. Use a protected installation directory. The installer leaves scheduling off. Remove any scheduled invocation before uninstalling.

The script uses [Windows Get-Certificate](https://learn.microsoft.com/en-us/powershell/module/pki/get-certificate?view=windowsserver2025-ps). It checks exact DNS names, resumes a matching pending request and requests a replacement within 30 days of expiration or the last quarter of the lifetime, whichever is shorter. It leaves older certificates in place. Check trust and key access in *Certificates*. For public ACME or wildcard certificates, continue using your existing issuer and import workflow.

Keep the script beside its matching executable. It calls `ReverseProxy.exe certificate --host intranet.example.com` to check which usable exact-name certificate the proxy selects, preferring trusted chains and then newer issues. Its result depends on the caller’s key access. Keep the enrollment identity separate from the virtual service account. A wildcard alone does not suppress enrollment. If the selected certificate differs from the one just issued, the script reports the mismatch for review.

For each exact name on staging, run this read-only check in Windows PowerShell with the PKI module and the relevant machine-store access. For a virtual account, use an authorized PKI operator and confirm service access separately through the running pilot. Never enable interactive service sign-in. Supply the approved 40-hex-digit certificate thumbprint from the issuance record.

```powershell
$expected = Read-Host 'Approved certificate thumbprint'
.\renew-certificate.ps1 -CheckOnly -DnsName intranet.example.com -ExpectedThumbprint $expected
```

The check verifies the selected certificate and Windows SSL policy for the name. Windows may contact revocation services. It leaves enrollment requests alone. Repeat after a staging renewal and after restoring the original selection with your certificate administrator. Verify the leaf and chain from a fresh client connection each time and repeat the IIS health and forwarding checks. Preserve the prior working certificate and key until recovery is proven.

## Sites with Windows sign-in

Some internal sites sign visitors in with their Windows account, using NTLM or Kerberos. That sign-in belongs to one network connection, and the proxy shares its connections between visitors, so it does not pass such sign-ins on. If the server offers only Windows sign-in, visitors receive an explanation and HTTP 502. If it also offers other methods, such as Basic, HyProxy returns HTTP 401 with only those alternatives. This works whether the challenges share one header or appear on separate lines.

Check each site before you move it behind the proxy:

- **On IIS**: select the site in IIS Manager and open *Authentication*. Is *Windows Authentication* enabled?
- **On any server**: run this in PowerShell on a computer with Windows 10, Windows Server 2019 or later, with the address of the site:

  ```powershell
  curl.exe -skL -o NUL -D - http://10.0.0.11:8080/
  ```

  A line with `WWW-Authenticate: Negotiate` or `WWW-Authenticate: NTLM` means that the site uses Windows sign-in.

Leave sites with Windows sign-in where they are for now.

The admin page watches for this too. *Test* in the site's settings points it out. The list of sites does so as soon as a server asks for Windows sign-in, even if only certain pages need it.

## Who can connect

**Addresses.** Only the addresses under *Access* can use the proxy. Everybody else is cut off without an answer, and there is no sign-in prompt. After an installation without `-Allow`, only the server itself is in the list. *Turned away recently* shows who tried to connect, with a button to allow them.

If visitors reach the proxy through a firewall or router that replaces their address (NAT), the proxy sees only the address of that device. All visitors behind it are then allowed or refused together.

**Trusted countries** can apply to one site or to every site. Both checks are off by default.

- For one website, open *Sites → Edit → Trusted countries*. This list applies to all host names and paths that route to that site.
- For every website, open *Access → Trusted countries*. With both checks enabled, a country must appear on both lists. For example, if the global list contains Canada and the US and the payroll site allows only Canada, US visitors cannot reach payroll.

Turn on *Only allow trusted countries*, search by name or two-letter code, select at least one country and choose *Save*. Turning a check off keeps its selection. For independent lists on different websites, leave the global check off and set each site's list separately.

**Reusable lists.** Open *Access → Country groups → Add country group*. Give the group a unique name and select its countries. Select one or more groups in the global or site editor. A list includes all countries in the selected groups plus any individual choices. The global and site checks still apply separately. Editing a group changes every list using it. Renaming also updates saved selections on disabled checks. Remove all references before deleting a group.

For example, add `"countryGroups": [{"name":"Oceania","countries":["AU","NZ"]}]` at the top level of the JSON. Use `"requireTrustedCountry": true, "trustedCountryGroups": ["Oceania"], "trustedCountries": ["CA"]` on a website to allow Australia, New Zealand and Canada subject to the other access checks.

**Several sites at once.** In *Sites → Apply access settings*, choose the target sites and either define a list or choose *Copy from site*. Review the before and after values and select *Apply changes* to save everything together. Turning off checks in bulk preserves each site's selections. Copying replaces the check and all saved selections, even when the source check is off.

*Also copy site rules* adds the targets to rules that explicitly list the source site, including disabled rules. Rule order, all conditions and existing target rules stay in place. Global rules already apply everywhere. A rule restricted to servers needs the same matching servers and enabled states on each target, including at least one enabled match. If those differ, the entire copy is canceled. No server addresses or rate limits are copied.

The *Sites* page shows the countries that pass the active lists and whether the global list, site list or both determine access. When a dashboard edit would leave a site with no country in common, HyProxy names the affected sites and asks for confirmation. Choose *Cancel* to keep editing or *Save anyway* to deny all visitors to those sites. A warning stays on the dashboard until the lists overlap or one check is turned off.

HyProxy also warns when none of the allowed IP addresses or ranges maps to a country the site trusts. Check *Access → Who may connect* and the client addresses in *Traffic*. The default loopback addresses have no country. A matching IP and country still need to pass the site's access rules.

With the filter on, only clients on the IP address list whose country is trusted can reach the site rules. Other countries and all unknown locations, including private and loopback addresses, receive HTTP 403 after the IP check and before any site rule, HTTPS redirect or forwarding. An Allow rule cannot override the country check. Changes apply on the next request, even on an open connection. The traffic log shows the reason for a denial. The local admin page stays accessible.

Use *Access → Try it out* with a client IP and site URL to see the detected country and the current decision. An existing result refreshes after settings change. To test a draft, use *Sites → Add site* or *Edit*, expand *Test access with unsaved changes*, enter the client IP, verify the suggested URL and choose *Test access*. Use a single IP in standard notation, such as `10.0.0.25` or `2001:db8::1`. Both previews evaluate access policy without contacting IIS, testing redirects or checking server health. Draft tests do not save any changes.

HyProxy looks up the directly connected IPv4 or IPv6 address offline and ignores forwarded headers for this check. IP location is approximate. If a VPN, CDN or firewall replaces the client IP, the lookup sees that device's address. **If HyProxy sees only a private address, trusted-only mode will block every request from that address.** Check the client IP in *Traffic* before enabling this mode.

Use `requireTrustedCountry` (true or false) and `trustedCountries` (for example, `["CA", "GB"]`) at the top level of `config.json` for the global check or inside an entry in `sites` for that website. Sites without these fields keep their existing behavior. Older builds reject fields they do not recognize, so keep a backup before upgrading.

Settings from the earlier preview retain an active trusted list. If the earlier preview excluded specific countries, HyProxy converts that policy to a trusted list of all remaining known countries. Review that list before switching over, since unknown and private addresses will also lose access. A legacy list excluding every country requires a manual decision. To stop all clients, use an empty `allowedClients` list and remove the legacy country fields. Invalid settings leave the last working configuration active when one is available.

**Rules** block or allow requests by client, site, path or server after the address and country checks. They are checked from top to bottom, and the first match decides. Requests that match no rule are allowed. If changing a rule’s *On* setting fails, the dashboard returns to the last confirmed state and checks for a saved change when the response is uncertain. Enter one rule path per line. Commas and semicolons belong to the path. Import and restore previews quote each rule entry so you can distinguish a single path containing a comma from two separate entries.

In *Access → Rules*, use *Tab* to reach a move button and *Enter* to move the rule one position. After the save succeeds, the page announces the new position. Focus stays on the same direction so you can repeat the move. At the first or last position, focus returns to the moved rule’s *On* checkbox. The checkbox and move buttons include the rule name and position in their screen reader labels.

Use distinct, easily recognizable site names. The rule editor preserves each saved site reference even when two names look alike. When editing shared servers, review the listed changes to rule coverage before saving. A server rule restricted to one site does not apply to other sites sharing that server. Leaving the site list empty applies it across sites. Access previews and live requests use the same order and server restrictions. A rule can still cover one site while losing another that moved to a new server. Cancel and adjust your rules first if the proposed coverage is wrong. If another administrator changes the same settings, reopen the editor to review the latest values.

## Web application firewall

Use the WAF to restrict HTTP methods, block paths or parameter and header names, and set request size limits. It checks public requests after access rules and rate limiting, before forwarding. Each request uses one policy even during failover. A WAF block consumes one rate-limit slot. Redirects and earlier denials end before this check. The local dashboard and backend health checks stay separate.

### Start with detection

1. Open *Settings → Edit global WAF*, or *Sites → Edit → Web application firewall (WAF)* to try one site first. Existing installations start with the WAF off. New policies start in *Detect only*.
2. Choose the checks you need. Empty lists and zero limits skip their respective checks. Save and send representative requests to a staging site, including uploads, API calls and browser preflight requests. *Access → Try it out* and the site access preview skip WAF checks.
3. In *Traffic*, select *WAF detections* under *Which requests*. Detection records the first match and lets the request continue. A backend can still return an error. Adjust the policy until expected traffic passes.
4. Before enabling *Block*, [review a single-site trial](tests/windows-candidate/README.md#review-a-single-site-trial) with a separate holdout sample, an unchanged comparison site, agreed performance limits and a tested rollback. Obtain site-owner and independent approval. Verify *WAF blocks* in Traffic and confirm blocked requests never reached the backend. Restore the previous site policy immediately for a critical false positive, a forwarding discrepancy or a breached budget.

Every site inherits the global policy unless you choose *Use a site policy*. A site policy **replaces the entire global WAF policy** for that site. A new override copies the current global checks into a detection-only draft. Check the mode before saving, especially when the global policy blocks. Future global edits have no effect on overrides. Selecting *Inherit global policy* and saving removes the override. Other access controls always apply.

### Settings and response codes

In `config.json`, add the optional `waf` object at the top level or within a site. For example, this policy reports unexpected methods, selected paths and names, and oversized requests.

```json
{
  "waf": {
    "mode": "detect",
    "allowedMethods": ["GET", "HEAD", "POST", "OPTIONS"],
    "blockedPaths": ["/internal"],
    "blockedQueryNames": ["debug"],
    "blockedHeaderNames": ["X-Debug"],
    "maxUrlBytes": 8192,
    "maxHeaderBytes": 32768,
    "maxBodyBytes": 1048576
  }
}
```

Choose `off`, `detect` or `block`. A present policy with no mode defaults to `detect`. Each list accepts up to 64 entries. Use one per line in the dashboard. Paths allow 256 characters per entry, other lists 128.

| Check | What it checks | HTTP status in Block mode |
| --- | --- | --- |
| `allowedMethods` | Allowed HTTP tokens, saved in uppercase and compared exactly. Include HEAD, OPTIONS or CONNECT if required. | 403 |
| `maxUrlBytes` | Raw request target including the query, up to 16,384 bytes | 414 |
| `maxHeaderBytes` | Parsed header names counted once plus all their values, excluding wire framing, up to 65,536 bytes | 431 |
| `maxBodyBytes` | Request body size, up to 16,777,216 bytes (16 MiB) | 413 |
| `blockedPaths` | Case-insensitive folder prefixes before path stripping. Both literal and normalized paths are checked. `/internal` covers `/internal/news` and leaves `/internalized` open. Use `/` to match everything. | 403 |
| `blockedQueryNames` | Case-insensitive keys decoded once, including repeated and bare names. Use ASCII letters, numbers, dots, hyphens and underscores. Invalid percent escapes in keys also match when this list is enabled. | 403 |
| `blockedHeaderNames` | Case-insensitive presence of an incoming header before proxy transformations | 403 |

Kestrel can reject malformed or oversized requests before WAF evaluation. Its request line limit is 16 KiB and its total header limit is 64 KiB. Only the optional advanced checks below inspect values and body fields. WebSocket frames, responses and uploaded file contents are outside their scope.

**Uploads.** A declared body length is checked immediately. With no declared length, detection counts bytes read during forwarding. An early backend response can leave some bytes unread. A confirmed body size overrun takes precedence over an advanced score. For unknown lengths, finalize one detection after forwarding without reading extra bytes. Blocking with a body limit buffers up to the limit plus one byte before dispatch. Allowed uploads reach the backend intact. Above 64 KiB, ASP.NET Core can use a temporary file until request completion. Protect the service's temporary directory and allow space for concurrent uploads. An idle precheck uses the site's timeout and returns 408. A storage failure prevents forwarding and returns 503.

### Advanced inspection

In a WAF editor, turn on *Enable advanced inspection* in *Detect only* mode. Omitting `advanced` preserves the basic checks. Review *Traffic* for expected requests that would meet the threshold. The following example scores a specific form field on a staging endpoint. Set the global or site policy’s `advanced` property to this object.

```json
{
  "coreRuleSet": true,
  "inspectionBytes": 65536,
  "threshold": 5,
  "rules": [
    { "id": "Draft", "method": "POST", "path": "/reports", "target": "body",
      "name": "status", "contains": "preview", "score": 5 }
  ],
  "exclusions": [ { "ruleId": "Draft", "path": "/reports/staging" } ]
}
```

- **Scores.** The first protection or basic match ends inspection. Otherwise each distinct custom rule and supported core signature adds points once. Traffic shows the first ID, total score, effective threshold and up to eight contributing IDs. The ellipsis marks additional matches that still contributed points. Block mode returns 403 at or above the threshold (1–100, default 5). Lower scores still appear as detections.
- **Custom rules.** Use up to 32 distinct, case-sensitive IDs starting with an ASCII letter, followed by letters, digits, underscores or hyphens (32 characters total). Scope each to a path prefix and optionally a method. Match a literal substring of 1–128 characters in a path, decoded query value, incoming header value or body field using `path`, `query`, `header` or `body`. Optional field names match exactly. Names and substrings ignore case. A rule scores 1–100 points, default 5. A path rule checks both interpretations of the path.
- **Exclusions.** Up to 64 entries can suppress the score of one custom ID or six-digit inbound CRS ID on a required path prefix. Both path interpretations must match. Copy the ID after `custom.` or `crs.` from Traffic. Use a narrow prefix. Exclusions never suppress basic checks or incomplete inspections.
- **OWASP coverage.** The bundled Core Rule Set 4.30.0 runs in process at paranoia level 1. HyProxy scores logged inbound signatures in 910000–948999, including checks for SQL injection, cross-site scripting, path traversal and command injection. Critical, error, warning and notice severities score 5, 4, 3 and 2. This is a subset of CRS. It uses the engine's request phases with HyProxy's decoded fields. Raw body, file content, response and higher paranoia checks are excluded. Set `coreRuleSet` to false to use custom checks alone. Rule updates ship with the executable. Test the pinned dependency, license notices and signature fixtures together before upgrading. Keep the previous executable and compatible configuration for rollback.
- **Limits.** The body budget defaults to 65,536 bytes, up to 262,144. Use zero to skip bodies and remove any body rules. The tighter of the budget and the basic size limit applies. Blocking buffers at most that many bytes plus one in memory. Detection copies a bounded amount as the backend reads and can report `incompleteBody` on early responses. Allow for concurrent uploads and queued requests when sizing the service.
- **Formats.** Supported nonempty bodies are uncompressed UTF-8 JSON (including +json), URL-encoded forms, plain text and multipart forms. JSON scalars use the nearest property name, including array entries. Root values and plain text have no name. Multipart checks text fields and filenames. Limits include 32 JSON levels, 256 properties, 256 body fields, 256-character body field names and 256 query parameters. The engine also limits argument counts and total decoded field bytes.
- **Startup and bursts.** When any site uses CRS, HyProxy prepares the shared engine while building the web servers. Both servers wait for preparation to finish before opening listeners. Enabling CRS for the first time during a reload adds preparation time to the settings change. Existing settings serve traffic during preparation. A private request with a non-root path prepares path inspection without sending traffic to a backend or adding visitor records. Allow for this time when checking readiness. If preparation fails, the admin page remains available. Check the log and inspection outcomes before admitting traffic.
- **Capacity.** Across all sites, the engine runs one evaluation per logical processor with a minimum of four and maximum of sixteen. Up to 32 more requests can wait in arrival order for up to one second. A full queue or expired wait reports `busy`. The regex timeout remains 50 ms. Detection observes uploaded bodies after forwarding, so check incomplete counts even when responses succeed.
- **Upload memory.** For advanced inspection the proxy grows the buffer as bytes arrive, up to the tighter of the inspection budget and the configured body limit. Block mode collects short initial reads together before allocating space for replay. It still checks each read and forwards only after inspection succeeds. Detection stops retaining a body once it is too large to inspect and keeps forwarding the stream. The authenticated live API reports approximate cumulative managed allocations in `memory.totalAllocatedBytes`. This counter increases even when memory is reclaimed.
- **Inspection health.** In *Settings*, check whether any current site uses CRS, the initial preparation result and the last visitor evaluation separately. A failed preparation with an unavailable engine requires investigation and a restart after correcting the cause. A prepared engine can still encounter timeouts. Per-process totals across all sites reset on restart. Compare active evaluations, waiting requests, observed peak queue depth and completed waits with full queues, expired waits and visitor cancellations. Wait time includes expired and cancelled waits. Full queues and expired waits still report `busy`. A visitor leaving during scoring produces no WAF denial, temporary-block strike or would-block decision. The traffic record retains the cancellation category and hides request details.
- **Incomplete checks.** In Block mode invalid syntax returns 400, unsupported media or encoding 415, inspection limits 413 (414 for query count), and engine errors, regex timeouts or exhausted inspection slots 503. These decisions apply regardless of score. Detection records the finding and preserves forwarding. Verify the formats, workload and limits on staging before enabling blocking.

### Protection updates

Choose *Enable protection updates* to add a versioned set of threat networks, bot patterns and virtual patches. Edit the fields directly or prepare an offline JSON file. This example uses documentation addresses and a temporary patch for one endpoint.

```json
{
  "revision": "office-1",
  "threatNetworks": ["192.0.2.0/24"],
  "botAgents": ["ExampleCrawler"],
  "matchMissingAgent": false,
  "patches": [
    { "id": "PausePreview", "path": "/reports/preview", "method": "POST", "expiresUtc": "2030-01-01T00:00:00Z" }
  ],
  "temporaryBlock": { "strikes": 5, "windowSeconds": 60, "durationSeconds": 300 }
}
```

1. Obtain the indicators through a trusted channel. Keep a copy of the current settings and use *Export protection JSON* to back up the protection draft. The revision is an operator label of 1–40 ASCII letters, digits, dots, underscores or hyphens. Give each update a new label. HyProxy does not authenticate feeds or poll remote URLs.
2. Select a UTF-8 protection JSON file of up to 512 KiB. Choose *Review update*, expand the proposed JSON and check every network and patch. *Apply to draft* replaces the entire protection section. Other WAF checks, the mode and unrelated settings stay unchanged. Saving activates the draft. Test in *Detect only* before switching to *Block*. The same object goes under `waf.protection` in a full configuration.
3. For a rollback, review and apply the previous protection file or restore the previous settings from configuration history. To remove these checks alone, clear *Enable protection updates* and save. Keep the underlying application up to date even when a patch is active.

Protection checks run before the basic and advanced checks. A match returns 403 in Block mode and records a detection in Detect only.

| Check in evaluation order | Behavior |
| --- | --- |
| Temporary IP block | Optional. Count actual WAF denials for one site and direct IP in a fixed window starting at the first denial. At 2–1000 strikes in 1–3600 seconds, block subsequent requests for 1–86400 seconds. Detections, engine failures and hits during an active block never add strikes. |
| Threat network | Match the direct IPv4 or IPv6 peer against up to 4,096 addresses, CIDR networks or inclusive ranges. Forwarded addresses have no effect. |
| Virtual patch | Up to 32 patches with distinct IDs using the custom rule ID format. Match either interpretation of a path prefix and optionally an HTTP method. Use UTC ending in `Z` or `+00:00`. A missing expiry keeps the patch active until removed. |
| Bot controls | Match a missing or blank User-Agent if selected, or one of up to 64 literal case-insensitive substrings of up to 128 characters each. User-Agent values are self-reported and cannot prove identity. |

**Shared addresses.** When a gateway replaces client addresses, one temporary block can affect all visitors behind it. Verify the direct IP in Traffic first. Each policy tracks at most 10,000 site and address pairs. At capacity new pairs wait for a free slot while all normal checks continue. Restarting the process or activating changed settings resets strike counts and temporary blocks. Saving or importing identical settings keeps both intact. Synchronized nodes share settings and maintain independent counts.

### Security reporting

In *Traffic → Security report*, review detections and blocks grouped by site and first rule since process start. The report counts each matching request once. It stores up to 256 site and rule pairs per process and groups additional pairs under *Other sites and rules*. This accounting continues when CSV logging is disabled or the event limit is reached.

Open *Local policy outcomes* in the report to separate matches by site, settings version, first rule, threshold and inspection failure category. *Below* counts scores below the threshold. *Would block* counts detections that reached it and unscored detections such as inspection limits. *Blocked* counts actual WAF denials. Each match counts once. No request content or addresses are included. Up to 256 local groups are retained per process, with a separate count for overflow. The authenticated `GET /api/waf/tuning` snapshot is local to this node. Loaded and exported version 1 reports keep the original cumulative format.

Review `inspectionError` by category. Busy slots, timeouts, input limits, URI processing, cancellation and other engine failures require different follow-up. A request that exceeded an inspection budget is a limit event. Count it separately from signature matches. Confirm dispatch using the actual backend outcome.

Use *Download JSON* on each proxy. On a central review machine running the dashboard, select up to 16 trusted snapshots under *Load reports* (256 KiB per file). The browser combines them with the local snapshot. Each selection replaces the previous selection. Repeated snapshots from the same process contribute only their newest counts. Restarts create new source IDs. Check the source time ranges before comparing counts. Reports contain source IDs, times, configured site names, rule IDs and counts. Files stay in the browser. Export before restarting if you need to retain the totals.

**Security events.** A match adds the rule ID to the Traffic row. The CSV `detail` field records, for example, `WAF detect queryName` or `WAF block method`. Only blocking sets `denial_reason` to `waf`. Matched rows hide the method, host, path, query and error details. Event 212 records the action, rule ID, site and settings version for the first 60 matches per proxy per UTC minute. The event limit does not affect Traffic or CSV logging. Keep secrets out of policies. Configuration history and the local admin audit can include configured rules.

## Several servers for one site

List all of them in the site's settings and choose how to share the requests: each server in turn, the least busy one, or the first one that is up, with the others as standbys.

- By default, the proxy checks one page on every enabled server every 10 seconds. Automatic checks and *Test* use the first non-wildcard site name. They use the server address instead if there is no such name or forwarding the original host is off. Status codes below 500 count as up unless you require a 200–299 response. *Test* also warns about unsupported Windows sign-in.
- The first result after startup or a change of probe settings takes effect immediately. HyProxy ignores late responses, timeouts and connection failures from checks using the old settings. After that, two failed checks in a row mark a working server down. A refused connection can mark it down immediately (event 200). A failed check during that outage cannot signal recovery (event 201). If all enabled servers appear unhealthy, the proxy still tries servers allowed by the access rules.
- With automatic checks off, the dashboard starts at *unknown*. A completed forward shows that the server is reachable, even if the application returns an error status. Only a request started after a connection failure can signal recovery. After a failure the proxy still prefers other available servers during the 10-second retry period.
- If a server can't be reached, the request goes to another one, and the visitor only notices a short delay. If a server breaks off before it has answered, only requests that just read something are repeated, so no order is placed twice.
- For maintenance, switch a server off in the site's settings. Requests that are already running finish normally.

## Traffic log

Daily CSV files such as `traffic-2026-12-29.csv` are in `C:\ProgramData\ReverseProxy\logs`. They contain the time, client, request, result, site, server, bytes received and sent, and duration. Bytes sent count completed response stream writes. Cancelled or failed writes add no bytes. The count does not confirm client receipt. Files are deleted after 30 days, or earlier if they take up more than 5000 MB together. Both limits are under *Settings*.

The last two columns are `country` (two-letter code, blank if unknown) and `denial_reason` (`addressList`, `globalCountry`, `siteCountry`, `accessRule`, `rateLimit`, `waf` or blank). On restart HyProxy resumes the highest numbered part for that day, even if retention removed earlier files. A locked part, an incompatible header or an incomplete last line starts a new numbered part. A warning identifies a locked or interrupted part. Existing rows remain unchanged.

Copy an active CSV for analysis. Leave the original in place until rotation or shutdown. On Windows the writer allows readers and prevents other programs from replacing, moving or deleting the open part. On Unix the writer reopens the part before each new batch and checks the folder, file type, header and final line again. Removing a file can still lose rows already written or being flushed to that file.

If the log directory is temporarily unavailable, the writer leaves the first unwritten row in the queue and retries once a second without waiting for more traffic. Requests continue while the queue holds up to 50,000 rows. New arrivals can be dropped when it fills. The writer never retries a row after a write or flush error because some bytes may already be on disk. The dashboard reports unconfirmed writes. Shutdown drains a healthy log and reports records abandoned if the destination stays unavailable. Queued records are in memory and can be lost on a crash.

Retention counts and removes only daily files named `traffic-yyyy-MM-dd.csv` and numbered parts starting at `-2.csv`. It skips symbolic links and renamed exports such as `traffic-summary.csv`. Store independent copies outside this directory. A copy with a daily log name is subject to the same limits.

HyProxy caps a CSV part at the smaller of 50 MiB and half the total budget. A single row and its header may exceed a limit. HyProxy checks retention at startup, every ten minutes, when opening a new file and when new rows would take the total over budget. A lower budget applies on the next write batch or idle check. Checks continue while the proxy is idle or file logging is off. A file held open by another application may have to wait for the next check.

If deletion fails, the dashboard shows how many files and bytes are waiting for removal and when retention last succeeded. A separate warning indicates that the folder could not be checked. Check open file handles and the service account’s folder permissions. Until the next successful cleanup, records can remain beyond the configured age or size limit. Retention failures do not count as dropped requests. Event 502 marks the start of the incident and 503 marks recovery.

The dashboard always omits the query string. CSV files omit it by default. To record parameter names, turn on *Settings → Traffic log → Include query parameter names in CSV files* (`log.queryStrings`). For example, `/items?color=blue&token=abc` appears as `/items?color&token`. HyProxy keeps only names made of ASCII letters, digits, dots, hyphens and underscores from `name=value` pairs. It omits values and bare fragments. Requests already in progress keep their original logging settings. Existing files keep their original contents until they expire.

In Excel, open the files with *Data*, *From Text/CSV*. If Excel refuses today's file because the proxy is still writing to it, copy the file and open the copy.

### Review historical traffic logs

Older copies can contain query values. Inventory each local archive and log folder from a trusted checkout. Use an exclusive cutoff on the local date in the filename, no later than today. The helper inspects metadata and permissions only. It selects daily CSVs and numbered parts directly in that folder. Review renamed files, exports, shares and backup sets separately.

```powershell
$logs = @{ LogDirectory = 'C:\ProgramData\ReverseProxy\logs'; Before = (Get-Date -Format yyyy-MM-dd) }
& .\scripts\review-traffic-logs.ps1 @logs | ConvertTo-Json -Depth 4
& .\scripts\review-traffic-logs.ps1 @logs -Restrict -WhatIf
```

Keep the inventory with restricted access. Record the owner, grants, effective readers, retention decision, reviewer and exceptions. Resolve unsafe owners, writers, links, deny entries or unfamiliar permissions separately. Confirm parent folders are protected and the selected files are closed. Check operational access needs and save the original permissions before any change.

With approval, run the second command elevated without `-WhatIf`. Confirm each change to replace file permissions with explicit full control for SYSTEM and built-in Administrators only. The script verifies each change. Rerun the inventory and confirm `Restricted` for every selected file, including after a partial failure. This leaves folder permissions and automatic retention unchanged.

## Managing the proxy

The HyProxy dashboard follows your system's light or dark appearance. On narrow screens, use the menu button beside the HyProxy icon to open the page list. Press Escape inside the list to return to the menu button. Choosing a page moves keyboard focus to its heading. In *Settings*, choose a section under *Jump to* and select *Go*. Browser Back moves between sections without clearing drafts on that page. If you leave *Settings* with unsaved *Ports* or *Traffic log* changes, choose *Stay* to return to the draft or *Discard* to leave without saving. Signing out or losing your session clears the form.

Only `GET /api/hello` and `POST /api/sign-in` accept anonymous API requests. All other API operations require a session.

Sign-out clears this tab immediately. If the server is unreachable, server-side revocation may have to wait for expiry. Sessions expire after one hour without operator activity and after 12 hours in all cases. Automatic refreshes alone do not extend a session. Five consecutive failed sign-in or current-password checks for one account trigger a one-minute wait for that account. A successful check or 15 minutes without a failure clears its count. Each proxy also limits total password checks across all accounts to 30 in a rolling minute.

When the dashboard is visible it normally checks for updates every two seconds. A failed refresh or six seconds without a complete update shows the last successful update time. The warning stays across pages until fresh data arrives. Check Events separately if it reports a delay. Automatic refreshes wait for the previous read to finish or time out. After a lost save response, check the active values before submitting again.

- **Traffic** receives up to 200 recent rows per update. Each update reads completed requests and chart totals together. The totals can include older requests outside the row sample. Choose *Latest requests* or *Recent failures* to clear other filters and jump to the list. The list shows up to 200 matches from the last 500 requests received by this tab. Check the sample size, times and any gaps reported since the first update or restart. *Pause list* freezes those rows while the chart keeps updating. The list resumes on restart. The chart period applies to the chart and country totals only. Earlier failures may appear only in totals or in CSV logs if logging was enabled. The chart shows answered, blocked and failed requests for the selected period. Choose ten minutes, one hour or 24 hours at the top of the page. The in-progress count always shows current activity. The longer views also show HTTP request count, mean duration and bytes transferred. History uses fixed intervals in memory and resets on service restart. CSV files remain available independently.
- **Traffic by country** totals all websites for the chart period. Allowed counts forwarded requests and redirects, including responses with error status from IIS. Denied counts policy blocks, rate limits and every refused connection, including repeats omitted from the detailed logs. Other outcomes are excluded. In *Latest requests*, expand the filters to combine website, country and denial reason. Expand a request to inspect longer details. Requests denied before routing have no site. Private or unmapped addresses appear under *Unknown*.
- **Accounts** lets the built-in `admin` create or remove named administrators. Each can view traffic, edit settings and change their own password. A removed account loses access immediately. The latest 200 dashboard actions are kept locally. A committed save, import or restore records the previous and new versions. Overlapping settings changes appear newest commit first, even when the earlier request takes longer to finish. Counts show changed listener and logging fields, positions in ordered lists of allowed clients, rules and sites, and country and WAF changes. Moving an item can affect several positions. A site edit counts even if it also appears under country or WAF changes. *Prepared settings export* records the version HyProxy prepared for an explicit export. It cannot confirm whether the browser saved the file. Ordinary dashboard refreshes leave no audit entry. Expand *WAF changes* to review committed policy edits. Expand *Country changes* to see the previous and new global, site and group selections on successful saves, imports and restores. Use *Refresh* to update the list. Manual edits and synchronization appear separately in the event log.
- **Settings → Configuration history** exports JSON and restores or imports a full set of settings, including ports. Choose *Show backups → Restore* to compare a specific backup with the active version. For *Import JSON*, use a UTF-8 file. The complete request, including escaped JSON, must fit within 5 MiB. Selecting a different file during the comparison requires a fresh review. Check WAF policies, country lists, IPs, rules, routes, server and health settings, limits, logging and ports. Custom header values and probe query strings stay hidden in comparisons. Older backups can switch off restrictions that were added later. Cancel to keep the active settings or confirm to replace them and keep a local backup. A change to either version requires a fresh review. Credentials, certificates, audit and traffic data are excluded. Back up `admin-password.json`, `admin-accounts.json` and `admin-audit.json` separately with administrator-only access.
- **Editing settings** keeps untouched *Ports* and *Traffic log* fields current. If another operator changes a section while you edit it, compare the saved values with your draft. *Use latest values* discards your draft. *Keep my draft* retains the whole section for review, including any values that differ from the new settings. Choose *Save* separately to apply it. Closing a site editor also checks for unsaved server additions or removals.
- **Unconfirmed saves** in a shared settings editor keep the submitted fields locked. After six seconds or a lost reply, choose *Check saved settings* to read the current configuration. HyProxy confirms only a new version matching the submitted settings. A normalized or changed result can remain uncertain. *Leave editor* stops waiting and discards your local draft. The server may still finish the save. Review the active settings before making another change. Your browser can warn you before reloading a dirty editor. Drafts are never stored between visits.
- **Multiple servers** can share settings using one publisher and read-only followers. See [synchronization setup](docs/sync.md). Each machine keeps local ports, certificates, credentials and counters. A read-only follower offers *View* for sites and rules. Change shared settings on the publisher. To change local follower ports, stop the service, edit only `listen` locally and restart the service. The default is standalone.
- **Events** distinguishes an empty log from a failed refresh. When a refresh fails, the last known rows remain visible with their update time. Choose *Retry* or wait for the automatic refresh.
- **Saving settings** confirms the write first. The dashboard checks the saved version and its applied route revision before confirming that routes are ready. Follow *View route status* for a delayed or failed update. Check listener changes separately under *Ports*.
- **Reloads** let requests already forwarding finish on their chosen settings. New requests wait up to one second for routes matching the latest settings. If a change overlaps routing, HyProxy can match the request again up to three times before charging quota, reading the body or contacting a server. Each rematch checks current access rules. Failed publication, a prolonged delay or repeated changes can still return HTTP 503. On an application failure HyProxy retries the current route table after 100, 300 and 900 ms. A new revision supersedes pending retries. Recovery does not resave settings, reset WAF state or replay requests. Check the committed and applied route revisions in *Settings* and review *Events* and *Traffic*. If retries are exhausted, correct the configuration or restore a verified version. For a transient infrastructure failure, resolve the cause and restart the service if necessary. Saving identical settings leaves the route revision unchanged.
- **Settings** shows configured and active ports separately. When a replacement port is busy, the proxy can keep its previous listener. HTTPS redirects follow the active listener on the incoming address. If none is available, visitors receive HTTP 503. Swapping ports can briefly interrupt new connections. After a failed address change on the same port, the recovered listener remains open until the endpoint changes. Correct the address in Settings to retry.
- **Stopping the service** during startup releases any listeners that have already opened. During normal shutdown, HyProxy stops accepting new connections and allows up to ten seconds for active requests to finish before it closes the traffic log.
- **Port sharing** can send visitors to another program on a specific address when HyProxy listens on all addresses (`*`). HyProxy checks for this when the listener opens and normally once a minute thereafter. If Windows cannot list listeners, the dashboard warns you. Direct connections and port changes continue to work. Requests that would redirect to a newly opened wildcard HTTPS listener receive HTTP 503 until its first successful check. If a later check fails, redirects still exclude the last known shared addresses on that endpoint. Moving the listener clears the old result and warning. Listeners bound to a specific IP skip this check.

If events 400–403 are missing, check **Accounts** and its local audit history before repeating a change. Sign-in and account changes can succeed even if an event provider fails. A successful password change gives the current tab a new session and ends previous sessions for that account. If the account file cannot be read or updated, **Events** shows the operation and error type when available. Check local file permissions and disk space. Keep credential files private.

If the dashboard reports incomplete audit history, check event 404, available disk space and permissions on `admin-audit.json`. An unreadable or malformed file does not block sign-in or settings changes. HyProxy leaves that file untouched. Actions during this gap can be missing from history. Preserve the damaged file in a protected location and restore a compatible backup with the service stopped.

Before upgrading, keep a copy of your old settings and `admin-audit.json` with the previous executable. For a downgrade after WAF edits, archive the current audit file securely and restore the compatible copy while the service is stopped. Older builds cannot read audit entries containing `wafChanges`. Older releases reject new JSON fields, so use the matching backup if you roll back.

### Upgrade and recovery

A warning about the local recovery copy means `config.last-good.json` may be missing or older than the running settings. Check free space and the service account’s write access to the data folder. HyProxy retries automatically, with delays up to about 32 seconds. Verify the primary settings and wait for event 127 before relying on the recovery copy. If the service restarted, check the copy directly. A successful initial write starts with a clean status. A failed safety copy alone leaves the running configuration in force.

**Before upgrading**, check sites using `acceptAnyCertificate`. Replace invalid backend certificates or configure trust first. Otherwise those HTTPS connections will fail after the upgrade. Review older traffic logs separately if query logging was enabled, since those files may contain sensitive values.

1. Check for duplicate JSON properties and site paths with empty segments, semicolons or trailing dots. Choose a single rule action (`block` or `allow`) and a single load balancing policy (`roundRobin`, `leastBusy` or `firstAvailable`) wherever specified. Older builds could combine comma-separated choices unexpectedly. Check the original file with the new build before upgrading and correct any errors. No new settings fields are required.
2. If `config.json` is missing on an existing installation, restore a reviewed copy from `config.last-good.json` or `backups` in `C:\ProgramData\ReverseProxy`. Verify local ports and run `ReverseProxy.exe check`. A running publisher keeps its last valid settings and pauses publication until repaired. A follower without any usable local copy needs restored listener settings and a restart. Initialize local settings on each machine before enabling synchronization.
3. Repeat [package verification](#install) for the new release, then run its installer. Fresh installations set service restart delays of 5, 30 and 60 seconds. Upgrades preserve the existing restart policy, including on failure. Previously unavailable public ports can remain unavailable. On failure the installer attempts to restore the previous executable, helpers and service state. Rollback removes a newly created firewall rule and retains any narrowing of an old all-port rule. Repeat `-CheckInstallation` before returning the node to traffic. For a pilot include `-VirtualServiceAccount` on the upgrade and both checks.
4. If automatic rollback also fails, keep the service stopped while checking the Application event log and the installed files. Restore the previous package (including the matching renewal script) and verified settings. Check `ReverseProxy.previous.exe` in the program folder if the old binary has been moved. Run `ReverseProxy.exe check` before starting the service, then verify the ports in *Settings*.

### Rehearse a rollback

Before changing the staging node, save the previous verified package, that node's reviewed settings and any local country override in protected storage. Record the revision, executable and settings SHA-256 digests, version, database fingerprint, certificate identities and listener values together in an independently approved recovery record. Keep accounts and keys in their own protected recovery process.

From a trusted checkout, supply the original approved values and local paths. Use 0 for a disabled public port. The following example expects default listeners.

```powershell
$recovery = @{
    ProxyPath = 'C:\Recovery\previous\ReverseProxy.exe'
    ConfigPath = 'C:\Recovery\config.json'
    ExpectedProxySha256 = Read-Host 'Approved executable SHA-256'
    ExpectedConfigSha256 = Read-Host 'Approved settings SHA-256'
    ExpectedVersion = '1.1.0'
    ExpectedAddress = '*'
    ExpectedHttpPort = 80
    ExpectedHttpsPort = 443
    ExpectedAdminPort = 9900
}
& .\scripts\test-rollback.ps1 @recovery
```

The helper verifies both hashes before running `version`, `check` and `show` on temporary copies in a private local directory. It checks listener settings and removes the copies without binding a port or changing the installation.

First run the [foreground upgrade rehearsal and Windows staging fixtures](tests/windows-candidate/README.md#rehearse-an-upgrade-and-a-return-to-service) using the exact signed candidate and recovery packages. Retain the resulting identities and check the IIS Express outcome.

On an isolated Windows staging node, drain traffic and pause synchronization. Exercise an upgrade, then stop the service and restore the verified package, matching settings and database state. Check file digests, run `check`, start the service and verify installation using the matching package's checks. Repeat certificate, site and access checks, confirm the original policy and review service events. For older releases, run the access comparison with the reviewed verification build against compatible settings and logs. Record results per node before restoring synchronization and traffic.

## Everyday tasks

Run these commands in PowerShell as an administrator.

| Task | How |
| --- | --- |
| Start, stop, restart | `Start-Service ReverseProxy`, `Stop-Service ReverseProxy`, `Restart-Service ReverseProxy` |
| Replace a forgotten password | `& 'C:\Program Files\ReverseProxy\ReverseProxy.exe' set-password` |
| Update | Follow [upgrade and recovery](#upgrade-and-recovery). Verify the new package and run its `install.ps1`. Repeat `-VirtualServiceAccount` for a pilot. Settings stay. |
| Back up the settings | Copy `C:\ProgramData\ReverseProxy\config.json`. The proxy keeps the latest 20 backup files in `backups` next to it. Saves and follower cache repairs prune older backups only after replacing the settings file successfully. Repairing a damaged file preserves the damaged bytes. When a repair changes the active settings, the previous working settings are saved as the newest backup. Identical saves on a healthy file leave history and the change audit untouched. |
| Edit the settings by hand | Change `config.json`. The proxy notices within a few seconds. If there is a mistake in the file, it keeps the last good settings and reports the mistake on the admin page and in the event log. |
| Uninstall | `powershell -NoProfile -ExecutionPolicy AllSigned -File 'C:\Program Files\ReverseProxy\uninstall.ps1'`. With `-RemoveData`, this also deletes settings, password and logs. |

### Admin page from your own computer

The admin page only answers on the server itself. If OpenSSH Server runs there, this makes it available on your computer until you close the window:

```powershell
ssh -L 9900:localhost:9900 administrator@server01
```

Then open <http://localhost:9900> on your computer. This also works for Server Core.

### Verify the admin port after a change

A busy port can leave the admin page on its previous port. Under *Settings → Ports*, compare *Active* with *Configured*. If live updates stop, the tab shows the last confirmed port when available and retries its original address. A confirmed move ends the tab session and requires a fresh sign-in.

If the original address stops responding before the change is confirmed, check the service on the server. Match the latest *Admin page* event 110 in the *Application* log to a loopback listener owned by the running service. Event 111 reports a failed attempt. Use PowerShell on the server to list the service's listeners.

```powershell
$service = Get-CimInstance Win32_Service -Filter "Name='ReverseProxy'"
if ($service.ProcessId -gt 0) {
    Get-NetTCPConnection -State Listen -OwningProcess $service.ProcessId |
        Select-Object LocalAddress, LocalPort
}
```

Only enter credentials at the verified admin listener. With SSH, update the server port in the tunnel first and open the local end of that tunnel.

## If something doesn't work

| Problem | Likely cause |
| --- | --- |
| The browser says the connection was reset or closed | The visitor's address is not in the list. See *Access*, *Turned away recently*. |
| `https://` doesn't work, but `http://` does | There is no valid certificate for that name. See *Certificates*. |
| The browser reports too many redirects | The site itself insists on `https://`, but gets `http://` from the proxy. Switch that off in the site and use *Send visitors from http:// to https://* in the proxy instead. Or enter the server with `https://`. |
| "Site not reachable" | The proxy can't reach the server. *Sites* shows the reason. |
| The service doesn't start | See Event Viewer, *Windows Logs*, *Application*, source `ReverseProxy` or `.NET Runtime`. |

## Events for monitoring

The proxy writes important events to the Windows *Application* log under the source `ReverseProxy`:

| ID | Meaning |
| --- | --- |
| 100, 101 | Started, stopped |
| 110 | A port was opened or switched off |
| 111 | **A port can't be opened.** The proxy retries every 10 seconds unless it restored the old address on the same port. In that case change the endpoint in *Settings* to retry. |
| 112 | Another program uses the same port on one of the server's addresses |
| 113 | The port sharing check failed. HyProxy warns once per outage on each wildcard endpoint. |
| 114 | The port sharing check succeeded again. Check for shared addresses even after recovery. |
| 120 | Settings changed. The summary distinguishes added, changed and removed rules even when names repeat. *Order only* means the same entries moved. When rules are also added, edited or removed, *rule order* flags a change in the relative order of retained rules. The first match decides access. If a logging provider fails, HyProxy still notifies the listeners and updates routes. Check active ports and route status in *Settings* if the event is missing. |
| 121 | The settings file has a mistake; the last good settings stay in use |
| 122, 123 | Publisher heartbeat unhealthy, fresh matching heartbeat restored |
| 124, 125 | Settings synchronization failed, synchronization recovered |
| 126, 127 | Local recovery copy write failed, latest validated copy written again |
| 200, 201 | **A server is down** or back up. If logging fails, health changes and safe retries continue. Check *Sites* and *Traffic* for the result. |
| 210 | A site asks for Windows sign-in |
| 211 | A server address leads back to the proxy itself |
| 212 | WAF detection or block, limited to 60 events per UTC minute |
| 300 | A visitor asked for a name without a valid certificate |
| 301 | **A certificate expires soon** |
| 302 | A certificate can't be used or the Windows certificate store can't be read. If the store is unavailable, HyProxy keeps using valid certificates from the last successful read and checks again every minute, even if logging fails. Check *Certificates* for the store error. |
| 400, 401, 402 | Sign-in to the admin page, wrong password, password changed |
| 403 | Named administrator created or removed |
| 404 | Local administrator audit history cannot be read or written |
| 405 | Administrator, action, versions and change counts for a committed dashboard save, import or restore |
| 406 | Administrator and version for a prepared settings export |
| 500 | The traffic log can't be written |
| 501 | Traffic log records dropped because the queue filled, summarized each minute and on shutdown |
| 502, 503 | Traffic log retention could not finish, cleanup succeeded again |

Listener recovery, CSV retries and shutdown continue if reporting a port or traffic event fails. Check the active ports, traffic log status and loss counters in the dashboard even if no warning reached the Application log.

### Collect events and test the alert route

Run the helper on each Windows node from the trusted source checkout under an identity that can query the service and read the Application log. Start with a synthetic alert. It produces one JSON report marked `Test` and makes no service or event log calls.

```powershell
& .\scripts\check-monitoring.ps1 -TestAlert | ConvertTo-Json -Depth 4
& .\scripts\check-monitoring.ps1 -LookbackMinutes 5 -MaxEvents 1000 | ConvertTo-Json -Depth 4
```

Use your monitoring agent to run the second command every minute. Attach the node identity and route the output through your existing alert rules. The script sends nothing itself. Have the duty team acknowledge a test through that same route. Record the node, time sent, time received and acknowledgement. Verify collection on staging separately by matching an approved settings edit to events 120 and 405 and confirming a service stop and restart.

- Alert on missing polls, a non-running service, `Complete = false` or `Alerts > 0`. Resolve truncated reads by increasing the limit or shortening the interval. Schedule overlap so a delayed poll does not leave a gap.
- `Alerts` counts flagged categories. Each summary includes the event ID, count, latest UTC time and last record ID. Deduplicate overlapping windows by node, event ID and last record ID. Keep incidents open until recovery has been confirmed. An old failure can age out of the window while the fault persists.
- Summaries omit operator names, messages and settings. Review changes and sign-ins against approved work. Keep restricted Windows Event Forwarding or equivalent retention for the original records, including successful changes. Investigate unexpected account changes and repeated failed sign-ins.
- For [shared settings](docs/sync.md#monitor-publisher-health), watch 122/123 independently of 124/125. A readable export can outlast the publisher. Compare the shared export fingerprint and country database after recovery. Monitor each service independently.

### Review each node against an approved plan

As the built-in `admin`, open **Accounts** on each node. Create one local account per operator. Test each sign-in, reserve the built-in account for account management and recovery, and remove departed users. Keep a protected roster outside synchronized settings. In the review plan list all named administrators and omit `admin`. The check compares local enrollment with this roster and validates both the built-in and named credential records. It accepts positive historical iteration counts and checks that the encoded salt and hash decode to 16 and 32 bytes respectively. A match cannot establish who controls an account or whether a password works.

Agree the following with each site's owner before rollout. Include every configured site once, including sites temporarily switched off. Record the decision, reviewer and review date with the approved plan.

- Estimate the busiest minute for clients sharing a direct address, including NAT and failover. Multiply `clientsPerAddress` by `requestsPerClient` to size demand on a single node. The configured `requestsPerMinute` must cover that demand.
- Multiply the per-address limit by `proxyCount` to check the combined allowance against the approved `groupCeiling` per address per UTC minute. This assumes the same quota on every proxy. Check each node. Counters are independent and reset on restart. A strict shared quota requires a separate enforcement point.
- For an approved unlimited site use zero and a nonempty `exception` reference in place of `groupCeiling`. Set `maxReload503sPerMinute` explicitly even with an exception. Use representative traffic and service objectives. The sample numbers below are illustrative.

Use the approved SHA-256 of the exact per-node `config.json` bytes, including local listeners, and the approved country database fingerprint from the release or update record. Replace both placeholders before use. Store this plan separately from the settings it checks.

```json
{
  "configSha256": "<approved 64 hex digits>",
  "countrySha256": "<approved 64 hex digits>",
  "administrators": ["alex", "sam"],
  "sites": [
    { "name": "portal", "requestsPerMinute": 120, "clientsPerAddress": 4, "requestsPerClient": 30,
      "proxyCount": 2, "groupCeiling": 240, "maxReload503sPerMinute": 1 },
    { "name": "mail", "requestsPerMinute": 0, "clientsPerAddress": 1, "requestsPerClient": 10,
      "proxyCount": 2, "exception": "EX-123", "maxReload503sPerMinute": 0 }
  ]
}
```

Review on the node using a trusted executable and protected local paths. Use a dedicated sample directory with closed, current-format `traffic-*.csv` files from one node and one settings revision. Include every numbered part and complete minutes, with traffic for each enabled site. Check events 500 and 501 and the dashboard for missing rows. Keep account files on the node. The command reads the local enrollment files and settings without changing them, attempting a sign-in or sending traffic.

```powershell
.\ReverseProxy.exe review-operations --data C:\ProgramData\ReverseProxy --plan C:\Review\approved.json --traffic C:\Review\sample
if ($LASTEXITCODE -ne 0) { throw 'Review the node, sample and approved plan before sign-off.' }
```

Add `--strict-sample` to reject an ambiguous sample before sign-off. Use a separate directory containing only the original daily files and [numbered parts](#traffic-log). Strict review rejects symbolic links and reparse points on the directory or its entries, subdirectories, noncanonical names, byte-identical files and unexpected nonempty site names. It reports the first problem without printing private values. Compare the original files and collect a fresh sample if necessary. Repeated requests count separately, even across parts. Numbering gaps are allowed because retention can remove earlier parts. An empty site is valid before routing. Unattributed reloads still fail review.

Without this switch the command retains its original `traffic-*.csv` selection and counts matching archives too. Unknown sites on non-reload rows do not fail the comparison. Use only trusted local files in either mode.

If `administratorsMatch` is false, `administratorProblem` identifies the affected check. For `ownerRecord` or `namedRecord`, check the local credential file format and permissions. For `rosterMismatch`, reconcile named accounts with the approved plan. Keep file contents out of reports.

A successful comparison returns JSON and exits 0. Exit 1 indicates drift, an exceeded budget or invalid evidence. Exit 2 indicates incorrect command usage. `planRow` counts sites from 1 in plan order. The report omits names, addresses, request paths and exception text. It compares files on disk. Confirm the running version, active policy and country fingerprint separately. A sample alone cannot establish completeness or which policy was active.

**Traffic** separates reload 503s from failed deliveries. CSV result `reloading` indicates that HyProxy could not obtain matching settings and routes before dispatch. A successful rematch produces one ordinary traffic record. The review combines parts by request start time in fixed UTC minutes, including older `serverError` rows with the exact reload detail. A forwarded IIS 503 counts under `backend503s`. A proxy 429 counts under `throttled`. A reload before a site can be identified triggers review under `unattributedReload503s`. Investigate these separately. Avoid repeated edits while tracing an interruption.

## Good to know

- The default service runs as LocalSystem, which has broad machine privileges. A [virtual service account](#pilot-a-virtual-service-account) is available for a staging pilot with explicit key grants.
- Development and CI packages are unsigned. For a release, use the signing procedure in `docs/signing.md` from the trusted checkout and [verify promotion](#install) before running package code.
- Visitors can use TLS 1.2 and, from Windows Server 2022 on, TLS 1.3. Older encryption is refused.
- It forwards web traffic only: no remote desktop, databases or mail.
- It contains .NET, ASP.NET Core and YARP, copyright .NET Foundation and Contributors, under the MIT license.
- The executable embeds Pondhawk.Waf.CoreRuleSet 0.2.9, the OWASP Core Rule Set and libinjection. Read the [third-party notices and licenses](http://localhost:9900/Pondhawk.Waf.LICENSE.txt) on the configured admin port.
- The executable includes the [user-country database](https://github.com/sapics/ip-location-db#country) under [PDDL 1.0](https://opendatacommons.org/licenses/pddl/1-0/) and the [MaxMind.Db reader](https://github.com/maxmind/MaxMind-DB-Reader-dotnet) under Apache 2.0. The admin server provides a [copy of the license](http://localhost:9900/MaxMind.Db.LICENSE.txt) on its configured port. The database is offline. Updates are optional and manual.

## Verify and update the country database

*Settings → Country database* shows the running source, build date, age and SHA-256. *Access → Trusted countries* shows the date, age and a short fingerprint. To update without rebuilding the executable, obtain the combined IPv4 and IPv6 `user-country.mmdb` from [ip-location-db](https://github.com/sapics/ip-location-db#country) and the [expected SHA-256](https://github.com/sapics/ip-location-db/releases/download/checksum/user-country.mmdb.sha256) from a trusted source. Use the expected digest supplied for this release. Computing a hash from the downloaded file alone cannot establish its origin.

From an administrator console in the installation folder, run the following commands. If the service uses a custom data folder, supply the same `--data <folder>` on every command.

```powershell
.\ReverseProxy.exe country-db
$expected = Read-Host 'Expected SHA-256 (64 hex digits)'
.\ReverseProxy.exe country-db --file 'C:\Staging\user-country.mmdb' --sha256 $expected
if ($LASTEXITCODE -ne 0) { throw 'Country update failed' }
.\ReverseProxy.exe country-db
```

The command checks the digest, file format, date, network records, supported country codes and sample IPv4, IPv6 and private addresses. A rejected update leaves existing data in place. A successful update writes `country-db.bin` in the local data folder. The CLI reports the database for the **next start**. Restart HyProxy during a maintenance window and compare the active fingerprint in Settings. The override persists across executable upgrades. For [synchronized proxies](docs/sync.md), coordinate updates on every machine.

To return to the bundled data, run `.\ReverseProxy.exe country-db-reset` and restart. If an installed update fails verification on startup, lookups return unknown and every enabled country check denies access. The local admin page still works. Repair the update or reset it. Keep the data folder writable only by authorized administrators and the service.

## Build it from the source code

See [Project architecture](docs/architecture.md) for the two server lifetimes, settings publication, dashboard resources and verification commands.

You need the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0). Run commands from the repository root. `global.json` selects stable 10.0.405 or a newer patch in the 10.0.4xx feature band. Check `dotnet --version` before building. To build an unsigned development copy from the folder with `ReverseProxy.slnx`, use a fresh destination. Only the synchronization guide ships in the package.

```powershell
$folder = 'dist/ReverseProxy'
if (Test-Path -LiteralPath $folder) { throw 'Choose a fresh build folder.' }
dotnet publish src/ReverseProxy -c Release -r win-x64 -o $folder
if ($LASTEXITCODE) { throw 'Publish failed.' }
Copy-Item scripts/install.ps1, scripts/uninstall.ps1, scripts/renew-certificate.ps1, README.md -Destination $folder -ErrorAction Stop
New-Item -Path "$folder/docs" -ItemType Directory -ErrorAction Stop | Out-Null
Copy-Item docs/sync.md -Destination "$folder/docs" -ErrorAction Stop
```

Published builds use .NET ReadyToRun for individual assemblies and leave the executable uncompressed for quick startup. The distribution ZIP still uses compression. Allow space for both the new executable and the previous copy used for rollback. Ordinary `dotnet build` and `dotnet test` use the framework-dependent build.

The single-file build omits selected optional framework assemblies, including MVC, Razor and Blazor. It keeps the retained assemblies intact for reflection. When adding a dependency, review `OmitUnusedFrameworkFeatures` in [ReverseProxy.csproj](src/ReverseProxy/ReverseProxy.csproj). The packaging script checks the bundle against its dependency manifest and rejects references to omitted assemblies before signing. Test features that load assemblies by name against the published executable as well.

For release builds use the protected signing procedure in `docs/signing.md` in the trusted checkout. The version number is in `Directory.Build.props`.

To refresh the bundled country data, download the combined IPv4 and IPv6 `user-country.mmdb` from [ip-location-db](https://github.com/sapics/ip-location-db#country). Compare `Get-FileHash` with the [publisher's SHA-256 checksum](https://github.com/sapics/ip-location-db/releases/download/checksum/user-country.mmdb.sha256) before replacing `src/ReverseProxy/Access/user-country.mmdb`. Rebuild and run `CountryTests` and the browser checks. The current snapshot is dated 2026-12-25 with SHA-256 `de7425ccfdaebff2576050f855079368be869365b1ac87359d783bfbe46804db`.

To run the tests:

```powershell
dotnet test
```

They use high ports on localhost only. Some briefly add certificates to your own certificate store and remove them again.

### Development checks

On Linux, use PowerShell 7.3+, the SDK in `global.json`, Node 24, Python 3.12 and Chromium. Install the Python fixtures once, then run the Linux checks from the repository root.

```powershell
python -m pip install --target obj/ui-testing -r tests/ui/requirements.txt -r tests/skills/requirements.txt psutil==7.2.2
pwsh -NoProfile -File tests/scripts/verify-linux.ps1
```

The script validates the project skills, runs the offline Python fixtures, Release .NET tests (including TCP backlog), JavaScript, installer and diagnostic checks, then exercises the dashboard in headless Chromium. Pass `-ChromiumPath /path/to/chromium` for a different executable. The Linux app cannot open the Windows machine certificate store, so event 302 is expected during the browser fixture.

Add `-Extended` for separate 30-second traffic reload and pinned HTTPS runs, five capacity trials, [matched cold and warm GET bursts](tests/windows-candidate/README.md#windows-endurance-checks), sustained HTTP traffic, a WAF mode comparison and a single-site rollback rehearsal. The script prints the results folder under `tests/ReverseProxy.Tests/TestResults`. These measurements use the Linux Release DLL on loopback. Linux CI runs this extended suite with Chrome and retains the synthetic JSON and timed test reports for 14 days. Windows package verification, Edge, IIS and live service checks remain separate.

For the local verification and packaging stage of Windows CI, use a fresh, trusted Git checkout with PowerShell 7.2 or later, Windows PowerShell 5.1, the SDK pinned by `global.json`, Node 24, Python 3.12 and Edge. Run the following in PowerShell 7. Obtain the full expected commit ID from the review record.

```powershell
python -m pip install --target obj/ui-testing -r tests/ui/requirements.txt -r tests/skills/requirements.txt psutil==7.2.2
if ($LASTEXITCODE) { throw 'Dependency setup failed.' }
$env:PYTHONPATH = (Resolve-Path obj/ui-testing).Path
$revision = Read-Host 'Reviewed 40-digit Git commit ID'
$result = & .\tests\scripts\verify-windows.ps1 -ExpectedRevision $revision
$result | ConvertTo-Json
```

The script checks the revision and clean working tree, validates project skills, runs the full Windows suite, rehearses rollback, and verifies that promotion rejects the unsigned test package. Retain the success record with the test logs. Its hashes identify the test build. For signed release approval use the separate checks in [Install](#install).

The [Windows workflow](.github/workflows/verify.yml) then runs [candidate qualification](tests/windows-candidate/Invoke-Candidate.ps1) on that exact test ZIP. The local script above stops before this second stage. CI uses `-Staging` with independent `-Previous` recovery and `-StartupBaseline` packages. Check the artifact identity, recovery, sustained traffic and memory reports for the same revision. Confirm both final workflow checks pass after evidence upload.

Windows CI runs a [paired startup comparison](tests/windows-candidate/README.md#comparing-cold-startup) against the Phase 25 package on the same runner. The candidate executable must be at most 100 MiB (104,857,600 bytes). After retaining the reports, CI checks [five startup budgets](tests/windows-candidate/README.md#paired-startup-limits). A regression requires the same metric to exceed its absolute and relative limits in at least three of four pairs. Review `startup.json` alongside `identity.json` for process readiness, the first 24 simultaneous GETs, the equivalent warm burst and both executable and ZIP sizes.

The browser smoke test runs the main journey, settings audit and rule target checks with fresh data for each scenario. After a Release build, run `python -B tests/ui/smoke.py --scenario audit`, `--scenario journey` or `--scenario rules` for one scenario. Add `--chromium /usr/bin/chromium` on Linux or supply the local browser path. The journey verifies embedded dashboard files. Windows verification also checks them in the extracted executable.

For individual suites, run `pwsh -NoProfile -File tests/scripts/verify.ps1` with `-Suite JavaScript`, `-Suite Browser`, `-Suite PowerShell` or `-Suite DotNet -Filter 'FullyQualifiedName~RoutingTests'`. Edge exercises a temporary loopback service. The PowerShell tests simulate upgrade and rollback failures and certificate enrollment using isolated folders and test doubles. CI runs `-Suite LinuxTimeout` separately on Linux for the TCP backlog test that Windows skips.

PowerShell callers can use `$counts = & ./tests/scripts/verify.ps1 -Suite DotNet -PassThru` to get validated `Passed`, `Failed` and `Skipped` counts from the current TRX file. An empty filter result fails verification. Existing test and package commands under `.agents/skills` still forward to the repository scripts.

Use `-Suite Installer` on Windows or Linux (PowerShell 7.3+) for offline package, permission, installation, IIS rule, share, enrollment, recovery, historical log, event collector, virtual account, key permission, signing and independent assessment checks. The fixtures leave host services, firewalls, shares and machine certificates untouched.

The suite includes two four-client loopback runs. One checks header consistency during repeated edits. The other alternates site and global country checks while keeping a protected path closed. It verifies backend dispatch counts, denial reasons, group membership and unknown-country totals. To measure longer runs in isolation, set `HYPROXY_LOAD_SECONDS` to 3–300 seconds per test.

```powershell
$env:HYPROXY_LOAD_SECONDS = '30'
dotnet test ReverseProxy.slnx -c Release --filter 'FullyQualifiedName~TrafficReloadTests' --logger 'console;verbosity=detailed'
Remove-Item Env:HYPROXY_LOAD_SECONDS
```

Compare runs on the same machine. Both sustained tests require zero reload responses. The report separates successful requests from policy denials and reload responses (HTTP 503). It gives successful requests per second, median and 95th percentile successful request latency (capped at one second) and sampled working set. Memory includes the test host, clients and backend. Both runs disable CSV logging.

The [candidate qualification check](tests/windows-candidate/README.md) measures the exact Windows test ZIP after package verification. Keep its synthetic results separate from the approved signed candidate, and rerun the check after signing. With `-Staging`, compare [five matched capacity trials and sustained HTTP and HTTPS checks](tests/windows-candidate/README.md#windows-endurance-checks) before choosing readiness and capacity limits. Review the four WAF modes and the per-site rollback rehearsal. Run the offline candidate and trial review tests with `python -B -m unittest discover -s tests/windows-candidate -p 'test_*.py'`.

The [Windows WAF pilot](tests/windows-pilot/README.md) replays staging checks, benchmarks, and inspection-limit tuning against the pinned HyProxy 1.1.0 baseline at `fc8071f`. Use **Actions → Windows WAF pilot (fc8071f) → Run workflow** for a repeatable comparison. Use the standard Windows suite above to verify the current application.

**Optional IIS Express check on Windows.** The regular suite tests two HTTPS sites with temporary origins and high ports. To repeat it with two [IIS Express 10](https://www.microsoft.com/en-us/download/details.aspx?id=48264) sites and literal port 443, first confirm that port 443 is free on `127.0.0.1`, `127.0.0.2` and `127.0.0.3`. Run from a checkout in PowerShell 7.2 or later.

```powershell
pwsh -NoProfile -File tests/scripts/verify-iis.ps1 -IisExpressPath 'C:\Program Files\IIS Express\iisexpress.exe'
```

The script starts two temporary IIS Express processes with separate loopback HTTP ports. Two in-process TLS endpoints accept HyProxy's HTTPS connections and relay the HTTP bytes to those sites. Test clients trust their temporary certificates only in the test process. The check exercises certificate rotation and rollback, backend SNI, health checks, direct client and policy comparisons on both sites, wrong-name rejection and recovery. It leaves existing IIS sites, machine trust and HTTPS bindings alone. Native Windows Server IIS bindings, DNS, firewalls and VM connectivity still require a staging check.

To build a checked ZIP and SHA-256 file in `dist`, run the following from the source checkout on Windows. The script derives the version from `Directory.Build.props` and runs `version`, `init`, `check`, `show` and `country-db` on the packaged executable with isolated settings. It rehearses validation of the executable and settings in a private recovery folder. It checks that the bundled database opens and matches the SHA-256 of the repository's `user-country.mmdb`, verifies each ZIP entry and preserves existing packages.

```powershell
pwsh -NoProfile -File scripts/package.ps1
```

### Project skills

The source repository includes a workflow index in `AGENTS.md` and Codex skills in `.agents/skills`. For example, ask `$hyproxy-review` to review a branch, `$hyproxy-config` to extend a setting or `$hyproxy-country` to check a change to trusted countries, group membership or the offline database.

For firewall changes, try “Use `$hyproxy-waf` to verify that detection preserves the forwarded request and that a block reaches no backend.”

For project skill changes, run `python -B tests/skills/validate.py`, `python -B -m unittest discover -s tests/skills -p 'test_*.py'` and `pwsh -NoProfile -File tests/scripts/skill-wrappers.tests.ps1` from the repository root. The validator checks local skill links including Markdown headings. The wrapper fixtures exercise command forwarding in temporary folders. Test any changed helper against its own fixtures too. The verification, packaging and read-only diagnostic scripts also work directly from PowerShell without Codex.

To inspect an offline data folder, use `pwsh -NoProfile -File .agents/skills/hyproxy-diagnose/scripts/diagnose.ps1 -DataPath 'C:\Cases\ProxyCopy'`. Omit `-DataPath` to inspect the local installation. The summary excludes raw settings, event messages and traffic records.
