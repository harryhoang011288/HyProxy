---
name: hyproxy-country
description: Develop and verify HyProxy trusted countries, country groups, access previews, country traffic reporting, offline user-country MMDB updates and database compatibility across synchronized proxies.
---

# Work with country access

Start with [Who can connect](../../../README.md#who-can-connect). Identify the direct peer IP, site URL, active settings version and running database fingerprint. For a live incident use `$hyproxy-diagnose` and keep the investigation read-only. Use temporary data folders, loopback clients and offline lookups in development.

## Trace a policy decision

1. Follow `Access/CountryDatabase.cs` under `src/ReverseProxy`. Look up the normalized direct peer locally, ignoring forwarded headers. A proxy or NAT can change which address HyProxy sees. Check IPv4, IPv6, mapped addresses and unknown locations, including loopback.
2. In `Config/ActiveConfig.cs`, `CountrySelections` combines individual codes and group members within each list. Intersect enabled global and site lists. For example, global CA/US and site US/GB admit only US through the country checks. Both checks default off. Unknown locations fail every enabled check.
3. Compare `ProxyPipeline` with `ActiveConfig.PreviewAccess`. Apply the address list first, then the global country check before routing and the matched site's check before redirects and rules. A country denial returns 403 without contacting a backend. Compare active and unsaved site previews for the same IP and URL. Previews evaluate policy without probing servers or following redirects.
4. Reuse a connection across a reload. The next request sees the new policy. An already forwarding request retains its snapshot. Check that a blocked path never reaches the backend during changes.

## Edit groups and review effects

- Validate `countryGroups`, `trustedCountries`, `trustedCountryGroups` and `requireTrustedCountry` through `ConfigCheck`. Use the supported codes in `CountryDatabase.Codes`. Resolve group names case-insensitively and retain their declared spelling. Check references even on disabled lists.
- In `Admin/Ui`, follow `countries.js`, `country-groups.js` and `bulk-access.js`. Renames must update disabled selections too. Reject deletion while referenced. Bulk disable preserves each site's selections. Copy replaces them, including disabled selections. Cancel the entire copy if requested site rules have incompatible destinations.
- Compare effective lists for every affected site. Newly disjoint lists require dashboard confirmation. A list with no reachable allowed IP produces a separate warning. Follow `$hyproxy-config` for migration and version checks and `$hyproxy-admin` for preview, cancellation and audit.

## Verify the offline database

- Follow the [database update guide](../../../README.md#verify-and-update-the-country-database). For an authorized refresh obtain the combined IPv4/IPv6 `user-country.mmdb` and the publisher's expected SHA-256 for that snapshot. Stop on a mismatch. A digest calculated from the download alone cannot establish its origin.
- For a bundled refresh, verify before replacing `src/ReverseProxy/Access/user-country.mmdb`. Update the README date and digest, retain attribution and the reader license, rebuild and check the packaged resource with `$hyproxy-release`.
- For a local update test, pass the same isolated `--data` folder to every command. Inspect `country-db`, then exercise `country-db --file <candidate> --sha256 <expected>` and `country-db-reset`. Check that a bad digest, malformed data or an older candidate leaves the previous database intact. The CLI reports the next start. Settings shows what the running process loaded.
- The recovery rehearsal compares each executable with its own bundled fingerprint. Pin the previous database independently. A local `country-db.bin` survives executable upgrades. A corrupt override yields unknown locations and suspends synchronization. Verify recovery in a fresh process. Never reset a live override or restart a service as part of a development check.
- For [synchronized proxies](../../../docs/sync.md#country-database-compatibility), keep databases local and verify both manifest hashes on every poll. Test an interrupted update, a database mismatch with unchanged settings and recovery with the follower's own ports. Rolling back settings leaves the database unchanged.

## Check reporting and tests

Check `TrafficRecord.Country` even with filtering off. Expect `globalCountry` without a site and `siteCountry` with the matched site. Compare CSV rows and dashboard filters with `TrafficMonitor` totals for the chart period. Count forwarded responses (including backend errors) and redirects as allowed. Count blocks and every refusal as denied, even when repeated detail rows are suppressed. Keep unknown locations visible.

Use the `$hyproxy-test` matrix for policy, reload, reporting and sync tests. Include `CommandLineTests` for database changes. For selectors, bulk changes and warnings run the JavaScript suite and Windows Edge smoke test.
