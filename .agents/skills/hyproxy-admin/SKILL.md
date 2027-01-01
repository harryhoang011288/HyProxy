---
name: hyproxy-admin
description: Build or fix HyProxy's embedded admin dashboard and management API, including sessions, polling, mobile navigation, charts, access previews and reviewed configuration edits.
---

# Change the admin experience

Map the user action to its page module in `src/ReverseProxy/Admin/Ui`, the request in `api.js` and the owning handler in `Admin`. Keep browser state, API responses and persisted settings consistent.

## Choose the owning component

- `AdminApp.cs` hosts the loopback-only app and enforces Host, content policy and API session checks. `AccountApi.cs` restricts account creation and removal to the built-in owner. Register relative paths on the shared `/api` route group and update the method and path inventory in `AdminPageTests`. Only `GET /api/hello` and `POST /api/sign-in` are anonymous. Keep authorization on the server.
- `AdminApi.cs` connects settings, status and diagnostics handlers. Reuse one configuration snapshot for live status and limit the size of polling responses. Display both `wanted` and `open` for listeners.
- Register a page under `proxy` or `system` in `Ui/app.js` and add the matching `shapes` key in `dom.js`. A missing icon breaks menu rendering. Export `title` and `open(page)` and return an update callback that preserves focus and active controls during polling. Use text nodes and local ES modules. Check the embedded resource glob and MIME type when adding assets.

## Protect sessions and audit records

- Keep the bearer key in tab-local session storage. In `api.js`, fresh trusted input in a visible tab marks only the next request within five seconds with `X-HyProxy-Activity`. Idle GET polls must allow the session to expire. `AccountApi` also renews on POST, PUT and DELETE.
- Keep API fetches same-origin and reject redirects, including sign-in and sign-out. A failed poll leaves the session and current address intact. Show the last confirmed server port, retry with bounded reads and give [local verification steps](../../../README.md#verify-the-admin-port-after-a-change). Only offer a move on fresh authenticated status when the changed open port matches the intended port without a bind error. Account for SSH forwarding.
- Exercise the one-hour idle and 12-hour absolute limits in `AdminSessions.cs` and invalidation on password change or account removal. Use the session abort signal to discard pending work across sign-out and re-login.
- Check sign-in and current-password attempts together. Five consecutive failures lock one account for a minute. Success or 15 minutes without a failure clears the count. The proxy permits 30 password checks per rolling minute across all names.
- In `AccountApi.cs`, wrap only diagnostic calls in `AppEvents.TryWrite`. Keep persistence, audit and session issuance outside the guard. Log account file failures by operation and exception type only. Use `AccountTests` to verify sign-in, rejection, lockout and account changes with failing providers for events 400–403.
- For dashboard saves, imports and restores, record versions, redacted category counts and country, group and WAF changes from committed snapshots via `AccountApi.RecordSettingsChange`. Check that previews, cancellations and failed writes leave no change entry. Confirm that only an explicit settings export records the prepared version and event 406. Keep passwords, bodies, session keys, custom header values, probe queries and failed sign-in names out of logs. Preserve the on-disk audit schema for older readers.
- In `AccountTests`, delay the first settings notification while exporting and saving again. Check timestamps, version pairs and persisted order after both requests complete. Capture the action stamp while the settings commit is serialized. Keep audit formatting and file writes outside the settings lock.
- Test malformed `admin-audit.json` with missing fields, null entries and damaged nested changes. Sign-in and saves must work, Accounts must report incomplete history and event 404 must remain redacted. Verify the original bytes are preserved and older valid records without optional details still load.

Monitor the Settings page for independent sync and heartbeat errors. Exercise the Accounts reminder with just the built-in account, then add and remove a temporary named operator. Verify events 403 and 405 only follow committed changes. Check that audit read or write failures raise 404 without including raw history. Verify separate reload 503 counters, filters and chart labels in the browser smoke test.

## Handle edits

- Use `form.js` for server field errors. Capture affected sections with `remember` and save a clone through `state.js`. An ordinary edit may refresh and retry once after HTTP 409 if the session and those sections are unchanged. Discard stale polls and publish live data with matching settings. Exercise follower mode and interrupted responses.
- Route shared editor writes through the submit function supplied by `openEditor`. Keep the frozen draft separate from the check and leave controls. Hold a PUT across a poll, then test exact read-back, unchanged settings, a concurrent edit, follower mode, session expiry and a late answer after leaving. Warn on reload of a dirty editor. Keep drafts in memory.
- When a 409 refreshes settings, redraw affected rows even if retry is cancelled. Keep the open draft and avoid saved notices on failure. Test removal of a preceding site with live polling delayed. Check rule identity against the remembered order.
- On HTTP 422 for newly inaccessible sites, show the affected sites and await explicit confirmation. Resubmit the exact draft with its original `basedOn` and the server's `reviewedVersion` only while the session and settings are unchanged. Never retry a rejected confirmation.
- In `history.js`, preview imports and restores before committing. Show access changes, other settings and warnings with header values and probe queries hidden. Require fresh review if the active version or candidate changes. Never retry a replacement automatically.
- Capture the session, selected file and active version before reading imports. Require strict UTF-8 and fit the escaped request into the admin body limit. Discard previews if the file, session, page or version changes before confirmation.
- In `DiagnosticsApi.cs`, use `ActiveConfig.PreviewAccess` for both active and draft checks. For `/api/test-site-access`, validate the remapped clone, base version and target site without saving or contacting a backend. Invalidate results after draft or version changes.
- For `$hyproxy-waf` changes, check both editors in `waf-editor.js` and distinguish detections from blocks in `traffic.js`. The current access preview takes an IP and URL. Mark checks that need a method, headers or body as unevaluated when those inputs are missing. Keep matched content out of API responses and dashboard details.
- Use `$hyproxy-country` for country policy. In `country-groups.js`, update references on rename even for disabled checks and prevent deletion of groups in use. In `bulk-access.js`, review all targets together. Disabling keeps each selection. Copying replaces it. Check that one incompatible server restriction cancels the entire rule copy.
- For `/api/test-server`, send unsaved host aliases, original-host preference, path, validated request headers and strictness. Preserve HTTPS certificate verification even for legacy configurations.
- Compare effective site and server pairs for multi-site rules even when their address list stays unchanged.
- In `access.js`, capture one ordered rules snapshot per editable redraw. Skip empty lists and read-only rows. Keep the editor guard over both rules and sites. After a confirmed move, use the destination index for focus and announce its position. Names and whole rules may repeat. Label each toggle and move button with its rule and position. Check the [rules scenario](../../../tests/ui/rule_check.py) for polling, interrupted saves and competing edits.
- Use exact canonical site names from `Config/RuleValidation.cs` in the rule editor. JavaScript lowercasing can collapse distinct names such as `K` and `K`. Resolve references against the original rows before changing a site. Reject ambiguous draft matches. Verify an unrelated edit, rule round trip, copy, rename and deletion in both site orders.
- Keep site and rule transformations in `site-edit.js`. Track original row addresses through insertions and deletions, preserve shared references and show affected rules before saving. Empty conditions mean any value, so losing the last reference must never silently expand a rule.
- For sign-out, clear this tab immediately and isolate the old session’s bounded revocation from a new login. Simulate an unavailable server and delayed unauthorized response.
- For live requests, check gaps between polls, restart and sign-out. Distinguish the sampled rows from aggregate WAF counters. Local tuning groups stay separate from version 1 report imports.

## Test the interaction

Use `AdminPageTests`, `AccountTests` or `AdminSessionTests` for API and authorization changes. Use `tests/ui/site-edit.test.mjs` for edits, activity and races. On Windows, run the `$hyproxy-test` Browser suite to rebuild the embedded Release UI and exercise `tests/ui/smoke.py` in Edge. Extend the changed flow and verify persistence after reload. Keep save and export audit counts in the [isolated scenario](../../../tests/ui/audit_check.py). Exercise a busy admin port, loss of contact, recovery, expiry and confirmed moves in the [listener scenario](../../../tests/ui/admin_port_check.py). Use the [asset check](../../../tests/ui/assets_check.py) for published resource paths, content and MIME types.

For navigation or charts, extend `check_dashboard`. Check keyboard period changes, accessible chart labels, pause and resume, and the Pages menu at 390 px in dark mode. Verify no horizontal overflow, menu collapse after navigation and the correct active page on return to desktop.
