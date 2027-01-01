---
name: hyproxy-review
description: Review a HyProxy pull request, working tree, release diff or named subsystem for concrete regressions, maintainability concerns and gaps in behavioral coverage. Use when the user asks for a review or risk assessment.
---

# Review HyProxy changes

Establish the comparison first. For a PR use its actual base, head and merge base. For local work check staged, unstaged and untracked files. For a release use the requested tag or revision. State the range and any missing evidence. Keep review-only requests read-only.

## Trace the observed behavior

Pick the relevant checks and follow a change from its input to a visible outcome. Paths below are under `src/ReverseProxy`.

- **Settings** — Compare `Config/ConfigCheck.cs` and its partials, `ConfigStore.cs` and `ConfigPublisher.cs`. Check a save racing a file edit, stale replacements, recovery and delivery order. Compare the reported version with the actual snapshot. Check that follower listeners remain local.
- **Rule order** — Compare event 120 with the preview and audit when a block and an allow swap while another rule changes. Use `RuleChangeTests` for repeated names and identical copies. An insertion or removal alone can shift positions without changing the relative order of retained rules.
- **Uncertain saves** — Drop a reply after a settings change. Require a fresh GET with both the expected settings and a changed version before reporting a match. A timeout or dismissal cannot authorize a retry. Test keyboard access outside the inert form and verify late replies cannot change another session or editor.
- **Confirmation and audit** — Trace HTTP 422 from `Admin/ConfigApi.cs` through `Admin/Ui/state.js`. A confirmation must apply only to the reviewed candidate and active version. Change either during an import or restore and verify the old confirmation fails. Check `ChangeReview` and `SettingsComparison` for omitted fields, exposed header values or probe queries. Verify only committed dashboard changes enter the settings audit.
- **Traffic** — Read the middleware order in `Proxying/ProxyApp.cs`. Compare the selected route, rules, eligible servers and transforms for the same request. Check whether a retry could repeat a write, cross a rule boundary or consume quota twice. Compare the admin preview with the live decision.
- **Access** — Use `$hyproxy-country` for global and site checks, group edits and unknown addresses. Compare active and draft access previews, the actual dispatch count and the recorded denial reason across a reload. Verify that the dashboard requests confirmation before conflicting lists make a site inaccessible.
- **WAF changes** — Use `$hyproxy-waf` to compare the same request with inspection off, detection only and blocking. Check incomplete inspection, scoped exclusions, retry counts and log privacy. Verify that a backend 403 remains distinguishable from a proxy denial.
- **Security** — Verify HTTPS certificate checks for forwarding, automatic probes and manual tests, including legacy `acceptAnyCertificate`. Trace both responses and transport exceptions through health policy changes. Confirm stale checks cannot remove a healthy target or override passive cooldown. Check that dashboard traffic omits queries and opt-in CSV logging includes only permitted parameter names. Check spreadsheet escaping of visitor input.
- **Sessions** — Trace owner-only actions in `Admin/AccountApi.cs`, shared password-check limits and revocation in `Admin/AdminSessions.cs`. Verify that idle polling cannot extend sessions, genuine input marks one request and both idle and absolute deadlines apply. Check pending operations across sign-out and re-login.
- **Account changes** — In `AccountTests`, compare HTTP results with persisted accounts and audit entries when event providers throw. Verify old-session revocation and a working replacement key after a password change. Block a real write and verify the old session still works. Check that damaged account file markers and credentials stay out of diagnostics.
- **Rule identity** — Round-trip distinct site names that lowercase to the same JavaScript string through `Admin/Ui/site-edit.js` and the rule checkboxes. Verify the saved rule still targets the same site after an unrelated edit. Test mixed-case drafts and ambiguous lookups separately.
- **Dashboard** — Inspect API response shapes and ES module consumers. Trace a delayed poll or 409 through `Admin/Ui/state.js`. For renames and deletions check mixed-case references, shared destinations and empty rule conditions. Verify new menu icons, keyboard chart controls and narrow-screen navigation against `tests/ui/smoke.py` at the repository root.
- **Concurrent edits** — Delay a live poll while an HTTP 409 refresh removes a site. Reopen a remaining row and check its identity. Change the file while import preview is pending. Confirm the earlier comparison cannot be applied.
- **Operations** — Follow stop and failure paths in `Hosting/ProxyServer.cs`, `Traffic/TrafficLog.cs` and any affected watcher. Check the pending work, cancellation deadline and error reporting. Inject a provider that throws on the relevant event. Verify same-port rollback and a later move in `PortListenerTests`, queued rows written once after recovery or accounted for at shutdown in `TrafficLogTests`, and port release in `ServiceLifecycleTests`. Check the dashboard state even when the event is missing. Compare packaged paths against both installation and removal scripts.
- **Failover and TLS** — Inject throwing log providers in `FailoverTests` and `CertificateTests`. Count backup dispatches on the first outage and check recovery. Verify the certificate watcher retains valid entries through a store read error and loads renewals afterwards. Keep retry decisions and certificate validation outside logging guards.

For workflow changes, compare the affected project skills, prompts and helper commands with `AGENTS.md`, current source, operator documentation, tests and CI. Run the [skill link, validator and wrapper checks](../../../README.md#project-skills) from the repository root for skill changes. Check the behavior and platform assumptions of documented commands separately.

## Report actionable findings

Give the most consequential findings first. For each, identify the file and line, triggering conditions, visible impact and a focused correction or regression test. Label inferred risks separately from reproduced failures. Use existing tests or isolated fixtures when they can resolve uncertainty. Keep stylistic preferences separate from defects. If no material findings remain, say so and name relevant coverage gaps and checks actually run.
