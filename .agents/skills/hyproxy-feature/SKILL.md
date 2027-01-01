---
name: hyproxy-feature
description: Implement a HyProxy feature spanning multiple components, such as a new site option that changes forwarding and the admin dashboard. Use for end-to-end behavior changes and integration work.
---

# Deliver a HyProxy feature

Identify one observable outcome, the default for existing installations, and what a running request should see during a settings change. Trace a similar feature first. For a site option, `RequestsPerMinute` is a compact example. For changes to forwarding, trace `RequestHeaders`.

## Follow the affected paths

- For persisted settings, start in `src/ReverseProxy/Config/ProxyConfig.cs`. Use `$hyproxy-config` for validation, compatibility and how snapshots become active. Decide whether data belongs in portable settings or machine-local storage before adding a field.
- Check how imports and restores show the new field. Include access changes in `Config/ChangeReview.cs` and other settings in `Config/SettingsComparison.cs`. Keep custom header values and probe query strings hidden. Verify that an older backup shows any protection it would remove.
- For traffic behavior, use `$hyproxy-proxy` to place the change in the middleware order in `Proxying/ProxyApp.cs`. Specify whether it runs once per visitor request or once per backend attempt. If users need to explain an outcome, account for its status, traffic record and dashboard display.
- For web application firewall work, use `$hyproxy-waf`. Define which request inputs the rule needs, how operators can measure false positives in detection-only mode and how to verify blocking without changing unrelated sites.
- For country decisions, use `$hyproxy-country`. Compare active and draft previews with live traffic, including unknown locations and group edits. Trace the denial reason through CSV, counters and dashboard filters. Check country database requirements on every synchronized host.
- For administration, use `$hyproxy-admin`. Check the API response, the initial form for a new item, editing existing items and saving through `Admin/Ui/state.js`. Preserve fields outside the editor's scope.
- For sensitive changes, verify server-side authorization, version-bound confirmation, and audit entries after a successful write. Keep credentials out of shared settings, logs and previews. Preserve backend certificate validation across forwarding, probes and manual tests.
- For installation or operation changes, follow `CommandLine.cs` through the PowerShell scripts. Keep the help text and the operator steps in `README.md` consistent.

## Prove the behavior

For a persisted option, check each affected boundary before calling the feature complete.

- [ ] Load an older file without the field, verify the default or migration, and reject invalid input.
- [ ] Save and reload. Check the live result with `tests/ReverseProxy.Tests/TestProxy.cs` and `TestBackend.cs` for forwarding changes.
- [ ] Exercise the dashboard editor, comparison, confirmation and audit. Run the browser smoke test for changed operator workflows.
- [ ] Verify export, restore and synchronization with distinct local ports. Document upgrade and rollback steps in the operator guides.
- [ ] Add regression coverage and use `$hyproxy-test` to run the relevant checks.
- [ ] Compare affected skills, helpers and examples with `AGENTS.md`, operator docs and CI. Update outdated guidance and run the [skill link, validator and wrapper checks](../../../README.md#project-skills) after skill changes.

Report default behavior, upgrade implications and any untested environment. Leave release numbering and external actions to the requested release workflow.
