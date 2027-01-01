---
name: hyproxy-test
description: Run HyProxy's targeted tests or full verification, diagnose failures in local or GitHub Actions runs, and distinguish platform-specific skips from missing coverage.
---

# Verify HyProxy

Run [verify.ps1](../../../tests/scripts/verify.ps1) with PowerShell 7.2 or later. It locates the solution from its own directory. Start at the repository root with the [development prerequisites](../../../README.md#development-checks).

```powershell
$verify = 'tests/scripts/verify.ps1'
pwsh -NoProfile -File $verify -Suite DotNet -Filter 'FullyQualifiedName~ConfigStoreTests|FullyQualifiedName~RoutingTests'
```

Use [candidate qualification](../../../tests/windows-candidate/README.md) against the exact verified Windows package. Check all 24 cold GETs reach the backend once with no warmup or retries. Require all 192 requests during a settings reload to reach the backend once, with both response generations observed. Compare fixture startup time and memory before traffic separately from warm load and reload accounting. Require the matching identity and measurement hashes. The historical pilot remains pinned. For upgrade checks pass a distinct previous package and run `-Staging`. Read the foreground recovery results separately from checkout tests and live service evidence. Report missing IIS Express and platform skips.

## Select checks by impact

For `-Suite DotNet`, select classes from `tests/ReverseProxy.Tests`. Omit `-Filter` to run them all. A run with no passing cases fails even if VSTest returns success.

| Change | Focused checks |
| --- | --- |
| WAF inspection or enforcement | `WafConfigTests`, `WafProtectionTests`, `TemporaryBlocksTests`, `WafReportTests`, `AdvancedWafTests`, `CoreRulesTests`, `BodyInspectorTests`, `WafTests`, `WafUploadTests`, `AdminPageTests` and `tests/ui/waf.test.mjs`. Follow `$hyproxy-waf` to verify mode changes and use the Browser suite for both editors |
| Trusted countries, groups and database updates | `CountryTests`, `GroupTests`, `CommandLineTests` |
| Follower compatibility and rollback | `ConfigStoreTests`, `CountryRecoveryTests` |
| Large settings and change events | `ConfigScaleTests` compares normalized JSON and ordered errors, measures calling-thread allocations for 500 and 1,000 distinct sites and checks enabled and disabled summaries. Use `ConfigStoreTests` for logging failures and subscriber order and `RuleChangeTests` for repeated names. |
| Configuration comparisons and confirmation | `SettingsComparisonTests`, `AdminPageTests` |
| Policies changing during requests | `InFlightCountryTests`, `CountryTrafficReloadTests`, `TrafficReloadTests` |
| Listener moves and service lifetime | `PortTests`, `PortListenerTests`, `ServiceLifecycleTests` and `RuntimeTests` cover sharing checks, port reuse, partial startup and draining |
| Backend certificates and probes | `HttpsTests`, `SharedHttpsTests`, `HealthCheckTests` |
| Traffic privacy and denial reporting | `ForwardingTests`, `TrafficLogTests`, `TrafficCountryTests` |
| Accounts and session expiry | `AdminSessionTests`, `AccountTests` |
| Dashboard edits, polling and navigation | `-Suite JavaScript` for logic and races, `-Suite Browser` for Edge interactions |
| Access rule lists | After a Release build, run `python -B tests/ui/smoke.py --scenario rules`. The [rule checks](../../../tests/ui/rule_check.py) count one full conflict snapshot per editable redraw and zero on unchanged polls, empty lists and followers. Check keyboard focus with duplicate rules and a conflicting reorder. For performance changes, compare retained JavaScript heap after garbage collection at 100, 500 and 1,000 rows in the same browser and viewport. Verify row counts and retained memory before setting a timing budget. |
| Package verification, installation, ACLs, IIS rules or sync share permissions | `-Suite Installer` on Windows or Linux using synthetic packages and mocked host policies |
| Certificate selection, enrollment, rollback or historical CSV permissions | `-Suite Installer` includes the mock PKI, recovery and ACL tests |
| Staging access evidence and certificate changes | `CommandLineTests`, `SharedHttpsTests` and the optional IIS Express check in the README |
| WAF pilot harness or benchmark changes | Run the [Windows WAF pilot](../../../tests/windows-pilot/README.md) against the pinned `fc8071f` baseline. Verify `native.json`, the IIS Express status and the reconciled report alongside the standard checks for the current revision |
| Candidate WAF comparison and site trial | Run `python -B -m unittest discover -s tests/windows-candidate -p 'test_*.py'` and the Windows candidate checks. Use the [versioned candidate fixtures](../../../tests/windows-candidate/README.md#versioned-fixtures) on both sides of a comparison. Keep the frozen pilot independently runnable. Install `psutil==7.2.2`. Require 600/600 forwards in the standard capacity fixture and separate cold, peak, upload and reload evidence without loss in both site windows. Reconcile `comparison.json` and `rollout.json` with dispatches, limit events, unchanged control behavior and rollback. [Review the site evidence](../../../tests/windows-candidate/README.md#review-a-single-site-trial) separately |
| Operations plan, administrator roster and reload budgets | In `CommandLineTests` compare `review-operations` with and without `--strict-sample`. Exercise malformed owner and named records, older formats, links, ambiguous files, repeated rows, unknown sites and UTC minute boundaries. Check redaction and exit codes. Use `AccountTests`, `TrafficLogTests` and `TrafficReloadTests` for the runtime behavior |
| Publisher heartbeat and settings recovery | `SyncHealthTests` and `ConfigStoreTests` with separate local folders |
| Windows event summaries and test alert | `-Suite Installer` uses test doubles for the service and Application log |
| Signed promotion and staging evidence | `-Suite Installer` exercises the verifier and [assessment checker](../../../docs/assessment.md) with synthetic signatures, reports and expiring exceptions |
| Virtual account pilot | `-Suite Installer` covers startup, identity mismatch, permissions, [key access](../../../docs/service-key.md) and rollback. Use Windows staging to verify effective rights, live TLS, renewal and SMB |
| Diagnostics | `-Suite PowerShell` includes the installer tests and offline data |

For sustained reload checks, `FullyQualifiedName~TrafficReloadTests` selects both the header and country tests. Run them separately from unrelated tests. Require zero routing 503s in both sustained tests. Use `RouteReadinessTests` and `RouteRematchTests` for stale publication, cancellation and bounded fallback. Use the README's `HYPROXY_LOAD_SECONDS` example for detailed output. Report throughput, policy denials, reload 503s, latency and sampled process memory separately.

For startup changes, [compare the two builds](../../../tests/windows-candidate/README.md#comparing-cold-startup) with `python -B tests/windows-candidate/startup.py --baseline "$before" --proxy "$after" --version 1.1.0 --output startup.json`. Use trusted absolute paths and a new report file. Verify both digests and all four alternating pairs. Compare process readiness, launch through the cold burst, queue waits, working set and warm latency on the same runner. Replay the [startup limits](../../../tests/windows-candidate/README.md#paired-startup-limits) with `python -B tests/windows-candidate/regression.py "$evidence"` on the original Windows artifact folder. Investigate any metric above both limits in at least three pairs. Keep the normal capacity trials and historical pilot separate.

For package size changes, run the Installer suite including the PowerShell 7 bundle checks. Check the Windows CI summary against `ExecutableBytes` and `ArchiveBytes` in `identity.json` and its Phase 25 `StartupBaseline` record. The candidate executable must be at most 100 MiB (104,857,600 bytes). Report the ZIP size change separately. The standalone timing command measures startup only.

For [Windows endurance](../../../tests/windows-candidate/README.md#windows-endurance-checks), check `capacity.json` and the four additional process trials in `endurance.json` individually. Compare both 24-client GET batches under `matchedBursts` on the same process. Require 48 forwards, inspections and CSV rows. Read queue wait deltas per burst and peak values over the process lifetime. Reconcile sustained dispatches and WAF completions, collection counts, idle memory, queue pressure and latency. Check `HttpsEndurance` separately in `staging.json`. This pinned-certificate source test uses a temporary user certificate. Keep the default short regression in the suite.

## Verify platform coverage

Windows CI has two stages. Keep their results separate.

1. Follow [Development checks](../../../README.md#development-checks) and run `& .\tests\scripts\verify-windows.ps1 -ExpectedRevision $reviewedCommit` on a fresh, trusted checkout. Keep the source test logs, rollback rehearsal and returned unsigned test package hashes with the full revision. Confirm rejection of unsigned promotion.
2. Check the [Windows job](../../../.github/workflows/verify.yml) for the same revision. It calls [Invoke-Candidate.ps1](../../../tests/windows-candidate/Invoke-Candidate.ps1) with `-Staging`, an independent `-Previous` recovery package and a separate `-StartupBaseline`. Verify the archived candidate identity, recovery and endurance evidence, the paired startup verdict and the 100 MiB executable limit. A successful local script alone leaves this stage unverified. Signed approval and installed-service checks are separate.

- **[Skill changes](../../../README.md#project-skills)** — Install `tests/skills/requirements.txt`. Run `python -B tests/skills/validate.py` for discovery, metadata, skill references and local skill links including Markdown headings. Run `python -B -m unittest discover -s tests/skills -p 'test_*.py'` for validator regressions. Run `pwsh -NoProfile -File tests/scripts/skill-wrappers.tests.ps1` for compatibility command checks. Exercise modified helpers separately using temporary data.
- **Linux** — With PowerShell 7.3+, Chromium and the README prerequisites, run `pwsh -NoProfile -File tests/scripts/verify-linux.ps1` from the repository root. The [Linux runner](../../../tests/scripts/verify-linux.ps1) includes the offline Python fixtures, all three cross-platform suites, diagnostic CLI checks and browser smoke. CI adds `-ChromiumPath google-chrome -Extended` for isolated HTTP and HTTPS reload tests and synthetic WAF measurements against the Linux Release DLL. Check the retained JSON and timed TRX reports for the reviewed SHA. Report these separately from Windows package and Edge evidence. For focused runs use `-Suite DotNet`, `-Suite JavaScript` or `-Suite Installer` with `verify.ps1`. Use `-Suite LinuxTimeout` to reproduce the separate CI step. The full Linux .NET suite already includes this TCP backlog case. For offline diagnostics alone use `pwsh -NoProfile -File tests/scripts/diagnose.tests.ps1`.
- **Windows** — Run `pwsh -NoProfile -File $verify` for .NET, JavaScript, Windows PowerShell and Edge. The Installer suite uses Windows PowerShell 5.1 on Windows and PowerShell 7 on Linux. Real firewall policy and effective permissions require staging checks. The focused Browser suite rebuilds the embedded UI before starting an isolated proxy. Use `$hyproxy-release` for the separate packaging step. Windows skips the backlog case, so check Linux results for the same commit before claiming full coverage.

When another PowerShell script needs counts, use `$counts = & $verify -Suite DotNet -Filter $filter -PassThru`. The script checks the TRX for that invocation and returns one object with integer `Passed`, `Failed` and `Skipped` fields. The [original skill command](scripts/verify.ps1) forwards to the same runner.

The [browser runner](../../../tests/ui/smoke.py) uses separate temporary settings for the operator journey, settings audit and rule targets. After building Release, use `python -B tests/ui/smoke.py --scenario audit`, `--scenario journey` or `--scenario rules` to isolate one in Edge. Supply `--chromium` with a browser path on Linux. Check the dashboard manifest in `DashboardAssetsTests` and the extracted executable in Windows verification. JavaScript test discovery includes nested `*.test.mjs` files.

The script stops at the first failure. Run independent suites separately when needed. Never point a fixture at production data.

Use the [individual workload comparison](../../../tests/windows-candidate/README.md#comparing-individual-workloads) to separate GET, JSON, multipart, poll and edit costs. Check both run orders and the identical-build spread, GC deltas and raw counters. Keep failed trials beside reruns. Compare the same target and runtime on one runner.

## Investigate failures

Read the first failing assertion and stack trace. The .NET runner prints a unique TRX path under `tests/ReverseProxy.Tests/TestResults`. Compare the failing case in isolation with the parallel suite. Check encoding, file sharing and loopback bindings when behavior differs by host. Preserve the original behavior being tested. Use controlled synchronization for ordering problems and the existing `ManualTime` for tests of time-based policy.

If asked to fix the failure, add a regression case, run it and recheck the affected suite. For CI use the failing job log at the requested SHA. Report the exact scope, counts, skipped and unavailable checks, and any difference between local and CI results. Do not rerun a failing job indefinitely.
