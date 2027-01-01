---
name: hyproxy-waf
description: Plan, implement or review HyProxy web application firewall (WAF) changes for public requests, including global and per-site policies, detection-only mode, blocking, inspection limits, exclusions and security events.
---

# Develop HyProxy WAF policies

Start with the [operator guide](../../../README.md#web-application-firewall). HyProxy checks methods, path prefixes, query keys, header names and URL, header and body sizes. Optional advanced checks add decoded fields, custom rules and OWASP CRS signatures. For a design request, describe the decision, integration point and tests. Implement only the requested scope. Paths below are relative to `src/ReverseProxy`.

## Define the policy

- Name the input being inspected, the rule ID, the affected sites and the expected action. Start with a narrow check such as an HTTP method restriction. An absent global `waf` leaves inspection off. An absent site policy inherits the global one. A site policy replaces it entirely, even when off. Check what changes when an override is removed. An exclusion must preserve unrelated rules and existing access controls.
- Preserve behavior for older configurations with no WAF settings. Start new rules in detection-only mode to measure false positives before enabling blocking. Document how to disable a rule or roll back a policy.
- Keep the policy decision separate from the inspection engine. If evaluating an external engine or the OWASP Core Rule Set, verify supported rules, dependencies, update and rollback procedures, and compatibility with the single Windows x64 executable. Report actual coverage and gaps.

## Inspect once before forwarding

1. In `Proxying/ProxyApp.cs`, keep `InspectRequestAsync` inside `MapReverseProxy` after `LimitRequestsAsync` and before `ServerRetry.TryServersAsync`. Earlier denials and redirects already end the request. A WAF block at this point consumes quota. Retries must never repeat inspection, scoring or event recording. Leave the loopback admin app and health probes separate.
2. Use `RequestNote.Of(context)` for the captured `Snapshot`, matched `Settings` and `Path`. Preserve the reload guards in `ProxyPipeline` and the eligible destinations. Follow `$hyproxy-proxy` for both `Access/RequestPath` interpretations and `ForwardingTransforms`. Inspect copies of path, query and header data without rewriting the forwarded request.
3. Trace `Config/WafValidation.cs`, `ActiveConfig.InspectorFor` and `Waf/RequestInspector.cs`. Protection checks precede the basic checks. For both groups, the first match wins. For advanced checks trace `AdvancedInspector`, `CoreRules` and `BodyInspector`. Count each distinct matched ID once. Test scoped exclusions against both path interpretations, incomplete inspections and below-threshold detections. Bound work per request, including rule evaluation time, input lengths and any pattern matching. Distinguish a match, no match and incomplete inspection. Specify what each mode does on timeout, invalid input, unsupported formats and size limits. Honor request cancellation.
4. Trace `Waf/BodyLimit.cs` for unknown-length uploads. For parsed bodies, trace `Waf/BodyInspector.Parsing.cs` and keep the field, depth and byte caps. Detection uses bytes read while forwarding. A confirmed body size overrun takes precedence over an advanced score. For unknown lengths, finalize one detection after forwarding without reading extra bytes. Blocking buffers up to one byte over the limit before dispatch. Kestrel permits unbounded uploads here and `ByteCounter` wraps a non-seekable stream. Bound buffering and parsing even without a declared length. Use fragmented bodies and mismatched lengths to check capture growth against the inspection budget. Verify that oversized detection continues counting after releasing the prefix. Preserve every byte for allowed requests and count it once. Finish any blocking decision before dispatch. Preserve streaming on uninspected requests and limit HTTP inspection of WebSockets to the handshake.

Check the first 16 KiB in `BodyInspector.ReadAsync` with 4 KiB fragments, short final reads, cancellation and one excess byte. The idle timeout and limit checks apply to each read. Clear pooled scratch space on every exit. Compare declared and unknown lengths with the [isolated workload checks](../../../tests/windows-candidate/README.md#comparing-individual-workloads) and a fragmented body fixture. Check allocations, throughput, resident memory and startup together.

## Check startup and capacity

When updating Pondhawk, recheck `CoreRules.PrepareLookups` against the library's map lookup and match naming behavior. Only fixed, literal TX and request header selectors are folded before the engine is shared. Preserve the original request data, count names, regular expressions, exceptions and chain order. Compare the same transaction inputs on prepared and unmodified rules in `CoreRulesTests`. Profile GET and JSON separately with the same policy, both build orders and identical-build controls. Keep profiler runs separate from throughput measurements.

Prepare CRS only for effective policies. At startup, overlap preparation with host construction and finish before either listener opens. Keep first activation during reload synchronous. Keep CLI validation, previews and inactive policies free of engine work. Exercise a private non-root path without visitor records or backend calls. Confirm that requests for the same path and other paths still undergo inspection. Compare [cold and warm bursts](../../../tests/windows-candidate/README.md#comparing-cold-startup) and time from process launch to completion of the cold burst. Compare per-burst successful evaluation time separately from queue waits, preparation and visitor latency. Keep the process-wide queue bounded and cancellable. Acquire a permit asynchronously, run the transaction and its timeout callback on one thread, then release before forwarding. Check queue expiry, full capacity, cancellation, permit reuse and the first 24 simultaneous requests with `CoreRulesTests`, `AdvancedWafTests` and [candidate qualification](../../../tests/windows-candidate/README.md).

## Manage offline updates and temporary blocks

- Keep `WafProtectionSettings` an optional, self-contained update. Check `ConfigApi.PreviewProtection`, the strict JSON options, validation and the editor together. Verify that preview, rejection and cancellation do not publish or audit a change. Compare update digests even for a same-revision replacement.
- Follow `ProtectionInspector` for the direct peer, patch path and method, UTC expiry and literal user-agent patterns. Forwarded headers never identify a client. Bot patterns are hints and cannot authenticate a crawler.
- Track actual denials in `TemporaryBlocks` only in blocking mode. Test site and address isolation, the fixed window, capacity, expiry, concurrent strikes and reload. A hit during a temporary block or an engine failure must never increase the duration.
- Use `WafReport` for authenticated aggregate reports. Keep source IDs local to each process, bound the number of counters and combine cumulative snapshots only once per source. Never add request content or client addresses to reports. Keep v1 totals compatible. For local tuning, test settings versions across reloads, below-threshold and would-block counts, actual denials, failure categories and overflow. Verify that more than eight contributors still score in full and display only bounded IDs.

## Monitor inspection health

Read `CoreRules.Status` from authenticated live status. Keep preparation separate from the last visitor evaluation. Verify that a status poll cannot build the engine. Queue pressure is process-wide. Test queue capacity, timed-out waits, cancelled visitors and permit release with private `InspectionSlots`. Retain cancellation redaction without a WAF event, strike or report decision. Never collect request text in health counters.

## Report the decision

- In detection-only mode record the finding separately and continue with the original request. Let `ProxyPipeline.RecordAsync` report the actual forwarding outcome. A backend 403 is still a forwarded response.
- For a block, follow the `ProxyPipeline.Stop` pattern with a generic response, `TrafficResult.Blocked` and `TrafficDenial.Waf`. Check `Traffic/TrafficRecord.cs`, `TrafficMonitor`, `TrafficLog` and `Admin/Ui/traffic.js` together. Keep detections out of denial totals.
- Keep event 212 bounded to 60 per UTC minute per proxy. Preserve `WafRule` on every matched traffic record and the CSV action and rule ID in `detail`. Keep matched text, query values, header values, cookies, credentials and bodies out of events, errors and dashboard details. Check retention and the [traffic log privacy rules](../../../README.md#traffic-log).
- Use `$hyproxy-config` for validation, reload, import, restore and [synchronization](../../../docs/sync.md). Use `$hyproxy-admin` for policy edits and event views. Document the supported inputs, limits and rollback procedure when behavior ships.

## Prove the difference between modes

For a [single-site trial](../../../tests/windows-candidate/README.md#review-a-single-site-trial), copy the entire effective policy before changing one setting. Keep a separate control site unchanged. Exercise calibration and holdout traffic, reconcile policy outcomes with backend calls and restore the original inheritance or override. Require a fresh holdout after retuning. Separate synthetic results from signed staging, owner approval and independent review. Check cold starts and reloads against the agreed budgets even when warm traffic passes.

For repeatable baseline measurements use the [Windows WAF pilot](../../../tests/windows-pilot/README.md) with `$hyproxy-test`. Its application is pinned to `fc8071f`. Compare inspection limits using the paired Detect trials. Report size-limit findings separately from signature matches and keep any candidate site policy in Detect mode until representative traffic has been reviewed.

Extend `WafProtectionTests`, `TemporaryBlocksTests`, `WafReportTests`, `AdvancedWafTests`, `BodyInspectorTests`, `CoreRulesTests`, `WafTests`, `WafUploadTests`, `WafConfigTests` and `AdminPageTests` as relevant. Use `TestProxy.LoopbackConfig` in the repository's `tests/ReverseProxy.Tests` project. For example, allow only GET on one site. Send the same benign POST in each mode. Use a `TestBackend` handler that echoes the body as in `ForwardingTests`. Count visitor requests via `TestBackend.Requests` separately from probes.

| Mode | Backend requests | Expected evidence |
| --- | --- | --- |
| Off or absent | 1 | Original body and response, no WAF event |
| Detection only | 1 | Same body and response, one detection, no denial |
| Blocking | 0 | Generic rejection, one WAF denial, no destination |

Repeat with an unmatched method and an unaffected site. Check an explicit Off override and an earlier access denial. For failover, count one inspection across attempts. Hold one request open across a reload and verify the next request uses the new policy. For body changes, cover the size boundary, unknown lengths, cancellation and byte counts. Put unique test values in the body, query and headers and verify their absence from security events and logs. Use `$hyproxy-test` to select existing regression suites and add focused cases for the new behavior.
