# Windows candidate qualification

Run this check on a disposable Windows x64 machine in a private session with no HyProxy synchronization settings. Use a clean, trusted checkout of the exact revision. Install PowerShell 7.2+, Git, the stable .NET 10.0.4xx SDK from [global.json](../../global.json), Python 3.12 and psutil 7.2.2. Keep TEMP, source, package and output on private fixed drives. No service installation is required.

## Versioned fixtures

The [version 1 package](hyproxy_fixtures_v1/) contains the current loopback runner, cases, comparison inputs and private Windows staging helpers. It starts with the policy, workloads and timing conventions used at `bb73f47`. Candidate scripts import the package directly and run without the historical pilot directory. The pilot remains independently runnable from a sparse checkout.

Run `python -B -m unittest discover -s tests/windows-candidate -p 'test_*.py'` from the repository root. The tests check import isolation and pin the workload inputs. For a change to those inputs, create a new fixture version and measure both binaries with the same version. Keep the recorded source revision with the results. Review fixes to shared behavior such as package staging for both harnesses.

## Signed candidate

Obtain the full revision, numeric CLI version, Windows product version, final signed archive and executable SHA-256 values, and signing certificate DER SHA-256 from an independent release record. Follow [signing](../../docs/signing.md) first. Keep the signed ZIP and its matching evidence together in the approved release store. Signing changes the digests, so always rerun against the final bytes.

From the checkout root in PowerShell, select a fresh results directory outside the checkout.

```powershell
$pins = @{
    ExpectedRevision = Read-Host 'Approved 40-digit revision'
    Archive = Read-Host 'Full path to the final ZIP'
    ExpectedZipSha256 = Read-Host 'Approved ZIP SHA-256'
    ExpectedExecutableSha256 = Read-Host 'Approved executable SHA-256'
    ExpectedVersion = Read-Host 'Three-part CLI version'
    ExpectedProductVersion = Read-Host 'Exact Windows product version'
    ExpectedSignerSha256 = Read-Host 'Approved signing certificate SHA-256'
    Results = Read-Host 'New results directory'
}
& ./tests/windows-candidate/Invoke-Candidate.ps1 @pins
```

The trusted verifier requires all six files and four timestamped embedded signatures. The harness checks out no code and runs no scripts from the ZIP. It checks the source revision, archive, executable, Windows version fields and CLI, runs the candidate on loopback, then rechecks the package and checkout. A clean checkout verifies the harness revision. The independently approved release record binds that revision to the signed bytes.

## Interpreting a run

Require successful completion. `Sdk` identifies the SDK used for qualification. The build and the CI rollback fixture must use the selected SDK. `Runtime` comes from the running self-contained candidate through authenticated status. Check both versions separately. Compare every full digest and the identity in `identity.json` against the release record. Verify each measurement file against `MeasurementsSha256`. Keep the manifest under independent access controls. The manifest alone cannot authenticate the release.

- `capacity.json` covers a cold concurrent burst, warm traffic and a settings reload with CSV enabled. The 24 clients wait until all connections are open, then each sends a single GET. There are no visitor warmup requests or client retries before this check. All 24 requests must return 200 and reach the backend exactly once. Any cold inspection or reload 503 fails qualification.
- Require all 64 warmup POSTs, all 192 warm GET/JSON requests and all 128 multipart uploads to reach the backend exactly once with the expected status and bytes. The complete fixture requires 600 forwards. Record deliberate overload experiments separately.
- During `reload`, eight clients each send 24 requests while one client changes the response header after its sixth request. Require 96 GET responses with status 200, 96 JSON POST responses with status 201 and 192 backend calls. Any routing or inspection 503 fails this batch. The two distinct `versions` must have positive `generationCalls` counts, first without the marker and then with `X-Generation: 1`. The writer must switch on its next request after saving. No client may return to the earlier generation.
- `fixtureReadySeconds` includes local fixture setup, CLI version and configuration checks, password setup, proxy startup, admin sign-in and settings retrieval. `beforeTrafficMiB` measures the proxy working set before the first visitor request. Compare these separately from request p95, p99 and successful throughput on like machines. Check warm and reload backend counts, inspection failures and routing 503s. An expected overload response still counts against the site's availability budget.
- The Windows CI job uses `-UnsignedTest` with its own digest-verified build. It rejects promotion of that package. Its short-lived artifacts contain only synthetic reports and identity details. A passing test does not authorize release or establish a production capacity target.
- Keep the [frozen Windows pilot](../windows-pilot/README.md) for historical comparisons. Rehearse recovery and establish site-specific acceptance criteria separately.

## Windows endurance checks

With `-Staging`, allow time for five capacity trials on the same runner, two matched GET bursts and two sustained workloads. The CI job runs all these checks. Each fixture uses its own private data. No host receives an installed proxy or a new trust anchor.

1. Read `capacity.json` and the four `additionalTrials` in `endurance.json`. Each trial starts the same verified executable in a new process on the same machine. Require 600 successful dispatches, every CSV row, both reload generations and zero unexpected 503s in each. Report the range of cold and reload latencies across runs.
2. Check `matchedBursts` in `endurance.json`. One fresh process handles two successive bursts of 24 GETs with the same settings. Each burst opens 24 new client connections before a common start. The first has no warmup or retries. Require all 48 requests to reach the backend, complete inspection and appear in CSV. Compare median, p95 and p99 separately from fixture startup. With 24 samples, p99 is the slowest request. Read `waits`, `totalWaitMs` and `meanWaitMs` per burst. The mean covers queued requests only and is null without waits. The maximum wait and peak depth under `queueSinceStart` cover the process lifetime.
3. The HTTP test in `endurance.json` uses another fresh process for at least 60 seconds with eight concurrent clients. It rotates GET, JSON and 64 KiB multipart requests in CRS Block mode. One client changes a response header every three seconds and checks the next response. All responses, backend counts, completed inspections and CSV rows must agree. Require at least ten edits. Read CPU seconds, inspection queue delays, sampled peak working set and managed bytes, collection deltas for generations 0–2 and the working set after five idle seconds. Live status reads managed memory without forcing a collection. The last GC heap size describes the most recent collection. Samples may miss transient peaks.
4. `staging.json` includes `HttpsEndurance` from a separate Release source test with a pinned temporary certificate, four paced clients, GET and JSON uploads and repeated settings edits for at least 30 seconds. Each visitor ID must reach the backend once. The request and response generation must agree. To run it in isolation from the checkout root, dot-source `tests/windows-candidate/staging.ps1` in PowerShell 7 and run `Invoke-HttpsEndurance -Root (Get-Location).Path`.

These two sustained tests use conservative CI limits of 20 successful requests per second minimum, 250 ms p95 and 500 ms p99 maximum, and zero unexpected failures. The standalone HTTP process must also stay within a sampled 1,024 MiB working set. The HTTPS test includes deliberate client pacing, so compare each workload only with matching runs. These short synthetic limits cannot establish a site's capacity or a long-term memory trend. Agree on workload and host budgets independently before a signed staging trial.

For builds that report successful CRS evaluation time, the cold and warm rows include `totalEvaluationMs` and `meanEvaluationMs`. These measure successful visitor evaluations after acquiring a permit. They exclude engine preparation, queue waits and backend work. Evaluations can overlap, so their sum can exceed elapsed time. Earlier baselines omit these two values.

For builds that supply `memory.totalAllocatedBytes`, subtract the before-load value from the after-load value, then divide by completed requests to estimate managed allocation per request. This is a process-wide counter. Sampled working set and managed memory after idle measure different things. Use the same workload and compare repeated runs before interpreting changes.

## Comparing individual workloads

For a local investigation, use two independently verified self-contained test builds with the same numeric version, target and runtime. Supply absolute paths. The two paths may point to the same build for a control. Use the candidate test dependencies and a fresh output file. For example, on Windows in this directory run

```powershell
python -B workloads.py --baseline C:\tests\previous\ReverseProxy.exe --proxy C:\tests\current\ReverseProxy.exe --version 1.1.0 --output workloads.json
```

Linux uses the same command with absolute Linux paths to executable files. Each workload starts six isolated proxy processes in sequence. It runs baseline then candidate, reverses their order, then runs the baseline twice more as a control. The output includes executable digests, OS and runtime, raw counters, and the minimum, median and maximum for each group. A companion `workloads.trials.jsonl` preserves complete samples even after interruption. Only the final JSON records a finished run. A control spread based on two observations is provisional. Repeat the complete run on an idle machine before interpreting a difference.

- GET, JSON and 64 KiB multipart each use eight clients for four warm-up and 128 measured requests per client. Responses must match, and inspection, backend and CSV counts must agree.
- Poll and edit use one administrator for four warm-up and 128 measured operations. Poll reads live status. Edit alternates a response header using versioned saves. Neither opens visitor connections. Admin timings include opening a new local connection.
- Allocation is the estimated change in process-wide allocated bytes between status reads divided by measured operations. The boundary reads and background work contribute. The results include GC collection deltas, sampled resident memory, CPU time, p95 latency and throughput. No production data is used.

These measurements are for diagnosis. Keep the standard mixed workload, startup, package size and rollback checks for qualification. Preserve failed measurements beside reruns. Do not set a new performance threshold from a single comparison.

## Comparing cold startup

In unsigned Windows CI, `-StartupBaseline` supplies a second verified package from Phase 25 (`9ab07800e4a7b2750b8682d3039709f4a270282c`). It is independent of the older `-Previous` recovery package. See [the CI example](../../.github/workflows/verify.yml) for the exact pins. Keep both startup builds on the same SDK, runtime and CLI version. Compare the executable digests in `startup.json` with the candidate and `StartupBaseline` identities. Keep the per-run identity and measurements together.

The Windows job summary shows `ExecutableBytes` and `ArchiveBytes` from `identity.json` for each verified package. The change column subtracts Phase 25 from the candidate. CI requires the candidate `ReverseProxy.exe` to be at most 100 MiB (104,857,600 bytes), independent of the baseline size. ZIP size is informational.

To reproduce the timing portion with two trusted local builds, supply absolute paths to two self-contained executables or two Release DLLs, then choose a fresh output path. Use a private session with the [test prerequisites](../../README.md#development-checks).

```powershell
python -B tests/windows-candidate/startup.py --baseline "$before" --proxy "$after" --version 1.1.0 --output startup.json
```

The harness runs four pairs on the same host. It alternates which build goes first. Each trial uses a new proxy process, an isolated loopback origin, CRS Block mode, CSV logging and two consecutive 24-client GET bursts. Require 48 responses, dispatches, completed inspections and CSV rows per trial, with no retries, visitor warmup or unexpected errors. CLI setup runs first and can warm the OS file cache. The experiment measures fresh processes on an already running machine.

- `processReadySeconds` runs from immediately before process creation to the first successful local admin hello. The public app starts before the admin app. Polling adds some uncertainty.
- `processToLastColdSeconds` runs from the same start to the last cold client closing its socket. It includes admin sign-in, status reads, connection setup and the cold burst. Check this alongside request latency to detect work shifted into preparation.
- `fixtureReadySeconds` starts earlier and includes the CLI checks and password setup. `beforeTrafficMiB` samples the working set after preparation, before sending visitor requests.
- Batch time starts when all clients have connected and the barrier releases them. Each client times its request from just before sending it through response validation. Request percentiles exclude the delay between the barrier release and the worker resuming. At 24 samples p99 is the maximum.
- Read the median, minimum and maximum for each build. `pairedDelta` summarizes the per-pair candidate minus baseline differences. Compare queue wait counts together with total wait time. The existing endurance budgets and correctness checks still apply.

### Paired startup limits

After uploading the unsigned Windows evidence, CI verifies the startup file hash, both executable identities, the runtime, all four pairs and the summary calculated from those pairs. It fails if **the same metric exceeds both limits in at least three of four pairs**. Equality passes. The script compares each candidate with its own baseline. A single slow process or a split between the two launch orders cannot fail a build.

| Metric | Relative increase | Absolute increase |
| --- | ---: | ---: |
| Process ready | 15% | 150 ms |
| Launch through last cold response | 15% | 200 ms |
| Cold request median | 25% | 20 ms |
| Warm request median | 35% | 6 ms |
| Working set before traffic | 10% | 16 MiB |

These are initial CI tolerances for sustained changes on the same runner. The absolute limits allow for startup polling, short bursts and memory sampling. Relative limits scale with the runner. Review tail latency and queue waits separately. When a check fails, inspect the pairs in the retained evidence and investigate changes to both builds and the runner before adjusting a budget.

Replay the check on a directory containing the original `identity.json` and `startup.json` from the same Windows artifact. Preserve the original bytes, including line endings. Standalone `startup.py` only measures the builds.

```powershell
python -B tests/windows-candidate/regression.py "$evidence"
```

## Rehearse an upgrade and a return to service

Use a second independently approved record for the previous signed ZIP. In addition to the candidate prerequisites, use a host with Windows PowerShell 5.1 and Microsoft IIS Express. Reserve loopback port 443 for the two-site TLS fixture. Start with the signed candidate parameters above and a different, unused results path.

```powershell
$previous = @{
    Revision = Read-Host 'Previous approved revision'
    Archive = Read-Host 'Full path to previous ZIP'
    Version = Read-Host 'Previous CLI version'
    ProductVersion = Read-Host 'Previous product version'
    ZipSha256 = Read-Host 'Previous ZIP SHA-256'
    ExecutableSha256 = Read-Host 'Previous executable SHA-256'
    CountrySha256 = Read-Host 'Previous approved bundled country database SHA-256'
    SignerSha256 = Read-Host 'Previous signer SHA-256'
}
$pins.Results = Read-Host 'New results directory'
& ./tests/windows-candidate/Invoke-Candidate.ps1 @pins -Previous $previous -Staging
```

The two packages must have different executable hashes. Both undergo the same verification, with their own signer pins. CI uses the reviewed `d868d50` source for an unsigned recovery fixture. Both CI binaries can report 1.1.0. Always check the exact previous and candidate identities.

- `recovery.json` covers the old, upgraded and restored foreground processes with private data, loopback traffic and a synthetic administrator. The two builds are staged side by side. The candidate opens the previous data, then the old executable restarts on a fresh copy of the backup. Require restoration of the prior files, credentials, country data, listeners and both site outcomes. Both binaries must support the selected WAF configuration. The previous and restored copies must match the previous approved database digest. The candidate must match its checkout. These two pins can differ. Supply the previous digest from the reviewed build record even when both bundles are identical.
- The separate `localOverride` rehearsal installs the checkout database with the candidate CLI into another private copy of the data. Require the previous, upgraded and restored binaries to report the local source and expected digest in both CLI and live status. The local file must remain byte-identical. Test compatibility with any different site-specific override on staging before upgrading.
- `staging.json` covers the source tests at the checked revision. Review the pass and skip counts, offline installer and certificate checks and IIS Express status. A missing IIS Express result leaves that integration open. These tests leave installed services, production trust, real shares and firewall policies alone.
- For a new installation rehearse returning to the previous traffic path. For an upgrade also perform [installed recovery](../../README.md#rehearse-a-rollback) on an authorized, drained node. Check service identity, startup actions, firewall scopes, TLS key access and renewal, IIS and DNS, and [publisher and follower recovery](../../docs/sync.md). Record the operator's decisions and evidence separately.

## Review a single-site trial

The candidate run creates two additional synthetic reports. Compare them on the same host with the same executable, workload and logging settings.

- `comparison.json` compares Off, basic checks, advanced Detect and advanced Block with CSV logging enabled. Basic restricts methods to GET and POST, URLs to 8 KiB, headers to 32 KiB and bodies to 1 MiB. The two advanced modes add CRS, a 64 KiB inspection budget and the [version 1 rules](hyproxy_fixtures_v1/pilot-site.json) with threshold 5. Compare normal and peak traffic, uploads and deliberate marker requests separately. All four sites share a process, so the working set includes earlier workloads. Look at successful throughput and tail latency alongside counts for each outcome. A fast denial can improve aggregate latency while fewer requests succeed. Use the separate cold and reload results from `capacity.json` when planning startup and maintenance.
- `rollout.json` tracks a trial site and an unchanged control through inherited Detect, a site-specific Detect policy, simulated Block and restoration of inheritance. The fixture changes only the trial site's advanced inspection budget from 64 KiB to 96 KiB before trying Block. That choice tests synthetic upload sizes. It provides no recommendation for a live site. Each sample has 38 legitimate requests, including four multipart uploads. The fixture also verifies below-threshold and would-block decisions, basic checks, format errors and over-budget uploads. Keep the original checks and review the memory cost of buffering before raising a limit.

### Collect site evidence

1. Agree on a stable observation window and limits for false positives, latency, errors, memory and throughput with the owner. Choose a representative site and a comparable control. Record the signed candidate identity, the effective settings and the previous working site policy, including whether it inherited the global policy. Keep a rollback operator and the prior traffic path available.
2. Start in *Detect only* on an approved site. An override replaces every inherited check. Compare the entire policy before saving, including protection, basic limits, custom rules, exclusions and scores. If changing from an existing blocking policy would remove protection, use an isolated copy for the trial. Check the configuration digest on each [synchronized node](../../docs/sync.md). Keep the control unchanged.
3. Label the calibration sample with the application owner. Include legitimate API calls, preflight requests, typical and large uploads and critical workflows. Compare [local policy outcomes](../../README.md#security-reporting) with actual backend calls by node, source and version. Calculate deltas within one process lifetime. Count each legitimate request once, including requests without a match. A below-threshold score alone is safe to forward. Separate signature findings, size limits, incomplete inspection, intentional denials, backend failures and reload 503s. Stop for missing evidence, overflow or unreconciled dispatches.
4. Change one setting at a time in Detect. Confirm the control and all unrelated checks still behave as before. Freeze the candidate policy and validate with separate holdout traffic. A holdout used to tune the policy becomes calibration data. Use a fresh holdout after any adjustment. Require the [independent assessment](../../docs/assessment.md), installed staging checks, demonstrated rollback and site-owner approval before any limited Block trial.
5. Limit an approved Block trial to that site. Verify every intentional denial stops before dispatch. **Restore the previous policy immediately** for a critical legitimate denial, incorrect dispatch or any agreed budget breach. Restore inheritance only if the global policy still matches the approved baseline. Otherwise restore the reviewed settings while preserving unrelated edits. Verify routing, access and the control site on each node. Use the previous traffic path if recovery fails. Require a full stable Block window and separate approval before expanding to another site.

### Check the review record offline

Copy [trial.example.json](trial.example.json) outside the checkout into a protected local folder. The example deliberately returns a hold. Use aggregate counts only, with no request content, addresses or credentials. Supply UTF-8 JSON up to 8 KiB using the exact fields and whole numbers.

```powershell
python -B tests/windows-candidate/review_trial.py C:\private\trial.json
```

- Use `detect` for the limited Block decision or `block` for an expansion review. Bind the record to the final signed ZIP, the approved active configuration and the two separate labeled sample manifests by SHA-256. Give the site and control distinct numeric roster IDs. Set each attestation to `confirmed` only after checking the external evidence. Keep it `pending` otherwise. Identify the two different approvers by roster ID, using 0 for missing approval.
- Enter the pre-agreed budget. Each rate limit must be between 0 and 9,999 per 10,000. Each sample must cover the observation window, legitimate traffic including uploads, API and preflight requests, expected blocks and the unchanged control. Count a missed expected block when the policy should have enforced but failed to do so, using would-block decisions in Detect. Enter counts of false positives, size-limit events and service errors. The checker compares each rate per 10,000 legitimate requests. Classify each false positive due to size under limits only. Count any critical legitimate request blocked or facing a block from either cause in `criticalDenials`. Even one stops progression. Include cold and reload failures in the applicable availability figures. Never average away a failed peak or cold-start check.
- In each window, record separate `workloads` for `cold`, `peak`, `upload` and `reload`. Agree on per-workload `minRequests` and `maxP99Ms` in advance. The example values illustrate the format. Measure each check at the agreed load. Enter legitimate `requests`, `successful` responses with the expected status, payload and dispatch, and observed `p99Ms`. Require all requests to succeed within each check and p99 to meet its own budget. Include checks in the window totals, counting overlapping requests only once. Count all upload checks within `uploads`.
- Enter lost report rows in `overflow` and the number of requests without complete outcomes in `missingOutcomes`. Both must be zero. Earlier records missing these fields or workload results are invalid. Collect missing evidence before resubmitting. Do not fill gaps with assumed successes.
- Round completed hours and sustained successful requests per second down. Round latency in milliseconds and peak memory in MiB up. Compare performance at the agreed workload and retain the underlying timing and dispatch records privately.
- Exit 1 means hold in Detect or revert in Block. Exit 2 indicates invalid input. Investigate immediately and keep any expansion on hold. Exit 0 refers the record for human review of limited Block or expansion. The checker cannot authenticate approvals, prove sample independence or change a running site. No result grants release or rollout approval.
