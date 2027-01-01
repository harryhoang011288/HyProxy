---
name: hyproxy-release
description: Prepare a HyProxy Windows x64 release, verify the executable and bundled country database, generate a ZIP and checksum, or carry out requested pull request, merge and GitHub release steps.
---

# HyProxy release

## Establish the version

Check `git status --short --branch`, the target branch, and `Directory.Build.props`. Keep the existing version unless the task requests a bump. HyProxy prints a three-part version from the assembly. Check the diff against the previous release when writing release notes. Include new defaults, upgrade requirements and rollback instructions, especially when an older build would reject new JSON fields.

## Check upgrade and rollback requirements

- Follow [Upgrade and recovery](../../../README.md#upgrade-and-recovery). Check backend certificates and trust on every proxy. The legacy `acceptAnyCertificate` flag cannot bypass validation. Warn operators that older CSV files may contain query values.
- For a database refresh, use `$hyproxy-country` to check the publisher's checksum before updating the source resource. Compare the date and digest in the [build instructions](../../../README.md#build-it-from-the-source-code) with the bundled snapshot. A local `country-db.bin` takes precedence across upgrades.
- Include the [synchronized rollout](../../../docs/sync.md#country-database-compatibility) when applicable. Stage the same verified data everywhere, pause edits, restart the publisher first, then drain and restart followers. Verify active fingerprints, synchronization and local listeners before returning each machine to traffic.
- Pair rollback instructions with the previous executable, matching renewal script and compatible settings backup. Rolling back JSON leaves the local country database unchanged. Specify how to restore matching data across the group if needed.

## Build and verify

Use the [Windows verification entry point](../../../tests/scripts/verify-windows.ps1) with the full reviewed commit ID in a clean checkout. This first stage produces the source test results and verified unsigned package hashes. Confirm that the unsigned test ZIP is rejected for promotion. During release packaging, signing precedes CLI validation and rollback. Match `ExecutableSha256` in the final archive verification to the rehearsal and keep that digest with the recovery record.

Check `Get-HyProxySdk` from `scripts/build-sdk.ps1` before the current build and the CI recovery build. Verify the candidate runtime separately in `identity.json`. Supply the previous build’s own `CountrySha256` to the recovery rehearsal. Verify per-build bundled data and the separate local override across both transitions.

Before signing, [package.ps1](../../../scripts/package.ps1) checks the single-file bundle inputs and dependency manifest with [verify-bundle.ps1](../../../scripts/verify-bundle.ps1). If a dependency needs an omitted assembly, restore it in `OmitUnusedFrameworkFeatures` and rerun the packaged tests. Static references do not cover dynamic loading.

For the second stage, inspect the [CI workflow](../../../.github/workflows/verify.yml) and the evidence from [Invoke-Candidate.ps1](../../../tests/windows-candidate/Invoke-Candidate.ps1). Match the revision and both package hashes from the first stage. Require the separate `-Staging` run with the pinned `-Previous` package for recovery and `-StartupBaseline` for performance. Check `staging.json`, `endurance.json` and `identity.json` and verify the final workflow steps after artifact upload.

For unsigned Windows CI, verify the [startup comparison](../../../tests/windows-candidate/README.md#comparing-cold-startup) against the independent Phase 25 `StartupBaseline` identity and the same SDK. Confirm the verified candidate executable is at most 100 MiB (104,857,600 bytes) and record both ZIP sizes. Inspect the [paired startup limits](../../../tests/windows-candidate/README.md#paired-startup-limits) after the evidence upload. When changing the CLI version or SDK, review the startup and size baseline for compatibility. Keep the recovery pin independent.

Use the development checks in `README.md` when preparing a release. Verify the full Linux job, including the separate connection-timeout check that Windows skips. Review the Linux synthetic reports and the Windows candidate evidence for the same revision. Keep test results separate from the packaging result.

From the repository root on Windows with PowerShell 7.2+ and the stable SDK selected by `global.json`, run

```powershell
pwsh -NoProfile -File scripts/package.ps1
```

The [original skill command](scripts/package.ps1) forwards the same parameters and returns the same package record. Use the packaging command from each pinned checkout when building historical fixtures.

Pass `-ExpectedVersion X.Y.Z` to check a requested version. Use `-OutputDirectory` to select a destination relative to the current directory or an absolute path. The default is the repository's `dist` directory. If an archive or checksum already exists, use the paths printed by this run. Existing files are preserved.

The script checks the self-contained executable, installer, uninstaller, renewal script, README and synchronization guide. When changing the distribution, keep its manifest, installer and uninstaller in agreement. Report both output paths and the SHA-256 digest. Packaging leaves installed services untouched.

Default and CI builds are unsigned test packages. Windows CI checks that promotion rejects the unsigned executable. For authorized release signing follow [Sign and promote a Windows release](../../../docs/signing.md). Pass `-ReleaseSignerSha256` and `-TimestampServer` together on the protected signing host. Preserve the final archive, checksum and reviewed signer fingerprint. Keep private keys away from untrusted builds.

The packager uses the [package verifier](../../../scripts/verify-package.ps1) against the final staged files. Before promotion, follow the [install steps](../../../README.md#install) with a separately approved final ZIP digest and signer certificate SHA-256. Use `-Promotion -ExpectedSignerSha256` with the trusted verifier and require four valid timestamped signatures and six verified files. Keep the checkout-only checks outside the archive. On Windows staging, run `powershell -NoProfile -File .\install.ps1 -CheckInstallation` from the verified package after installation. Check the dedicated IIS rules and any [share permissions](../../../docs/sync.md#verify-share-permissions) on their own hosts. Review firewall changes separately after any listener port change.

The package check runs `version`, `init`, `check` and `show` on isolated data. It passes the build and initialized settings through [test-rollback.ps1](../../../scripts/test-rollback.ps1) with local fixture hashes and runs `country-db --data` against that folder. Require a successful exit, a dated `Bundled` database without an error and a SHA-256 matching `src/ReverseProxy/Access/user-country.mmdb` before creating the ZIP. This checks packaging integrity. Verify source provenance separately when refreshing data. Keep the renewal script together with the executable providing the certificate lookup command. Verify the installer failure and rollback tests before publishing. Test a new service with default restart actions and upgrades with custom restart actions. Keep the existing recovery policy on both upgrade success and rollback.

The Windows job records the checked revision and test ZIP digest after verification and packaging. Keep that evidence separate from approval of the distributed archive. On staging use the [rollback rehearsal](../../../README.md#rehearse-a-rollback) with the previous approved digests. Compare [site access evidence](../../../README.md#check-staging-access-decisions), verify the selected certificate before and after renewal, and [inventory historical logs](../../../README.md#review-historical-traffic-logs). Record unresolved permissions or missing site evidence before sign-off.

For a [virtual service account pilot](../../../README.md#pilot-a-virtual-service-account), use a clean staging node. Include `-VirtualServiceAccount` for installation, verification and upgrades. Record [key grants and rotation](../../../docs/service-key.md), process identity, sharing, restart and rollback results. Reconcile the [independent assessment](../../../docs/assessment.md) against the exact revision and signed archive. An approved exception defers migration until review.

Before deployment, run [candidate qualification](../../../tests/windows-candidate/README.md) with independent revision, signer, version and final signed package pins. Retain the signed ZIP, identity and measurement digests together. Include all five capacity trials, matched cold and warm 24-client bursts and the [endurance checks](../../../tests/windows-candidate/README.md#windows-endurance-checks) in the staging review. Separate packaged HTTP results from the HTTPS source fixture. Keep unsigned test evidence separate. Rehearse a return to the previous identity with `-Previous` and `-Staging` before the installed recovery drill. A shared numeric version cannot identify either build.

Keep [workload comparisons](../../../tests/windows-candidate/README.md#comparing-individual-workloads) separate from qualification gates. Verify both binary digests and repeat identical builds before proposing timing limits. Retain the first failed result and every rerun alongside the mixed workload and package evidence.

## Deliver only the requested changes

- For a PR, compare against the remote base and include only the requested files. Check for an existing PR on the branch before creating one. Summarize changes, test outcomes and untested integrations.
- For an authorized merge, verify CI and review requirements on the current PR head. If a job fails, inspect the failure before retrying. Merge the verified SHA and confirm the result on the base branch.
- Publish a tag or GitHub release only when requested. Package the exact release commit, confirm the version matches, and attach its ZIP and checksum together. Check for an existing tag or assets before publishing and preserve any conflicting release.
