# Windows candidate qualification

Run this check on a disposable Windows x64 machine in a private session with no HyProxy synchronization settings. Use a clean, trusted checkout of the exact revision. Install PowerShell 7.2+, Git, the .NET 10 SDK, Python 3.12 and psutil 7.2.2. Keep TEMP, source, package and output on private fixed drives. No service installation is required.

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

Require successful completion. Compare every full digest and the identity in `identity.json` against the release record. Verify each measurement file against `MeasurementsSha256`. Keep the manifest under independent access controls. The manifest alone cannot authenticate the release.

- `capacity.json` covers a cold concurrent burst, warm traffic and a settings reload with CSV enabled. Compare p95, p99, resource consumption, inspection failures and routing 503s on like machines. Check request counts against backend calls. An expected overload response still counts against the site's availability budget.
- The Windows CI job uses `-UnsignedTest` with its own digest-verified build. It rejects promotion of that package. Its short-lived artifacts contain only synthetic reports and identity details. A passing test does not authorize release or establish a production capacity target.
- Keep the [frozen Windows pilot](../windows-pilot/README.md) for historical comparisons. Rehearse recovery and establish site-specific acceptance criteria separately.
