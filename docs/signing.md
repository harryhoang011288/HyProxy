# Sign and promote a Windows release

Use a trusted, reviewed checkout of the approved commit. Run Windows and Linux verification for that revision. Keep the build workspace, staging directory and release record writable only by authorized people. Keep signing keys off pull request runners. The default build and CI jobs produce unsigned test packages with `SignaturesVerified` equal to zero.

## Build on the signing host

Use Windows with PowerShell 7.2 or later and .NET 10. Provision an approved code signing certificate with access to its protected private key in the signing identity's `Cert:\CurrentUser\My`. Require exactly one current match. Supply its separately approved SHA-256 fingerprint, the 64 hexadecimal digits calculated over the public DER certificate. A Windows certificate thumbprint is typically SHA-1. Never pass a private key or password to the scripts.

Choose an approved Authenticode timestamp service compatible with the host's `Set-AuthenticodeSignature`. The signing host needs access to it and the trust infrastructure. Run from the checkout root.

```powershell
$revision = Read-Host 'Approved 40-digit Git commit ID'
$actual = git rev-parse --verify HEAD
if ($LASTEXITCODE -ne 0 -or $revision -notmatch '\A[0-9a-fA-F]{40}\z' -or $actual -ne $revision) { throw 'Unexpected signing revision.' }
$changes = git status --porcelain --untracked-files=normal
if ($LASTEXITCODE -ne 0 -or $changes) { throw 'Use a clean signing checkout.' }
$signer = Read-Host 'Approved signer certificate SHA-256'
$timestamp = Read-Host 'Approved timestamp server URL'
$build = & .\.agents\skills\hyproxy-release\scripts\package.ps1 -ExpectedVersion '1.2.0' -ReleaseSignerSha256 $signer -TimestampServer $timestamp
if ($build.ProductVersion -cne '1.2.0-rc.1' -or $build.SignaturesVerified -ne 4) { throw 'Expected the signed candidate.' }
$build | Format-List
```

The example is for candidate `1.2.0-rc.1`. Record the full revision, `ProductVersion` and numeric CLI `Version` together. The CLI and dashboard intentionally omit the suffix. A stable build needs its own review, verification and signature record.

The packager signs staged copies of `ReverseProxy.exe`, `install.ps1`, `uninstall.ps1` and `renew-certificate.ps1` with SHA-256. It checks all four signatures before running the CLI checks, rollback rehearsal and country database validation against the signed executable. The executable inside the ZIP must match the digest from the rehearsal. Record `ExecutableSha256` with the recovery evidence. The separate ZIP digest covers the README and synchronization guide too. Preserve the exact bytes, including script encoding and line endings.

Have a separate reviewer approve the final ZIP SHA-256, signer certificate SHA-256, source revision, version and verification evidence in a protected release record. Use the actual output paths when earlier builds already exist. A new signature or timestamp changes the archive digest.

## Verify before promotion

On the target Windows host, obtain both hashes from the independent record. Use a fresh, administrator-controlled folder and trusted checkout scripts, including `package-signatures.ps1`. Run from the checkout root before executing any package code.

```powershell
$archive = 'C:\Install\HyProxy-1.2.0-rc.1-win-x64.zip'
$folder = 'C:\Install\ReverseProxy'
$approved = Read-Host 'Approved final ZIP SHA-256'
$signer = Read-Host 'Approved signer certificate SHA-256'
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $approved) { throw 'Unapproved ZIP.' }
Expand-Archive -LiteralPath $archive -DestinationPath $folder -ErrorAction Stop
$report = & .\scripts\verify-package.ps1 -Promotion -ExpectedSignerSha256 $signer -Archive $archive -ExpectedSha256 $approved -PackageFolder $folder
if ($report.FilesVerified -ne 6 -or $report.SignaturesVerified -ne 4) { throw 'Incomplete package verification.' }
$report | Format-List
```

Require six matching files and four valid embedded Authenticode signatures with timestamps and the approved signer. Windows evaluates signature trust under local policy. Keep root certificates, revocation checks and the system clock current. Stop on any error, missing timestamp, catalog-only signature or signer mismatch. Investigate with the release owner. Reserve digest-only verification for development and historical inventory.

Retain the report with the node, UTC time and reviewer. Repeat the checks if staging changes. Verify the previous signed package with its original approved hashes before rollback. Plan for certificate renewal by approving the new signer fingerprint separately and retaining past release records. Resolve any unsigned recovery dependency before migration.
