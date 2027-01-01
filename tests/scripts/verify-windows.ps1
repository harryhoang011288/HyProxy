#Requires -Version 7.2
<#
.SYNOPSIS
Run the Windows checks and unsigned packaging rehearsal on one clean, approved source revision.
.DESCRIPTION
Use a trusted fresh checkout and the development prerequisites in README.md. This is the same
entry point used by CI. It does not install or sign a release. Only successful runs return a record.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{40}\z')][string]$ExpectedRevision
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath

function Assert-Checkout {
    $revision = git rev-parse --verify HEAD
    if ($LASTEXITCODE -ne 0 -or $revision -ne $ExpectedRevision) { throw 'Unexpected checkout revision.' }
    $changes = git status --porcelain=v1 --untracked-files=normal
    if ($LASTEXITCODE -ne 0 -or $changes) { throw 'Expected a clean checkout for Windows verification.' }
}

Push-Location -LiteralPath $root
try {
    Assert-Checkout
    if (!$IsWindows) { throw 'Windows verification requires a native Windows host.' }
    . ./scripts/build-sdk.ps1
    $sdk = Get-HyProxySdk
    Write-Host "Selected build SDK $sdk."
    & python -B tests/skills/validate.py | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Project skill checks failed.' }
    & python -B -m unittest discover -s tests/skills -p 'test_*.py' | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Skill validator regression tests failed.' }
    & python -B -m unittest discover -s tests/windows-candidate -p 'test_*.py' | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'WAF candidate tests failed.' }
    & pwsh -NoProfile -File tests/scripts/verify.ps1 | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Windows test suite failed.' }

    Assert-Checkout
    $package = & ./scripts/package.ps1
    if ($package.Sdk -cne $sdk) { throw 'SDK changed before packaging.' }
    if ($package.SignaturesVerified -ne 0) { throw 'Expected an unsigned test package.' }
    $folder = Join-Path $root "obj/unsigned-$([guid]::NewGuid())"
    try {
        Expand-Archive -LiteralPath $package.Archive -DestinationPath $folder -ErrorAction Stop
        $inputs = @{ Archive = $package.Archive; ExpectedSha256 = $package.SHA256; PackageFolder = $folder }
        $check = & ./scripts/verify-package.ps1 @inputs
        if ($check.FilesVerified -ne 6 -or $check.ExecutableSha256 -ne $package.ExecutableSha256) {
            throw 'Extracted test package does not match the rehearsed build.'
        }
        # Exercise the resources served by the extracted executable, including its MIME types.
        & python -B tests/ui/smoke.py --scenario assets --package (Join-Path $folder 'ReverseProxy.exe') | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Packaged dashboard verification failed.' }
        try {
            & ./scripts/verify-package.ps1 @inputs -Promotion -ExpectedSignerSha256 ('0' * 64) | Out-Null
            throw 'Promotion accepted the unsigned test package.'
        } catch {
            if ($_.Exception.Message -ne 'Expected a valid embedded, timestamped Authenticode signature on ReverseProxy.exe.') { throw }
        }
    } finally {
        if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder, $true) }
    }
    Assert-Checkout
    [pscustomobject]@{
        Sdk = $sdk
        Revision = $ExpectedRevision.ToLowerInvariant()
        CompletedUtc = [DateTime]::UtcNow.ToString('o')
        WindowsTests = 'Passed'
        Version = $package.Version
        TestArchive = $package.Archive
        TestZipSha256 = $check.SHA256
        TestExecutableSha256 = $check.ExecutableSha256
        FilesVerified = $check.FilesVerified
        UnsignedPromotion = 'Rejected'
    }
} finally {
    Pop-Location
}
