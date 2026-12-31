#Requires -Version 7.2
<#
.SYNOPSIS
Verify the exact Windows x64 package before running loopback qualification on a clean, trusted checkout.
.DESCRIPTION
Supply the independent approval record for signed packages. Only disposable CI may explicitly choose
-UnsignedTest. No package scripts are executed, no Windows service is installed and no release is approved.
#>
[CmdletBinding(PositionalBinding = $false, DefaultParameterSetName = 'Signed')]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$ExpectedRevision,
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedZipSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedExecutableSha256,
    [Parameter(Mandatory)][string]$ExpectedVersion,
    [Parameter(Mandatory)][string]$ExpectedProductVersion,
    [Parameter(Mandatory, ParameterSetName = 'Signed')][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ExpectedSignerSha256,
    [Parameter(Mandatory, ParameterSetName = 'Test')][switch]$UnsignedTest,
    [Parameter(Mandatory)][string]$Results
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'Use a disposable Windows x64 host.'
}
if ($env:HYPROXY_SYNC_ROLE -or $env:HYPROXY_SYNC_DIRECTORY) { throw 'Use a session without sync settings.' }

. (Join-Path $PSScriptRoot '../windows-pilot/stage-files.ps1')
. (Join-Path $PSScriptRoot 'identity.ps1')
$root = Get-LocalPath (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
function Assert-Revision {
    $head = git -C $root rev-parse --verify HEAD
    if ($LASTEXITCODE -ne 0 -or $head -ne $ExpectedRevision) { throw 'Candidate revision mismatch.' }
    $changes = git -C $root status --porcelain=v1 --untracked-files=normal
    if ($LASTEXITCODE -ne 0 -or $changes) { throw 'A clean checkout is required.' }
}

Assert-Revision
$source = Get-LocalPath $Archive
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Results)
$parent = Get-LocalPath ([IO.Path]::GetDirectoryName($path))
$output = Join-Path $parent ([IO.Path]::GetFileName($path))
if (Test-Path -LiteralPath $output) { throw 'Use a fresh results directory.' }
$sdk = dotnet --version
if ($LASTEXITCODE -ne 0) { throw 'Could not identify the SDK.' }
$previousTemp = $env:HYPROXY_PILOT_TEMP
$scratch = New-StageDirectory
try {
    $env:HYPROXY_PILOT_TEMP = $scratch.FullName
    $folder = Join-Path $scratch.FullName 'package'
    Expand-StagePackage $source $ExpectedZipSha256 $folder
    $verify = @{ Archive = $source; ExpectedSha256 = $ExpectedZipSha256; PackageFolder = $folder }
    $pins = @{
        ExpectedZipSha256 = $ExpectedZipSha256
        ExpectedExecutableSha256 = $ExpectedExecutableSha256
        ExpectedVersion = $ExpectedVersion
        ExpectedProductVersion = $ExpectedProductVersion
    }
    if ($UnsignedTest) {
        $pins.UnsignedTest = $true
    } else {
        $verify.Promotion = $true
        $verify.ExpectedSignerSha256 = $ExpectedSignerSha256
        $pins.ExpectedSignerSha256 = $ExpectedSignerSha256
    }
    $verifier = Join-Path $root 'scripts/verify-package.ps1'
    $verified = & $verifier @verify
    $exe = Join-Path $folder 'ReverseProxy.exe'
    $info = (Get-Item -LiteralPath $exe).VersionInfo
    Assert-CandidateIdentity -Verified $verified -FileVersion $info.FileVersion -ProductVersion $info.ProductVersion @pins

    # Pilot checks the CLI version in its private data folder before starting the first proxy.
    $evidence = $scratch.CreateSubdirectory('evidence').FullName
    $capacity = Join-Path $evidence 'capacity.json'
    & python -B (Join-Path $PSScriptRoot 'capacity.py') --proxy $exe --version $ExpectedVersion --output $capacity
    if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $capacity -PathType Leaf)) { throw 'Capacity checks failed.' }

    # Recheck the archive, full staged tree and checkout before recording successful measurements.
    $final = & $verifier @verify
    Assert-CandidateIdentity -Verified $final -FileVersion $info.FileVersion -ProductVersion $info.ProductVersion @pins
    Assert-Revision
    $hashes = [ordered]@{}
    foreach ($file in Get-ChildItem -LiteralPath $evidence -File -Filter '*.json') {
        $hashes[$file.Name] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $record = [ordered]@{
        Revision = $ExpectedRevision.ToLowerInvariant()
        Version = $ExpectedVersion
        ProductVersion = $info.ProductVersion
        FileVersion = $info.FileVersion
        ArchiveSha256 = $verified.SHA256
        ExecutableSha256 = $verified.ExecutableSha256
        FilesVerified = $verified.FilesVerified
        SignaturesVerified = $verified.SignaturesVerified
        SignerCertificateSha256 = $verified.SignerCertificateSha256
        PackageMode = $PSCmdlet.ParameterSetName
        Platform = [Runtime.InteropServices.RuntimeInformation]::OSDescription
        Architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        Sdk = $sdk
        RunId = $env:GITHUB_RUN_ID
        RunAttempt = $env:GITHUB_RUN_ATTEMPT
        CompletedUtc = [DateTime]::UtcNow.ToString('o')
        MeasurementsSha256 = $hashes
        ReleaseApproval = $false
    }
    $record | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'identity.json') -Encoding utf8
    $null = New-Item -ItemType Directory -Path $output -ErrorAction Stop
    Get-ChildItem -LiteralPath $evidence -File -Filter '*.json' | Copy-Item -Destination $output
    [pscustomobject]$record
} finally {
    $env:HYPROXY_PILOT_TEMP = $previousTemp
    $scratch.Delete($true)
}
