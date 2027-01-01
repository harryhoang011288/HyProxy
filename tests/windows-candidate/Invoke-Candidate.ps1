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
    [hashtable]$Previous,
    [Parameter(ParameterSetName = 'Test')][hashtable]$StartupBaseline,
    [switch]$Staging,
    [Parameter(Mandatory)][string]$Results
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'Use a disposable Windows x64 host.'
}
if ($env:HYPROXY_SYNC_ROLE -or $env:HYPROXY_SYNC_DIRECTORY) { throw 'Use a session without sync settings.' }

. (Join-Path $PSScriptRoot 'hyproxy_fixtures_v1/stage-files.ps1')
. (Join-Path $PSScriptRoot 'identity.ps1')
$root = Get-LocalPath (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
function Assert-Revision {
    $head = git -C $root rev-parse --verify HEAD
    if ($LASTEXITCODE -ne 0 -or $head -ne $ExpectedRevision) { throw 'Candidate revision mismatch.' }
    $changes = git -C $root status --porcelain=v1 --untracked-files=normal
    if ($LASTEXITCODE -ne 0 -or $changes) { throw 'A clean checkout is required.' }
}

# Apply the same trust level to both sides of an upgrade. Never take verification switches from the record.
function Read-Package([hashtable]$Spec, [string]$Folder, [switch]$Extract) {
    if ($Spec.Revision -isnot [string] -or $Spec.Revision -notmatch '\A[0-9a-fA-F]{40}\z') {
        throw 'Supply a full package revision.'
    }
    if ($Spec['CountrySha256'] -isnot [string] -or $Spec.CountrySha256 -notmatch '\A[0-9a-fA-F]{64}\z') {
        throw 'Supply the approved bundled country database SHA-256 for each build.'
    }
    $source = Get-LocalPath $Spec.Archive
    $verify = @{ Archive = $source; ExpectedSha256 = $Spec.ZipSha256; PackageFolder = $Folder }
    $pins = @{
        ExpectedZipSha256 = $Spec.ZipSha256
        ExpectedExecutableSha256 = $Spec.ExecutableSha256
        ExpectedVersion = $Spec.Version
        ExpectedProductVersion = $Spec.ProductVersion
    }
    if ($UnsignedTest) {
        if ($Spec.SignerSha256) { throw 'Unsigned test mode cannot use signed package pins.' }
        $pins.UnsignedTest = $true
    } else {
        $verify.Promotion = $true
        $verify.ExpectedSignerSha256 = $Spec.SignerSha256
        $pins.ExpectedSignerSha256 = $Spec.SignerSha256
    }
    if ($Extract) { Expand-StagePackage $source $Spec.ZipSha256 $Folder }
    $verified = & (Join-Path $root 'scripts/verify-package.ps1') @verify
    $info = (Get-Item -LiteralPath (Join-Path $Folder 'ReverseProxy.exe')).VersionInfo
    Assert-CandidateIdentity -Verified $verified -FileVersion $info.FileVersion -ProductVersion $info.ProductVersion @pins
    [ordered]@{
        Revision = $Spec.Revision.ToLowerInvariant()
        Version = $Spec.Version
        ProductVersion = $info.ProductVersion
        FileVersion = $info.FileVersion
        CountrySha256 = $Spec.CountrySha256.ToLowerInvariant()
        ArchiveBytes = (Get-Item -LiteralPath $source).Length
        ExecutableBytes = (Get-Item -LiteralPath (Join-Path $Folder 'ReverseProxy.exe')).Length
        ArchiveSha256 = $verified.SHA256
        ExecutableSha256 = $verified.ExecutableSha256
        FilesVerified = $verified.FilesVerified
        SignaturesVerified = $verified.SignaturesVerified
        SignerCertificateSha256 = $verified.SignerCertificateSha256
    }
}

Assert-Revision
$candidate = @{
    Revision = $ExpectedRevision
    CountrySha256 = (Get-FileHash -LiteralPath (Join-Path $root 'src/ReverseProxy/Access/user-country.mmdb') -Algorithm SHA256).Hash
    Archive = $Archive
    Version = $ExpectedVersion
    ProductVersion = $ExpectedProductVersion
    ZipSha256 = $ExpectedZipSha256
    ExecutableSha256 = $ExpectedExecutableSha256
    SignerSha256 = $ExpectedSignerSha256
}
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Results)
$parent = Get-LocalPath ([IO.Path]::GetDirectoryName($path))
$output = Join-Path $parent ([IO.Path]::GetFileName($path))
if (Test-Path -LiteralPath $output) { throw 'Use a fresh results directory.' }
. (Join-Path $root 'scripts/build-sdk.ps1')
$sdk = Get-HyProxySdk
$previousTemp = $env:HYPROXY_PILOT_TEMP
$scratch = New-StageDirectory
try {
    $env:HYPROXY_PILOT_TEMP = $scratch.FullName
    $folder = Join-Path $scratch.FullName 'package'
    $record = Read-Package $candidate $folder -Extract
    $exe = Join-Path $folder 'ReverseProxy.exe'
    $record.Previous = $null
    if ($PSBoundParameters.ContainsKey('Previous')) {
        if (!$Previous -or $Previous.ExecutableSha256 -eq $ExpectedExecutableSha256) {
            throw 'Recovery requires a distinct previous executable.'
        }
        $priorFolder = Join-Path $scratch.FullName 'previous'
        $record.Previous = Read-Package $Previous $priorFolder -Extract
    }

    if ($PSBoundParameters.ContainsKey('StartupBaseline')) {
        if (!$StartupBaseline -or $StartupBaseline.Version -cne $ExpectedVersion -or
            $StartupBaseline.ExecutableSha256 -eq $ExpectedExecutableSha256) {
            throw 'Supply a distinct startup baseline with the same CLI version.'
        }
        $baselineFolder = Join-Path $scratch.FullName 'baseline'
        $record.StartupBaseline = Read-Package $StartupBaseline $baselineFolder -Extract
    }

    # Pilot checks the CLI version in its private data folder before starting the first proxy.
    $evidence = $scratch.CreateSubdirectory('evidence').FullName
    $checks = @('capacity')
    if ($Staging) { $checks += 'endurance' }
    $checks += @('comparison', 'rollout')
    foreach ($check in $checks) {
        $report = Join-Path $evidence "$check.json"
        & python -B (Join-Path $PSScriptRoot "$check.py") --proxy $exe --version $ExpectedVersion --output $report
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $report -PathType Leaf)) {
            throw "Candidate check failed for $check."
        }
    }

    if ($PSBoundParameters.ContainsKey('StartupBaseline')) {
        $comparison = Join-Path $evidence 'startup.json'
        $baselineExe = Join-Path $baselineFolder 'ReverseProxy.exe'
        & python -B (Join-Path $PSScriptRoot 'startup.py') --proxy $exe --version $ExpectedVersion `
            --baseline $baselineExe --output $comparison
        if ($LASTEXITCODE -ne 0) { throw 'Paired startup comparison failed.' }
        $startup = Get-Content -LiteralPath $comparison -Raw | ConvertFrom-Json
        if ($startup.baselineSha256 -ne $record.StartupBaseline.ExecutableSha256 -or
            $startup.candidateSha256 -ne $record.ExecutableSha256) {
            throw 'Startup measurements do not match the verified executables.'
        }
        $null = Read-Package $StartupBaseline $baselineFolder
    }
    if ($record.Previous) {
        $recovery = Join-Path $evidence 'recovery.json'
        $priorExe = Join-Path $priorFolder 'ReverseProxy.exe'
        & python -B (Join-Path $PSScriptRoot 'recovery.py') --proxy $exe --version $ExpectedVersion `
            --previous $priorExe --previous-version $record.Previous.Version `
            --previous-country-sha256 $record.Previous.CountrySha256 --output $recovery
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $recovery -PathType Leaf)) { throw 'Upgrade rehearsal failed.' }
        $null = Read-Package $Previous $priorFolder
    }
    if ($Staging) {
        . (Join-Path $PSScriptRoot 'staging.ps1')
        $stageResult = Join-Path $evidence 'staging.json'
        Invoke-StagingChecks -Root $root -OutputPath $stageResult | Out-Host
        if (!(Test-Path -LiteralPath $stageResult -PathType Leaf)) { throw 'No staging report.' }
    }

    # Recheck the archive, full staged tree and checkout before recording successful measurements.
    $null = Read-Package $candidate $folder
    Assert-Revision
    $hashes = [ordered]@{}
    foreach ($file in Get-ChildItem -LiteralPath $evidence -File -Filter '*.json') {
        $hashes[$file.Name] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $record += [ordered]@{
        PackageMode = $PSCmdlet.ParameterSetName
        Platform = [Runtime.InteropServices.RuntimeInformation]::OSDescription
        Architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        Sdk = $sdk
        Runtime = (Get-Content -LiteralPath (Join-Path $evidence 'capacity.json') -Raw | ConvertFrom-Json).runtime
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
