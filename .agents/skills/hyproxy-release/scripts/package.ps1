#Requires -Version 7.2
<#
.SYNOPSIS
Build the Windows distribution in isolation and verify its ZIP and checksum.
.DESCRIPTION
Default builds are unsigned and intended for testing. For a release, supply both the approved
code signing certificate SHA-256 (DER) and the timestamp server URL. Sign only staged copies.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()][string]$OutputDirectory,
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$ExpectedVersion,
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ReleaseSignerSha256,
    [ValidateNotNullOrEmpty()][uri]$TimestampServer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PSBoundParameters.ContainsKey('ReleaseSignerSha256') -ne $PSBoundParameters.ContainsKey('TimestampServer')) {
    throw 'For a signed release supply both -ReleaseSignerSha256 and -TimestampServer.'
}
if (!$IsWindows) { throw 'Run on Windows to verify the published executable.' }

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../../..')).ProviderPath
$props = [xml](Get-Content -LiteralPath (Join-Path $root 'Directory.Build.props') -Raw)
$version = $props.Project.PropertyGroup.Version
if ($version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { throw 'Expected a three-part Version in Directory.Build.props.' }
if ($ExpectedVersion -and $ExpectedVersion -ne $version) {
    throw "Requested $ExpectedVersion but Directory.Build.props specifies $version."
}
# The installer and rollback helper consume the numeric CLI version. Keep the
# candidate label on the Windows product version and archive instead.
$productVersion = $version
$suffix = $props.SelectSingleNode('/Project/PropertyGroup/VersionSuffix')
if ($suffix) {
    if ($suffix.InnerText -cnotmatch '\Arc\.[1-9][0-9]*\z') { throw 'Expected a release candidate suffix such as rc.1.' }
    $productVersion = "$version-$($suffix.InnerText)"
}

$destination = if ($OutputDirectory) {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
} else {
    Join-Path $root 'dist'
}
$name = "HyProxy-$productVersion-win-x64.zip"
$id = [guid]::NewGuid().ToString('N')
if ((Test-Path -LiteralPath (Join-Path $destination $name)) -or
    (Test-Path -LiteralPath (Join-Path $destination "$name.sha256"))) {
    $destination = Join-Path $destination "build-$id"
}

$scratch = Join-Path $root "obj/hyproxy-package-$id"
$publish = Join-Path $scratch 'publish'
$project = Join-Path $root 'src/ReverseProxy/ReverseProxy.csproj'
try {
    & dotnet publish $project -c Release -r win-x64 --artifacts-path (Join-Path $scratch 'build') -o $publish --nologo | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed ($LASTEXITCODE)." }
    $files = @(Get-ChildItem -LiteralPath $publish -Force)
    if ($files.Count -ne 1 -or $files[0].Name -cne 'ReverseProxy.exe' -or $files[0].PSIsContainer) {
        throw "Expected one self-contained ReverseProxy.exe in $publish."
    }
    $exe = $files[0].FullName
    if ([Diagnostics.FileVersionInfo]::GetVersionInfo($exe).ProductVersion -cne $productVersion) {
        throw "The published executable does not identify product version $productVersion."
    }

    # Keep the installer at ZIP root and the guide at its README-relative path.
    $support = [ordered]@{
        'install.ps1'           = Join-Path $root 'scripts/install.ps1'
        'uninstall.ps1'         = Join-Path $root 'scripts/uninstall.ps1'
        'renew-certificate.ps1' = Join-Path $root 'scripts/renew-certificate.ps1'
        'README.md'             = Join-Path $root 'README.md'
        'docs/sync.md'          = Join-Path $root 'docs/sync.md'
    }
    [void][IO.Directory]::CreateDirectory((Join-Path $publish 'docs'))
    foreach ($item in $support.GetEnumerator()) {
        Copy-Item -LiteralPath $item.Value -Destination (Join-Path $publish $item.Key)
    }
    $policy = @{}
    if ($ReleaseSignerSha256) {
        . (Join-Path $root 'scripts/package-signatures.ps1')
        Set-PackageSignatures $publish $ReleaseSignerSha256 $TimestampServer
        $policy = @{ Promotion = $true; ExpectedSignerSha256 = $ReleaseSignerSha256 }
    }

    # Exercise the exact executable to be shipped, after any Authenticode signing.
    $actual = & $exe version
    if ($LASTEXITCODE -ne 0 -or "$actual" -cne $version) {
        throw "Expected executable version $version but received '$actual'."
    }

    # Exercise the installer's CLI contract with the actual single-file build, without starting a service.
    $data = Join-Path $scratch 'test-data'
    & $exe init --data $data --address 127.0.0.1 --http-port 18080 --https-port 0 --admin-port 19900 | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'The packaged executable could not initialize an isolated data folder.' }
    & $exe check --data $data | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'The packaged executable rejected its initial settings.' }
    $settings = & $exe show --data $data
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read settings from the packaged executable.' }
    $listen = ($settings -join "`n" | ConvertFrom-Json).listen
    if ($listen.address -ne '127.0.0.1' -or $listen.httpPort -ne 18080 -or
        $null -ne $listen.httpsPort -or $listen.adminPort -ne 19900) {
        throw 'The packaged executable did not preserve the requested listener settings.'
    }

    # Check that the actual single-file build can validate its settings in a clean recovery directory.
    # These local fixture hashes prove consistency only. Operators use previously approved hashes.
    $backup = Join-Path $data 'config.json'
    $recovery = @{
        ProxyPath = $exe
        ConfigPath = $backup
        ExpectedProxySha256 = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
        ExpectedConfigSha256 = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash
        ExpectedVersion = $version
        ExpectedAddress = '127.0.0.1'
        ExpectedHttpPort = 18080
        ExpectedHttpsPort = 0
        ExpectedAdminPort = 19900
    }
    $validation = & (Join-Path $root 'scripts/test-rollback.ps1') @recovery
    if ($validation.Validation -ne 'Passed') { throw 'Isolated rollback check failed.' }

    # Read the embedded database from the published executable, isolated from any installed override.
    $metadata = & $exe country-db --data $data
    if ($LASTEXITCODE -ne 0) { throw 'The packaged executable could not open its country database.' }
    $country = $metadata -join "`n" | ConvertFrom-Json
    if ($country.source -cne 'Bundled' -or $null -ne $country.problem -or !$country.updated) {
        throw 'Expected an available, dated, bundled country database.'
    }
    $resource = Join-Path $root 'src/ReverseProxy/Access/user-country.mmdb'
    if ($country.sha256 -ne (Get-FileHash -LiteralPath $resource -Algorithm SHA256).Hash) {
        throw 'The packaged country database does not match user-country.mmdb.'
    }

    $zipPath = Join-Path $scratch $name
    $zip = [IO.Compression.ZipFile]::Open($zipPath, 'Create')
    try {
        foreach ($entry in @('ReverseProxy.exe') + $support.Keys) {
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $publish $entry), $entry, 'Fastest')
        }
    } finally {
        $zip.Dispose()
    }

    # Verify the ZIP against the final staged bytes before publishing any output.
    $hash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $verified = & (Join-Path $root 'scripts/verify-package.ps1') -Archive $zipPath -ExpectedSha256 $hash -PackageFolder $publish @policy
    if ($verified.ExecutableSha256 -ne $validation.ProxySha256) {
        throw 'The packaged executable differs from the one used for the rollback rehearsal.'
    }
    Set-Content -LiteralPath "$zipPath.sha256" -Value "$hash  $name" -Encoding ascii
    [void][IO.Directory]::CreateDirectory($destination)
    $archive = Join-Path $destination $name
    [IO.File]::Move($zipPath, $archive)
    [IO.File]::Move("$zipPath.sha256", "$archive.sha256")
    [pscustomobject]@{
        Version = $version
        ProductVersion = $productVersion
        Archive = $archive
        Bytes = (Get-Item -LiteralPath $archive).Length
        Checksum = "$archive.sha256"
        SHA256 = $hash
        ExecutableSha256 = $verified.ExecutableSha256
        SignaturesVerified = $verified.SignaturesVerified
        SignerCertificateSha256 = $verified.SignerCertificateSha256
    }
} finally {
    if (Test-Path -LiteralPath $scratch -PathType Container) {
        $resolved = (Resolve-Path -LiteralPath $scratch).ProviderPath
        if ($resolved -eq (Join-Path $root "obj/hyproxy-package-$id")) {
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}
