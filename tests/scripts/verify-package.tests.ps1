#Requires -Version 5.1
# Only synthetic ZIPs and inert files in a private temporary directory. Never run an installer.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
$verify = Join-Path $PSScriptRoot '../../scripts/verify-package.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) ('HyProxy verify ' + [guid]::NewGuid().ToString('N'))
$package = Join-Path $root 'package'
$docs = Join-Path $package 'docs'
$archive = Join-Path $root 'release.zip'
$names = 'ReverseProxy.exe', 'install.ps1', 'uninstall.ps1', 'renew-certificate.ps1', 'README.md', 'docs/sync.md'

function New-FixtureArchive([string[]]$Entries, [switch]$Link, [switch]$Empty) {
    $stream = [IO.File]::Create($archive)
    try {
        $zip = [IO.Compression.ZipArchive]::new($stream, 'Create')
        try {
            foreach ($name in $Entries) {
                $entry = $zip.CreateEntry($name)
                if ($Link) { $entry.ExternalAttributes = 0xa1ff0000 }
                if ($Empty) { continue }
                $output = $entry.Open()
                try {
                    $bytes = [Text.Encoding]::UTF8.GetBytes($name)
                    $output.Write($bytes, 0, $bytes.Length)
                } finally { $output.Dispose() }
            }
        } finally { $zip.Dispose() }
    } finally { $stream.Dispose() }
    (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
}

function Assert-Rejected([string]$Digest, [string]$Reason, [hashtable]$Options = @{}) {
    try {
        & $verify -Archive $archive -ExpectedSha256 $Digest -PackageFolder $package @Options | Out-Null
    }
    catch {
        if ($_.Exception.Message -notlike $Reason) { throw }
        return
    }
    throw "Expected verification to fail ($Reason)."
}

function Test-ReleaseSignatures {
    # Never access a real certificate store, signing key, timestamp server or trust policy.
    . (Join-Path $PSScriptRoot '../../scripts/package-signatures.ps1')
    $pin = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' # SHA-256 of abc
    $policy = @{ Promotion = $true; ExpectedSignerSha256 = $pin }
    $timestamp = 'http://timestamp.example.test/'
    $signer = [pscustomobject]@{
        RawData = [Text.Encoding]::ASCII.GetBytes('abc')
        HasPrivateKey = $true
        NotBefore = [datetime]::Now.AddDays(-1)
        NotAfter = [datetime]::Now.AddDays(1)
    }
    $results = @{}
    $duplicate = $false
    $failOn = $null
    $noTimestampOn = $null
    function Get-ChildItem([string]$Path, [switch]$CodeSigningCert) {
        if ($Path -ne 'Cert:\CurrentUser\My' -or !$CodeSigningCert) { throw 'Unexpected certificate query.' }
        $signer
        if ($duplicate) { $signer }
    }
    function Set-AuthenticodeSignature($LiteralPath, $Certificate, $IncludeChain, $HashAlgorithm, $TimestampServer) {
        $file = [IO.Path]::GetFileName($LiteralPath)
        if ($file -notin $names[0..3] -or $LiteralPath -ne (Join-Path $package $file) -or
            $Certificate -ne $signer -or $HashAlgorithm -ne 'SHA256' -or $IncludeChain -ne 'NotRoot' -or
            $TimestampServer -ne $timestamp) { throw 'Incorrect signing inputs.' }
        $results[$file] = [pscustomobject]@{
            Status = if ($file -eq $failOn) { 'UnknownError' } else { 'Valid' }
            SignatureType = 'Authenticode'
            SignerCertificate = $signer
            TimeStamperCertificate = if ($file -ne $noTimestampOn) { $true }
        }
        $results[$file]
    }
    function Get-AuthenticodeSignature($LiteralPath) {
        $file = [IO.Path]::GetFileName($LiteralPath)
        if ($LiteralPath -ne (Join-Path $package $file)) { throw 'Unexpected signature path.' }
        if ($results.ContainsKey($file)) { return $results[$file] }
        [pscustomobject]@{ Status = 'NotSigned' }
    }

    Assert-Rejected $approved '*supply both*' @{ Promotion = $true }
    Assert-Rejected $approved '*supply both*' @{ ExpectedSignerSha256 = $pin }
    Assert-Rejected $approved '*supply both*' @{ Promotion = $false; ExpectedSignerSha256 = $pin }
    Assert-Rejected $approved '*ExpectedSignerSha256*' @{ Promotion = $true; ExpectedSignerSha256 = 'bad' }
    Assert-Rejected $approved '*Authenticode*' $policy
    foreach ($reason in 'WrongPin', 'Expired', 'Future', 'NoKey', 'Duplicate', 'InvalidUrl') {
        $duplicate = $reason -eq 'Duplicate'
        $signer.HasPrivateKey = $reason -ne 'NoKey'
        $signer.NotBefore = if ($reason -eq 'Future') { [datetime]::Now.AddHours(1) } else { [datetime]::Now.AddDays(-1) }
        $signer.NotAfter = if ($reason -eq 'Expired') { [datetime]::Now.AddDays(-1) } else { [datetime]::Now.AddDays(1) }
        $expectedSigner = if ($reason -eq 'WrongPin') { '0' * 64 } else { $pin }
        $server = if ($reason -eq 'InvalidUrl') { 'file:///timestamp' } else { $timestamp }
        try {
            Set-PackageSignatures $package $expectedSigner $server
            throw "Signing accepted $reason."
        } catch {
            if ($_.Exception.Message -notlike 'Expected one current*' -and
                $_.Exception.Message -notlike 'Provide an approved timestamp*') { throw }
        }
    }
    if ($results.Count) { throw 'Signing started before validating inputs.' }

    $failOn = 'install.ps1'
    try {
        Set-PackageSignatures $package $pin $timestamp
        throw 'Signing continued after an invalid status.'
    } catch {
        if ($_.Exception.Message -ne 'Signing failed for install.ps1.') { throw }
    }
    if ($results.Count -ne 2 -or !$results.ContainsKey('ReverseProxy.exe')) { throw 'Unexpected signing sequence.' }
    $failOn = $null
    $results.Clear()

    # A successful signing status alone does not establish that timestamping worked.
    $noTimestampOn = 'renew-certificate.ps1'
    try {
        Set-PackageSignatures $package $pin $timestamp
        throw 'Signing accepted an untimestamped file.'
    } catch {
        if ($_.Exception.Message -ne 'Expected a valid embedded, timestamped Authenticode signature on renew-certificate.ps1.') { throw }
    }
    $noTimestampOn = $null
    $results.Clear()
    Set-PackageSignatures $package $pin $timestamp
    $report = & $verify -Archive $archive -ExpectedSha256 $approved -PackageFolder $package @policy
    if ($report.ExecutableSha256 -cne $expectedExeHash) { throw 'Wrong executable digest during promotion.' }
    if ($results.Count -ne 4 -or $report.SignaturesVerified -ne 4 -or $report.SignerCertificateSha256 -ne $pin) {
        throw 'Expected four verified signatures from the approved signer.'
    }
    Assert-Rejected ('0' * 64) '*approved SHA-256*' $policy
    foreach ($name in $names[0..3]) {
        $record = $results[$name]
        $record.Status = 'HashMismatch'
        Assert-Rejected $approved "*Authenticode*$name*" $policy
        $record.Status = 'Valid'
        $record.SignatureType = 'Catalog'
        Assert-Rejected $approved "*Authenticode*$name*" $policy
        $record.SignatureType = 'Authenticode'
        $record.TimeStamperCertificate = $null
        Assert-Rejected $approved "*Authenticode*$name*" $policy
        $record.TimeStamperCertificate = $true
        $record.SignerCertificate = [pscustomobject]@{ RawData = [byte[]]@(1) }
        Assert-Rejected $approved "*$name*approved signer*" $policy
        $record.SignerCertificate = $signer
    }
}

try {
    [void][IO.Directory]::CreateDirectory($docs)
    foreach ($name in $names) { [IO.File]::WriteAllText((Join-Path $package $name), $name) }
    $approved = New-FixtureArchive $names
    $expectedExeHash = (Get-FileHash -LiteralPath (Join-Path $package 'ReverseProxy.exe') -Algorithm SHA256).Hash.ToLowerInvariant()
    $result = & $verify -Archive $archive -ExpectedSha256 $approved.ToLowerInvariant() -PackageFolder $package
    if ($result.ExecutableSha256 -cne $expectedExeHash) { throw 'Wrong executable digest in the package report.' }
    if ($result.FilesVerified -ne 6 -or $result.SHA256 -ne $approved -or $result.SignaturesVerified -ne 0) {
        throw 'Incorrect verification result.'
    }
    Test-ReleaseSignatures

    Assert-Rejected ('0' * 64) '*approved SHA-256*'
    Assert-Rejected 'not-a-hash' '*ExpectedSha256*'
    foreach ($name in $names) {
        $path = Join-Path $package $name
        [IO.File]::WriteAllText($path, ('x' * $name.Length))
        Assert-Rejected $approved '*differs*'
        [IO.File]::WriteAllText($path, $name)
    }
    foreach ($parent in $package, $docs) {
        $extra = Join-Path $parent '.extra'
        [IO.File]::WriteAllText($extra, 'unexpected')
        Assert-Rejected $approved '*folder contents*'
        [IO.File]::Delete($extra)
    }

    $other = Join-Path $root 'other'
    New-Item -Path $other -ItemType HardLink -Value (Join-Path $package 'install.ps1') | Out-Null
    try { Assert-Rejected $approved '*reparse point*' }
    finally { [IO.File]::Delete($other) }

    $original = Join-Path $root 'original'
    [IO.Directory]::Move($docs, $original)
    Assert-Rejected $approved '*folder contents*'
    $kind = if ($env:OS -eq 'Windows_NT') { 'Junction' } else { 'SymbolicLink' }
    New-Item -Path $docs -ItemType $kind -Value $original | Out-Null
    try { Assert-Rejected $approved '*reparse point*' }
    finally { [IO.Directory]::Delete($docs) }
    [IO.Directory]::Move($original, $docs)

    # Even when the hash matches, require the exact release layout and regular nonempty files.
    foreach ($bad in 'install.ps1', '../README.md', 'docs/SYNC.md', 'other.ps1') {
        $digest = New-FixtureArchive ($names[0..4] + $bad)
        Assert-Rejected $digest '*Missing*'
    }
    Assert-Rejected (New-FixtureArchive ($names + 'extra.txt')) '*entry count*'
    Assert-Rejected (New-FixtureArchive $names -Empty) '*empty*'
    if ([IO.Compression.ZipArchiveEntry].GetProperty('ExternalAttributes')) {
        Assert-Rejected (New-FixtureArchive $names -Link) '*Unsafe ZIP entry*'
    }
    Write-Output 'Package verification checks passed.'
} finally {
    if ([IO.Directory]::Exists($root)) { [IO.Directory]::Delete($root, $true) }
}
