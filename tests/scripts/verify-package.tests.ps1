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

function Assert-Rejected([string]$Digest, [string]$Reason) {
    try {
        & $verify -Archive $archive -ExpectedSha256 $Digest -PackageFolder $package | Out-Null
    }
    catch {
        if ($_.Exception.Message -notlike $Reason) { throw }
        return
    }
    throw "Expected verification to fail ($Reason)."
}

try {
    [void][IO.Directory]::CreateDirectory($docs)
    foreach ($name in $names) { [IO.File]::WriteAllText((Join-Path $package $name), $name) }
    $approved = New-FixtureArchive $names
    $result = & $verify -Archive $archive -ExpectedSha256 $approved.ToLowerInvariant() -PackageFolder $package
    if ($result.FilesVerified -ne 6 -or $result.SHA256 -ne $approved) { throw 'Incorrect verification result.' }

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
