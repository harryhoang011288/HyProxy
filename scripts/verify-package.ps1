#Requires -Version 5.1
<#
.SYNOPSIS
Checks an approved HyProxy ZIP and the six files extracted from it without running any package code.

.DESCRIPTION
Use a trusted copy of this script outside the package. Obtain the SHA-256 digest from an independent
release record. Check the digest before extraction, then use this script immediately before installing.
Keep the staging directory writable only by trusted administrators throughout verification and installation.
For promotion always supply -Promotion and -ExpectedSignerSha256. Without both, use the digest-only
mode solely to check development builds or historical packages. The script throws on failure.
It does not install, unblock or modify files.

.PARAMETER Archive
The release ZIP file, kept outside PackageFolder.

.PARAMETER ExpectedSha256
The approved 64-digit hexadecimal SHA-256 digest of the ZIP. A checksum from the same download alone
cannot authenticate the publisher.

.PARAMETER PackageFolder
The clean directory containing the extracted executable, scripts, README and docs/sync.md.

.PARAMETER Promotion
Require a valid embedded, timestamped Authenticode signature on the executable and all three scripts.

.PARAMETER ExpectedSignerSha256
The independently approved SHA-256 fingerprint of the DER signing certificate.

.EXAMPLE
.\scripts\verify-package.ps1 -Promotion -ExpectedSignerSha256 $signer -Archive C:\Install\HyProxy.zip -ExpectedSha256 $approvedHash -PackageFolder C:\Install\ReverseProxy
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string] $Archive,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string] $ExpectedSha256,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string] $PackageFolder,
    [switch] $Promotion,
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string] $ExpectedSignerSha256
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
if (($PSBoundParameters.ContainsKey('Promotion') -or $PSBoundParameters.ContainsKey('ExpectedSignerSha256')) -and
    (!$Promotion -or !$ExpectedSignerSha256)) {
    throw 'For promotion supply both -Promotion and -ExpectedSignerSha256.'
}
Add-Type -AssemblyName System.IO.Compression

function Test-PackageLink($Item) {
    return ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        ($Item.PSObject.Properties['LinkType'] -and $Item.LinkType -eq 'HardLink')
}

$source = Get-Item -LiteralPath $Archive -Force
$folder = Get-Item -LiteralPath $PackageFolder -Force
if ($source -isnot [IO.FileInfo] -or (Test-PackageLink $source) -or
    $folder -isnot [IO.DirectoryInfo] -or (Test-PackageLink $folder)) {
    throw 'Use a regular ZIP file and a package directory without links or reparse points.'
}

# Hash and read the same open file. Never extract entries or use a ZIP path to open a local file.
$stream = $source.OpenRead()
try {
    $hash = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash
    if ($hash -ne $ExpectedSha256) { throw 'The ZIP does not match the approved SHA-256 digest.' }
    $stream.Position = 0
    $zip = [IO.Compression.ZipArchive]::new($stream)
    try {
        $expected = 'ReverseProxy.exe', 'install.ps1', 'uninstall.ps1', 'renew-certificate.ps1', 'README.md', 'docs/sync.md'
        if ($zip.Entries.Count -ne $expected.Count) { throw 'Unexpected ZIP entry count.' }
        # Every root entry corresponds to exactly one file, including the single guide under docs.
        $items = $folder.GetFileSystemInfos()
        if ($items.Count -ne $expected.Count) { throw 'Unexpected package folder contents.' }
        foreach ($item in $items) {
            $name = $item.Name
            if ($name -ceq 'docs' -and $item -is [IO.DirectoryInfo] -and !(Test-PackageLink $item)) {
                $guides = $item.GetFileSystemInfos()
                if ($guides.Count -ne 1) { throw 'Unexpected docs folder contents.' }
                $item = $guides[0]
                $name = "docs/$($item.Name)"
            }
            if ($item -isnot [IO.FileInfo] -or (Test-PackageLink $item) -or !$expected.Contains($name)) {
                throw "Unexpected file, directory or reparse point in the package: $name."
            }

            $entry = $zip.GetEntry($name)
            if (!$entry -or !$entry.FullName.Equals($name) -or !$entry.Length -or $entry.Length -ne $item.Length) {
                throw "Missing, empty or different-sized package file: $name."
            }
            # Reject directory, reparse point and Unix special-file attributes where available.
            if ($entry.PSObject.Properties['ExternalAttributes']) {
                $attributes = $entry.ExternalAttributes
                $type = ($attributes -shr 16) -band 0xf000
                if (($attributes -band 0x410) -or $type -notin 0, 0x8000) { throw "Unsafe ZIP entry: $name." }
            }
            $contents = $entry.Open()
            try {
                $digest = (Get-FileHash -InputStream $contents -Algorithm SHA256).Hash
            } finally {
                $contents.Dispose()
            }
            if ($digest -ne (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash) {
                throw "The extracted file differs from the approved ZIP: $name."
            }
            if ($name -ceq 'ReverseProxy.exe') { $executableHash = $digest.ToLowerInvariant() }
        }
    } finally {
        $zip.Dispose()
    }
} finally {
    $stream.Dispose()
}

$verified = 0
if ($Promotion) {
    . (Join-Path $PSScriptRoot 'package-signatures.ps1')
    Assert-PackageSignatures $folder.FullName $ExpectedSignerSha256
    $verified = $signedFiles.Count
}

[pscustomobject]@{
    Archive = $source.FullName
    PackageFolder = $folder.FullName
    SHA256 = $hash.ToLowerInvariant()
    ExecutableSha256 = $executableHash
    FilesVerified = $expected.Count
    SignaturesVerified = $verified
    SignerCertificateSha256 = $ExpectedSignerSha256
}
