#Requires -Version 5.1
# Inert verification reports and version strings only. No package, certificate store or network access.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '../windows-candidate/identity.ps1')

. (Join-Path $PSScriptRoot '../../scripts/build-sdk.ps1')
Assert-HyProxySdk '10.0.405'
Assert-HyProxySdk '10.0.499'
foreach ($badSdk in '10.0.404', '10.0.500', '11.0.101', '10.0.405-preview.1', '') {
    try { Assert-HyProxySdk $badSdk }
    catch { continue }
    throw "Unexpected SDK accepted."
}

function Assert-Rejected([hashtable] $Candidate, [string] $Reason) {
    try { Assert-CandidateIdentity @Candidate }
    catch { return }
    throw "Candidate identity check accepted $Reason."
}

function Assert-ReportMismatch([hashtable] $Candidate, [string] $Field, $Value) {
    $changed = $Candidate.Clone()
    $changed.Verified = $Candidate.Verified.PSObject.Copy()
    $changed.Verified.$Field = $Value
    Assert-Rejected $changed "invalid $Field"
}

$signed = @{
    Verified = [pscustomobject]@{
        SHA256 = 'a' * 64
        ExecutableSha256 = 'b' * 64
        FilesVerified = 6
        SignaturesVerified = 4
        SignerCertificateSha256 = 'c' * 64
    }
    ExpectedZipSha256 = 'A' * 64
    ExpectedExecutableSha256 = 'B' * 64
    ExpectedSignerSha256 = 'C' * 64
    ExpectedVersion = '1.2.0'
    FileVersion = '1.2.0.0'
    ExpectedProductVersion = '1.2.0-rc.1'
    ProductVersion = '1.2.0-rc.1'
}
if (@(Assert-CandidateIdentity @signed).Count) { throw 'Signed check produced output.' }
Assert-ReportMismatch $signed SHA256 ('b' * 64)
Assert-ReportMismatch $signed ExecutableSha256 ('a' * 64)
Assert-ReportMismatch $signed FilesVerified 5
Assert-ReportMismatch $signed FilesVerified '6'
Assert-ReportMismatch $signed SignaturesVerified 3
Assert-ReportMismatch $signed SignaturesVerified '4'
Assert-ReportMismatch $signed SignerCertificateSha256 ('d' * 64)
Assert-ReportMismatch $signed SignerCertificateSha256 $null
Assert-ReportMismatch $signed SHA256 @('a' * 64)

$changed = $signed.Clone()
$changed.Remove('ExpectedSignerSha256')
Assert-Rejected $changed 'a missing expected signer'
$changed = $signed.Clone()
$changed.Verified = @($signed.Verified, $signed.Verified)
Assert-Rejected $changed 'multiple verifier reports'
$fields = @{ ExpectedZipSha256 = 'SHA256'; ExpectedExecutableSha256 = 'ExecutableSha256'; ExpectedSignerSha256 = 'SignerCertificateSha256' }
foreach ($name in $fields.Keys) {
    $changed = $signed.Clone()
    $changed[$name] = 'g' * 64
    $changed.Verified = $signed.Verified.PSObject.Copy()
    $changed.Verified.($fields[$name]) = $changed[$name]
    Assert-Rejected $changed "malformed $name"
}
foreach ($version in '1.2.0', '1.2.0.1', '1.2.1.0', '1.2.0.0 ') {
    $changed = $signed.Clone()
    $changed.FileVersion = $version
    Assert-Rejected $changed 'a different file version'
}
foreach ($version in '1.2.0', '1.2.0-RC.1', '1.2.0-rc.2', '1.2.0-rc.1+build') {
    $changed = $signed.Clone()
    $changed.ProductVersion = $version
    Assert-Rejected $changed 'a different product version'
}
$changed = $signed.Clone()
$changed.ExpectedVersion = '1.2'
$changed.FileVersion = '1.2.0'
Assert-Rejected $changed 'a two-part expected version'
$changed = $signed.Clone()
$changed.ExpectedProductVersion = $changed.ProductVersion = '1.2.0-rc.1 '
Assert-Rejected $changed 'an invalid product version'

$unsigned = $signed.Clone()
$unsigned.Remove('ExpectedSignerSha256')
$unsigned.Verified = $signed.Verified.PSObject.Copy()
$unsigned.Verified.SignaturesVerified = 0
$unsigned.Verified.SignerCertificateSha256 = ''
$unsigned.ExpectedProductVersion = $unsigned.ProductVersion = $unsigned.ExpectedVersion
Assert-Rejected $unsigned 'digest-only verification without explicit test mode'
$unsigned.UnsignedTest = $true
if (@(Assert-CandidateIdentity @unsigned).Count) { throw 'Unsigned check produced output.' }
Assert-ReportMismatch $unsigned SignaturesVerified 4
Assert-ReportMismatch $unsigned SignerCertificateSha256 ('c' * 64)
Assert-ReportMismatch $unsigned ExecutableSha256 ('d' * 64)
$unsigned.ExpectedSignerSha256 = $signed.ExpectedSignerSha256
Assert-Rejected $unsigned 'an expected signer in unsigned test mode'
Write-Output 'Candidate identity checks passed.'
