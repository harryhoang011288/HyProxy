#Requires -Version 5.1
# Compare the trusted verify-package.ps1 result and Windows version resources before running the EXE.
function Assert-CandidateIdentity {
    [CmdletBinding(PositionalBinding = $false)]
    param(
        [Parameter(Mandatory)] $Verified,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string] $ExpectedZipSha256,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string] $ExpectedExecutableSha256,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+\z')][string] $ExpectedVersion,
        [Parameter(Mandatory)][ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\z')]
        [string] $ExpectedProductVersion,
        [Parameter(Mandatory)][string] $FileVersion,
        [Parameter(Mandatory)][string] $ProductVersion,
        [ValidatePattern('\A[0-9A-Fa-f]{64}\z')][string] $ExpectedSignerSha256,
        [switch] $UnsignedTest
    )

    Set-StrictMode -Version 2
    if ($Verified -isnot [pscustomobject] -or $Verified.FilesVerified -isnot [int] -or
        $Verified.FilesVerified -ne 6 -or $Verified.SignaturesVerified -isnot [int]) {
        throw 'Expected a single verification report for all six package files.'
    }
    $hex = [StringComparison]::OrdinalIgnoreCase
    if ($Verified.SHA256 -isnot [string] -or !$ExpectedZipSha256.Equals($Verified.SHA256, $hex) -or
        $Verified.ExecutableSha256 -isnot [string] -or !$ExpectedExecutableSha256.Equals($Verified.ExecutableSha256, $hex)) {
        throw 'The verified ZIP or executable digest differs from the expected candidate.'
    }
    if (!$FileVersion.Equals("$ExpectedVersion.0") -or !$ProductVersion.Equals($ExpectedProductVersion)) {
        throw 'The executable file or product version differs from the expected candidate.'
    }

    $signer = $Verified.SignerCertificateSha256
    if ($UnsignedTest) {
        if ($PSBoundParameters.ContainsKey('ExpectedSignerSha256') -or $Verified.SignaturesVerified -ne 0 -or
            ($null -ne $signer -and ($signer -isnot [string] -or $signer.Length -ne 0))) {
            throw 'Unsigned tests require digest-only verification and no signer.'
        }
    } elseif (!$ExpectedSignerSha256 -or $Verified.SignaturesVerified -ne 4 -or $signer -isnot [string] -or
        !$ExpectedSignerSha256.Equals($signer, $hex)) {
        throw 'Expected four verified signatures from the approved signer.'
    }
}
