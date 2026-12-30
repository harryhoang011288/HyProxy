#Requires -Version 5.1
# Internal helpers. Load only from the trusted checkout, never the extracted ZIP.
$signedFiles = 'ReverseProxy.exe', 'install.ps1', 'uninstall.ps1', 'renew-certificate.ps1'

function Get-SignerSha256($Certificate) {
    # Windows PowerShell 5.1 cannot always select SHA-256 in GetCertHashString.
    $sha = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($sha.ComputeHash($Certificate.RawData)).Replace('-', '') }
    finally { $sha.Dispose() }
}

function Assert-PackageSignatures([string] $Folder, [string] $ExpectedSignerSha256) {
    foreach ($name in $signedFiles) {
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $Folder $name) -ErrorAction Stop
        if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
            !$signature.SignerCertificate -or !$signature.TimeStamperCertificate) {
            throw "Expected a valid embedded, timestamped Authenticode signature on $name."
        }
        if ((Get-SignerSha256 $signature.SignerCertificate) -ne $ExpectedSignerSha256) {
            throw "The signing certificate for $name differs from the approved signer."
        }
    }
}

function Set-PackageSignatures([string] $Folder, [string] $ReleaseSignerSha256, [uri] $TimestampServer) {
    if (!$TimestampServer.IsAbsoluteUri -or $TimestampServer.Scheme -notin 'http', 'https' -or
        $TimestampServer.UserInfo -or $TimestampServer.Fragment) {
        throw 'Provide an approved timestamp server URL without credentials or a fragment.'
    }
    $now = [datetime]::Now
    $certificates = @(Get-ChildItem -Path Cert:\CurrentUser\My -CodeSigningCert -ErrorAction Stop |
        Where-Object { $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now -and
            (Get-SignerSha256 $_) -eq $ReleaseSignerSha256 })
    if ($certificates.Count -ne 1) {
        throw 'Expected one current, approved code signing certificate with a private key in CurrentUser\My.'
    }
    foreach ($name in $signedFiles) {
        $signature = Set-AuthenticodeSignature -LiteralPath (Join-Path $Folder $name) -Certificate $certificates[0] `
            -IncludeChain NotRoot -HashAlgorithm SHA256 -TimestampServer $TimestampServer.AbsoluteUri -ErrorAction Stop
        if ($signature.Status -ne 'Valid') { throw "Signing failed for $name." }
    }
    # A signing operation can succeed while timestamping fails. Read back every signature.
    Assert-PackageSignatures $Folder $ReleaseSignerSha256
}
