#Requires -Version 5.1
<#
.SYNOPSIS
Review direct file permissions for the virtual ReverseProxy account on approved TLS keys.
.DESCRIPTION
Use a trusted checkout and approved Local Machine\Personal thumbprints on Windows.
Only persistent Microsoft software RSA and ECDSA machine keys are supported. The script
reads key metadata and file permissions without exporting key material or changing ACLs.
Review unrelated keys, effective access, certificate trust and live TLS separately.
.EXAMPLE
.\scripts\check-service-key.ps1 -Thumbprint $approvedThumbprints
#>
[CmdletBinding(PositionalBinding = $false)]
param([Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$Thumbprint)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

function Get-KeyContainer($Certificate) {
    $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
    if (!$key) {
        $key = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
    }
    try {
        if ($key -is [Security.Cryptography.RSACryptoServiceProvider]) {
            $info = $key.CspKeyContainerInfo
            return @{
                Kind = 'CSP'
                Machine = $info.MachineKeyStore -and !$info.HardwareDevice -and !$info.Removable -and $key.PersistKeyInCsp
                Provider = $info.ProviderName
                Name = $info.UniqueKeyContainerName
            }
        }
        if ($key -is [Security.Cryptography.RSACng] -or $key -is [Security.Cryptography.ECDsaCng]) {
            $info = $key.Key
            return @{
                Kind = 'CNG'
                Machine = $info.IsMachineKey -and !$info.IsEphemeral
                Provider = $info.Provider.Provider
                Name = $info.UniqueName
            }
        }
        throw 'Unsupported TLS key type. Review the provider separately.'
    } finally {
        if ($key) { $key.Dispose() }
    }
}

function Get-KeyFile([string]$DataRoot, $Container) {
    $providers = 'Microsoft Enhanced RSA and AES Cryptographic Provider', 'Microsoft RSA SChannel Cryptographic Provider',
        'Microsoft Enhanced Cryptographic Provider v1.0', 'Microsoft Strong Cryptographic Provider',
        'Microsoft Base Cryptographic Provider v1.0'
    if (!$Container.Machine -or $Container.Name -cnotmatch '\A[A-Za-z0-9_-]{16,255}\z') {
        throw 'Expected a named persistent software machine key. Review the container separately.'
    }
    if ($Container.Kind -eq 'CSP' -and $Container.Provider -in $providers) {
        $folder = 'RSA\MachineKeys'
    } elseif ($Container.Kind -eq 'CNG' -and $Container.Provider -eq 'Microsoft Software Key Storage Provider') {
        $folder = 'Keys'
    } else {
        throw 'Unsupported key provider. Review access separately.'
    }

    if ($DataRoot -notmatch '\A[A-Za-z]:\\[^\\]') { throw 'Use a local ProgramData folder.' }
    $drive = Get-PSDrive -Name $DataRoot.Substring(0,1)
    if ($drive.Root -ne $DataRoot.Substring(0,3) -or $drive.DisplayRoot -or $drive.Provider.Name -ne 'FileSystem') {
        throw 'Use a local file system drive.'
    }
    $directory = "$DataRoot\Microsoft\Crypto\$folder"
    $path = $drive.Root.TrimEnd('\')
    foreach ($part in $directory.Substring(3).Split('\')) {
        $path += "\$part"
        $item = Get-Item -LiteralPath $path -Force
        if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The machine key path must contain only ordinary directories.'
        }
    }
    $path += "\$($Container.Name)"
    $file = Get-Item -LiteralPath $path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.LinkType) {
        throw 'Refusing a link or unexpected file in the key store.'
    }
    return $path
}

function Assert-KeyAccess([string]$Path) {
    $serviceSid = 'S-1-5-80-2403955503-325323481-1114525378-1819778719-2703670786' # NT SERVICE\ReverseProxy
    $trusted = 'S-1-5-18', 'S-1-5-32-544'
    $acl = Get-Acl -LiteralPath $Path
    # Inspect every ACE including entries that GetAccessRules can omit.
    $descriptor = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList ($acl.GetSecurityDescriptorBinaryForm(), 0)
    if (!$descriptor.Owner -or $descriptor.Owner.Value -notin $trusted -or
        !($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclPresent) -or
        !($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected) -or
        $null -eq $descriptor.DiscretionaryAcl) {
        throw 'Expected a protected key ACL owned by SYSTEM or Administrators.'
    }
    $read = [int][Security.AccessControl.FileSystemRights]::Read
    $allowed = $read -bor [int][Security.AccessControl.FileSystemRights]::Synchronize
    $rights = 0
    foreach ($entry in $descriptor.DiscretionaryAcl) {
        if ($entry.AceType -ne 'AccessAllowed' -or [int]$entry.AceFlags -ne 0) {
            throw 'Review denied, inherited or unsupported key permissions.'
        }
        $sid = $entry.SecurityIdentifier.Value
        if ($sid -in $trusted) { continue }
        if ($sid -ne $serviceSid -or ($entry.AccessMask -band (-bnot $allowed))) {
            throw 'Unexpected grant on the key. Only read access for NT SERVICE\ReverseProxy is allowed outside SYSTEM and Administrators.'
        }
        $rights = $rights -bor $entry.AccessMask
    }
    if (($rights -band $read) -ne $read) { throw 'Missing direct Read for NT SERVICE\ReverseProxy on the key.' }
}

function Test-ServiceKeys([string]$DataRoot, [string[]]$Approved) {
    $seen = @{}
    foreach ($id in $Approved) {
        if ($id -cnotmatch '\A[0-9A-Fa-f]{40}\z' -or $seen.ContainsKey($id)) {
            throw 'Supply distinct 40-digit hexadecimal certificate thumbprints.'
        }
        $seen[$id] = $true
    }
    $paths = @{}
    foreach ($id in $Approved) {
        $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$id"
        try {
            if ($cert.Thumbprint -ne $id -or !$cert.HasPrivateKey) { throw 'Expected the approved certificate with a private key.' }
            $usage = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
            if ($usage.Count -ne 1 -or '1.3.6.1.5.5.7.3.1' -notin @($usage[0].EnhancedKeyUsages | ForEach-Object { $_.Value })) {
                throw 'The pilot requires explicit Server Authentication usage.'
            }
            $path = Get-KeyFile $DataRoot (Get-KeyContainer $cert)
            if ($paths.ContainsKey($path)) { throw 'Several certificates share a private key. Review the scope separately.' }
            $paths[$path] = $true
            Assert-KeyAccess $path
        } finally {
            $cert.Dispose()
        }
    }
    [pscustomobject]@{ Account = 'NT SERVICE\ReverseProxy'; KeysChecked = $paths.Count; DirectGrants = 'Passed' }
}

Test-ServiceKeys ([Environment]::GetFolderPath('CommonApplicationData')) $Thumbprint
