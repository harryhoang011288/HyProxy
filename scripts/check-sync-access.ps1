#Requires -Version 5.1
<#
.SYNOPSIS
Review the grants on one dedicated HyProxy SMB share on this file server.
.DESCRIPTION
Use the actual service accounts, including computer accounts for LocalSystem. Pass qualified
account names or SIDs. Operator lists additional approved writers. The script reads only
the local share and its root folder. It requires direct grants for each service identity and
throws on denied, missing or unexpected write access. Review group memberships, effective
access, alternative share paths and individual file permissions separately.
.EXAMPLE
.\scripts\check-sync-access.ps1 -ShareName HyProxy -Publisher 'DOMAIN\PROXY1$' -Follower 'DOMAIN\PROXY2$','DOMAIN\PROXY3$' -Operator 'DOMAIN\ProxyAdmins'
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidatePattern('^[^\\/*?\[\]:]+$')][string]$ShareName,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Publisher,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string[]]$Follower,
    [ValidateNotNullOrEmpty()][string[]]$Operator = @()
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

function Resolve-AccountSid([string]$Account) {
    if ($Account -match '^S-1-\d+(-\d+)+$') { return $Account }
    if (!$Account.Trim()) { throw 'Missing account name. Review the permissions.' }
    $identity = [Security.Principal.NTAccount]::new($Account)
    return $identity.Translate([Security.Principal.SecurityIdentifier]).Value
}

$share = @(Get-SmbShare -Name $ShareName -ErrorAction Stop)
if ($share.Count -ne 1 -or $share[0].Name -ne $ShareName -or $share[0].Special -or
    $share[0].Path -notmatch '^[A-Z]:\\[^\\/:]') {
    throw 'Specify one dedicated local share backed by a folder on this server.'
}
$path = $share[0].Path
$drive = Get-PSDrive -Name $path.Substring(0,1)
if ($drive.Root -ne $path.Substring(0,3) -or $drive.DisplayRoot) { throw 'Use a local volume.' }
$folder = $drive.Root
foreach ($part in $path.Substring(3).TrimEnd('\').Split('\')) {
    $folder = $folder.TrimEnd('\') + "\$part"
    $item = Get-Item -LiteralPath $folder -Force
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Review the share path. Only ordinary local folders are supported.'
    }
}

$writer = Resolve-AccountSid $Publisher
$approved = @('S-1-5-18', 'S-1-5-32-544', $writer)
foreach ($account in $Operator) { $approved += Resolve-AccountSid $account }
$required = @{ $writer = [int][Security.AccessControl.FileSystemRights]::Modify }
foreach ($account in $Follower) {
    $id = Resolve-AccountSid $account
    if ($id -in $approved) { throw "Follower $account cannot be an approved writer." }
    $required[$id] = [int][Security.AccessControl.FileSystemRights]::Read
}

$smb = @{}
foreach ($grant in Get-SmbShareAccess -Name $ShareName -ErrorAction Stop) {
    $id = Resolve-AccountSid $grant.AccountName
    if ($grant.AccessControlType -ne 'Allow' -or $grant.AccessRight -notin 'Read','Change','Full') {
        throw "Review denied or unknown SMB access for $id."
    }
    if ($grant.AccessRight -ne 'Read' -and $id -notin $approved) { throw "Unexpected SMB writer $id." }
    if ($id -ne $writer -or $grant.AccessRight -in 'Change','Full') { $smb[$id] = $true }
}

$acl = Get-Acl -LiteralPath $path
if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $approved) {
    throw 'The folder owner must be an approved writer.'
}
$readOnly = [int][Security.AccessControl.FileSystemRights]::ReadAndExecute -bor [int][Security.AccessControl.FileSystemRights]::Synchronize
$root = @{}
$files = @{}
foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
    $id = $rule.IdentityReference.Value
    $rights = [int]$rule.FileSystemRights
    if (!$id -or $rule.AccessControlType -ne 'Allow' -or !$rights -or
        ($rights -band (-bnot [int][Security.AccessControl.FileSystemRights]::FullControl))) {
        throw "Review denied or unknown NTFS access for $id."
    }
    if (($rights -band (-bnot $readOnly)) -and $id -notin $approved) { throw "Unexpected NTFS writer $id." }
    if (!($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) {
        $root[$id] = [int]$root[$id] -bor $rights
    }
    if ($rule.InheritanceFlags -band [Security.AccessControl.InheritanceFlags]::ObjectInherit) {
        $files[$id] = [int]$files[$id] -bor $rights
    }
}

foreach ($id in $required.Keys) {
    if (!$smb[$id]) {
        $access = if ($id -eq $writer) { 'Change' } else { 'Read' }
        throw "Missing direct SMB $access for $id."
    }
    $need = $required[$id]
    if (([int]$root[$id] -band $need) -ne $need -or ([int]$files[$id] -band $need) -ne $need) {
        $access = [Security.AccessControl.FileSystemRights]$need
        throw "Missing NTFS $access for $id on the folder and inheriting files."
    }
}

[pscustomobject]@{
    ShareName = $ShareName
    DirectGrants = 'Passed'
    Review = 'Confirm effective group access, alternate shares and individual file permissions separately.'
}
