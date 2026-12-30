#Requires -Version 5.1
# Local policy fixtures only. Never open a folder or contact a file server.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$check = Join-Path $PSScriptRoot '../../scripts/check-sync-access.ps1'
$pub = 'S-1-5-21-1-2-3-1001'
$replica = 'S-1-5-21-1-2-3-1002'
$ops = 'S-1-5-21-1-2-3-1003'
$admins = 'S-1-5-32-544'
$unknown = 'S-1-5-11'
$arguments = @{ ShareName = 'HyProxy'; Publisher = $pub; Follower = $replica; Operator = $ops }

function Get-SmbShare($Name) {
    if ($Name -ne 'HyProxy') { throw 'Unexpected share.' }
    $local = [pscustomobject]@{ Name = $Name; Special = $false; Path = 'D:\Data\Proxy' }
    if ($case -eq 'remote') { $local.Path = '\\host\share' }
    if ($case -eq 'ambiguous') { $local }
    $local
}
function Get-PSDrive($Name) {
    if ($Name -ne 'D') { throw 'Unexpected volume.' }
    [pscustomobject]@{ Root = 'D:\'; DisplayRoot = $null }
}
function Get-Item($LiteralPath, [switch]$Force) {
    if ($LiteralPath -notin 'D:\Data','D:\Data\Proxy') { throw 'Unexpected path.' }
    $link = $case -eq 'link' -and $LiteralPath -eq 'D:\Data'
    [pscustomobject]@{ PSIsContainer = $true; Attributes = if ($link) { 1024 } else { 16 } }
}
function New-Grant($Id, $Right, $Type = 'Allow') {
    [pscustomobject]@{ AccountName = $Id; AccessControlType = $Type; AccessRight = $Right }
}
function Get-SmbShareAccess($Name) {
    if ($Name -ne 'HyProxy') { throw 'Unexpected share.' }
    if ($case -eq 'no change') { New-Grant $pub Read } else { New-Grant $pub Change }
    if ($case -ne 'missing reader') { New-Grant $replica Read }
    New-Grant $admins Full
    if ($case -ne 'no operator') { New-Grant $ops Change }
    if ($case -eq 'share writer') { New-Grant $unknown Change }
    if ($case -eq 'unknown permission') { New-Grant $unknown Custom }
    if ($case -eq 'share deny') { New-Grant $unknown Read Deny }
    if ($case -eq 'reader writes') { New-Grant $replica Full }
}
function New-Rule($Id, [Security.AccessControl.FileSystemRights]$Rights, $Inherit = 2, $Type = 'Allow', $Propagation = 0) {
    [pscustomobject]@{
        IdentityReference = @{ Value = $Id }; FileSystemRights = $Rights
        AccessControlType = $Type; InheritanceFlags = $Inherit; PropagationFlags = $Propagation
    }
}
function Get-Acl($LiteralPath) {
    if ($LiteralPath -ne 'D:\Data\Proxy') { throw 'Unexpected ACL path.' }
    $permissions = [pscustomobject]@{}
    $permissions | Add-Member ScriptMethod GetOwner {
        if ($case -eq 'owner') { return @{Value = $unknown} }
        @{Value = $admins}
    }
    $permissions | Add-Member ScriptMethod GetAccessRules {
        if (!$args[0] -or !$args[1]) { throw 'Include explicit and inherited grants.' }
        New-Rule $admins FullControl
        New-Rule 'S-1-5-18' FullControl
        if ($case -ne 'no operator') { New-Rule $ops Modify }
        if ($case -eq 'no delete') { New-Rule $pub ReadAndExecute,Write } else { New-Rule $pub Modify }
        if ($case -eq 'no files') { New-Rule $replica Read 0 }
        elseif ($case -eq 'files only') { New-Rule $replica Read 2 Allow 2 }
        else { New-Rule $replica ReadAndExecute }
        if ($case -eq 'folder writer') { New-Rule $unknown ChangePermissions }
        if ($case -eq 'file writer') { New-Rule $replica Write 2 Allow 2 }
        if ($case -eq 'deny') { New-Rule $replica Read 2 Deny }
    }
    $permissions
}

$case = 'normal'
if ((& $check @arguments).DirectGrants -ne 'Passed') { throw 'Expected direct grant check to pass.' }
$case = 'no operator'
if ((& $check -ShareName HyProxy -Publisher $pub -Follower $replica).DirectGrants -ne 'Passed') {
    throw 'Expected service accounts without extra writers to pass.'
}
$failures = @{
    'unknown permission' = 'denied or unknown SMB'; 'extra follower' = 'Missing direct SMB'
    remote = 'dedicated local'; ambiguous = 'dedicated local'; link = 'ordinary local'
    'no change' = 'Missing direct SMB'; 'missing reader' = 'Missing direct SMB'
    'share writer' = 'Unexpected SMB writer'; 'reader writes' = 'Unexpected SMB writer'
    'share deny' = 'denied or unknown SMB'; owner = 'folder owner'
    'no delete' = 'Missing NTFS'; 'no files' = 'Missing NTFS'; 'files only' = 'Missing NTFS'
    'folder writer' = 'Unexpected NTFS writer'; 'file writer' = 'Unexpected NTFS writer'
    deny = 'denied or unknown NTFS'; overlap = 'cannot be an approved writer'
}
foreach ($case in $failures.Keys) {
    $arguments.Follower = $replica
    if ($case -eq 'overlap') { $arguments.Follower = $pub }
    if ($case -eq 'extra follower') { $arguments.Follower = $replica,$unknown }
    try {
        & $check @arguments
        throw "Accepted $case."
    } catch {
        if ($_.Exception.Message -notlike "*$($failures[$case])*") { throw }
    }
}
Write-Output 'Sync access checks passed.'
