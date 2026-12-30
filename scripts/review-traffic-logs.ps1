#Requires -Version 5.1
<#
.SYNOPSIS
Inventory historical HyProxy traffic files and optionally restrict their Windows permissions.
.DESCRIPTION
Use one ordinary local log folder or a dedicated archive copy. Before is an exclusive
yyyy-MM-dd cutoff on the local date in the filename. No rows are opened or printed.
Review the reported owner and access rules, including inherited entries. Run elevated
with -Restrict to replace each selected file's access rules with a protected ACL granting
full control only to SYSTEM and built-in Administrators. No files are moved or deleted.
Keep the folder stable during review. Resolve unexpected owners, writers, denied access
and links separately. A failure can leave earlier files restricted. Re-run the inventory.
.EXAMPLE
.\scripts\review-traffic-logs.ps1 -LogDirectory 'C:\ProgramData\ReverseProxy\logs' -Before 2026-12-29
.EXAMPLE
.\scripts\review-traffic-logs.ps1 -LogDirectory 'D:\Archive\logs' -Before 2026-12-29 -Restrict -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$LogDirectory,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Before,
    [switch]$Restrict
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$trusted = 'S-1-5-18', 'S-1-5-32-544'
$culture = [Globalization.CultureInfo]::InvariantCulture
$cutoff = [datetime]::MinValue
if (![datetime]::TryParseExact($Before, 'yyyy-MM-dd', $culture, 'None', [ref]$cutoff) -or $cutoff -gt [datetime]::Today) {
    throw 'Before must be a date in yyyy-MM-dd format no later than today.'
}

function Get-TrafficAccess([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    # GetAccessRules can omit conditional and other unsupported entries. Never replace an incomplete view.
    $descriptor = New-Object System.Security.AccessControl.RawSecurityDescriptor -ArgumentList ($acl.GetSecurityDescriptorBinaryForm(), 0)
    $safe = $owner -in $trusted -and $rules.Count -gt 0 -and
        ($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclPresent) -and
        $null -ne $descriptor.DiscretionaryAcl -and $descriptor.DiscretionaryAcl.Count -eq $rules.Count
    foreach ($entry in $descriptor.DiscretionaryAcl) {
        if ($entry.AceType -ne 'AccessAllowed') { $safe = $false }
    }
    $full = @()
    $grants = foreach ($rule in $rules) {
        $sid = $rule.IdentityReference.Value
        $rights = [int]$rule.FileSystemRights
        # Do not override deny rules or work in a folder another identity can modify.
        if ($rule.AccessControlType -ne 'Allow' -or !$sid -or !$rights -or
            ($sid -notin $trusted -and ($rights -band (-bnot 0xA01200A9)))) { $safe = $false }
        if ($rights -eq [int][Security.AccessControl.FileSystemRights]::FullControl -and !$rule.IsInherited) {
            $full += $sid
        }
        $source = if ($rule.IsInherited) { 'inherited' } else { 'explicit' }
        "$($rule.AccessControlType) $sid $($rule.FileSystemRights) ($source)"
    }
    [pscustomobject]@{
        OwnerSid = $owner
        Grants = @($grants)
        Protected = $acl.AreAccessRulesProtected
        Safe = $safe
        Restricted = $safe -and $acl.AreAccessRulesProtected -and $rules.Count -eq 2 -and
            $trusted[0] -in $full -and $trusted[1] -in $full
        Acl = $acl
    }
}

function Get-TrafficFolder {
    if ($LogDirectory -notmatch '^[A-Za-z]:\\[^\\]') { throw 'Specify an absolute local log folder below the drive root.' }
    $drive = Get-PSDrive -Name $LogDirectory.Substring(0,1)
    if ($drive.Root -ne $LogDirectory.Substring(0,3) -or $drive.DisplayRoot -or $drive.Provider.Name -ne 'FileSystem') {
        throw 'Use a local file system drive.'
    }
    $path = $drive.Root.TrimEnd('\')
    foreach ($part in $LogDirectory.Substring(3).TrimEnd('\').Split('\')) {
        if (!$part -or $part -match '[/:*?"<>|\x00-\x1f]|[ .]$') { throw 'Use an ordinary local path without relative segments.' }
        $path += "\$part"
        $item = Get-Item -LiteralPath $path -Force
        if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'The log folder and its ancestors must be ordinary directories.'
        }
    }
    return $path
}

function Get-TrafficFileAccess([string]$Path) {
    $file = Get-Item -LiteralPath $Path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.LinkType) {
        throw 'Refusing a link or unexpected item in the traffic log selection.'
    }
    Get-TrafficAccess $Path
}

$folder = Get-TrafficFolder
$parent = Get-TrafficAccess $folder
if ($Restrict -and !$parent.Safe) { throw 'Review the log directory owner and permissions before restricting files.' }
# Preflight the entire selection before the first change. Numbered parts start at 2.
$selection = foreach ($file in Get-ChildItem -LiteralPath $folder -File -Force -Filter 'traffic-*.csv' | Sort-Object Name) {
    if ($file.Name -cnotmatch '^traffic-([0-9]{4}-[0-9]{2}-[0-9]{2})(?:-([2-9]|[1-9][0-9]+))?\.csv$') { continue }
    $date = [datetime]::MinValue
    $part = 0
    if (($Matches[2] -and ![int]::TryParse($Matches[2], [ref]$part)) -or
        ![datetime]::TryParseExact($Matches[1], 'yyyy-MM-dd', $culture, 'None', [ref]$date) -or $date -ge $cutoff) { continue }
    $access = Get-TrafficFileAccess $file.FullName
    if ($Restrict -and !$access.Safe) { throw "Review the owner and access rules on $($file.Name) before restricting." }
    [pscustomobject]@{ File = $file; Access = $access }
}

foreach ($entry in $selection) {
    $file = $entry.File
    $access = $entry.Access
    $changed = $false
    if ($Restrict -and !$access.Restricted -and $PSCmdlet.ShouldProcess($file.FullName, 'Restrict to SYSTEM and Administrators')) {
        # Recheck after any operator prompt. Protect the file without changing its owner or parent.
        $folder = Get-TrafficFolder
        $access = Get-TrafficFileAccess $file.FullName
        if (!(Get-TrafficAccess $folder).Safe -or !$access.Safe) { throw 'Permissions changed. Review the folder again.' }
        $access.Acl.SetSecurityDescriptorSddlForm('D:P(A;;FA;;;SY)(A;;FA;;;BA)', 'Access')
        Set-Acl -LiteralPath $file.FullName -AclObject $access.Acl -Confirm:$false
        $access = Get-TrafficFileAccess $file.FullName
        if (!$access.Restricted) { throw "Could not verify the restricted permissions on $($file.Name)." }
        $changed = $true
    }
    [pscustomobject]@{
        File = $file.Name
        Bytes = $file.Length
        LastWriteUtc = $file.LastWriteTimeUtc.ToString('o')
        OwnerSid = $access.OwnerSid
        Grants = $access.Grants
        Protected = $access.Protected
        Restricted = $access.Restricted
        CanRestrict = $parent.Safe -and $access.Safe
        Changed = $changed
    }
}
