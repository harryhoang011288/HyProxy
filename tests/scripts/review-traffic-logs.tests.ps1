#Requires -Version 5.1
# Synthetic metadata only. No real files, ACLs, services or data directories are used.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$review = Join-Path $PSScriptRoot '../../scripts/review-traffic-logs.ps1'
$root = 'Z:\HyProxyTest\logs'
$arguments = @{ LogDirectory = $root; Before = '2024-03-01' }
$old = 'traffic-2024-02-28.csv'
$numberedFile = 'traffic-2024-02-29-12.csv'
$names = $old, $numberedFile, 'traffic-2024-03-01.csv', 'traffic-2024-03-02.csv', 'traffic-2023-02-29.csv',
    'traffic-2024-02-28-1.csv', 'traffic-2024-02-28-02.csv', 'traffic-2024-02-28-2147483648.csv',
    'traffic-2024-02-28.csv.bak', 'other.csv'
$writes = @{}
$case = 'normal'
$admins = 'S-1-5-32-544'
$system = 'S-1-5-18'
$users = 'S-1-5-32-545'

function Get-PSDrive($Name) {
    if ($Name -ne 'Z') { throw 'Wrong drive.' }
    [pscustomobject]@{ Root = 'Z:\'; DisplayRoot = ($case -eq 'remote'); Provider = @{ Name = 'FileSystem' } }
}
function Get-Item($LiteralPath, [switch]$Force) {
    $directory = $LiteralPath -in 'Z:\HyProxyTest', $root
    if (!$directory -and $LiteralPath -notin "$root\$old","$root\$numberedFile") { throw 'Unexpected file.' }
    $link = ($case -eq 'ancestor' -and $LiteralPath -eq 'Z:\HyProxyTest') -or
        ($case -eq 'link' -and $LiteralPath -eq "$root\$numberedFile")
    [pscustomobject]@{
        PSIsContainer = $directory
        Attributes = if ($link) { 1024 } else { 0 }
        LinkType = if ($case -eq 'hardlink' -and $LiteralPath -eq "$root\$numberedFile") { 'HardLink' }
    }
}
function Get-ChildItem($LiteralPath, [switch]$File, [switch]$Force, $Filter) {
    if ($LiteralPath -ne $root -or !$File -or !$Force -or $Filter -ne 'traffic-*.csv') { throw 'Unexpected listing.' }
    foreach ($name in $names) {
        [pscustomobject]@{ Name = $name; FullName = "$root\$name"; Length = 42; LastWriteTimeUtc = [datetime]::UtcNow }
    }
}
function Get-Content { throw 'Read log contents.' }
function Import-Csv { throw 'Read CSV rows.' }
function New-Rule($Sid, [Security.AccessControl.FileSystemRights]$Rights, $Inherited = $false, $Type = 'Allow') {
    [pscustomobject]@{ IdentityReference = @{ Value = $Sid }; FileSystemRights = $Rights; IsInherited = $Inherited; AccessControlType = $Type }
}
function Get-Acl($LiteralPath) {
    if ($LiteralPath -notin $root, "$root\$old", "$root\$numberedFile") { throw 'Unexpected permissions query.' }
    $protected = $writes.ContainsKey($LiteralPath) -and $case -ne 'no change'
    if ($LiteralPath -eq "$root\$numberedFile" -and $case -in 'callback','extra','missing') { $protected = $true }
    $acl = [pscustomobject]@{ Path = $LiteralPath; AreAccessRulesProtected = $protected; Pending = $false }
    $acl | Add-Member ScriptMethod GetSecurityDescriptorBinaryForm { return $this }
    $acl | Add-Member ScriptMethod GetOwner {
        if ($case -eq 'owner' -and $this.Path -eq "$root\$numberedFile") { return @{ Value = $users } }
        @{ Value = $admins }
    }
    $acl | Add-Member ScriptMethod GetAccessRules {
        if (!$args[0] -or !$args[1]) { throw 'Missing inherited or explicit permissions.' }
        New-Rule $admins FullControl
        New-Rule $system FullControl
        if (!$this.AreAccessRulesProtected) { New-Rule $users Read $true }
        if ($this.Path -eq $root -and $case -eq 'parent') { New-Rule $users DeleteSubdirectoriesAndFiles }
        if ($this.Path -eq "$root\$numberedFile") {
            if ($case -eq 'writer') { New-Rule $users Modify }
            if ($case -eq 'denied') { New-Rule $users Read $false Deny }
        }
    }
    $acl | Add-Member ScriptMethod SetSecurityDescriptorSddlForm {
        if ($args[0] -cne 'D:P(A;;FA;;;SY)(A;;FA;;;BA)' -or $args[1] -ne 'Access') { throw 'Incorrect permission update.' }
        $this.Pending = $true
    }
    $acl
}
function New-Object($TypeName, $ArgumentList) {
    if ($TypeName -ne 'System.Security.AccessControl.RawSecurityDescriptor' -or $ArgumentList[1] -ne 0) {
        throw 'Unexpected descriptor construction.'
    }
    if ($case -eq 'windows') { return Microsoft.PowerShell.Utility\New-Object $TypeName -ArgumentList $ArgumentList }
    $source = $ArgumentList[0]
    $entries = @(foreach ($rule in $source.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        @{ AceType = 'AccessAllowed' }
    })
    if ($source.Path -eq "$root\$numberedFile") {
        if ($case -eq 'callback') { $entries[0].AceType = 'AccessAllowedCallback' }
        if ($case -eq 'extra') { $entries += @{ AceType = 'AccessAllowed' } }
        if ($case -eq 'missing') { $entries = $null }
    }
    @{ ControlFlags = [Security.AccessControl.ControlFlags]::DiscretionaryAclPresent; DiscretionaryAcl = $entries }
}
function Set-Acl($LiteralPath, $AclObject, [switch]$Confirm) {
    if ($LiteralPath -notin "$root\$old", "$root\$numberedFile" -or $LiteralPath -ne $AclObject.Path -or !$AclObject.Pending) {
        throw 'Unexpected ACL update.'
    }
    $writes.Add($LiteralPath, $true)
}
function Assert-Refused([string]$Expected) {
    try { & $review @arguments -Restrict -Confirm:$false; throw "Unexpected success for $case." }
    catch { if ($_.Exception.Message -notlike "*$Expected*") { throw } }
    if ($writes.Count) { throw 'Partial update during preflight.' }
}

$result = @(& $review @arguments)
if ($result.Count -ne 2 -or $result[0].File -ne $old -or $result[1].File -ne $numberedFile -or
    $result[0].OwnerSid -ne $admins -or $result[0].Grants -notcontains "Allow $users Read (inherited)" -or
    $result[0].Protected -or $result[0].Restricted -or !$result[0].CanRestrict -or $result[0].Changed -or $writes.Count) {
    throw 'Unexpected inventory.'
}
$result = @(& $review @arguments -Restrict -WhatIf)
if ($writes.Count -or $result.Count -ne 2 -or $result[0].Changed) { throw 'Preview changed permissions.' }
foreach ($date in '2024-02-30','2024-2-1','9999-01-01') {
    $arguments.Before = $date
    Assert-Refused 'Before must be'
}
$arguments.Before = '2024-03-01'
foreach ($bad in 'Z:\','\\host\logs','logs') {
    $arguments.LogDirectory = $bad
    Assert-Refused 'absolute local'
}
$arguments.LogDirectory = 'Z:\HyProxyTest\..\logs'
Assert-Refused 'ordinary local path'
$arguments.LogDirectory = $root
$cases = @{ remote = 'local file system'; ancestor = 'ordinary directories'; link = 'refusing a link'
    hardlink = 'refusing a link'; parent = 'log directory owner'; owner = 'access rules'
    writer = 'access rules'; denied = 'access rules' }
foreach ($case in $cases.Keys) { Assert-Refused $cases[$case] }
foreach ($case in 'callback','extra','missing') {
    $row = (& $review @arguments)[1]
    if ($row.CanRestrict -or $row.Restricted) { throw "Accepted an ambiguous $case descriptor." }
    Assert-Refused 'access rules'
}
if ($env:OS -eq 'Windows_NT') {
    & {
        $case = 'windows'
        function Get-Acl($LiteralPath) {
            $security = [Security.AccessControl.FileSecurity]::new()
            $security.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)', 'Owner, Group, Access')
            return $security
        }
        if (!(& $review @arguments)[0].Restricted) { throw 'Expected a protected Windows ACL.' }
    }
}
$case = 'parent'
if ((& $review @arguments)[0].CanRestrict) { throw 'Unsafe directory was not flagged.' }
$case = 'normal'
$result = @(& $review @arguments -Restrict -Confirm:$false)
if ($writes.Count -ne 2 -or $result.Count -ne 2 -or @($result | Where-Object { !$_.Restricted -or !$_.Changed }).Count) {
    throw 'Access restrictions were not verified.'
}
$result = @(& $review @arguments -Restrict -Confirm:$false)
if ($result[0].Changed -or $result[1].Changed) { throw 'Already restricted ACL changed again.' }
$case = 'no change'
$writes.Clear()
try { & $review @arguments -Restrict -Confirm:$false; throw 'Unverified change.' }
catch { if ($_.Exception.Message -notlike '*Could not verify*') { throw } }
Write-Output 'Traffic log review checks passed.'
