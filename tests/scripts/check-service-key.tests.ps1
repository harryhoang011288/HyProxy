#Requires -Version 5.1
# Use synthetic provider metadata, local paths and ACLs. Never open a real certificate or key.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../scripts/check-service-key.ps1')).Path
$tokens = $errors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0].Message }
foreach ($name in 'Get-KeyFile', 'Assert-KeyAccess', 'Test-ServiceKeys') {
    $function = $tree.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $false)
    . ([scriptblock]::Create($function.Extent.Text))
}

$root = 'Z:\ProgramData'
$first = 'A1' * 20
$second = 'B2' * 20
$service = 'S-1-5-80-2403955503-325323481-1114525378-1819778719-2703670786'
$admins = 'S-1-5-32-544'
$system = 'S-1-5-18'
$other = 'S-1-5-11'
$cng = "$root\Microsoft\Crypto\Keys\" + ('1' * 32)
$csp = "$root\Microsoft\Crypto\RSA\MachineKeys\" + ('2' * 32)
$observed = @{ Opened = 0; Closed = 0; Paths = @() }

function Get-Item($LiteralPath, [switch]$Force) {
    if ($LiteralPath -in "Cert:\LocalMachine\My\$first", "Cert:\LocalMachine\My\$second") {
        $observed.Opened++
        $oid = if ($case -eq 'wrong usage') { '1.3.6.1.5.5.7.3.3' } else { '1.3.6.1.5.5.7.3.1' }
        $cert = [pscustomobject]@{
            Thumbprint = if ($case -eq 'changed') { 'C3' * 20 } else { $LiteralPath.Split('\')[-1].ToUpperInvariant() }
            HasPrivateKey = $case -ne 'public'
            Extensions = @(@{ Oid = @{ Value = '2.5.29.37' }; EnhancedKeyUsages = @(@{ Value = $oid }) })
        }
        if ($case -eq 'absent usage') { $cert.Extensions = @() }
        $cert | Add-Member ScriptMethod Dispose { $observed.Closed++ }
        return $cert
    }
    $folders = $root, "$root\Microsoft", "$root\Microsoft\Crypto", "$root\Microsoft\Crypto\Keys",
        "$root\Microsoft\Crypto\RSA", "$root\Microsoft\Crypto\RSA\MachineKeys"
    if (!$Force -or ($LiteralPath -notin $folders -and $LiteralPath -notin $cng,$csp)) { throw 'Unexpected file lookup.' }
    $link = ($case -eq 'ancestor' -and $LiteralPath -eq "$root\Microsoft") -or ($case -eq 'link' -and $LiteralPath -eq $csp)
    [pscustomobject]@{
        PSIsContainer = $LiteralPath -in $folders -or $case -eq 'folder'
        Attributes = if ($link) { 1024 } else { 0 }
        LinkType = if ($case -eq 'hardlink') { 'HardLink' }
    }
}
function Get-KeyContainer($Certificate) {
    if ($Certificate.Thumbprint -eq $first -or $case -eq 'shared') {
        return @{ Kind = 'CNG'; Machine = $case -ne 'user key'; Name = '1' * 32
            Provider = if ($case -eq 'hardware') { 'Hardware provider' } else { 'Microsoft Software Key Storage Provider' } }
    }
    return @{ Kind = 'CSP'; Machine = $true; Provider = 'Microsoft Enhanced RSA and AES Cryptographic Provider'
        Name = if ($case -eq 'relative') { '..\other' } else { '2' * 32 } }
}
function Get-PSDrive($Name) {
    if ($Name -ne 'Z') { throw 'Unexpected drive.' }
    [pscustomobject]@{ Root = 'Z:\'; DisplayRoot = $case -eq 'mapped'; Provider = @{ Name = 'FileSystem' } }
}
function Get-Acl($LiteralPath) {
    if ($LiteralPath -notin $cng,$csp) { throw 'Unexpected permissions query.' }
    $observed.Paths += $LiteralPath
    if ($case -eq 'windows') {
        $access = [Security.AccessControl.FileSecurity]::new()
        $access.SetSecurityDescriptorSddlForm("O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;$service)", 'Owner, Group, Access')
        return $access
    }
    $acl = [pscustomobject]@{ Path = $LiteralPath }
    $acl | Add-Member ScriptMethod GetSecurityDescriptorBinaryForm { return $this }
    $acl
}
function New-Entry($Sid, $Mask, $Type = 'AccessAllowed', $Flags = 0) {
    @{ SecurityIdentifier = @{ Value = $Sid }; AccessMask = $Mask; AceType = $Type; AceFlags = $Flags }
}
function New-Object($TypeName, $ArgumentList) {
    if ($TypeName -ne 'System.Security.AccessControl.RawSecurityDescriptor' -or $ArgumentList[1] -ne 0) {
        throw 'Unexpected descriptor request.'
    }
    if ($case -eq 'windows') { return Microsoft.PowerShell.Utility\New-Object $TypeName -ArgumentList $ArgumentList }
    $grants = @((New-Entry $admins 0x1f01ff), (New-Entry $system 0x1f01ff))
    if ($case -eq 'incomplete') { $grants += New-Entry $service 1 }
    elseif ($case -ne 'missing' -or $ArgumentList[0].Path -ne $csp) { $grants += New-Entry $service 0x120089 }
    switch ($case) {
        'extra'     { $grants += New-Entry $other 1 }
        'write'     { $grants += New-Entry $service 2 }
        'execute'   { $grants += New-Entry $service 0x20 }
        'change'    { $grants += New-Entry $service 0x40000 }
        'generic'   { $grants += New-Entry $service 0x10000000 }
        'deny'      { $grants += New-Entry $service 1 AccessDenied }
        'callback'  { $grants += New-Entry $admins 1 AccessAllowedCallback }
        'inherited' { $grants += New-Entry $service 1 AccessAllowed 16 }
        'null acl'  { $grants = $null }
    }
    @{
        Owner = @{ Value = if ($case -eq 'owner') { $service } else { $system } }
        ControlFlags = if ($case -eq 'unprotected') { 4 } else { 4100 }
        DiscretionaryAcl = $grants
    }
}

$case = 'normal'
$result = Test-ServiceKeys $root $first.ToLowerInvariant(),$second
if ($result.DirectGrants -ne 'Passed' -or $result.KeysChecked -ne 2 -or $result.Account -ne 'NT SERVICE\ReverseProxy' -or
    $observed.Opened -ne 2 -or $observed.Closed -ne 2 -or ($observed.Paths -join '|') -cne "$cng|$csp") {
    throw 'Expected one CNG and one CSP key in the machine store.'
}
$failures = @{
    changed = 'approved certificate'; public = 'approved certificate'; 'wrong usage' = 'Server Authentication'
    'absent usage' = 'Server Authentication'; shared = 'share a private key'; 'user key' = 'persistent software'
    hardware = 'Unsupported key provider'; relative = 'persistent software'; mapped = 'local file system'
    ancestor = 'ordinary directories'; link = 'Refusing a link'; hardlink = 'Refusing a link'; folder = 'Refusing a link'
    missing = 'Missing direct Read'; incomplete = 'Missing direct Read'; extra = 'Unexpected grant'
    write = 'Unexpected grant'; execute = 'Unexpected grant'; change = 'Unexpected grant'; generic = 'Unexpected grant'
    deny = 'unsupported key permissions'; callback = 'unsupported key permissions'; inherited = 'unsupported key permissions'
    'null acl' = 'protected key ACL'; owner = 'protected key ACL'; unprotected = 'protected key ACL'
    malformed = 'distinct 40-digit'; duplicate = 'distinct 40-digit'
}
foreach ($case in $failures.Keys) {
    $approved = $first,$second
    if ($case -eq 'malformed') { $approved = $first,($second + '\*') }
    if ($case -eq 'duplicate') { $approved = $first,$first.ToLowerInvariant() }
    $observed.Opened = $observed.Closed = 0
    try {
        Test-ServiceKeys $root $approved
        throw "Accepted $case."
    } catch {
        if (!$_.Exception.Message.Contains($failures[$case])) { throw }
    }
    if ($observed.Opened -ne $observed.Closed) { throw "Unreleased certificate for $case." }
    if ($case -in 'malformed','duplicate' -and $observed.Opened) { throw 'Invalid list triggered store access.' }
}
if ($env:OS -eq 'Windows_NT') {
    $case = 'windows'
    if ((Test-ServiceKeys $root $first).KeysChecked -ne 1) { throw 'Windows ACL decoding failed.' }
}
Write-Output 'Service key access checks passed.'
