#Requires -Version 5.1
# Only inspect isolated test folders. The installer and its privileged entry point never run.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$scriptPath = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../scripts/install.ps1')).Path
$tokens = $errors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0].Message }
foreach ($name in 'Get-InstallationDescriptor', 'Assert-InstallationItem', 'Assert-InstallationFolders', 'Initialize-InstallationFolders', 'Get-InstallationSddl') {
    $function = $tree.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $false)
    . ([scriptblock]::Create($function.Extent.Text))
}

function New-TestGrant($Sid, $Mask, $Flags = 0, $Qualifier = 'AccessAllowed') {
    [pscustomobject]@{ SecurityIdentifier = @{ Value = $Sid }; AccessMask = $Mask; AceFlags = $Flags; AceQualifier = $Qualifier; AceType = $Qualifier }
}

function Assert-Refused([string] $Message, [scriptblock] $Action) {
    try { & $Action }
    catch {
        if (!$_.Exception.Message.Contains($Message)) { throw }
        return
    }
    throw "Expected refusal containing '$Message'."
}

$fixture = Join-Path ([IO.Path]::GetTempPath()) ('HyProxy permissions ' + [guid]::NewGuid().ToString('N'))
$ProgramFolder = Join-Path $fixture 'Program'
$DataFolder = Join-Path $fixture 'Data'
$program = Join-Path $ProgramFolder 'ReverseProxy.exe'
$accounts = Join-Path $DataFolder 'admin-accounts.json'
$backup = Join-Path $DataFolder 'backups/settings.json'
$log = Join-Path $DataFolder 'logs/traffic.csv'
$system = 'S-1-5-18'
$VirtualServiceAccount = $false
$PilotSid = 'S-1-5-80-2403955503-325323481-1114525378-1819778719-2703670786'
$admins = 'S-1-5-32-544'
$users = 'S-1-5-32-545'
$full = 0x1f01ff
try {
    Assert-InstallationFolders
    if (Test-Path -LiteralPath $fixture) { throw 'Checking absent folders must not create them.' }
    foreach ($file in $program, $accounts, $backup, $log) {
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))
        [IO.File]::WriteAllText($file, 'unchanged')
    }
    & {
        $common = @((New-TestGrant $system $full), (New-TestGrant $admins $full), (New-TestGrant $users $full 0 AccessDenied))
        $programGrants = $common + @((New-TestGrant $users 0x1200a9), (New-TestGrant 'S-1-3-0' $full 11))
        $restricted = @{ Owner = @{ Value = $admins }; DiscretionaryAcl = $common }
        $readable = @{ Owner = @{ Value = $system }; DiscretionaryAcl = $programGrants }
        $override = @{}
        function Get-InstallationDescriptor($Path) {
            if ($override.ContainsKey($Path)) { return $override[$Path] }
            if ($Path.StartsWith($ProgramFolder)) { return $readable }
            return $restricted
        }

        Assert-InstallationFolders
        Initialize-InstallationFolders # Existing folders are validated, never rewritten.
        foreach ($mask in 2, 4, 0x40, 0x10000, 0x40000, 0x80000, 0x40000000, 0x10000000) {
            $override[$program] = @{ Owner = @{ Value = $admins }; DiscretionaryAcl = $common + (New-TestGrant $users $mask) }
            Assert-Refused $program { Assert-InstallationFolders }
        }
        $override.Clear()
        foreach ($path in $ProgramFolder, $DataFolder, $program, $accounts, $backup, $log) {
            $override[$path] = @{ Owner = @{ Value = $users }; DiscretionaryAcl = $common }
            Assert-Refused $path { Assert-InstallationFolders }
            $override[$path] = @{ Owner = @{ Value = $system }; DiscretionaryAcl = $null }
            Assert-Refused $path { Assert-InstallationFolders }
            $override.Clear()
        }
        foreach ($path in $DataFolder, $accounts, $backup, $log) {
            $override[$path] = @{ Owner = @{ Value = $system }; DiscretionaryAcl = $common + (New-TestGrant $users 0x1200a9) }
            Assert-Refused $path { Assert-InstallationFolders }
            $override.Clear()
        }
        & {
            function Get-InstallationDescriptor { throw 'Read permissions through a link.' }
            $link = [pscustomobject]@{ FullName = $backup; Attributes = [IO.FileAttributes]::ReparsePoint; LinkType = 'Junction' }
            Assert-Refused 'Review the link' { Assert-InstallationItem $link $true }
            $link.Attributes = [IO.FileAttributes]::Normal
            $link.LinkType = 'HardLink'
            Assert-Refused 'Review the link' { Assert-InstallationItem $link $false }
        }
        & {
            $DataFolder = $accounts
            Assert-Refused 'Expected an installation folder' { Assert-InstallationFolders }
        }
        & {
            if ((Get-InstallationSddl $DataFolder).Contains($PilotSid)) { throw 'Unexpected default pilot grant.' }
            $VirtualServiceAccount = $true
            $base = @((New-TestGrant $system $full), (New-TestGrant $admins $full), (New-TestGrant 'S-1-3-4' 0x20000 3))
            $root = $base + @((New-TestGrant $PilotSid 0x1201bf), (New-TestGrant $PilotSid 0x1301bf 10), (New-TestGrant $PilotSid 0x13019f 9))
            $folder = $base + @((New-TestGrant $PilotSid 0x1301bf 18), (New-TestGrant $PilotSid 0x13019f 25))
            $file = $base + (New-TestGrant $PilotSid 0x13019f 16)
            $override[$DataFolder] = @{ Owner = @{ Value = $admins }; DiscretionaryAcl = $root; ControlFlags = 0x1000 }
            foreach ($item in Get-ChildItem $DataFolder -Recurse) {
                $grants = if ($item.PSIsContainer) { $folder } else { $file }
                $override[$item.FullName] = @{ Owner = @{ Value = $PilotSid }; DiscretionaryAcl = $grants }
            }
            Assert-InstallationFolders
            # Exercise byte-backed Windows ACE values as well as the plain integer test doubles.
            foreach ($grant in $root) {
                $grant.AceFlags = [Security.AccessControl.AceFlags]$grant.AceFlags
                $grant.AceType = [Security.AccessControl.AceType]::AccessAllowed
            }
            Assert-InstallationFolders
            $root[4].AceFlags = [Security.AccessControl.AceFlags]14
            Assert-Refused 'Review nonstandard permissions' { Assert-InstallationFolders }
            $root[4].AceFlags = [Security.AccessControl.AceFlags]10
            $root[4].AceType = [Security.AccessControl.AceType]::AccessAllowedCallback
            Assert-Refused 'Review nonstandard permissions' { Assert-InstallationFolders }
            $root[4].AceType = [Security.AccessControl.AceType]::AccessAllowed
            & { $VirtualServiceAccount = $false; Assert-Refused $DataFolder { Assert-InstallationFolders } }
            $override[$DataFolder].Owner.Value = $PilotSid
            Assert-Refused $DataFolder { Assert-InstallationFolders }
            $override[$DataFolder].Owner.Value = $admins
            $override[$DataFolder].ControlFlags = 0
            Assert-Refused $DataFolder { Assert-InstallationFolders }
            $override[$DataFolder].ControlFlags = 0x1000
            $root[2].AceFlags = 0 # OWNER RIGHTS on this directory only
            Assert-Refused $DataFolder { Assert-InstallationFolders }
            $root[2].AceFlags = 3
            $root[4].AceFlags = 14 # One generation of subdirectories only
            Assert-Refused $DataFolder { Assert-InstallationFolders }
            $root[4].AceFlags = 10
            foreach ($grant in (New-TestGrant $PilotSid 0x10000), (New-TestGrant $PilotSid 0x20 9), (New-TestGrant $users 1)) {
                $override[$DataFolder].DiscretionaryAcl = $root + $grant
                Assert-Refused $DataFolder { Assert-InstallationFolders }
            }
            $override[$DataFolder].DiscretionaryAcl = $root
            foreach ($mask in 0x20, 0x40000, 0x80000, $full) {
                $override[$log].DiscretionaryAcl = $file + (New-TestGrant $PilotSid $mask)
                Assert-Refused $log { Assert-InstallationFolders }
            }
            $override[$log].DiscretionaryAcl = $file[0,1,3] # Missing OWNER RIGHTS
            Assert-Refused $log { Assert-InstallationFolders }
            $override[$log].DiscretionaryAcl = $file
            $override[$program] = @{ Owner = @{ Value = $admins }; DiscretionaryAcl = $programGrants + (New-TestGrant $PilotSid 2) }
            Assert-Refused $program { Assert-InstallationFolders }
            $override.Clear()
        }
    }
    if ($env:OS -eq 'Windows_NT') {
        # Exercise Windows descriptor decoding, including signed generic rights masks, entirely in memory.
        & {
            function Get-Acl($LiteralPath) {
                $security = New-Object System.Security.AccessControl.DirectorySecurity
                $security.SetSecurityDescriptorSddlForm($sddl, 'Owner, Group, Access')
                return $security
            }
            $sddl = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
            Assert-InstallationFolders
            $sddl += '(A;OICI;GRGX;;;BU)'
            Assert-InstallationItem (Get-Item -LiteralPath $ProgramFolder) $false
            Assert-Refused $DataFolder { Assert-InstallationFolders }
            $VirtualServiceAccount = $true
            $sddl = Get-InstallationSddl $DataFolder
            $dataRoot = Get-Item -LiteralPath $DataFolder
            function Get-ChildItem {}
            Assert-InstallationItem $dataRoot $true
            $sddl = Get-InstallationSddl $ProgramFolder
            Assert-InstallationItem (Get-Item -LiteralPath $ProgramFolder) $false
        }
    }
    foreach ($file in $program, $accounts, $backup, $log) {
        if ([IO.File]::ReadAllText($file) -cne 'unchanged') { throw "Changed fixture $file." }
    }
    Write-Output 'Installer permission checks passed.'
}
finally {
    if ([IO.Directory]::Exists($fixture)) { [IO.Directory]::Delete($fixture, $true) }
}
