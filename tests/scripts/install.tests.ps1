#Requires -Version 5.1
# Exercise only the installer functions under test. Never run the elevated script or contact Windows services.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$scriptPath = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../scripts/install.ps1')).Path
$tokens = $errors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0].Message }
foreach ($name in 'Assert-ProxyRunning', 'Confirm-ProxyFirewall', 'Assert-PackageCopy', 'Start-Proxy', 'Test-RecoveryNeeded', 'Install-Program', 'Install-SupportFiles') {
    $function = $tree.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $false)
    . ([scriptblock]::Create($function.Extent.Text))
}

$ServiceName = 'HyProxyTest'
$VirtualServiceAccount = $false
$CheckInstallation = $false
$SupportFiles = 'uninstall.ps1', 'renew-certificate.ps1', 'README.md', 'docs\sync.md'
$ProgramFolder = Join-Path ([IO.Path]::GetTempPath()) ('HyProxy installer ' + [guid]::NewGuid().ToString('N'))
$DataFolder = $ProgramFolder
$PackageFolder = Join-Path $ProgramFolder 'package'
$Exe = Join-Path $ProgramFolder 'app'
$PreviousExe = Join-Path $ProgramFolder 'previous'
$IncomingExe = Join-Path $ProgramFolder 'incoming'
$helper = Join-Path $ProgramFolder 'renew-certificate.ps1'
$service = [pscustomobject]@{ State = 'Running' }
$listen = [pscustomobject]@{ adminPort = 9900 }
$ports = @(
    [pscustomobject]@{ Name = 'admin page'; Number = 9900; Address = '127.0.0.1' }
    [pscustomobject]@{ Name = 'IPv6 admin page'; Number = 9900; Address = '::1' }
    [pscustomobject]@{ Name = 'HTTP'; Number = 80; Address = '*' }
    [pscustomobject]@{ Name = 'HTTPS'; Number = 0; Address = '*' }
)
$busy = @()

function Get-ProxyVersion($Program) { [IO.File]::ReadAllText($Program) }
function Stop-Service { $fake.running = $null }
function Start-Service {
    $fake.running = Get-ProxyVersion $Exe
    if ($failure -eq 'rollback') { throw 'Service unavailable.' }
    if ($failure -eq 'start' -and $fake.running -eq '2.0.0') { throw 'Cannot start.' }
}
function New-Service { throw 'Unexpected service creation.' }
function Invoke-Tool($Tool, $Arguments) {
    if ($Arguments[0] -eq 'failure') { $fake.recovery = $Arguments[-1] }
    throw 'Unexpected service modification during upgrade.'
}
function Start-Sleep {}
function Get-CimInstance {
    $path = if ($failure -eq 'path' -and $fake.running -eq '2.0.0') { 'Other' } else { $Exe }
    [pscustomobject]@{ ProcessId = 42; State = 'Running'; PathName = '"'+$path+'"' }
}
function Get-NetTCPConnection($OwningProcess, $State) {
    if ($OwningProcess -ne 42 -or $State -ne 'Listen') { throw 'Incorrect process filter.' }
    if ($fake.running -eq '2.0.0' -and $failure -eq 'ownership') { return }
    [pscustomobject]@{ LocalAddress = '127.0.0.1'; LocalPort = 9900 }
    if ($fake.running -eq '2.0.0' -and $failure -eq 'ipv6') { return }
    [pscustomobject]@{ LocalAddress = '::1'; LocalPort = 9900 }
    if ($fake.running -eq '2.0.0' -and $failure -eq 'public') { return }
    [pscustomobject]@{ LocalAddress = '::'; LocalPort = 80 }
    if ($fake.running -eq '2.0.0' -and $failure -in '0.0.0.0', '::', '192.0.2.10', '2001:db8::1') {
        [pscustomobject]@{ LocalAddress = $failure; LocalPort = 9900 }
    }
}
function Invoke-RestMethod($Uri, [switch]$UseBasicParsing, $TimeoutSec, $MaximumRedirection) {
    if ($Uri -ne 'http://127.0.0.1:9900/api/hello' -or $MaximumRedirection -ne 0) { throw 'Wrong probe.' }
    if ($fake.running -eq '2.0.0') {
        $fake.probes++
        if ($failure -eq 'password') { return [pscustomobject]@{ version = '2.0.0'; passwordSet = $false } }
        if ($failure -eq 'unrelated') { return 'HTTP 200' }
        if ($failure -eq 'version') { return [pscustomobject]@{ version = '1.0.0'; passwordSet = $true } }
    }
    [pscustomobject]@{ version = $fake.running; passwordSet = $true }
}
function Move-Item($LiteralPath, $Destination, [switch]$Force) {
    if ($failure -eq 'first move' -and $LiteralPath -eq $Exe) { throw 'First move failed.' }
    if ($failure -eq 'second move' -and $LiteralPath -eq $IncomingExe) { throw 'Second move failed.' }
    [IO.File]::Move($LiteralPath, $Destination)
}
function Copy-Item($LiteralPath, $Destination, [switch]$Force) {
    if ($failure -eq 'helper' -and $Destination -like '*README.md') { throw 'Helper copy failed.' }
    if ($failure -eq 'copy mismatch' -and $Destination -eq $helper) {
        [IO.File]::WriteAllText($Destination, 'different')
    } else {
        [IO.File]::Copy($LiteralPath, $Destination, $true)
    }
}
function Unblock-File {}

# Firewall test doubles run on both platforms. No local or remote rule is touched.
function Get-NetFirewallRule($PolicyStore, $Name) {
    if ($Name -ne $ServiceName -or $PolicyStore -notin 'ActiveStore','PersistentStore') { throw 'Wrong firewall query.' }
    if ($failure -eq 'query') { throw 'Cannot read firewall rule.' }
    if ($failure -eq 'helper' -and !$fake.changes) { return }
    if ($failure -eq 'missing' -or ($failure -eq 'policy' -and $PolicyStore -eq 'ActiveStore')) { return }
    [pscustomobject]@{ Direction = 'Inbound'; Action = 'Allow'; Enabled = if ($failure -eq 'disabled') { 'False' } else { 'True' } }
}
function Get-NetFirewallApplicationFilter($AssociatedNetFirewallRule) {
    [pscustomobject]@{ Program = if ($failure -eq 'foreign') { 'other.exe' } else { $Exe } }
}
function Get-NetFirewallPortFilter($AssociatedNetFirewallRule) {
    [pscustomobject]@{ Protocol = if ($failure -eq 'udp') { 'UDP' } else { 'TCP' }; LocalPort = $fake.localPorts }
}
function Set-NetFirewallPortFilter($InputObject, $LocalPort) {
    if ($InputObject.LocalPort -ne 'Any') { throw 'Changed a custom rule.' }
    $fake.changes++
    $fake.localPorts = $LocalPort
}
function New-NetFirewallRule($Name, $PolicyStore, $Program, $Action, $Protocol, $Direction, $LocalPort) {
    if ($Name -ne $ServiceName -or $PolicyStore -ne 'PersistentStore' -or $Program -ne $Exe -or
        $Action -ne 'Allow' -or $Protocol -ne 'TCP' -or $Direction -ne 'Inbound') { throw 'Unexpected rule.' }
    $fake.changes++
    $fake.localPorts = $LocalPort
    [pscustomobject]@{ Name = $Name; PolicyStore = $PolicyStore }
}
function Remove-NetFirewallRule($InputObject) {
    if ($InputObject.Name -ne $ServiceName -or $InputObject.PolicyStore -ne 'PersistentStore') { throw 'Wrong rule removed.' }
    $fake.removed++
}
function Assert-Blocked([scriptblock]$Action, [string]$Message) {
    try { & $Action }
    catch {
        if ($_.Exception.Message -notlike $Message) { throw }
        return
    }
    throw "Expected failure matching $Message."
}

$lastGood = Join-Path $DataFolder 'config.last-good.json'
$backups = Join-Path $DataFolder 'backups'
$docs = Join-Path $ProgramFolder 'docs'
try {
    [void][IO.Directory]::CreateDirectory($docs)
    if (!(Test-RecoveryNeeded)) { throw 'Missing settings on an existing service must stop installation.' }
    & {
        $service = $null
        if (Test-RecoveryNeeded) { throw 'New installations may initialize.' }
        [IO.File]::WriteAllText($lastGood, '{}')
        if (!(Test-RecoveryNeeded)) { throw 'Last good settings missed.' }
        [IO.File]::Delete($lastGood)
        [void][IO.Directory]::CreateDirectory($backups)
        if (!(Test-RecoveryNeeded)) { throw 'Backups missed.' }
    }

    [void][IO.Directory]::CreateDirectory((Join-Path $PackageFolder 'docs'))
    foreach ($file in $SupportFiles) { [IO.File]::WriteAllText((Join-Path $PackageFolder $file), 'new') }
    [IO.File]::WriteAllText((Join-Path $PackageFolder 'ReverseProxy.exe'), '2.0.0')
    & {
        $fake = @{ running = '1.0.0' }
        [IO.File]::WriteAllText($IncomingExe, 'different')
        Assert-Blocked { Install-Program } '*differs from the package*'
        if ($fake.running -ne '1.0.0') { throw 'Stopped the service before checking the staged executable.' }
    }
    & {
        $failure = 'query'
        Assert-Blocked { Confirm-ProxyFirewall -Configure } 'Cannot read firewall rule.'
        foreach ($failure in 'missing', 'disabled', 'foreign', 'udp', 'custom', 'legacy') {
            $fake = @{ changes = 0; localPorts = 'Any' }
            if ($failure -eq 'custom') { $fake.localPorts = '8080' }
            Assert-Blocked { Confirm-ProxyFirewall } '*firewall rule*'
            if ($fake.changes) { throw 'Read-only verification changed a firewall rule.' }
            if ($failure -in 'legacy', 'missing') {
                Confirm-ProxyFirewall -Configure | Out-Null
                if ($fake.changes -ne 1 -or ($fake.localPorts -join ',') -ne '80') { throw 'Expected only HTTP.' }
            } else {
                Assert-Blocked { Confirm-ProxyFirewall -Configure } '*firewall rule*'
                if ($fake.changes) { throw 'Modified a custom rule.' }
            }
        }
        $ports = @($ports[0], $ports[1],
            [pscustomobject]@{ Name = 'HTTP'; Number = 8080 },
            [pscustomobject]@{ Name = 'HTTPS'; Number = 8443 })
        $failure = 'legacy'
        $fake = @{ changes = 0; localPorts = 'Any' }
        Confirm-ProxyFirewall -Configure
        Confirm-ProxyFirewall
        if ($fake.changes -ne 1 -or ($fake.localPorts -join ',') -ne '8080,8443') { throw 'Wrong custom public ports.' }
        $ports[2].Number = $null
        $ports[3].Number = 9900
        Assert-Blocked { Confirm-ProxyFirewall -Configure } '*admin port*'
        $ports[3].Number = 0
        Assert-Blocked { Confirm-ProxyFirewall -Configure } '*admin port*'
    }
    & {
        $service = $null
        $fake = @{ running = $null; probes = 0; registered = $false; automatic = $false; recovery = $null; localPorts = '80' }
        function New-Service($Name, $StartupType) {
            if ($fake.registered -or $StartupType -ne 'Manual') { throw 'New service enabled before verification.' }
            $fake.registered = $true
        }
        function Invoke-Tool($Tool, $Arguments) {
            if ($Arguments[0] -eq 'delete') { $fake.registered = $false }
            if ($Arguments[0] -eq 'failure') {
                if ($failure -eq 'sc') { throw 'Could not set service options.' }
                $fake.recovery = $Arguments[-1]
            }
        }
        function Set-Service($Name, $StartupType) {
            if ($Name -ne $ServiceName -or $StartupType -ne 'Automatic') { throw 'Expected automatic startup.' }
            $fake.automatic = $true
        }
        [IO.File]::WriteAllText($IncomingExe, '2.0.0')
        $failure = 'sc'
        Assert-Blocked { Install-Program } '*Could not set service options*'
        if ($fake.registered -or $fake.running) { throw 'Failed setup left the new service installed.' }
        [IO.File]::Delete($Exe)
        $failure = '::'
        [IO.File]::WriteAllText($IncomingExe, '2.0.0')
        Assert-Blocked { Install-Program } '*non-loopback*'
        if ($fake.running -or $fake.probes -or $fake.registered -or $fake.automatic) { throw 'Unsafe service retained or probed.' }
        $failure = 'none'
        [IO.File]::WriteAllText($IncomingExe, '2.0.0')
        Install-Program
        if (!$fake.registered -or !$fake.automatic -or $fake.running -ne '2.0.0') { throw 'Fresh installation retry failed.' }
        if ($fake.recovery -ne 'restart/5000/restart/30000/restart/60000') { throw 'Missing initial restart policy.' }
        [IO.File]::Delete($PreviousExe)
    }
    foreach ($failure in 'copy mismatch', '0.0.0.0', '::', '192.0.2.10', '2001:db8::1', 'password', 'policy', 'first move', 'second move', 'start', 'path', 'ownership', 'ipv6', 'public', 'unrelated', 'version', 'helper', 'rollback', 'none') {
        $fake = @{ running = '1.0.0'; recovery = 'restart/42000'; probes = 0; changes = 0; removed = 0; localPorts = '80' }
        [IO.File]::WriteAllText($Exe, '1.0.0')
        [IO.File]::WriteAllText($IncomingExe, '2.0.0')
        [IO.File]::WriteAllText($helper, 'old')
        try {
            Install-Program
            if ($failure -ne 'none' -or $fake.running -ne '2.0.0' -or [IO.File]::ReadAllText($helper) -ne 'new') {
                throw "Unexpected upgrade result ($failure)."
            }
        }
        catch {
            if ($failure -eq 'rollback' -and $_.Exception.Message -like '*Rollback also failed*' -and (Get-ProxyVersion $Exe) -eq '1.0.0') {
                continue
            }
            if ($fake.removed -ne [int]($failure -eq 'helper')) { throw "Incorrect firewall cleanup ($failure)." }
            if ($failure -eq 'none' -or $_.Exception.Message -notlike '*Restored the previous version*') { throw }
            if ((Get-ProxyVersion $Exe) -ne '1.0.0' -or $fake.running -ne '1.0.0' -or [IO.File]::ReadAllText($helper) -ne 'old') {
                throw "Rollback failed ($failure)."
            }
            if ($failure -in 'ownership', 'path', '0.0.0.0', '::', '192.0.2.10', '2001:db8::1' -and $fake.probes) { throw 'Contacted an unrelated listener.' }
        }
        finally {
            if ($fake.recovery -ne 'restart/42000') { throw "Upgrade changed the existing restart policy ($failure)." }
        }
    }
    Write-Output 'Installer checks passed.'
}
finally {
    foreach ($file in 'app', 'previous', 'incoming', 'uninstall.ps1', 'renew-certificate.ps1', 'README.md', 'docs\sync.md', 'config.last-good.json') {
        [IO.File]::Delete((Join-Path $ProgramFolder $file))
    }
    if ([IO.Directory]::Exists($PackageFolder)) { [IO.Directory]::Delete($PackageFolder, $true) }
    foreach ($path in $backups, $docs, $ProgramFolder) {
        if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path) }
    }
}
