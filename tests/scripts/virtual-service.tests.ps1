#Requires -Version 5.1
# Extract only the installer functions. All service, process, network and file operations below are test doubles.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$scriptPath = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../../scripts/install.ps1')).Path
$tokens = $errors = $null
$tree = [Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
if ($errors) { throw $errors[0].Message }
foreach ($name in 'Assert-ServiceAccount', 'New-PilotService', 'Assert-ServiceProcess', 'Install-Program', 'Start-Proxy', 'Assert-ProxyRunning') {
    $function = $tree.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $false)
    . ([scriptblock]::Create($function.Extent.Text))
}

$VirtualServiceAccount = $true
$CheckInstallation = $false
$ServiceName = 'ReverseProxy'
$PilotAccount = 'NT SERVICE\ReverseProxy'
$PilotSid = $tree.Find({
    param($node)
    $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -eq '$PilotSid'
}, $false).Right.Expression.Value
$ProgramFolder = 'C:\Program Files\ReverseProxy'
$DataFolder = 'C:\ProgramData\ReverseProxy'
$Exe = "$ProgramFolder\ReverseProxy.exe"
$PreviousExe = "$ProgramFolder\previous"
$IncomingExe = "$ProgramFolder\incoming"
$ports = @([pscustomobject]@{ Name = 'admin page'; Number = 9900; Address = '127.0.0.1' })
$listen = @{ adminPort = 9900 }
$busy = @()

function Assert-Blocked([scriptblock] $Action, [string] $Message) {
    try { & $Action }
    catch {
        if ($_.Exception.Message -notlike $Message) { throw }
        return
    }
    throw "Expected failure matching $Message."
}
function Test-Path($LiteralPath) { return $fake.files.ContainsKey($LiteralPath) }
function Get-PilotSid {
    if ($failure -eq 'resolution') { return 'S-1-5-18' }
    return 'S-1-5-80-2403955503-325323481-1114525378-1819778719-2703670786'
}
function Get-CimInstance($ClassName, $Filter) {
    if ($ClassName -eq 'Win32_Process' -and $Filter -eq 'ProcessId = 42') {
        $path = if ($failure -eq 'path') { 'other.exe' } else { $Exe }
        return [pscustomobject]@{ ExecutablePath = $path }
    }
    if ($ClassName -ne 'Win32_Service' -or $Filter -ne "Name = 'ReverseProxy'") { throw 'Unexpected CIM query.' }
    if (!$fake.registered) { return }
    $account = if ($VirtualServiceAccount) { $PilotAccount } else { 'LocalSystem' }
    if ($failure -eq 'account') { $account = if ($VirtualServiceAccount) { 'LocalSystem' } else { 'CONTOSO\custom' } }
    $command = if ($failure -eq 'unquoted') { $Exe } else { '"' + $Exe + '"' }
    return [pscustomobject]@{ PathName = $command; ProcessId = 42; StartName = $account; State = 'Running' }
}
function Invoke-CimMethod($ClassName, $MethodName, $Arguments, $InputObject) {
    if ($MethodName -eq 'Create' -and $ClassName -eq 'Win32_Service') {
        if ($fake.registered -or $Arguments.StartName -ne $PilotAccount -or $Arguments.Name -ne $ServiceName -or
            $Arguments.PathName -ne ('"' + $Exe + '"') -or $Arguments.StartMode -ne 'Manual' -or
            $Arguments.ServiceType -ne 16 -or $Arguments.DesktopInteract -or $Arguments.ContainsKey('StartPassword')) {
            throw 'Unexpected service creation options.'
        }
        if ($failure -eq 'create') { return @{ ReturnValue = 15 } }
        $fake.registered = $true
        return @{ ReturnValue = 0 }
    }
    if ($MethodName -ne 'GetOwnerSid' -or $InputObject.ExecutablePath -ne $Exe) { throw 'Unexpected CIM method.' }
    $sid = if ($VirtualServiceAccount) { $PilotSid } else { 'S-1-5-18' }
    if ($failure -eq 'owner') { return @{ ReturnValue = 0; Sid = if ($VirtualServiceAccount) { 'S-1-5-18' } else { $PilotSid } } }
    if ($failure -eq 'owner-query') { return @{ ReturnValue = 2; Sid = $sid } }
    $fake.verified++
    return @{ ReturnValue = 0; Sid = $sid }
}
function Get-ProxyVersion($Program) { $fake.files[$Program] }
function Assert-PackageCopy {}
function Move-Item($LiteralPath, $Destination, [switch]$Force) {
    $fake.files[$Destination] = $fake.files[$LiteralPath]
    $fake.files.Remove($LiteralPath)
}
function New-Service { throw 'Attempt to use the default account.' }
function Invoke-Tool($Tool, $Arguments) {
    if ($Arguments[0] -eq 'delete') { $fake.registered = $false }
}
function Start-Sleep {}
function Start-Service {
    if (!$fake.registered) { throw 'Missing service.' }
    $fake.starts++
    $fake.running = $true
}
function Stop-Service { $fake.running = $false }
function Set-Service($Name, $StartupType) {
    if (!$fake.probes -or $Name -ne $ServiceName -or $StartupType -ne 'Automatic') { throw 'Unexpected automatic startup.' }
    $fake.automatic = $true
}
function Get-NetTCPConnection {
    if (!$fake.running -or $fake.starts -ne $fake.verified) { throw 'Checked listeners before the service identity.' }
    return [pscustomobject]@{ LocalPort = 9900; LocalAddress = '127.0.0.1' }
}
function Invoke-RestMethod {
    $fake.probes++
    return @{ version = $fake.files[$Exe]; passwordSet = $true }
}
function Confirm-ProxyFirewall {}
function Install-SupportFiles {
    if ($failure -eq 'upgrade') { throw 'Cannot copy helper.' }
}

$service = $null
foreach ($failure in 'create','resolution','account','path','owner','owner-query','none') {
    $fake = @{ files = @{}; registered = $false; starts = 0; verified = 0; probes = 0; automatic = $false; running = $false }
    $fake.files[$IncomingExe] = '1.0.0'
    Assert-ServiceAccount $null
    foreach ($path in $ProgramFolder, $DataFolder) {
        $fake.files[$path] = 'existing'
        Assert-Blocked { Assert-ServiceAccount $null } '*clean staging node*'
        $fake.files.Remove($path)
    }
    if ($failure -eq 'none') {
        Install-Program
        if (!$fake.automatic -or !$fake.running -or $fake.probes -ne 1) { throw 'Pilot did not start.' }
        break
    }
    $message = switch ($failure) {
        'create' { '*service error 15*' }
        'account' { '*cannot convert*' }
        'resolution' { '*Unexpected service SID*' }
        'path' { '*service process path*' }
        default { '*running process*' }
    }
    Assert-Blocked { Install-Program } $message
    if ($fake.registered -or $fake.automatic -or $fake.running -or $fake.probes) { throw "Unsafe pilot retained or probed ($failure)." }
    if ($failure -in 'create','resolution','account' -and $fake.starts) { throw 'Started with an unverified registration.' }
}

$service = Get-CimInstance Win32_Service -Filter "Name = 'ReverseProxy'"
& {
    $VirtualServiceAccount = $false
    Assert-ServiceAccount @{ StartName = 'LocalSystem' }
    Assert-ServiceAccount @{ StartName = 'CONTOSO\custom' } # Existing custom accounts can still upgrade.
    Assert-Blocked { Assert-ServiceAccount $service } '*Repeat -VirtualServiceAccount*'
    $CheckInstallation = $true
    $fake = @{ files = @{}; registered = $true; starts = 1; verified = 0; probes = 0; running = $true }
    $fake.files[$Exe] = '1.0.0'
    foreach ($failure in 'account','unquoted','path','owner','owner-query') {
        $message = switch ($failure) {
            'account' { '*Expected LocalSystem*' }
            'unquoted' { '*quoted service*' }
            'path' { '*service process path*' }
            default { '*running process*' }
        }
        Assert-Blocked { Assert-ProxyRunning '1.0.0' } $message
        if ($fake.probes) { throw "Probed the dashboard before verifying LocalSystem ($failure)." }
    }
    $failure = 'none'
    Assert-ProxyRunning '1.0.0'
    if ($fake.probes -ne 1 -or $fake.verified -ne 1) { throw 'LocalSystem verification failed.' }
}
Assert-Blocked { Assert-ServiceAccount @{ StartName = 'LocalSystem' } } '*cannot convert*'
Assert-Blocked { Assert-ServiceAccount @{ StartName = $PilotAccount; PathName = $Exe } } '*quoted service*'
$failure = 'upgrade'
$fake.files[$IncomingExe] = '2.0.0'
Assert-Blocked { Install-Program } '*Restored the previous version 1.0.0*'
if (!$fake.running -or !$fake.registered -or $fake.files[$Exe] -ne '1.0.0' -or $fake.verified -ne 3) {
    throw 'Pilot rollback did not verify the original service and binary.'
}
$failure = 'none'
Install-Program
if ($fake.files[$Exe] -ne '2.0.0' -or !$fake.running -or $fake.verified -ne 4) { throw 'Pilot upgrade failed.' }
Write-Output 'Virtual service account checks passed.'
