#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Installs the reverse proxy on this Windows server, or updates it.

.DESCRIPTION
Use a verified release in an administrator-controlled folder. The script first checks permissions and ports.
If another program such as IIS blocks installation, the script identifies it and changes nothing.

To update, run install.ps1 of the new version. Repeat -VirtualServiceAccount for a pilot.
Settings, password and logs stay.

.PARAMETER VirtualServiceAccount
Pilot NT SERVICE\ReverseProxy on a clean staging node. Repeat this switch on every check and upgrade.
Never converts an existing service. Grant read access to each approved TLS key separately.

.PARAMETER Allow
Who may use the proxy: addresses (10.0.0.25), blocks (10.0.0.0/8) or ranges (10.0.0.10-10.0.0.50), separated by
commas. Without it, only this server itself can connect until you allow addresses on the admin page.

.PARAMETER HttpPort
The port for http://. 0 switches it off.

.PARAMETER HttpsPort
The port for https://. 0 switches it off.

.PARAMETER AdminPort
The port of the admin page, which can only be opened on this server.

.PARAMETER Address
The only IP address of this server to listen on, to leave the others to another program. * means all of them.

.PARAMETER CheckPorts
Checks existing folder permissions and ports without making changes.

.PARAMETER CheckInstallation
Compare an existing installation with this verified package and check local permissions, the service
registration and process, listener bindings and the active ReverseProxy firewall rule. Expects LocalSystem
unless -VirtualServiceAccount is supplied. Does not install, change settings or restart the service.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy AllSigned -File .\install.ps1 -CheckPorts

.EXAMPLE
powershell -NoProfile -ExecutionPolicy AllSigned -File .\install.ps1 -Allow 10.0.0.0/8,192.168.1.20
#>
[CmdletBinding(PositionalBinding = $false, DefaultParameterSetName = 'Ports')]
param(
    [string[]] $Allow = @(),
    [ValidateRange(0, 65535)] [int] $HttpPort = 80,
    [ValidateRange(0, 65535)] [int] $HttpsPort = 443,
    [ValidateRange(1, 65535)] [int] $AdminPort = 9900,
    [string] $Address = '*',
    [switch] $VirtualServiceAccount,
    [Parameter(ParameterSetName = 'Ports')] [switch] $CheckPorts,
    [Parameter(ParameterSetName = 'Installed')] [switch] $CheckInstallation
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$ServiceName = 'ReverseProxy'
$PilotAccount = "NT SERVICE\$ServiceName"
# Stable service SID for ReverseProxy. Check it against Windows before starting the pilot.
$PilotSid = 'S-1-5-80-2403955503-325323481-1114525378-1819778719-2703670786'
$PackageFolder = $PSScriptRoot
$NewExe = Join-Path $PackageFolder 'ReverseProxy.exe'
$ProgramFolder = Join-Path $env:ProgramFiles 'ReverseProxy'
$Exe = Join-Path $ProgramFolder 'ReverseProxy.exe'
$IncomingExe = Join-Path $ProgramFolder 'ReverseProxy.new.exe'
$PreviousExe = Join-Path $ProgramFolder 'ReverseProxy.previous.exe'
$DataFolder = Join-Path $env:ProgramData 'ReverseProxy'
$ConfigFile = Join-Path $DataFolder 'config.json'
$SupportFiles = 'uninstall.ps1', 'renew-certificate.ps1', 'README.md', 'docs\sync.md'

function Stop-Installation([string] $Reason) {
    Write-Host ''
    Write-Host $Reason -ForegroundColor Red
    exit 1
}

# Throw so the upgrade can restore the old program if a tool fails.
function Invoke-Tool([string] $Tool, [string[]] $Arguments) {
    $output = & $Tool @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Tool failed: $($output -join ' ')"
    }
}

# The IIS sites that use a port, according to IIS's own settings file.
function Get-IisSite([int] $Port) {
    $file = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path $file) {
        $settings = New-Object System.Xml.XmlDocument
        $settings.Load($file)
        foreach ($site in $settings.SelectNodes('/configuration/system.applicationHost/sites/site')) {
            # A binding looks like *:80:intranet.example.com
            if ($site.SelectNodes('bindings/binding') | Where-Object { $_.GetAttribute('bindingInformation') -match ":${Port}:[^:]*$" }) {
                $site.GetAttribute('name')
            }
        }
    }
}

# Names the program behind a process number the way an administrator knows it.
function Get-ProgramName([int] $Id, [int] $Port) {
    if ($Id -eq 4) {
        # The web server built into Windows (HTTP.sys) runs in the system process. IIS uses it, and so do some other services.
        $sites = @(Get-IisSite $Port)
        if ($sites.Count -gt 0) {
            return "IIS (site $($sites -join ', '))"
        }

        return 'a Windows service. To see which one, run: netsh http show servicestate view=requestq'
    }

    $process = Get-Process -Id $Id -ErrorAction SilentlyContinue
    $name = if ($process) { "$($process.ProcessName).exe" } else { "process $Id" }
    $services = @(Get-CimInstance Win32_Service -Filter "ProcessId = $Id" | ForEach-Object { $_.DisplayName })
    if ($services.Count -gt 0) {
        return "$name (service $($services -join ', '))"
    }

    return $name
}

function Test-ReservedPort([int] $Port) {
    foreach ($line in netsh.exe interface ipv4 show excludedportrange protocol=tcp) {
        if ($line -match '^\s*(\d+)\s+(\d+)' -and $Port -ge [int] $Matches[1] -and $Port -le [int] $Matches[2]) {
            return $true
        }
    }

    return $false
}

# Says why the proxy can't use a port. Returns nothing if it can.
function Get-PortProblem([int] $Port, [string] $Address, [int] $OwnProcess) {
    # Another program on just one address of this server counts too: it would take a part of the traffic.
    $listeners = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
    $listeners = @($listeners | Where-Object { $Address -eq '*' -or $_.LocalAddress -in $Address, '0.0.0.0', '::' })
    $others = @($listeners | Where-Object { $_.OwningProcess -ne $OwnProcess } | ForEach-Object { $_.OwningProcess } | Select-Object -Unique)
    if ($others.Count -gt 0) {
        return "in use by $(@($others | ForEach-Object { Get-ProgramName $_ $Port }) -join ' and ')"
    }

    if ($listeners.Count -gt 0) {
        return # Only the proxy itself, which is about to be updated.
    }

    # The list above doesn't show everything that can be in the way, so try it out.
    try {
        $listener = if ($Address -ne '*') {
            New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Parse($Address)), $Port
        }
        elseif ([System.Net.Sockets.Socket]::OSSupportsIPv6) {
            [System.Net.Sockets.TcpListener]::Create($Port) # IPv4 and IPv6
        }
        else {
            New-Object System.Net.Sockets.TcpListener ([System.Net.IPAddress]::Any), $Port
        }

        $listener.Start()
        $listener.Stop()
    }
    catch {
        $cause = $_.Exception.GetBaseException()
        if (Test-ReservedPort $Port) {
            return 'reserved by Windows. To see all reserved ports, run: netsh interface ipv4 show excludedportrange protocol=tcp'
        }

        if ($Address -ne '*' -and $cause -is [System.Net.Sockets.SocketException] -and $cause.SocketErrorCode -eq 'AddressNotAvailable') {
            return "$Address is not an address of this server"
        }

        return "not available: $($cause.Message)"
    }
}

function Get-PilotSid {
    return [Security.Principal.NTAccount]::new($PilotAccount).Translate([Security.Principal.SecurityIdentifier]).Value
}

function Assert-ServiceAccount($Registration) {
    if (!$Registration) {
        if ($VirtualServiceAccount -and ((Test-Path -LiteralPath $ProgramFolder) -or (Test-Path -LiteralPath $DataFolder))) {
            throw 'Start the virtual account pilot on a clean staging node. Review existing files separately.'
        }
        return
    }
    if (!$VirtualServiceAccount) {
        if ($Registration.StartName -eq $PilotAccount) { throw 'Repeat -VirtualServiceAccount for this installation.' }
        # Leave existing custom accounts alone during upgrades. Standard verification covers LocalSystem only.
        if (!$CheckInstallation) { return }
        if ($Registration.StartName -ne 'LocalSystem') { throw 'Expected LocalSystem. Review the custom service account separately.' }
    } elseif ($Registration.StartName -ne $PilotAccount) {
        throw "Expected $PilotAccount. The installer cannot convert an existing service."
    }
    if ($Registration.PathName -ne ('"' + $Exe + '"')) { throw 'Expected the exact quoted service executable path.' }
    if ($VirtualServiceAccount -and (Get-PilotSid) -ne $PilotSid) { throw "Unexpected service SID for $PilotAccount." }
}

function New-PilotService {
    # Create directly with a Windows-managed virtual account. No password or intermediate LocalSystem service.
    $options = @{
        Name = $ServiceName
        DisplayName = 'Reverse proxy'
        PathName = '"' + $Exe + '"'
        ServiceType = [byte]16 # Own process
        ErrorControl = [byte]1
        StartMode = 'Manual'
        DesktopInteract = $false
        StartName = $PilotAccount
    }
    $result = Invoke-CimMethod -ClassName Win32_Service -MethodName Create -Arguments $options -ErrorAction Stop
    if ($result.ReturnValue -ne 0) { throw "Cannot create $PilotAccount (service error $($result.ReturnValue))." }
}

function Assert-ServiceProcess($Registration) {
    Assert-ServiceAccount $Registration
    $expectedSid = if ($VirtualServiceAccount) { $PilotSid } else { 'S-1-5-18' }
    $process = Get-CimInstance Win32_Process -Filter "ProcessId = $([uint32]$Registration.ProcessId)" -ErrorAction Stop
    if (!$process -or $process.ExecutablePath -ne $Exe) {
        throw [System.Security.SecurityException]::new('Cannot confirm the service process path.')
    }
    $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwnerSid -ErrorAction Stop
    if ($owner.ReturnValue -ne 0 -or $owner.Sid -ne $expectedSid) {
        throw [System.Security.SecurityException]::new('The running process does not have the expected service SID.')
    }
}

function Get-InstallationDescriptor([string] $Path) {
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    return [System.Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
}

# Inspect each child before descending. A secure parent alone does not rule out a link or a private grant on a file.
function Assert-InstallationItem($Item, [bool] $PrivateData) {
    $path = $Item.FullName
    if (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $Item.LinkType -eq 'HardLink') {
        throw "Review the link at $path. Installation folders must contain only regular files and folders."
    }

    $trusted = @('S-1-5-18', 'S-1-5-32-544') # LocalSystem and built-in Administrators
    if (!$PrivateData) {
        $trusted += 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464' # TrustedInstaller
    }
    $pilotData = $PrivateData -and $VirtualServiceAccount
    $dataRoot = $path -eq $DataFolder
    $descriptor = Get-InstallationDescriptor $path
    $owners = $trusted
    if ($pilotData -and !$dataRoot) { $owners += $PilotSid }
    if (!$descriptor.Owner -or $descriptor.Owner.Value -notin $owners -or $null -eq $descriptor.DiscretionaryAcl) {
        throw "Review the owner and permissions on $path before installing."
    }
    $pilotRights = 0
    $childFolders = 0
    $childFiles = 0
    $ownerLimited = $false
    foreach ($entry in $descriptor.DiscretionaryAcl) {
        if (!$pilotData -and $entry.AceQualifier -eq 'AccessDenied') { continue }
        if ($entry.AceQualifier -ne 'AccessAllowed') { throw "Cannot verify permissions on $path." }
        $sid = $entry.SecurityIdentifier.Value
        if ($sid -in $trusted) { continue }
        # AceFlags is byte-backed. Windows PowerShell 5.1 needs integer operands on both sides of -band.
        $flags = [int]$entry.AceFlags
        $template = $flags -band [int][Security.AccessControl.AceFlags]::InheritOnly
        if ($pilotData) {
            if ([string]$entry.AceType -ne 'AccessAllowed' -or
                ($flags -band [int][Security.AccessControl.AceFlags]::NoPropagateInherit)) {
                throw "Review nonstandard permissions on $path."
            }
            if ($sid -eq 'S-1-3-4' -and $entry.AccessMask -eq 0x20000 -and !$template) {
                if ($Item.PSIsContainer -and ($flags -band 3) -ne 3) {
                    throw "OWNER RIGHTS must apply to files and subfolders of $path."
                }
                $ownerLimited = $true # OWNER RIGHTS limits implicit owner access to READ_CONTROL.
                continue
            }
            if ($sid -eq $PilotSid -and !($entry.AccessMask -band (-bnot 0x1301bf))) {
                if (!$template) { $pilotRights = $pilotRights -bor $entry.AccessMask }
                if ($flags -band [int][Security.AccessControl.AceFlags]::ContainerInherit) {
                    $childFolders = $childFolders -bor $entry.AccessMask
                }
                if ($flags -band [int][Security.AccessControl.AceFlags]::ObjectInherit) {
                    $childFiles = $childFiles -bor $entry.AccessMask
                }
                continue
            }
        }
        # Program Files can inherit a CREATOR OWNER template. Only trusted accounts can create children.
        if (!$PrivateData -and $sid -eq 'S-1-3-0' -and $template) {
            continue
        }
        # Permit only read/execute and synchronize (including generic read/execute) outside the trusted set.
        if ($PrivateData -or ($entry.AccessMask -band (-bnot 0xA01200A9))) {
            throw "Review the permissions granted to $sid on $path before installing."
        }
    }
    if ($pilotData) {
        $expected = if ($dataRoot) { 0x1201bf } elseif ($Item.PSIsContainer) { 0x1301bf } else { 0x13019f }
        if (!$ownerLimited -or $pilotRights -ne $expected -or
            ($Item.PSIsContainer -and ($childFolders -ne 0x1301bf -or $childFiles -ne 0x13019f)) -or
            ($dataRoot -and !($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected))) {
            throw "Review virtual account permissions on $path before installing."
        }
    }
    if ($Item.PSIsContainer) {
        foreach ($child in Get-ChildItem -LiteralPath $path -Force -ErrorAction Stop) {
            Assert-InstallationItem $child $PrivateData
        }
    }
}

function Assert-InstallationFolders {
    foreach ($path in $ProgramFolder, $DataFolder) {
        try { $root = Get-Item -LiteralPath $path -Force -ErrorAction Stop }
        catch [System.Management.Automation.ItemNotFoundException] { continue }
        if (!$root.PSIsContainer) { throw "Expected an installation folder at $path." }
        Assert-InstallationItem $root ($path -eq $DataFolder)
    }
}

function Get-InstallationSddl([string] $Path) {
    $sddl = 'O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
    if ($Path -eq $ProgramFolder) {
        $sddl += '(A;OICI;0x1200a9;;;BU)'
        if ($VirtualServiceAccount) { $sddl += "(A;OICI;0x1200a9;;;$PilotSid)" }
    } elseif ($VirtualServiceAccount) {
        # No delete on the root, no execute on files and no implicit WRITE_DAC for service-owned children.
        $sddl += "(A;OICI;RC;;;OW)(A;;0x1201bf;;;$PilotSid)(A;CIIO;0x1301bf;;;$PilotSid)(A;OIIO;0x13019f;;;$PilotSid)"
    }
    return $sddl
}

function Initialize-InstallationFolders {
    # Set protected permissions at creation, without changing existing permissions or following links.
    foreach ($path in $ProgramFolder, $DataFolder) {
        if (Test-Path -LiteralPath $path) { continue }
        $sddl = Get-InstallationSddl $path
        $security = New-Object System.Security.AccessControl.DirectorySecurity
        $security.SetSecurityDescriptorSddlForm($sddl, 'Owner, Group, Access')
        [IO.Directory]::CreateDirectory($path, $security) | Out-Null
    }
    Assert-InstallationFolders
}

function Set-AdminPassword {
    Write-Host 'Choose a password for the admin page, with at least 12 characters.'
    $OutputEncoding = New-Object System.Text.UTF8Encoding $false # Otherwise characters such as umlauts would get lost.
    while ($true) {
        $password, $repeated = 'New password', 'Repeat it' | ForEach-Object {
            (New-Object System.Net.NetworkCredential '', (Read-Host $_ -AsSecureString)).Password
        }

        if ($password -cne $repeated) {
            Write-Host 'The two passwords are different. Please try again.'
            continue
        }

        $password | & $NewExe set-password
        if ($LASTEXITCODE -eq 0) {
            return
        }
    }
}

function Test-RecoveryNeeded {
    return $service -or (Test-Path -LiteralPath (Join-Path $DataFolder 'config.last-good.json')) -or
        (Test-Path -LiteralPath (Join-Path $DataFolder 'backups'))
}

function Get-ProxyVersion([string] $Program) {
    $version = & $Program version
    if ($LASTEXITCODE -ne 0 -or "$version" -notmatch '^\d+\.\d+\.\d+$') {
        throw "Cannot determine the version of $Program. Check the program before installing."
    }
    return "$version"
}

# Never contact the admin endpoint until all its bindings belong to the expected service and are local.
function Assert-ProxyRunning([string] $ExpectedVersion) {
    $running = Get-CimInstance Win32_Service -Filter "Name = '$ServiceName'"
    if (!$running -or $running.State -ne 'Running' -or !$running.ProcessId -or $running.PathName.Trim('"') -ne $Exe) {
        throw 'The expected service is not running.'
    }
    if ($VirtualServiceAccount -or $CheckInstallation) { Assert-ServiceProcess $running }
    $listeners = @(Get-NetTCPConnection -State Listen -OwningProcess $running.ProcessId -ErrorAction Stop)
    foreach ($listener in $listeners) {
        if ($listener.LocalPort -eq $listen.adminPort -and $listener.LocalAddress -notin '127.0.0.1', '::1') {
            throw [System.Security.SecurityException]::new('The admin port has a non-loopback listener.')
        }
    }
    foreach ($port in $ports | Where-Object { $_.Number -and $_.Name -notin $busy }) {
        $addresses = if ($port.Address -eq '*') { '::', '0.0.0.0' } else { $port.Address }
        if (!($listeners | Where-Object { $_.LocalPort -eq $port.Number -and $_.LocalAddress -in $addresses })) {
            throw "The service did not open its $($port.Name) port $($port.Number)."
        }
    }

    $hello = Invoke-RestMethod "http://127.0.0.1:$($listen.adminPort)/api/hello" -UseBasicParsing -TimeoutSec 5 -MaximumRedirection 0
    if ($hello.version -ne $ExpectedVersion -or $hello.passwordSet -isnot [bool] -or !$hello.passwordSet) {
        throw "Expected the ReverseProxy $ExpectedVersion admin page with a password set."
    }
}

function Start-Proxy([string] $ExpectedVersion) {
    if ($VirtualServiceAccount) {
        $registration = Get-CimInstance Win32_Service -Filter "Name = '$ServiceName'" -ErrorAction Stop
        if (!$registration) { throw 'Missing pilot registration.' }
        Assert-ServiceAccount $registration
    }
    Start-Service $ServiceName
    for ($i = 0; $i -lt 30; $i++) {
        try {
            Assert-ProxyRunning $ExpectedVersion
            return
        }
        catch [System.Security.SecurityException] { throw }
        catch {
            if ($i -eq 29) { throw }
            Start-Sleep -Seconds 1
        }
    }
}

function Assert-PackageCopy([string] $File, [string] $Target) {
    $source = Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $PackageFolder $File)
    $installed = Get-FileHash -Algorithm SHA256 -LiteralPath $Target
    if (!$source.Hash -or $installed.Hash -ne $source.Hash) { throw "Installed file differs from the package: $File." }
}

# Migrate only our old all-port TCP rule. Never enable a disabled rule or expand a customized port list.
function Confirm-ProxyFirewall([switch] $Configure) {
    $public = @($ports | Where-Object { $_.Name -in 'HTTP', 'HTTPS' -and $_.Number } |
        ForEach-Object { [string]$_.Number } | Sort-Object -Unique)
    if (!$public.Count -or [string]$listen.adminPort -in $public) {
        throw 'Expected public ports separate from the admin port.'
    }
    $store = if ($Configure) { 'PersistentStore' } else { 'ActiveStore' }
    try {
        $rule = Get-NetFirewallRule -PolicyStore $store -Name $ServiceName -ErrorAction Stop
    }
    catch {
        if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw }
        $rule = $null
    }
    if (!$rule -and $Configure) {
        # Return only a newly-created rule, so rollback can remove exactly that rule.
        $options = @{
            PolicyStore = $store
            Name = $ServiceName
            DisplayName = 'Reverse proxy'
            Direction = 'Inbound'
            Action = 'Allow'
            Protocol = 'TCP'
            LocalPort = $public
            Program = $Exe
        }
        return New-NetFirewallRule @options -ErrorAction Stop
    }
    if (!$rule -or @($rule).Count -ne 1 -or $rule.Direction -ne 'Inbound' -or $rule.Action -ne 'Allow' -or $rule.Enabled -ne 'True') {
        throw "Check the $ServiceName inbound firewall rule in $store. It must be enabled and allow the proxy."
    }
    $app = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop
    $filter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop
    if (@($app).Count -ne 1 -or @($filter).Count -ne 1 -or
        [Environment]::ExpandEnvironmentVariables($app.Program) -ne $Exe -or $filter.Protocol -notin 'TCP', '6') {
        throw "The $ServiceName firewall rule does not match the proxy executable and TCP protocol."
    }
    if ($Configure -and ($filter.LocalPort -join ',') -eq 'Any') {
        Set-NetFirewallPortFilter -InputObject $filter -LocalPort $public -ErrorAction Stop | Out-Null
    }
    elseif ((($filter.LocalPort | Sort-Object) -join ',') -ne ($public -join ',')) {
        throw "Review the $ServiceName firewall rule. Expected only the public TCP ports $($public -join ', ')."
    }
}

# Only update the helper scripts and documentation after startup. Keep the previous small files
# available in case a copy fails, including the renewal script that matches the previous executable.
function Install-SupportFiles {
    $previous = @{}
    try {
        foreach ($file in $SupportFiles) {
            $target = Join-Path $ProgramFolder $file
            if (Test-Path -LiteralPath $target) { $previous[$target] = [IO.File]::ReadAllBytes($target) }
            else { $previous[$target] = $null }
            Copy-Item -LiteralPath (Join-Path $PackageFolder $file) -Destination $target -Force
            Unblock-File -LiteralPath $target
            Assert-PackageCopy $file $target
        }
    }
    catch {
        foreach ($target in $previous.Keys) {
            try {
                if ($null -eq $previous[$target]) { [IO.File]::Delete($target) }
                else { [IO.File]::WriteAllBytes($target, $previous[$target]) }
            }
            catch { Write-Warning "Restore $target from the previous package. $($_.Exception.Message)" }
        }
        throw
    }
}

function Install-Program {
    Assert-PackageCopy 'ReverseProxy.exe' $IncomingExe
    $next = Get-ProxyVersion $IncomingExe
    if ($service) { $original = Get-ProxyVersion $Exe }
    $saved = $false
    $created = $false
    $createdRule = $null
    try {
        if ($service) { Stop-Service $ServiceName }
        if (Test-Path -LiteralPath $Exe) {
            Move-Item -LiteralPath $Exe -Destination $PreviousExe -Force
            $saved = $true
        }
        Move-Item -LiteralPath $IncomingExe -Destination $Exe
        if (!$service) {
            if ($VirtualServiceAccount) {
                New-PilotService
            } else {
                New-Service $ServiceName -BinaryPathName ('"' + $Exe + '"') -DisplayName 'Reverse proxy' -StartupType Manual -Description 'Receives web requests and passes them on to the servers behind it.' | Out-Null
            }
            $created = $true
            # An existing service may have operator-defined recovery actions. Preserve them on upgrades.
            Invoke-Tool sc.exe 'failure', $ServiceName, 'reset=', '86400', 'actions=', 'restart/5000/restart/30000/restart/60000'
        }

        Start-Proxy $next
        $createdRule = Confirm-ProxyFirewall -Configure
        Confirm-ProxyFirewall
        Install-SupportFiles
        if ($created) { Set-Service $ServiceName -StartupType Automatic }
    }
    catch {
        $problem = $_.Exception.Message
        try {
            if ($created -or ($service -and $saved)) { Stop-Service $ServiceName }
            if ($createdRule) { Remove-NetFirewallRule -InputObject $createdRule -ErrorAction Stop }
            if ($created) { Invoke-Tool sc.exe 'delete', $ServiceName }
            if ($saved) {
                if (Test-Path -LiteralPath $Exe) {
                    Move-Item -LiteralPath $Exe -Destination $IncomingExe -Force
                }
                Move-Item -LiteralPath $PreviousExe -Destination $Exe
            }
            if ($service -and $service.State -eq 'Running') { Start-Proxy $original }
        }
        catch {
            if ($service) { Stop-Service $ServiceName -ErrorAction SilentlyContinue }
            throw "Installation failed. $problem Rollback also failed. $($_.Exception.Message) Check $Exe and $PreviousExe before restarting $ServiceName."
        }
        if (!$service) { throw "Installation failed. $problem" }
        throw "Upgrade failed. $problem Restored the previous version $original and service state."
    }
}

# --- What is there already? ---

if (-not [Environment]::Is64BitProcess) {
    Stop-Installation 'Please run this script in the normal (64-bit) Windows PowerShell on 64-bit Windows.'
}

if (-not (Test-Path -LiteralPath $NewExe -PathType Leaf)) {
    Stop-Installation 'ReverseProxy.exe is missing. Extract the whole zip file first, then run install.ps1 from that folder.'
}

if ($PSScriptRoot -eq $ProgramFolder) {
    Stop-Installation "Please extract the zip file to another folder, such as Downloads. This script copies the program to $ProgramFolder itself."
}

$service = Get-CimInstance Win32_Service -Filter "Name = '$ServiceName'"
if ($service -and $service.PathName.Trim('"') -ne $Exe) {
    Stop-Installation "There already is a service called $ServiceName that belongs to another program: $($service.PathName)"
}

# Check the existing trees before reading configuration or executing an installed binary.
Assert-ServiceAccount $service
Assert-InstallationFolders
$hasConfig = Test-Path -LiteralPath $ConfigFile
if (!$hasConfig -and (Test-RecoveryNeeded)) {
    Stop-Installation "Missing $ConfigFile. Restore the last good settings or a backup before upgrading. Nothing was changed."
}
if ($hasConfig) {
    $settings = & $NewExe show
    if ($LASTEXITCODE -ne 0) {
        Stop-Installation "The settings in $ConfigFile can't be used, for the reason above. Nothing was changed."
    }

    $listen = ($settings -join "`n" | ConvertFrom-Json).listen
    if ($PSBoundParameters.Keys | Where-Object { $_ -in 'Allow', 'HttpPort', 'HttpsPort', 'AdminPort', 'Address' }) {
        Write-Host 'This server already has settings for the proxy. They stay as they are, so what you gave this script is ignored.'
        Write-Host 'Use the admin page to change them.'
    }
}
else {
    $listen = [pscustomobject] @{ address = $Address; httpPort = $HttpPort; httpsPort = $HttpsPort; adminPort = $AdminPort }
}

# --- Are the ports free? ---

$ownProcess = if ($service) { [int] $service.ProcessId } else { 0 }
$ports = @(
    [pscustomobject] @{ Name = 'HTTP'; Number = $listen.httpPort; Address = $listen.address }
    [pscustomobject] @{ Name = 'HTTPS'; Number = $listen.httpsPort; Address = $listen.address }
    [pscustomobject] @{ Name = 'admin page'; Number = $listen.adminPort; Address = '127.0.0.1' }
    if ([System.Net.Sockets.Socket]::OSSupportsIPv6) {
        [pscustomobject] @{ Name = 'IPv6 admin page'; Number = $listen.adminPort; Address = '::1' }
    }
)
$busy = @()
if ($CheckInstallation) {
    if (!$service -or !$hasConfig) { Stop-Installation 'Expected an installed service with an existing configuration.' }
    foreach ($file in @('ReverseProxy.exe') + $SupportFiles) {
        Assert-PackageCopy $file (Join-Path $ProgramFolder $file)
    }
    Assert-ProxyRunning (Get-ProxyVersion $NewExe)
    Confirm-ProxyFirewall
    Write-Host 'Local package files, folder permissions, service identity, listeners and ReverseProxy firewall rule verified.'
    exit 0
}
foreach ($port in $ports | Where-Object { $_.Number }) {
    $problem = Get-PortProblem -Port $port.Number -Address $port.Address -OwnProcess $ownProcess
    if ($problem) {
        $busy += $port.Name
        Write-Host "Port $($port.Number) ($($port.Name)): $problem" -ForegroundColor Yellow
    }
    else {
        Write-Host "Port $($port.Number) ($($port.Name)): OK"
    }
}

# An update can go ahead without a port that the proxy didn't have before either. Only the admin page must work,
# because it shows whether the new version does.
if ($busy.Count -gt 0 -and ($CheckPorts -or -not $service -or 'admin page' -in $busy -or 'IPv6 admin page' -in $busy)) {
    Write-Host @"

Nothing was installed or changed. What you can do:

  - If IIS uses the port, give its sites other ports, such as 8080 (IIS Manager, Bindings), and run this script again.
    Then publish those sites through the proxy, with http://localhost:8080 as their server.
  - If nobody needs the other program any more, stop it and run this script again.
  - Let the proxy use other ports: .\install.ps1 -HttpPort 8080 -HttpsPort 8443
    Visitors then have to type the port as well: http://intranet.example.com:8080
  - Give the proxy an IP address of its own. README.md explains how.
"@
    if ($hasConfig) {
        Write-Host ''
        Write-Host "The ports come from an earlier installation. To change them, edit $ConfigFile."
    }

    exit 1
}

if ($CheckPorts) {
    exit 0
}

# --- Settings and password ---

Initialize-InstallationFolders
if (-not (Test-Path (Join-Path $DataFolder 'admin-password.json'))) {
    Set-AdminPassword
}

if (-not $hasConfig) {
    $options = @('init', '--http-port', $HttpPort, '--https-port', $HttpsPort, '--admin-port', $AdminPort)
    if ($Address -ne '*') {
        $options += '--address', $Address
    }

    if ($Allow) {
        $options += '--allow', ($Allow -join ',')
    }

    & $NewExe $options
    if ($LASTEXITCODE -ne 0) {
        Stop-Installation 'The proxy can''t use these settings, for the reason above. Correct them and run this script again.'
    }
}

# --- Program and service ---

Write-Host "Installing to $ProgramFolder..."
Copy-Item -LiteralPath $NewExe -Destination $IncomingExe -Force
Unblock-File -LiteralPath $IncomingExe
New-Item (Join-Path $ProgramFolder 'docs') -ItemType Directory -Force | Out-Null

if (-not (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$ServiceName")) {
    New-EventLog -LogName Application -Source $ServiceName
}

try {
    Install-Program
}
catch {
    Stop-Installation "$($_.Exception.Message) See Windows Logs, Application in Event Viewer (ReverseProxy or .NET Runtime)."
}

Write-Host ''
Write-Host 'The reverse proxy is running.' -ForegroundColor Green
Write-Host "Admin page, only on this server: http://localhost:$($listen.adminPort)"
if (-not $hasConfig -and -not $Allow) {
    Write-Host 'So far, only this server itself can connect to the proxy. Allow your visitors'' addresses on the admin page, under Access.'
}

if (-not ('msedge.exe', 'chrome.exe', 'firefox.exe' | Where-Object { Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$_" })) {
    Write-Host 'The admin page needs Microsoft Edge, Chrome or Firefox, and this server seems to have none of them.'
    Write-Host 'Install one, or open the page from your own computer through an SSH tunnel. README.md explains how.'
}
