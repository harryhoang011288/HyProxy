#Requires -Version 5.1
# Local policy test doubles only. No firewall commands reach Windows.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$scriptPath = Join-Path $PSScriptRoot '../../scripts/check-iis-access.ps1'
$arguments = @{ RuleName = 'Portal'; Port = 8443; ProxyAddress = @('192.0.2.3', '2001:db8::1') }
function Get-NetFirewallRule($PolicyStore, $Name) {
    if ($PolicyStore -ne 'ActiveStore' -or $Name -ne 'Portal') { throw 'Wrong policy query.' }
    if ($scenario -eq 'missing') { return }
    [pscustomobject]@{
        Name = 'Portal'
        Direction = if ($scenario -eq 'direction') { 'Outbound' } else { 'Inbound' }
        Enabled = if ($scenario -eq 'disabled') { 'False' } else { 'True' }
        Action = if ($scenario -eq 'action') { 'Block' } else { 'Allow' }
    }
}
function Get-NetFirewallPortFilter($AssociatedNetFirewallRule) {
    [pscustomobject]@{
        Protocol = if ($scenario -eq 'udp') { 'UDP' } else { 'TCP' }
        LocalPort = if ($scenario -eq 'extra port') { '8443','80' } else { '8443' }
    }
}
function Get-NetFirewallAddressFilter($AssociatedNetFirewallRule) {
    $remote = @('2001:0db8::1','192.0.2.3')
    if ($scenario -eq 'extra') { $remote += '192.0.2.4' }
    if ($scenario -eq 'partial') { $remote = '192.0.2.3' }
    if ($scenario -in 'Any','192.0.2.0/24') { $remote = $scenario }
    [pscustomobject]@{ RemoteAddress = $remote }
}
$scenario = 'exact'
$result = & $scriptPath @arguments
if ($result.ProxyAddresses -ne 2 -or $result.Port -ne 8443) { throw 'Expected both proxy addresses.' }
foreach ($scenario in 'missing','direction','disabled','action','udp','extra port','extra','partial','Any','192.0.2.0/24') {
    try { & $scriptPath @arguments | Out-Null }
    catch {
        if ($_.Exception.Message -notmatch '^Expected |^The rule ') { throw }
        continue
    }
    throw "Accepted invalid IIS rule ($scenario)."
}
Write-Output 'IIS firewall rule checks passed.'
