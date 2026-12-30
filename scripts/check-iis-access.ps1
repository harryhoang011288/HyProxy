#Requires -Version 5.1
<#
.SYNOPSIS
Check a dedicated inbound IIS rule on the backend Windows host. No connections or changes are made.
.DESCRIPTION
Supply the internal rule name and exact proxy egress addresses as seen by IIS. Check other applicable
allow rules and upstream controls separately. A single rule cannot establish effective reachability.
.EXAMPLE
.\scripts\check-iis-access.ps1 -RuleName 'Portal-From-HyProxy' -Port 443 -ProxyAddress '192.0.2.10','2001:db8::10'
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string] $RuleName,
    [Parameter(Mandatory)][ValidateRange(1,65535)][int] $Port,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][System.Net.IPAddress[]] $ProxyAddress
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

if ([Management.Automation.WildcardPattern]::ContainsWildcardCharacters($RuleName)) {
    throw 'Specify a single firewall rule name.'
}
$rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Name $RuleName -ErrorAction Stop)
if ($rules.Count -ne 1 -or $rules[0].Name -ne $RuleName -or $rules[0].Direction -ne 'Inbound' -or
    $rules[0].Enabled -ne 'True' -or $rules[0].Action -ne 'Allow') {
    throw 'Expected one enabled inbound allow rule.'
}
$filter = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $rules[0] -ErrorAction Stop
if ($filter.Protocol -notin 'TCP','6' -or ($filter.LocalPort -join ',') -ne [string]$Port) {
    throw 'The rule must allow only the requested TCP port.'
}
$addresses = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rules[0] -ErrorAction Stop
$approved = @($ProxyAddress | ForEach-Object { $_.ToString() } | Sort-Object -Unique)
$actual = foreach ($address in $addresses.RemoteAddress) {
    $parsed = $null
    if (![Net.IPAddress]::TryParse($address, [ref]$parsed)) {
        throw 'Expected individual proxy IP addresses. Review broad or nonliteral address scopes.'
    }
    $parsed.ToString()
}
if ((($actual | Sort-Object -Unique) -join ',') -ne ($approved -join ',')) {
    throw 'The rule does not match the approved proxy addresses.'
}

[pscustomobject]@{
    RuleName = $RuleName
    Port = $Port
    ProxyAddresses = $approved.Count
    Review = 'Check other allow rules, active firewall profiles, default inbound policy and upstream access separately.'
}
