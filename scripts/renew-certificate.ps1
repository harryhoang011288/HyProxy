<#
.SYNOPSIS
Check, enroll or renew an exact DNS name using Windows PKI.

.DESCRIPTION
Run once per day for each approved name. No certificate is removed. Use -WhatIf for a dry run.
Use -CheckOnly with the approved certificate thumbprint to verify selection and SSL trust
without submitting or resuming an enrollment request. This tests the caller's key access.
For the virtual account pilot, verify the scoped grant and live service separately.
#>
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'Renew')]
param(
    [Parameter(Mandatory)][ValidateLength(1,253)]
    [ValidatePattern('^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$')]
    [string]$DnsName,
    [Parameter(Mandatory, ParameterSetName = 'Renew')][ValidateNotNullOrEmpty()][string]$Template,
    [Parameter(ParameterSetName = 'Renew')][ValidateRange(1,365)][int]$RenewDays = 30,
    [Parameter(Mandatory, ParameterSetName = 'Check')][switch]$CheckOnly,
    [Parameter(Mandatory, ParameterSetName = 'Check')][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string]$ExpectedThumbprint
)
$ErrorActionPreference = 'Stop'
$now = Get-Date
$store = 'Cert:\LocalMachine\My'

# Use the service's own trust ordering, private-key checks and exact-name matching.
function Get-ProxyCertificate {
    $proxy = Get-Item -LiteralPath (Join-Path $PSScriptRoot 'ReverseProxy.exe') -ErrorAction SilentlyContinue
    if (!$proxy) { throw 'Run this script beside the matching ReverseProxy.exe.' }
    $output = & $proxy.FullName certificate --host $DnsName
    if ($LASTEXITCODE -ne 0) { throw 'Certificate lookup failed. Check store access and use the matching ReverseProxy.exe.' }
    $selection = $output -join "`n" | ConvertFrom-Json
    if (!$selection.PSObject.Properties['thumbprint']) { throw 'Unexpected response from ReverseProxy.exe.' }
    if ($null -eq $selection.thumbprint) { return }

    $current = Get-ChildItem -LiteralPath $store | Where-Object { $_.Thumbprint -eq $selection.thumbprint }
    if (!$current) { throw 'The selected certificate disappeared. Check the machine store and retry.' }
    return $current
}

$current = Get-ProxyCertificate

if ($PSCmdlet.ParameterSetName -eq 'Check') {
    if (!$CheckOnly) { throw 'Specify -CheckOnly to verify the selected certificate.' }
    if (!$current) { throw "The proxy selected no usable exact-name certificate for $DnsName." }
    if ($current.Thumbprint -ne $ExpectedThumbprint) {
        throw "The selected certificate for $DnsName does not match the expected thumbprint."
    }
    $test = Get-Command -Name 'PKI\Test-Certificate' -ErrorAction SilentlyContinue
    if (!$test) { throw 'Windows PKI Test-Certificate is required to check SSL trust.' }
    $trusted = & $test -Cert $current -Policy SSL -DNSName $DnsName
    if ($trusted -isnot [bool] -or !$trusted) { throw "SSL trust validation failed for $DnsName." }
    return [pscustomobject]@{
        DnsName = $DnsName
        Thumbprint = $current.Thumbprint
        NotAfter = $current.NotAfter
        Trusted = $trusted
    }
}

if ($current) {
    # Avoid re-enrolling every day for short-lived certificates.
    $window = [Math]::Min([double]$RenewDays, ($current.NotAfter - $current.NotBefore).TotalDays / 4)
    if ($current.NotAfter -gt $now.AddDays($window)) {
        Write-Output "$DnsName is covered until $($current.NotAfter)."
        return
    }
}

# Resume a pending request instead of submitting another one on every run.
$pending = @(Get-ChildItem -LiteralPath 'Cert:\LocalMachine\Request' |
    Where-Object { $_.Subject -eq "CN=$DnsName" })
if ($pending.Count -gt 1) { throw "Several pending requests for $DnsName. Review them in certlm.msc." }
if (!$PSCmdlet.ShouldProcess($DnsName, "Enroll a server certificate using $Template")) { return }

if ($pending.Count -eq 1) {
    $result = Get-Certificate -Request $pending[0]
} else {
    $result = Get-Certificate -Template $Template -SubjectName "CN=$DnsName" -DnsName $DnsName -CertStoreLocation $store
}
if ($result.Status -eq 'Pending') {
    Write-Warning "The request for $DnsName is awaiting approval. It will be checked again on the next run."
    return
}
if ($result.Status -ne 'Issued') { throw "Enrollment failed for $DnsName ($($result.Status))." }
$issued = Get-ProxyCertificate
if (!$issued -or $issued.Thumbprint -ne $result.Certificate.Thumbprint) {
    throw "The proxy did not select the issued certificate for $DnsName. Check trust, key access and the DNS name in certlm.msc."
}
Write-Output "Installed a certificate for $DnsName valid until $($issued.NotAfter)."
