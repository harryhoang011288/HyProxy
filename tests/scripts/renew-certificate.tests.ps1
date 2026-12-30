# Run under Windows PowerShell or pwsh. All certificate operations are local test doubles.
$ErrorActionPreference = 'Stop'
$scriptFile = Join-Path $PSScriptRoot '../../scripts/renew-certificate.ps1'
$parameters = @{ DnsName = 'office.example.com'; Template = 'ProxyTls' }
$fake = @{ submitted = 0; retrieved = 0; personal = @(); waiting = @(); selected = $null; status = 0 }
$testCertificate = [pscustomobject]@{
    NotBefore = (Get-Date).AddDays(-1)
    NotAfter = (Get-Date).AddDays(60)
    Thumbprint = 'A1' * 20
}
function Get-Item($LiteralPath) {
    if ((Split-Path -Leaf $LiteralPath) -ne 'ReverseProxy.exe') { throw 'Unexpected executable.' }
    [pscustomobject]@{ FullName = 'Invoke-FixtureProxy' }
}
function Invoke-FixtureProxy {
    if (($args -join ' ') -ne "certificate --host $($parameters.DnsName)") { throw 'Unexpected lookup.' }
    Set-Variable -Scope 1 -Name LASTEXITCODE -Value $fake.status -WhatIf:$false
    @{ thumbprint = $fake.selected } | ConvertTo-Json
}
function Get-ChildItem($LiteralPath) {
    if ($LiteralPath -eq 'Cert:\LocalMachine\My') { return $fake.personal }
    if ($LiteralPath -eq 'Cert:\LocalMachine\Request') {
        if ($fake.checking) { throw 'Check-only mode read pending requests.' }
        return $fake.waiting
    }
    throw 'Unexpected store.'
}
function Get-Command($Name) {
    if ($Name -ne 'PKI\Test-Certificate' -or !$fake.checking) { throw 'Unexpected command lookup.' }
    if ($fake.pki) { return 'Test-FixtureTrust' }
}
function Test-FixtureTrust($Cert, $Policy, $DNSName) {
    if ($Cert -ne $testCertificate -or $Policy -ne 'SSL' -or $DNSName -ne $parameters.DnsName) {
        throw 'Unexpected SSL trust check.'
    }
    $fake.checks++
    return $fake.trusted
}
function Get-Certificate($Template, $SubjectName, $DnsName, $CertStoreLocation, $Request) {
    if ($fake.checking) { throw 'Check-only mode attempted enrollment.' }
    if ($Request) {
        $fake.retrieved++
        $fake.personal = @($testCertificate)
        $fake.selected = $testCertificate.Thumbprint
        $fake.waiting = @()
        return @{ Status = 'Issued'; Certificate = $testCertificate }
    }
    if ($DnsName -ne $parameters.DnsName -or $Template -ne 'ProxyTls' -or $CertStoreLocation -ne 'Cert:\LocalMachine\My') {
        throw 'Incorrect enrollment arguments.'
    }
    $fake.submitted++
    $fake.waiting = @([pscustomobject]@{ Subject = $SubjectName })
    return @{ Status = 'Pending' }
}
& $scriptFile @parameters -WhatIf
if ($fake.submitted) { throw 'Dry run attempted enrollment.' }
& $scriptFile @parameters
& $scriptFile @parameters
& $scriptFile @parameters
if ($fake.submitted -ne 1 -or $fake.retrieved -ne 1) { throw 'Pending request or current certificate mishandled.' }
$fake.status = 2
try {
    & $scriptFile @parameters
    throw 'An incompatible executable did not stop enrollment.'
} catch {
    if ($_.Exception.Message -notlike 'Certificate lookup failed*') { throw }
}
$fake.status = 0
$testCertificate.NotBefore = (Get-Date).AddDays(-60)
$testCertificate.NotAfter = (Get-Date).AddDays(1)
# The CLI selected the trusted certificate. A longer-lived duplicate must not mask it.
$fake.personal += [pscustomobject]@{
    NotBefore = (Get-Date).AddDays(-1)
    NotAfter = (Get-Date).AddDays(90)
    Thumbprint = 'B2' * 20
}
& $scriptFile @parameters
if ($fake.submitted -ne 2) { throw 'Expiring certificate missed.' }

# Even with a pending request and an expiring certificate, checks must only inspect
# the selection made by the CLI and the SSL trust policy for this exact name.
$fake.checking = $true
$fake.pki = $true
$fake.trusted = $true
$fake.checks = 0
$check = @{ DnsName = $parameters.DnsName; CheckOnly = $true; ExpectedThumbprint = $testCertificate.Thumbprint.ToLowerInvariant() }
function Assert-CheckFails($Message) {
    try { & $scriptFile @check }
    catch {
        if ($_.Exception.Message -notlike $Message) { throw }
        return
    }
    throw "Certificate check should have failed with $Message"
}
$report = & $scriptFile @check
if ($fake.checks -ne 1 -or !$report.Trusted -or $report.DnsName -ne $parameters.DnsName -or
    $report.Thumbprint -ne $testCertificate.Thumbprint -or $report.NotAfter -ne $testCertificate.NotAfter) {
    throw 'Unexpected certificate verification result.'
}
$fake.selected = $null
Assert-CheckFails 'The proxy selected no usable*'
$fake.selected = $fake.personal[1].Thumbprint
Assert-CheckFails 'The selected certificate*does not match*'
$fake.selected = $testCertificate.Thumbprint
$fake.pki = $false
Assert-CheckFails 'Windows PKI Test-Certificate is required*'
if ($fake.checks -ne 1) { throw 'Trust was checked without a matching selection and Windows PKI.' }
$fake.pki = $true
foreach ($result in $false, $null, 'True') {
    $fake.trusted = $result
    Assert-CheckFails 'SSL trust validation failed*'
}
$fake.trusted = $true
$check.CheckOnly = $false
Assert-CheckFails 'Specify -CheckOnly*'
$check.CheckOnly = $true
foreach ($invalid in @(@{ Template = 'ProxyTls' }, @{ RenewDays = 5 }, @{ ExpectedThumbprint = 'C' * 39 },
        @{ ExpectedThumbprint = 'Z' * 40 })) {
    $options = $check.Clone()
    foreach ($key in $invalid.Keys) { $options[$key] = $invalid[$key] }
    try {
        & $scriptFile @options
        throw 'Invalid certificate check options were accepted.'
    } catch [System.Management.Automation.ParameterBindingException] {}
}
if ($fake.submitted -ne 2 -or $fake.retrieved -ne 1 -or $fake.waiting.Count -ne 1) {
    throw 'Certificate verification changed pending enrollment.'
}
Write-Output 'Certificate workflow tests passed.'
