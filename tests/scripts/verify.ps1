#Requires -Version 7.2
<#
.SYNOPSIS
Run HyProxy's Windows verification or one selected suite. Installer runs offline fixtures. LinuxTimeout runs the Linux-only test.
.PARAMETER Filter
A VSTest filter for -Suite DotNet. A run that executes no tests fails.
.PARAMETER PassThru
Return the validated Passed, Failed and Skipped counts for -Suite DotNet to the calling PowerShell script.
#>
[CmdletBinding()]
param(
    [ValidateSet('All', 'DotNet', 'JavaScript', 'Installer', 'PowerShell', 'Browser', 'LinuxTimeout')]
    [string]$Suite = 'All',
    [ValidateNotNullOrEmpty()][string]$Filter,
    [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).ProviderPath
if ($PassThru -and $Suite -ne 'DotNet') { throw 'Use -PassThru with -Suite DotNet.' }
if ($Filter -and $Suite -ne 'DotNet') { throw 'Use -Filter with -Suite DotNet.' }
if ($Suite -eq 'LinuxTimeout') {
    if (!$IsLinux) { throw 'LinuxTimeout requires Linux. Check this job in CI when developing on Windows.' }
    $Filter = 'FullyQualifiedName~A_server_that_does_not_even_refuse_the_connection'
}
if (!$IsWindows -and $Suite -in 'All', 'Browser', 'PowerShell') {
    throw 'This suite requires Windows. Use an individual cross-platform suite or the Windows CI job.'
}

function Invoke-HyProxyCheck([string]$Program, [string[]]$Arguments) {
    Write-Host "Running $Program $Arguments"
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program exited with code $LASTEXITCODE." }
}

function Test-HyProxyDotNet {
    $name = "hyproxy-$([guid]::NewGuid().ToString('N')).trx"
    $results = Join-Path $root 'tests/ReverseProxy.Tests/TestResults'
    $arguments = @('test', 'ReverseProxy.slnx', '-c', 'Release', '--nologo',
        '--results-directory', $results, '--logger', "trx;LogFileName=$name")
    if ($Filter) { $arguments += @('--filter', $Filter) }
    Invoke-HyProxyCheck dotnet $arguments | Out-Host

    # VSTest can return zero for a typo in a filter. Read only the report from this invocation.
    . (Join-Path $PSScriptRoot 'dotnet-results.ps1')
    $counts = Read-HyProxyTestResult -Path (Join-Path $results $name)
    Write-Host ".NET passed $($counts.Passed), failed $($counts.Failed), skipped $($counts.Skipped)."
    if ($PassThru) { $counts }
}

Push-Location -LiteralPath $root
try {
    if ($Suite -in 'All', 'DotNet', 'LinuxTimeout') { Test-HyProxyDotNet }
    if ($Suite -in 'All', 'JavaScript') {
        $cases = @(Get-ChildItem -LiteralPath tests/ui -Filter '*.test.mjs' -File -Recurse | Sort-Object FullName)
        if (!$cases.Count) { throw 'No JavaScript tests found.' }
        Invoke-HyProxyCheck node (@('--test') + $cases.FullName)
    }
    if ($Suite -in 'PowerShell', 'Browser') {
        Invoke-HyProxyCheck dotnet @('build', 'src/ReverseProxy', '-c', 'Release', '--nologo')
    }
    if ($Suite -in 'All', 'PowerShell', 'Installer') {
        $shell = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'RemoteSigned', '-File')
        Invoke-HyProxyCheck pwsh ($shell + 'tests/scripts/dotnet-results.tests.ps1')
        Invoke-HyProxyCheck pwsh ($shell + 'tests/scripts/skill-wrappers.tests.ps1')
        Invoke-HyProxyCheck pwsh ($shell + 'tests/scripts/verify-bundle.tests.ps1')
        $engine = if ($IsWindows) { 'powershell.exe' } else { 'pwsh' }
        foreach ($test in 'verify-package', 'candidate-identity', 'permissions', 'install', 'check-iis-access', 'check-sync-access',
            'renew-certificate', 'test-rollback', 'review-traffic-logs', 'check-monitoring',
            'virtual-service', 'check-service-key', 'review-assessment') {
            Invoke-HyProxyCheck $engine ($shell + "tests/scripts/$test.tests.ps1")
        }
    }
    if ($Suite -in 'All', 'PowerShell') {
        Invoke-HyProxyCheck powershell.exe ($shell + @('tests/scripts/diagnose.tests.ps1', '-ProxyPath',
            (Join-Path $root 'src/ReverseProxy/bin/Release/net10.0/ReverseProxy.exe')))
    }
    if ($Suite -in 'All', 'Browser') {
        $oldPath = $env:PYTHONPATH
        try {
            $local = Join-Path $root 'obj/ui-testing'
            if (Test-Path -LiteralPath (Join-Path $local 'playwright')) {
                $env:PYTHONPATH = (@($local, $oldPath) | Where-Object { $_ }) -join [IO.Path]::PathSeparator
            }
            Invoke-HyProxyCheck python @('tests/ui/smoke.py')
        } finally {
            $env:PYTHONPATH = $oldPath
        }
    }
    Write-Host "HyProxy verification passed ($Suite)."
} finally {
    Pop-Location
}
