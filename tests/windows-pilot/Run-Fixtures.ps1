#Requires -Version 7.2
# Internal helper. The caller verifies the executable before invoking any fixture.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string] $Proxy,
    [Parameter(Mandatory)][string] $Results
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$binary = (Resolve-Path -LiteralPath $Proxy).Path
$folder = (Resolve-Path -LiteralPath $Results).Path

function Invoke-LocalFixture([string] $Script, [string] $Target) {
    Write-Host "Running $Script"
    $path = Join-Path $PSScriptRoot "$Script.py"
    & python -B $path --proxy $binary --output (Join-Path $folder $Target) | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "The $Script check failed." }
}

# Stop on the first failure. Confirmation and comparison read the candidate from this run.
Invoke-LocalFixture stage staging
Invoke-LocalFixture performance performance
Invoke-LocalFixture baseline baseline
Invoke-LocalFixture tune tuning
Invoke-LocalFixture candidate confirmation
Invoke-LocalFixture compare paired
& python -B (Join-Path $PSScriptRoot 'summarize.py') $folder | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Evidence verification failed.' }
