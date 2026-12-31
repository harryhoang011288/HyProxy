#Requires -Version 7.3
<#
.SYNOPSIS
Run the Linux source and offline fixtures, including the embedded UI in headless Chromium.
.PARAMETER Extended
Also exercise reloads and the synthetic capacity, endurance, comparison and rollback workloads on the Release DLL.
#>
[CmdletBinding()]
param([string]$ChromiumPath = 'chromium', [switch]$Extended)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
if (!$IsLinux) { throw 'Use verify-windows.ps1 for the Windows verification and package checks.' }

$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).ProviderPath
$oldPath = $env:PYTHONPATH
Push-Location -LiteralPath $root
try {
    $browser = (Get-Command -CommandType Application -Name $ChromiumPath -TotalCount 1).Source
    $local = Join-Path $root 'obj/ui-testing'
    if (Test-Path -LiteralPath $local) {
        $env:PYTHONPATH = (@($local, $oldPath) | Where-Object { $_ }) -join [IO.Path]::PathSeparator
    }
    . ./scripts/build-sdk.ps1
    Write-Host "Selected build SDK $(Get-HyProxySdk)."
    python -B tests/skills/validate.py
    foreach ($fixtures in 'windows-candidate', 'windows-pilot') {
        python -B -m unittest discover -s "tests/$fixtures" -p 'test_*.py'
    }

    # DotNet builds the Release app and includes the Linux TCP backlog test.
    foreach ($suite in 'DotNet', 'JavaScript', 'Installer') {
        pwsh -NoProfile -File .agents/skills/hyproxy-test/scripts/verify.ps1 -Suite $suite
    }

    # The diagnostic helper expects this exact filename. Exercise the Linux apphost in a private directory.
    $folder = [IO.Directory]::CreateTempSubdirectory('hyproxy-cli-')
    try {
        $app = (Resolve-Path 'src/ReverseProxy/bin/Release/net10.0/ReverseProxy').ProviderPath
        $link = [IO.File]::CreateSymbolicLink((Join-Path $folder.FullName 'ReverseProxy.exe'), $app)
        pwsh -NoProfile -File tests/scripts/diagnose.tests.ps1 -ProxyPath $link.FullName
    } finally {
        $folder.Delete($true)
    }
    python -B tests/ui/smoke.py --chromium $browser

    if ($Extended) {
        $results = Join-Path $root "tests/ReverseProxy.Tests/TestResults/linux-$([guid]::NewGuid().ToString('N'))"
        [void][IO.Directory]::CreateDirectory($results)
        Write-Host "Linux source measurements in $results"
        $seconds = $env:HYPROXY_LOAD_SECONDS
        $https = $env:HYPROXY_HTTPS_ENDURANCE
        try {
            $env:HYPROXY_LOAD_SECONDS = '30'
            $env:HYPROXY_HTTPS_ENDURANCE = '1'
            foreach ($group in 'TrafficReloadTests', 'HttpsEnduranceTests') {
                dotnet test ReverseProxy.slnx -c Release --no-build --filter "FullyQualifiedName~$group" `
                    --logger 'console;verbosity=detailed' --logger "trx;LogFileName=$group.trx" `
                    --results-directory $results -- RunConfiguration.TreatNoTestsAsError=true
            }
        } finally {
            $env:HYPROXY_LOAD_SECONDS = $seconds
            $env:HYPROXY_HTTPS_ENDURANCE = $https
        }

        $dll = "$app.dll"
        $version = dotnet $dll version
        # Endurance reads capacity.json from the same run before repeating the workload.
        foreach ($trial in 'capacity', 'endurance', 'comparison', 'rollout') {
            python -B "tests/windows-candidate/$trial.py" --proxy $dll --version $version --output "$results/$trial.json"
        }
    }
    Write-Host 'HyProxy Linux verification passed. Windows verification and package checks run separately.'
} finally {
    $env:PYTHONPATH = $oldPath
    Pop-Location
}
