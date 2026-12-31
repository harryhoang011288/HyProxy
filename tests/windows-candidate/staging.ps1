#Requires -Version 7.2
# Source fixtures only. Invoke-Candidate binds their report to the verified checkout revision.
function Invoke-StagingChecks {
    [CmdletBinding(PositionalBinding = $false)]
    param([Parameter(Mandatory)][string] $Root, [Parameter(Mandatory)][string] $OutputPath)

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    if (!$IsWindows) { throw 'Staging fixtures require Windows.' }
    if ($env:HYPROXY_TEST_PORT_443 -or $env:HYPROXY_IIS_PORTAL_PORT -or $env:HYPROXY_IIS_PAYROLL_PORT -or
        $env:HYPROXY_SYNC_ROLE -or $env:HYPROXY_SYNC_DIRECTORY) { throw 'Clear inherited IIS and sync settings first.' }

    $verify = Join-Path $Root '.agents/skills/hyproxy-test/scripts/verify.ps1'
    $groups = [ordered]@{
        TlsRotationAndRollback = 'FullyQualifiedName~SharedHttpsTests.|FullyQualifiedName~.HttpsTests.'
        Failover = 'FullyQualifiedName~FailoverTests.|FullyQualifiedName~HealthCheckTests.'
        Access = 'FullyQualifiedName~AccessTests.|FullyQualifiedName~CommandLineTests.Verify_access'
        Synchronization = 'FullyQualifiedName~SyncHealthTests.|FullyQualifiedName~CountryRecoveryTests.|FullyQualifiedName~ConfigStoreTests.|FullyQualifiedName~GroupTests.'
    }
    $results = [ordered]@{}
    foreach ($name in $groups.Keys) {
        $log = @(& pwsh -NoProfile -NonInteractive -File $verify -Suite DotNet -Filter $groups[$name])
        $log | Out-Host
        $summary = @($log -match '^\.NET passed ')
        if ($LASTEXITCODE -ne 0 -or $summary.Count -ne 1 -or
            $summary[0] -notmatch '^\.NET passed ([1-9]\d*), failed 0, skipped (\d+)\.$') {
            throw "No successful test summary for $name."
        }
        $results[$name] = [ordered]@{ Passed = [int]$Matches[1]; Skipped = [int]$Matches[2]; Filter = $groups[$name] }
    }

    $offline = 'install', 'virtual-service', 'check-service-key', 'renew-certificate', 'test-rollback', 'check-sync-access'
    foreach ($fixture in $offline) {
        $test = Join-Path $Root "tests/scripts/$fixture.tests.ps1"
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File $test | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Offline fixture failed for $fixture." }
    }

    $iis = 'Missing'
    foreach ($location in 'ProgramFiles', 'ProgramFilesX86') {
        $exe = Join-Path ([Environment]::GetFolderPath($location)) 'IIS Express/iisexpress.exe'
        if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
        foreach ($address in '127.0.0.1', '127.0.0.2', '127.0.0.3') {
            $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($address), 443)
            try { $probe.ExclusiveAddressUse = $true; $probe.Start() } finally { $probe.Stop() }
        }
        # The fixture requires a valid Microsoft signature before it starts either temporary origin.
        & (Join-Path $Root 'tests/scripts/verify-iis.ps1') -IisExpressPath $exe | Out-Host
        $iis = 'Passed'
        break
    }

    [ordered]@{
        Scope = 'Synthetic checkout fixtures'
        DotNet = $results
        OfflineWindowsPowerShellPassed = $offline
        IISExpress = $iis
        LiveWindowsServer = 'Not tested'
        RequiresStaging = @('Installed service upgrade and rollback', 'Service identity and key access',
            'Certificate enrollment and renewal', 'Native IIS, DNS and firewall routing', 'SMB replication and recovery')
        CompletedUtc = [DateTime]::UtcNow.ToString('o')
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutputPath -Encoding utf8
}
