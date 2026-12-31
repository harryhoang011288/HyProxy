#Requires -Version 7.2
# Source fixtures only. Invoke-Candidate binds their report to the verified checkout revision.
function Invoke-HttpsEndurance {
    [CmdletBinding(PositionalBinding = $false)]
    param([Parameter(Mandatory)][string] $Root)

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $previous = $env:HYPROXY_HTTPS_ENDURANCE
    Push-Location -LiteralPath $Root
    try {
        $env:HYPROXY_HTTPS_ENDURANCE = '1'
        $log = @(& dotnet test ReverseProxy.slnx -c Release --nologo --filter 'FullyQualifiedName~HttpsEnduranceTests' `
            --logger 'console;verbosity=detailed')
        if ($LASTEXITCODE -ne 0) { throw 'HTTPS endurance fixture failed.' }
    } finally {
        $env:HYPROXY_HTTPS_ENDURANCE = $previous
        Pop-Location
    }

    # Keep only the measured numbers. Never copy test output or certificate details into the report.
    $lines = @($log -cmatch '^\s*HTTPS_ENDURANCE ')
    if ($lines.Count -ne 1) { throw 'Expected one HTTPS endurance result.' }
    $sample = ($lines[0] -creplace '^\s*HTTPS_ENDURANCE ', '') | ConvertFrom-Json -AsHashtable -NoEnumerate
    if ($sample -isnot [Collections.IDictionary]) { throw 'Invalid HTTPS endurance result.' }
    $result = [ordered]@{}
    foreach ($key in 'requests', 'backendCalls', 'gets', 'uploads', 'edits', 'failures', 'reload503s', 'clients') {
        $value = $sample[$key]
        if (($value -isnot [long] -and $value -isnot [int]) -or $value -lt 0) { throw "Invalid HTTPS count for $key." }
        $result[$key] = $value
    }
    foreach ($key in 'seconds', 'p95Ms', 'p99Ms', 'okRps') {
        $value = $sample[$key]
        if (($value -isnot [double] -and $value -isnot [long] -and $value -isnot [int]) -or
            ![double]::IsFinite($value) -or $value -lt 0) { throw "Invalid HTTPS measurement for $key." }
        $result[$key] = $value
    }
    if ($result.seconds -lt 30 -or $result.failures -ne 0 -or $result.requests -ne $result.backendCalls -or
        $result.clients -ne 4 -or $result.reload503s -ne 0 -or $result.edits -lt 2 -or
        $result.uploads -lt 1 -or $result.gets -lt 1 -or $result.gets + $result.uploads -ne $result.requests -or
        [Math]::Abs($result.okRps - $result.requests / $result.seconds) -gt 0.001 -or
        $result.p95Ms -gt $result.p99Ms -or $result.p95Ms -gt 250 -or $result.p99Ms -gt 500 -or $result.okRps -lt 20) {
        throw 'HTTPS endurance coverage, dispatch counts or performance limits failed.'
    }
    return $result
}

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

    $https = Invoke-HttpsEndurance -Root $Root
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
        HttpsEndurance = $https
        OfflineWindowsPowerShellPassed = $offline
        IISExpress = $iis
        LiveWindowsServer = 'Not tested'
        RequiresStaging = @('Installed service upgrade and rollback', 'Service identity and key access',
            'Certificate enrollment and renewal', 'Native IIS, DNS and firewall routing', 'SMB replication and recovery')
        CompletedUtc = [DateTime]::UtcNow.ToString('o')
    } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutputPath -Encoding utf8
}
