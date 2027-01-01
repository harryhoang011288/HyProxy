#Requires -Version 5.1
param([string]$ProxyPath)

$ErrorActionPreference = 'Stop'
$diagnose = Join-Path $PSScriptRoot '../../.agents/skills/hyproxy-diagnose/scripts/diagnose.ps1'
$data = Join-Path ([System.IO.Path]::GetTempPath()) ('HyProxy offline ' + [guid]::NewGuid().ToString('N'))
$files = @{
    'config.json' = '{"sites":[{"name":"private-name","hosts":["office.example"],"servers":[{"address":"app"}]}]}'
    'config.last-good.json' = '{}'
    'backups/config-20261010-100100-1234567.json' = '{"secret":"private-name"}'
    'backups/config-20261010-100000-123.json' = '{}'
    'backups/config-20261010.json' = '{}'
    'backups/config-20260230-100000-123.json' = '{}'
    'backups/config-20261010-100000-1234.json' = '{}'
    'logs/traffic-2026-10-10.csv' = 'private-name'
    'logs/traffic-2024-02-29-2.csv' = 'part'
    'logs/traffic-2026-10-10-2147483647.csv' = 'last'
    'logs/traffic-summary.csv' = 'unrelated'
    'logs/traffic-2026-02-29.csv' = 'invalid date'
    'logs/Traffic-2026-10-09.CSV' = 'wrong case'
    'logs/traffic-2026-10-10-1.csv' = 'invalid part'
    'logs/traffic-2026-10-10-02.csv' = 'invalid part'
    'logs/traffic-2026-10-10-2147483648.csv' = 'overflow'
    'logs/other.csv' = 'another file'
    'admin-password.json' = 'private-name'
}

function Get-FixtureState {
    Get-ChildItem -LiteralPath $data -File -Recurse | Sort-Object FullName | ForEach-Object {
        $_.Name + ':' + $_.LastWriteTimeUtc.Ticks + ':' + (Get-FileHash -LiteralPath $_.FullName).Hash
    }
}

try {
    [void][System.IO.Directory]::CreateDirectory($data)
    $missing = & $diagnose -DataPath $data
    if ($missing.Config -ne 'Missing' -or $missing.TrafficLogs -ne 'Missing') { throw 'Missing files were not reported.' }
    if (Get-ChildItem -LiteralPath $data -Force) { throw 'Diagnosis created data files.' }

    foreach ($folder in 'logs', 'backups') {
        [void][System.IO.Directory]::CreateDirectory((Join-Path $data $folder))
    }
    foreach ($name in $files.Keys) {
        [System.IO.File]::WriteAllText((Join-Path $data $name), $files[$name])
    }

    # Only the two history entries should contribute to the latest write time.
    $latestBackup = [DateTime]::UtcNow.Date.AddDays(-1)
    [IO.File]::SetLastWriteTimeUtc((Join-Path $data 'backups/config-20261010-100100-1234567.json'), $latestBackup)
    [IO.File]::SetLastWriteTimeUtc((Join-Path $data 'backups/config-20261010-100000-123.json'), $latestBackup.AddDays(-1))
    $latestPart = $latestBackup.AddDays(-3)
    [IO.File]::SetLastWriteTimeUtc((Join-Path $data 'logs/traffic-2026-10-10.csv'), $latestPart.AddDays(-1))
    [IO.File]::SetLastWriteTimeUtc((Join-Path $data 'logs/traffic-2024-02-29-2.csv'), $latestPart)
    [IO.File]::SetLastWriteTimeUtc((Join-Path $data 'logs/traffic-2026-10-10-2147483647.csv'), $latestPart.AddDays(-2))
    $before = Get-FixtureState
    $status = & $diagnose -DataPath $data
    if ($status.Mode -ne 'Offline' -or $status.Service -ne 'NotQueried' -or
        $status.ListenerPorts -ne 'NotQueried' -or $status.RecentEvents -ne 'NotQueried') {
        throw 'Offline mode included machine data.'
    }
    if ($status.Config -ne 'Present' -or $status.LastGood -ne 'Present' -or
        $status.TrafficLogs.Count -ne 3 -or $status.TrafficLogs.LatestUtc -ne $latestPart.ToString('o')) {
        throw 'Unexpected offline summary.'
    }
    if ($status.Backups.Count -ne 2 -or $status.Backups.LatestUtc -ne $latestBackup.ToString('o')) {
        throw 'The backup summary must count only valid current and legacy history names.'
    }
    # Simulate a link without requiring Windows symlink privileges.
    & {
        function Get-ChildItem($LiteralPath, $Filter, [switch]$File, [switch]$Force) {
            if ($Filter -eq 'traffic-*.csv') {
                [pscustomobject]@{
                    Name = 'traffic-2026-10-10.csv'
                    Attributes = [IO.FileAttributes]::ReparsePoint
                    LastWriteTimeUtc = [DateTime]::UtcNow
                }
                if ($Force) {
                    [pscustomobject]@{
                        Name = 'traffic-2026-10-10-10.csv'
                        Attributes = [IO.FileAttributes]::Hidden
                        LastWriteTimeUtc = $latestPart
                    }
                }
            }
            if ($Filter -eq 'config-*.json') {
                [pscustomobject]@{
                    Name = 'config-20261010-100100-1234567.json'
                    Attributes = [IO.FileAttributes]::ReparsePoint
                    LastWriteTimeUtc = [DateTime]::UtcNow
                }
            }
        }
        $links = & $diagnose -DataPath $data
        if ($links.Backups.Count -ne 0 -or $links.Backups.LatestUtc) {
            throw 'A reparse point appeared in the backup summary.'
        }
        if ($links.TrafficLogs.Count -ne 1 -or $links.TrafficLogs.LatestUtc -ne $latestPart.ToString('o')) {
            throw 'The log summary must skip links and include hidden parts.'
        }

        function Get-Item($LiteralPath, [switch]$Force) {
            $item = Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath -Force
            if ($item.Name -eq 'logs') {
                Add-Member -InputObject $item -NotePropertyName Attributes -NotePropertyValue ([IO.FileAttributes]::ReparsePoint) -Force
            }
            $item
        }
        if ((& $diagnose -DataPath $data).TrafficLogs -ne 'UnexpectedType') {
            throw 'A linked log directory must not be enumerated.'
        }
    }
    if (($status | ConvertTo-Json -Depth 4) -match 'private-name|office\.example|HyProxy offline|admin-password') {
        throw 'The summary revealed sensitive values.'
    }
    if ($status.Validation -ne 'NotRequested') { throw 'Unexpected validation attempt.' }
    $unavailable = & $diagnose -DataPath $data -ProxyPath (Join-Path $data 'missing.exe')
    if ($unavailable.Validation -ne 'Unavailable') { throw 'Missing CLI should be reported as unavailable.' }
    if ($ProxyPath) {
        $valid = & $diagnose -DataPath $data -ProxyPath $ProxyPath
        if ($valid.Validation -ne 'Passed') { throw 'A valid configuration failed validation.' }
    }
    if (Compare-Object $before (Get-FixtureState)) { throw 'The diagnostic helper changed a file.' }

    if ($ProxyPath) {
        [System.IO.File]::WriteAllText((Join-Path $data 'config.json'), '{"private-name":1}')
        $invalid = & $diagnose -DataPath $data -ProxyPath $ProxyPath *>&1
        if ($invalid.Validation -ne 'InvalidOrUnreadable' -or @($invalid).Count -ne 1) {
            throw 'The CLI failure was not summarized safely.'
        }
    }
    # Exercise installed mode with fixed service data, without inspecting the runner's service or event log.
    & {
        function Get-Item($LiteralPath, [switch]$Force) {
            $name = Split-Path -Leaf $LiteralPath
            Microsoft.PowerShell.Management\Get-Item -LiteralPath (Join-Path $data $name)
        }
        function Get-CimInstance($ClassName, $Filter, $Property) {
            if ($Filter -eq "Name='ReverseProxy'") { [pscustomobject]@{ State = 'Running'; ProcessId = 245 } }
        }
        function Get-NetTCPConnection($State, $OwningProcess) {
            if ($State -eq 'Listen' -and $OwningProcess -eq 245) {
                foreach ($port in 9900, 443, 9900) { [pscustomobject]@{ LocalPort = $port } }
            }
        }
        function Get-WinEvent($FilterHashtable, $MaxEvents) {
            if ($FilterHashtable.ProviderName -eq 'ReverseProxy' -and $MaxEvents -eq 20) {
                [pscustomobject]@{ Id = 200; TimeCreated = (Get-Date); Message = 'private-name' }
            }
        }
        $live = & $diagnose
        if ($live.Service -ne 'Running' -or ($live.ListenerPorts -join ',') -ne '443,9900' -or
            $live.RecentEvents[0].Id -ne 200 -or ($live | ConvertTo-Json -Depth 4) -match 'private-name') {
            throw 'Service summary did not isolate listeners and event metadata.'
        }
        function Get-CimInstance { [pscustomobject]@{ State = 'Stopped'; ProcessId = 0 } }
        $stopped = & $diagnose
        if ($stopped.Service -ne 'Stopped' -or $stopped.ListenerPorts -ne 'NotQueried') {
            throw 'No listeners should be queried for a stopped service.'
        }
        function Get-CimInstance { throw 'No service access' }
        function Get-WinEvent { throw 'No event access' }
        $limited = & $diagnose
        if ($limited.Service -ne 'Unavailable' -or $limited.ListenerPorts -ne 'NotQueried' -or
            $limited.RecentEvents -ne 'Unavailable') { throw 'Unavailable checks must remain distinguishable.' }
    }
    Write-Output 'HyProxy diagnostic checks passed.'
} finally {
    foreach ($name in $files.Keys) { [System.IO.File]::Delete((Join-Path $data $name)) }
    foreach ($folder in 'logs', 'backups', '.') {
        $path = Join-Path $data $folder
        if ([System.IO.Directory]::Exists($path)) { [System.IO.Directory]::Delete($path) }
    }
}
