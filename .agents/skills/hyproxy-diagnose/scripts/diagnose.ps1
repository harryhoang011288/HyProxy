#Requires -Version 5.1
<#
.SYNOPSIS
Read-only HyProxy status. Returns one object without raw paths, log messages or settings.
.PARAMETER DataPath
Inspect a local data directory offline, skipping service, listener and Application event queries.
.PARAMETER ProxyPath
Optional trusted ReverseProxy.exe for checking config.json. The helper never discovers or runs an executable in DataPath.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()][string]$DataPath,
    [ValidateNotNullOrEmpty()][string]$ProxyPath
)
$ErrorActionPreference = 'Stop'
$offline = $PSBoundParameters.ContainsKey('DataPath')
if (!$offline) {
    $DataPath = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'ReverseProxy'
}

function Get-HyProxyFileState([string]$Name) {
    try {
        $file = Get-Item -LiteralPath (Join-Path $DataPath $Name) -Force
        if ($file -isnot [System.IO.FileInfo]) { return 'UnexpectedType' }
        if ($file.Length -eq 0) { return 'Empty' }
        return 'Present'
    } catch [System.Management.Automation.ItemNotFoundException] {
        return 'Missing'
    } catch {
        return 'Unavailable'
    }
}

# Match TrafficLog.TryGetPart, including the case and Int32 limit of a numbered part.
function Test-HyProxyTrafficPart([string]$Name) {
    if ($Name -cnotmatch '\Atraffic-([0-9]{4}-[0-9]{2}-[0-9]{2})(?:-([2-9]|[1-9][0-9]+))?\.csv\z') { return $false }
    $date = [datetime]::MinValue
    $part = 0
    return (!$Matches[2] -or [int]::TryParse($Matches[2], [ref]$part)) -and
        [datetime]::TryParseExact($Matches[1], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$date)
}

function Get-HyProxyFolderSummary([string]$Name, [string]$Pattern) {
    try {
        $directory = Get-Item -LiteralPath (Join-Path $DataPath $Name) -Force
        if ($directory -isnot [System.IO.DirectoryInfo] -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            return 'UnexpectedType'
        }
        $files = @(Get-ChildItem -LiteralPath $directory.FullName -Filter $Pattern -File -Force |
            Where-Object { !($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
        if ($Name -eq 'backups') {
            # Match ConfigHistory.List in src/ReverseProxy/Config/ConfigBackup.cs.
            $formats = [string[]]@("'config-'yyyyMMdd-HHmmss-fffffff'.json'", "'config-'yyyyMMdd-HHmmss-fff'.json'")
            $created = [DateTimeOffset]::MinValue
            $files = @($files | Where-Object {
                [DateTimeOffset]::TryParseExact($_.Name, $formats, [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::AssumeLocal, [ref]$created)
            })
        } else {
            $files = @($files | Where-Object { Test-HyProxyTrafficPart $_.Name })
        }
        $latest = $files | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
        return [pscustomobject]@{
            Count = $files.Count
            LatestUtc = if ($latest) { $latest.LastWriteTimeUtc.ToString('o') }
        }
    } catch [System.Management.Automation.ItemNotFoundException] {
        return 'Missing'
    } catch {
        return 'Unavailable'
    }
}

$result = [ordered]@{
    Mode = if ($offline) { 'Offline' } else { 'Installed' }
    Config = Get-HyProxyFileState 'config.json'
    LastGood = Get-HyProxyFileState 'config.last-good.json'
    Backups = Get-HyProxyFolderSummary 'backups' 'config-*.json'
    TrafficLogs = Get-HyProxyFolderSummary 'logs' 'traffic-*.csv'
    Validation = 'NotRequested'
    Service = 'NotQueried'
    ListenerPorts = 'NotQueried'
    RecentEvents = 'NotQueried'
}

if ($ProxyPath) {
    $result.Validation = 'Unavailable'
    try {
        $executable = Get-Item -LiteralPath $ProxyPath
        if ($executable -is [System.IO.FileInfo] -and $executable.Name -eq 'ReverseProxy.exe') {
            # Use the application's own JSON parser, including its comment and trailing comma support.
            $directory = Get-Item -LiteralPath $DataPath
            if ($directory -is [System.IO.DirectoryInfo]) {
                # Windows PowerShell turns redirected stderr into ErrorRecords, even on a normal validation failure.
                $code = & {
                    $ErrorActionPreference = 'Continue'
                    $PSNativeCommandUseErrorActionPreference = $false
                    & $executable.FullName check --data $directory.FullName *> $null
                    $LASTEXITCODE
                }
                if ($code -eq 0) { $result.Validation = 'Passed' }
                elseif ($code -eq 1) { $result.Validation = 'InvalidOrUnreadable' }
            }
        }
    } catch {
        $result.Validation = 'Unavailable'
    }
}

if (!$offline) {
    $service = $null
    try {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='ReverseProxy'" -Property State,ProcessId
        $result.Service = if ($service) { $service.State } else { 'NotInstalled' }
    } catch {
        $result.Service = 'Unavailable'
    }
    if ($service -and $service.ProcessId -gt 0) {
        try {
            $result.ListenerPorts = @(Get-NetTCPConnection -State Listen -OwningProcess $service.ProcessId |
                Select-Object -ExpandProperty LocalPort | Sort-Object -Unique)
        } catch {
            $result.ListenerPorts = 'Unavailable'
        }
    }
    try {
        $filter = @{ LogName = 'Application'; ProviderName = 'ReverseProxy' }
        $result.RecentEvents = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 20 | ForEach-Object {
            [pscustomobject]@{ Id = $_.Id; Utc = $_.TimeCreated.ToUniversalTime().ToString('o') }
        })
    } catch {
        $result.RecentEvents = 'Unavailable'
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $result.RecentEvents = @() }
    }
}

[pscustomobject]$result
