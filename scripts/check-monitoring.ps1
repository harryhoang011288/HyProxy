#Requires -Version 5.1
<#
.SYNOPSIS
Read local HyProxy service state and summarize recent Windows Application events.
.DESCRIPTION
Outputs one collector object. The Alerts field counts categories requiring review. Check Complete
as well as Alerts. A failed or truncated read cannot establish a quiet interval.
Use node, Id and LastRecordId to deduplicate event summaries from overlapping windows.
-TestAlert produces a synthetic alert only. Nothing is sent or written to Windows.
.EXAMPLE
.\scripts\check-monitoring.ps1 -LookbackMinutes 5 | ConvertTo-Json -Depth 4
.EXAMPLE
.\scripts\check-monitoring.ps1 -TestAlert | ConvertTo-Json -Depth 4
#>
[CmdletBinding(DefaultParameterSetName = 'Local', PositionalBinding = $false)]
param(
    [Parameter(ParameterSetName = 'Local')][ValidateRange(1,1440)][int] $LookbackMinutes = 5,
    [Parameter(ParameterSetName = 'Local')][ValidateRange(1,10000)][int] $MaxEvents = 1000,
    [Parameter(ParameterSetName = 'Test', Mandatory)][switch] $TestAlert
)
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$checked = [datetime]::UtcNow
$events = [Collections.Generic.List[object]]::new()
$complete = $true
function New-Summary([string] $Category, [bool] $Alert, $Id = $null, [int] $Count = 1,
                     [datetime] $Latest = $checked, $RecordId = $null) {
    [pscustomobject]@{
        Category = $Category
        Id = $Id
        Count = $Count
        LatestUtc = $Latest.ToUniversalTime().ToString('o')
        LastRecordId = $RecordId
        Alert = $Alert
        Test = [bool]$TestAlert
    }
}

if ($PSCmdlet.ParameterSetName -eq 'Test') {
    if (!$TestAlert) { throw 'Specify -TestAlert to simulate an alert.' }
    $service = 'Test'
    $events.Add((New-Summary 'TestAlert' $true))
} else {
    # Keep the service observation independent of access to the event log.
    $service = 'Unavailable'
    try {
        $found = @(Get-Service -Name 'ReverseProxy' -ErrorAction Stop)
        if (!$found.Count) { $service = 'Missing' }
        elseif ($found.Count -eq 1 -and $found[0].Name -eq 'ReverseProxy' -and
            $found[0].Status -in 'Running','Stopped','Paused','PausePending','ContinuePending','StartPending','StopPending') {
            $service = [string]$found[0].Status
        }
    } catch {
        if ($_.FullyQualifiedErrorId.Split(',')[0] -eq 'NoServiceFoundForGivenName') { $service = 'Missing' }
    }
    if ($service -eq 'Unavailable') { $complete = $false }
    if ($service -ne 'Running') { $events.Add((New-Summary "Service$service" $true)) }

    # Keep aligned with Hosting/AppEvents.cs. Never render event messages, user names or exception text.
    $names = @{
        100 = 'Started'; 101 = 'Stopped'; 110 = 'PortOpen'; 111 = 'PortUnavailable'; 112 = 'PortShared'
        113 = 'PortCheckFailed'; 114 = 'PortCheckRecovered'
        120 = 'ConfigChanged'; 121 = 'ConfigInvalid'; 122 = 'PublisherUnhealthy'; 123 = 'PublisherRecovered'
        124 = 'SyncFailed'; 125 = 'SyncRecovered'
        126 = 'RecoveryCopyFailed'; 127 = 'RecoveryCopyRestored'
        200 = 'ServerDown'; 201 = 'ServerUp'; 210 = 'WindowsSignIn'; 211 = 'RequestLoop'
        300 = 'CertificateMissing'; 301 = 'CertificateExpiring'; 302 = 'CertificateUnusable'
        400 = 'SignedIn'; 401 = 'SignInFailed'; 402 = 'PasswordChanged'; 403 = 'AccountChanged'; 404 = 'AuditFailed'
        405 = 'SettingsCommitted'; 406 = 'SettingsExportPrepared'
        500 = 'TrafficLogFailed'; 501 = 'TrafficDropped'
        502 = 'RetentionFailed'; 503 = 'RetentionRecovered'
    }
    $information = 100,110,114,120,123,125,127,201,400,402,403,405,406,503
    $filter = @{
        LogName = 'Application'
        ProviderName = 'ReverseProxy'
        StartTime = $checked.AddMinutes(-$LookbackMinutes)
        EndTime = $checked
    }
    try {
        # Get-WinEvent returns the newest first. Read one extra record to detect a truncated window.
        $records = @(Get-WinEvent -FilterHashtable $filter -MaxEvents ($MaxEvents + 1) -ErrorAction Stop)
        if ($records.Count -gt $MaxEvents) {
            $complete = $false
            $events.Add((New-Summary 'EventLimitExceeded' $true))
            $records = $records[0..($MaxEvents - 1)]
        }
        $groups = $records | Where-Object {
            $_.LogName -eq 'Application' -and $_.ProviderName -eq 'ReverseProxy' -and
            $names.ContainsKey([int]$_.Id) -and $_.TimeCreated.ToUniversalTime() -ge $filter.StartTime -and
            $_.TimeCreated.ToUniversalTime() -le $checked
        } | Group-Object -Property Id
        foreach ($group in $groups) {
            $latest = $group.Group | Sort-Object -Property RecordId -Descending | Select-Object -First 1
            if ([long]$latest.RecordId -lt 1) { throw 'Missing event record ID.' }
            $id = [int]$latest.Id
            $events.Add((New-Summary $names[$id] ($id -notin $information) $id $group.Count $latest.TimeCreated ([long]$latest.RecordId)))
        }
    } catch {
        # Windows also raises a nonterminating error when the query succeeded but no events matched.
        if ($_.FullyQualifiedErrorId.Split(',')[0] -ne 'NoMatchingEventsFound') {
            $complete = $false
            $events.Add((New-Summary 'EventReadFailed' $true))
        }
    }
}

[pscustomobject]@{
    CheckedUtc = $checked.ToString('o')
    Service = $service
    Complete = $complete
    Alerts = @($events | Where-Object Alert).Count
    Events = $events.ToArray()
}
