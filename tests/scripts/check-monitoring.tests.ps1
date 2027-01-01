#Requires -Version 5.1
# The service and Windows event log are test doubles in every scenario.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$scriptFile = Join-Path $PSScriptRoot '../../scripts/check-monitoring.ps1'
$private = 'sensitive-user-name-or-log-message'
$mock = @{ Service = 'Running'; Log = 'empty'; Calls = 0; Minutes = 5; Limit = 1000; Rows = @() }
function Get-Service {
    [CmdletBinding()]
    param([string]$Name)
    $mock.Calls++
    if ($Name -ne 'ReverseProxy') { throw 'Unexpected service.' }
    if ($mock.Service -eq 'missing') { Write-Error -ErrorId NoServiceFoundForGivenName -Message $private; return }
    if ($mock.Service -eq 'error') { throw $private }
    [pscustomobject]@{ Name = $Name; Status = $mock.Service; DisplayName = $private }
}
function Get-WinEvent {
    [CmdletBinding()]
    param([hashtable]$FilterHashtable, [int]$MaxEvents)
    $mock.Calls++
    if ($FilterHashtable.ProviderName -ne 'ReverseProxy' -or $FilterHashtable.LogName -ne 'Application' -or
        ($FilterHashtable.EndTime - $FilterHashtable.StartTime).TotalMinutes -ne $mock.Minutes -or
        $FilterHashtable.EndTime.Kind -ne 'Utc' -or $MaxEvents -ne ($mock.Limit + 1)) { throw 'Unexpected query.' }
    if ($mock.Log -eq 'empty') { Write-Error -ErrorId NoMatchingEventsFound -Message $private; return }
    if ($mock.Log -eq 'error') { throw $private }
    if ($mock.Log -eq 'similar') { Write-Error -ErrorId NoMatchingEventsFoundOther -Message $private; return }
    $mock.Rows | Select-Object -First $MaxEvents
}

function New-FixtureRecord([int]$Id, [long]$RecordId, [int]$Age = 30, $Provider = 'ReverseProxy', $Channel = 'Application') {
    [pscustomobject]@{
        Id = $Id
        RecordId = $RecordId
        TimeCreated = [datetime]::UtcNow.AddSeconds(-$Age)
        ProviderName = $Provider
        LogName = $Channel
        Message = $private
        UserId = $private
    }
}
function Read-Report([hashtable]$Options = @{}) {
    $result = @(& $scriptFile @Options *>&1)
    if ($result.Count -ne 1 -or ($result[0] | ConvertTo-Json -Depth 4) -match $private) {
        throw 'Unexpected output or disclosure.'
    }
    $result[0]
}

$test = Read-Report @{ TestAlert = $true }
if ($mock.Calls -or $test.Alerts -ne 1 -or $test.Service -ne 'Test' -or $test.Events.Count -ne 1 -or
    !$test.Events[0].Test -or $test.Events[0].Category -ne 'TestAlert' -or $null -ne $test.Events[0].Id) {
    throw 'Test alert was ambiguous or touched Windows.'
}
$quiet = Read-Report
if ($mock.Calls -ne 2 -or !$quiet.Complete -or $quiet.Events.Count -or $quiet.Alerts -or $quiet.Service -ne 'Running') {
    throw 'A quiet interval reported a problem.'
}

$mock.Log = 'records'
$mock.Minutes = 3
$mock.Rows = @(
    New-FixtureRecord 401 17
    New-FixtureRecord 401 16 60
    New-FixtureRecord 401 15 181
    New-FixtureRecord 401 14 -120
    New-FixtureRecord 401 13 30 'AnotherProvider'
    New-FixtureRecord 401 12 30 'ReverseProxy' 'System'
    New-FixtureRecord 999 11
)
$report = Read-Report @{ LookbackMinutes = 3 }
$entry = $report.Events[0]
if (!$report.Complete -or $report.Alerts -ne 1 -or $report.Events.Count -ne 1 -or $entry.Test -or
    $entry.Category -ne 'SignInFailed' -or $entry.Count -ne 2 -or $entry.LastRecordId -ne 17 -or
    $entry.LatestUtc -ne $mock.Rows[0].TimeCreated.ToString('o')) { throw 'Incorrect event grouping.' }

$mock.Minutes = 5
$mock.Limit = 1
$report = Read-Report @{ MaxEvents = 1 }
if ($report.Complete -or $report.Alerts -ne 2 -or $report.Events[0].Category -ne 'EventLimitExceeded' -or
    $report.Events[1].Count -ne 1 -or $report.Events[1].LastRecordId -ne 17) { throw 'Truncated collection was not flagged.' }
$mock.Rows = @($mock.Rows[0])
$report = Read-Report @{ MaxEvents = 1 }
if (!$report.Complete -or $report.Alerts -ne 1) { throw 'Exact limit was reported as overflow.' }
$mock.Limit = 1000
$mock.Rows = @(New-FixtureRecord 401 0)
$report = Read-Report
if ($report.Complete -or $report.Events[0].Category -ne 'EventReadFailed') { throw 'Accepted an invalid record ID.' }

$info = 100,110,114,120,123,125,127,201,400,402,403,405,406,503
$alerts = 101,111,112,113,121,122,124,126,200,210,211,300,301,302,401,404,500,501,502
$mock.Rows = @(foreach ($id in $alerts + $info) { New-FixtureRecord $id $id })
$report = Read-Report
if (!$report.Complete -or $report.Alerts -ne $alerts.Count -or $report.Events.Count -ne $mock.Rows.Count) {
    throw 'Known event summaries are missing.'
}
foreach ($row in $report.Events) {
    if ($row.Alert -ne ($row.Id -in $alerts) -or $row.Test -or $row.Count -ne 1) { throw 'Wrong event severity.' }
    if (($row.Id -eq 113 -and $row.Category -cne 'PortCheckFailed') -or
        ($row.Id -eq 114 -and $row.Category -cne 'PortCheckRecovered')) { throw 'Wrong port check category.' }
    if ($row.Id -eq 406 -and $row.Category -cne 'SettingsExportPrepared') { throw 'Wrong settings export category.' }
    if (($row.Id -eq 502 -and $row.Category -cne 'RetentionFailed') -or
        ($row.Id -eq 503 -and $row.Category -cne 'RetentionRecovered')) { throw 'Wrong traffic log retention category.' }
}

$mock.Service = 'missing'
$mock.Log = 'empty'
$report = Read-Report
if ($report.Service -ne 'Missing' -or $report.Alerts -ne 1 -or $report.Events[0].Category -ne 'ServiceMissing') {
    throw 'Missing service was not reported.'
}
$mock.Service = 'Stopped'
foreach ($failure in 'error','similar') {
    $mock.Log = $failure
    $report = Read-Report
    if ($report.Complete -or $report.Alerts -ne 2 -or $report.Events[0].Category -ne 'ServiceStopped' -or
        $report.Events[1].Category -ne 'EventReadFailed') { throw 'A failed event query hid the service state.' }
}
$mock.Service = 'error'
$mock.Log = 'records'
$report = Read-Report
if ($report.Complete -or $report.Service -ne 'Unavailable' -or $report.Alerts -ne ($alerts.Count + 1)) {
    throw 'A failed service query hid the event log.'
}
foreach ($invalid in @(@{ MaxEvents = 0 }, @{ MaxEvents = 10001 }, @{ LookbackMinutes = 0 },
        @{ LookbackMinutes = 1441 }, @{ TestAlert = $true; LookbackMinutes = 5 })) {
    try { & $scriptFile @invalid; throw 'Accepted invalid parameters.' }
    catch [Management.Automation.ParameterBindingException] {}
}
Write-Output 'Monitoring checks passed.'
