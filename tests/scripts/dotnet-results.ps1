#Requires -Version 7.2
# VSTest can exit successfully when a filter selects nothing. Read only this run's TRX.
function Read-HyProxyTestResult {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $report = [xml](Get-Content -LiteralPath $Path -Raw)
    $summary = $report.TestRun.ResultSummary
    if ($summary -isnot [Xml.XmlElement] -or $summary.GetAttribute('outcome') -cne 'Completed' -or
        $summary.Counters -isnot [Xml.XmlElement]) {
        throw "Expected one completed test run in $Path."
    }

    $counts = @{}
    foreach ($key in 'total', 'executed', 'passed', 'failed') {
        $value = $summary.Counters.GetAttribute($key)
        if ($value -notmatch '\A[0-9]+\z') { throw "Invalid $key count in $Path." }
        $counts[$key] = [int]$value
    }
    if ($counts.passed -lt 1) { throw 'No tests passed. Check the filter and platform.' }
    if ($counts.failed -ne 0 -or $counts.executed -ne $counts.passed -or $counts.total -lt $counts.executed) {
        throw "Failed tests or inconsistent test counts in $Path."
    }
    [pscustomobject]@{
        Passed = $counts.passed
        Failed = $counts.failed
        Skipped = $counts.total - $counts.executed
    }
}
