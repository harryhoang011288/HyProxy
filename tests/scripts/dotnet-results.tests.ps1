#Requires -Version 7.2
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'dotnet-results.ps1')

$path = Join-Path ([IO.Path]::GetTempPath()) "hyproxy-$([guid]::NewGuid()).trx"
function Assert-Rejected([string]$Case) {
    try { Read-HyProxyTestResult -Path $path | Out-Null }
    catch { return }
    throw "Accepted a $Case report."
}

try {
    Assert-Rejected 'missing'
    $valid = @'
<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">
  <ResultSummary outcome="Completed">
    <Counters total="8" executed="7" passed="7" failed="0" />
  </ResultSummary>
</TestRun>
'@
    [IO.File]::WriteAllText($path, $valid)
    $rows = @(Read-HyProxyTestResult -Path $path)
    if ($rows.Count -ne 1 -or $rows[0].Passed -isnot [int] -or $rows[0].Failed -isnot [int] -or
        $rows[0].Skipped -isnot [int] -or $rows[0].Passed -ne 7 -or $rows[0].Failed -ne 0 -or $rows[0].Skipped -ne 1) {
        throw 'Expected one result with seven passes and one skip.'
    }

    $invalid = @{
        Empty = ''
        Malformed = '<TestRun>'
        Aborted = $valid.Replace('Completed', 'Aborted')
        Failed = $valid.Replace('failed="0"', 'failed="1"')
        SkippedOnly = $valid.Replace('"7"', '"0"')
        InvalidTotal = $valid.Replace('"8"', '"6"')
        MissingCount = $valid.Replace('failed="0"', '')
        Fractional = $valid.Replace('"7"', '"7.1"')
        Inconsistent = $valid.Replace('passed="7"', 'passed="6"')
        Duplicate = $valid.Replace('</ResultSummary>', '<Counters /></ResultSummary>')
    }
    foreach ($case in $invalid.Keys) {
        [IO.File]::WriteAllText($path, $invalid[$case])
        Assert-Rejected $case
    }
    Write-Host 'TRX test summary checks passed.'
} finally {
    [IO.File]::Delete($path)
}
