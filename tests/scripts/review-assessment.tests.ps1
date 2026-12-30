#Requires -Version 5.1
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$tool = Join-Path $PSScriptRoot '../../scripts/review-assessment.ps1'
$folder = Join-Path ([IO.Path]::GetTempPath()) ('HyProxy assessment ' + [guid]::NewGuid().ToString('N'))
$report = Join-Path $folder 'report.txt'
$checklist = Join-Path $folder 'checklist.json'
$today = [DateTime]::UtcNow.Date
$culture = [Globalization.CultureInfo]::InvariantCulture
$expires = $today.AddDays(10).ToString('yyyy-MM-dd', $culture)

function Invoke-Review {
    [IO.File]::WriteAllText($checklist, ($record | ConvertTo-Json -Depth 5))
    $summary = & $tool @options
    if (($summary | ConvertTo-Json) -match 'private') { throw 'Disclosed private evidence.' }
    return $summary
}

function Assert-Rejected([string] $Stage, [string] $Raw = '') {
    try {
        if ($Raw) {
            [IO.File]::WriteAllText($checklist, $Raw)
            & $tool @options | Out-Null
        } else { Invoke-Review | Out-Null }
    }
    catch {
        if ($_.Exception.Message -notlike "Assessment evidence failed while $Stage*.") { throw }
        return
    }
    throw "Expected rejection while $Stage."
}

function Assert-InvalidField($Object, [string] $Name, $Value, [string] $Stage) {
    $saved = $Object[$Name]
    $Object[$Name] = $Value
    Assert-Rejected $Stage
    $Object[$Name] = $saved
}

try {
    [void][IO.Directory]::CreateDirectory($folder)
    [IO.File]::WriteAllText($report, 'private synthetic report')
    $options = @{
        Report = $report
        Checklist = $checklist
        ExpectedRevision = 'a' * 40
        ExpectedZipSha256 = 'b' * 64
        ExpectedReportSha256 = (Get-FileHash -LiteralPath $report -Algorithm SHA256).Hash
    }
    $pilot = @{
        status = 'passed'; account = 'NT SERVICE\ReverseProxy'; keyAccess = 'passed'; renewal = 'passed'; restart = 'passed'
        sharing = 'passed'; rollback = 'passed'; evidence = 'private pilot record'
    }
    $record = @{
        revision = $options.ExpectedRevision.ToUpperInvariant()
        zipSha256 = $options.ExpectedZipSha256
        reportSha256 = $options.ExpectedReportSha256
        reportDate = $today.AddDays(-1).ToString('yyyy-MM-dd', $culture)
        scope = 'private staging'; implementer = 'private engineering'; reviewer = 'private assessor'
        sharedSettings = $true; servicePilot = $pilot; highImpactCount = 0; highImpact = @()
    }
    $summary = Invoke-Review
    if ($summary.Fixed -ne 0 -or $summary.Accepted -ne 0 -or $summary.FirstExpiryUtc -or
        $summary.ServicePilot -ne 'passed' -or $summary.Revision -cne $options.ExpectedRevision) { throw 'Unexpected summary.' }
    foreach ($name in 'revision','zipSha256','reportSha256') {
        Assert-InvalidField $record $name ('0' * $record[$name].Length) 'matching'
    }
    Assert-InvalidField $record reviewer ' PRIVATE ENGINEERING ' 'checking the scope'
    Assert-InvalidField $record scope ' ' 'checking the scope'
    Assert-InvalidField $record scope '<approved staging scope reference>' 'checking the scope'
    Assert-InvalidField $record reportDate $expires 'checking the scope'
    Assert-InvalidField $record sharedSettings 'false' 'checking the scope'
    foreach ($name in 'keyAccess','renewal','restart','rollback','evidence') {
        Assert-InvalidField $pilot $name '' 'checking service'
    }
    Assert-InvalidField $pilot renewal 'failed' 'checking service'
    Assert-InvalidField $pilot account 'LocalSystem' 'checking service'
    Assert-InvalidField $pilot sharing 'not-applicable' 'checking service'
    $record.sharedSettings = $false
    $pilot.sharing = 'not-applicable'
    Assert-InvalidField $record highImpactCount '0' 'reconciling'
    Invoke-Review | Out-Null

    $fixed = @{ id = 'A'; status = 'fixed'; retestEvidence = 'private report page 3' }
    $accepted = @{
        id = 'B'; status = 'accepted'; owner = 'private owner'; safeguards = 'private controls'
        approval = 'private ticket'; expires = $expires
    }
    $record.highImpact = @($fixed, $accepted)
    Assert-Rejected 'reconciling'
    $record.highImpactCount = 2
    $summary = Invoke-Review
    if ($summary.Fixed -ne 1 -or $summary.Accepted -ne 1 -or $summary.FirstExpiryUtc -ne $expires) { throw 'Wrong risk counts.' }
    $raw = $record | ConvertTo-Json -Depth 5
    Assert-Rejected 'reading the checklist' $raw.Replace('"highImpact":', '"highImpact":[],"highImpact":')
    Assert-Rejected 'reading the checklist' $raw.Replace('"owner":', '"owner":"","owner":')
    Assert-Rejected 'reading the checklist' $raw.Replace('"owner":', '"\u006fwner":"","owner":')
    Assert-InvalidField $fixed retestEvidence $null 'checking high-impact'
    Assert-InvalidField $accepted owner '<owner>' 'checking high-impact'
    Assert-InvalidField $accepted id ' a ' 'checking high-impact'
    Assert-InvalidField $accepted status 'open' 'checking high-impact'
    foreach ($name in 'owner','safeguards','approval') {
        Assert-InvalidField $accepted $name ' ' 'checking high-impact'
    }
    Assert-InvalidField $accepted expires '2025-02-29' 'checking high-impact'
    Assert-InvalidField $accepted expires $record.reportDate 'checking high-impact'

    $exception = $accepted.Clone()
    $exception.Remove('id')
    $exception.status = 'exception'
    $exception.expires = $today.AddDays(5).ToString('yyyy-MM-dd', $culture)
    $record.servicePilot = $exception
    $summary = Invoke-Review
    if ($summary.ServicePilot -ne 'exception' -or $summary.FirstExpiryUtc -ne $exception.expires) { throw 'Wrong pilot expiry.' }
    Assert-InvalidField $exception expires $today.ToString('yyyy-MM-dd', $culture) 'checking service'
    $exception.Remove('owner')
    Assert-Rejected 'checking service'
    [IO.File]::WriteAllText($report, 'private replacement')
    Assert-Rejected 'reading the independent report'
    Write-Output 'Assessment evidence checks passed.'
} finally {
    if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder, $true) }
}
