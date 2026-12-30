#Requires -Version 5.1
<#
.SYNOPSIS
Compare a Windows staging checklist and independent report with trusted release and report records.

.DESCRIPTION
Use protected local files and obtain the expected values separately from the checklist. This checks
file identity, required evidence fields and dates. It cannot establish independence, interpret the
report, verify release signatures or grant approval. See docs/assessment.md for the review procedure.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string] $Checklist,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string] $Report,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{40}\z')][string] $ExpectedRevision,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string] $ExpectedZipSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string] $ExpectedReportSha256
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$today = [DateTime]::UtcNow.Date

function Assert-UniqueFields([string] $Json) {
    # ConvertFrom-Json can silently take the last value for a repeated field. The framework's
    # JSON reader preserves every member, including repeated fields within a single finding.
    Add-Type -AssemblyName System.Runtime.Serialization
    $reader = [Runtime.Serialization.Json.JsonReaderWriterFactory]::CreateJsonReader(
        [Text.Encoding]::UTF8.GetBytes($Json), [Xml.XmlDictionaryReaderQuotas]::new())
    $tree = [xml]::new()
    try { $tree.Load($reader) } finally { $reader.Dispose() }
    foreach ($object in $tree.SelectNodes('//*[@type="object"]')) {
        $names = @{}
        foreach ($field in $object.psbase.ChildNodes) {
            if ($field.psbase.NamespaceURI) { throw } # Require literal member names from the template.
            $names.Add($field.psbase.LocalName, $true)
        }
    }
}

function Assert-Fields($Record, [string[]] $Names) {
    if ($Record -isnot [pscustomobject] -or @($Record.PSObject.Properties).Count -ne $Names.Count) { throw }
    foreach ($name in $Names) {
        if (!$Record.PSObject.Properties[$name]) { throw }
    }
}

function Assert-Text($Value) {
    if ($Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Value) -or $Value.Trim() -match '^<.*>$') { throw }
}

function Read-Date($Value) {
    Assert-Text $Value
    return [DateTime]::ParseExact($Value, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
}

function Read-Expiry($Record) {
    foreach ($field in 'owner','safeguards','approval') { Assert-Text $Record.$field }
    $expires = Read-Date $Record.expires
    if ($expires -le $today) { throw }
    return $expires
}

$stage = 'reading the independent report'
try {
    $file = Get-Item -LiteralPath $Report -Force
    if ($file -isnot [IO.FileInfo] -or !$file.Length -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw }
    if ((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash -ne $ExpectedReportSha256) { throw }

    $stage = 'reading the checklist'
    $raw = Get-Content -LiteralPath $Checklist -Raw -Encoding UTF8
    if (!$raw.TrimStart().StartsWith('{')) { throw }
    Assert-UniqueFields $raw
    $record = ConvertFrom-Json -InputObject $raw
    Assert-Fields $record @('revision','zipSha256','reportSha256','reportDate','scope','implementer','reviewer',
        'sharedSettings','servicePilot','highImpactCount','highImpact')

    $stage = 'matching the release and report'
    foreach ($name in 'revision','zipSha256','reportSha256') { Assert-Text $record.$name }
    if ($record.revision -ne $ExpectedRevision -or $record.zipSha256 -ne $ExpectedZipSha256 -or
        $record.reportSha256 -ne $ExpectedReportSha256) { throw }

    $stage = 'checking the scope, date and reviewer'
    foreach ($name in 'scope','implementer','reviewer') { Assert-Text $record.$name }
    if ($record.implementer.Trim() -eq $record.reviewer.Trim() -or (Read-Date $record.reportDate) -gt $today) { throw }
    if ($record.sharedSettings -isnot [bool]) { throw }

    $stage = 'checking service pilot evidence or exception'
    $pilot = $record.servicePilot
    Assert-Text $pilot.status
    $earliest = $null
    if ($pilot.status -ceq 'passed') {
        Assert-Fields $pilot @('status','account','keyAccess','renewal','restart','sharing','rollback','evidence')
        Assert-Text $pilot.account
        if ($pilot.account -ne 'NT SERVICE\ReverseProxy') { throw }
        Assert-Text $pilot.evidence
        foreach ($name in 'keyAccess','renewal','restart','rollback') {
            Assert-Text $pilot.$name
            if ($pilot.$name -cne 'passed') { throw }
        }
        $sharing = if ($record.sharedSettings) { 'passed' } else { 'not-applicable' }
        Assert-Text $pilot.sharing
        if ($pilot.sharing -cne $sharing) { throw }
    } elseif ($pilot.status -ceq 'exception') {
        Assert-Fields $pilot @('status','owner','safeguards','approval','expires')
        $earliest = Read-Expiry $pilot
    } else { throw }

    $stage = 'reconciling high-impact findings'
    if (($record.highImpactCount -isnot [int] -and $record.highImpactCount -isnot [long]) -or
        $record.highImpact -isnot [array] -or $record.highImpact.Count -ne $record.highImpactCount) { throw }
    $seen = @{}
    $accepted = 0
    foreach ($finding in $record.highImpact) {
        $stage = "checking high-impact finding $($seen.Count + 1)"
        Assert-Text $finding.id
        if ($seen.ContainsKey($finding.id.Trim())) { throw }
        $seen[$finding.id.Trim()] = $true
        Assert-Text $finding.status
        if ($finding.status -ceq 'fixed') {
            Assert-Fields $finding @('id','status','retestEvidence')
            Assert-Text $finding.retestEvidence
        } elseif ($finding.status -ceq 'accepted') {
            Assert-Fields $finding @('id','status','owner','safeguards','approval','expires')
            $expiry = Read-Expiry $finding
            if (!$earliest -or $expiry -lt $earliest) { $earliest = $expiry }
            $accepted++
        } else { throw }
    }
} catch {
    # The report, checklist contents and parser errors can identify people or staging systems.
    throw "Assessment evidence failed while $stage."
}

[pscustomobject]@{
    Revision = $ExpectedRevision.ToLowerInvariant()
    ZipSha256 = $ExpectedZipSha256.ToLowerInvariant()
    ReportSha256 = $ExpectedReportSha256.ToLowerInvariant()
    ServicePilot = $pilot.status
    Fixed = $seen.Count - $accepted
    Accepted = $accepted
    FirstExpiryUtc = if ($earliest) { $earliest.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
}
