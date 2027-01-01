#Requires -Version 7.2
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).ProviderPath
$folder = Join-Path ([IO.Path]::GetTempPath()) "HyProxy skill wrappers $([guid]::NewGuid())"

function Get-ParameterContract($Command) {
    # Normalize the declared parameter types and validation attributes without executing the script.
    $metadata = [System.Management.Automation.CommandMetadata]::new($Command)
    [System.Management.Automation.ProxyCommand]::GetParamBlock($metadata)
}

function Test-SkillWrapper([string]$Wrapper, [string]$Target, [hashtable]$Values) {
    $source = Join-Path $root $Wrapper
    $canonical = Get-Command (Join-Path $root $Target)
    if ((Get-ParameterContract $canonical) -cne (Get-ParameterContract (Get-Command $source))) {
        throw "$Wrapper parameters differ from $Target."
    }

    # Only run a copy. The target binds the real script parameters but cannot build or sign anything.
    $copy = Join-Path $folder $Wrapper
    $fixture = Join-Path $folder $Target
    [void][IO.Directory]::CreateDirectory((Split-Path $copy))
    [void][IO.Directory]::CreateDirectory((Split-Path $fixture))
    Copy-Item -LiteralPath $source -Destination $copy
    $parameters = $canonical.ScriptBlock.Ast.ParamBlock
    if ($parameters.Parameters.Count -ne $Values.Count) { throw "Exercise every parameter of $Target." }
    $stub = @'
if ($PSBoundParameters.Count -eq 0) { throw 'Injected skill failure' }
[pscustomobject]@{ Bound = $PSBoundParameters }
'@
    [IO.File]::WriteAllLines($fixture, [string[]]@($parameters.Extent.Text, $stub))

    $rows = @(& $copy @Values)
    if ($rows.Count -ne 1 -or $rows[0].Bound.Count -ne $Values.Count) {
        throw "$Wrapper must return the single target record with all arguments."
    }
    foreach ($key in $Values.Keys) {
        if ($rows[0].Bound[$key] -cne $Values[$key]) { throw "$Wrapper changed -$key." }
    }

    # Omitted arguments must stay omitted. Failures must reach both scripts and command-line callers.
    try {
        & $copy
        throw "$Wrapper swallowed an exception."
    } catch {
        if ($_.Exception.Message -cne 'Injected skill failure') { throw }
    }
    $failure = & pwsh -NoProfile -NonInteractive -File $copy 2>&1
    if ($LASTEXITCODE -ne 1 -or "$failure" -notmatch 'Injected skill failure') {
        throw "$Wrapper failed to propagate the target failure to pwsh -File."
    }
}

try {
    Test-SkillWrapper '.agents/skills/hyproxy-test/scripts/verify.ps1' 'tests/scripts/verify.ps1' @{
        Suite = 'DotNet'
        Filter = 'FullyQualifiedName~ConfigStoreTests|FullyQualifiedName~RoutingTests'
        PassThru = $true
    }
    Test-SkillWrapper '.agents/skills/hyproxy-release/scripts/package.ps1' 'scripts/package.ps1' @{
        OutputDirectory = 'relative path/test output'
        ExpectedVersion = '1.2.3'
        ReleaseSignerSha256 = 'ab' * 32
        TimestampServer = [uri]'https://timestamp.invalid/test'
    }
    Write-Host 'Skill wrapper checks passed.'
} finally {
    if ([IO.Directory]::Exists($folder)) { [IO.Directory]::Delete($folder, $true) }
}
