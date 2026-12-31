#Requires -Version 7.2
# Model a flat publish using one managed DLL already shipped with PowerShell.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$verify = Join-Path $PSScriptRoot '../../scripts/verify-bundle.ps1'
$folder = Join-Path ([IO.Path]::GetTempPath()) "hyproxy-bundle-$([guid]::NewGuid())"
[void][IO.Directory]::CreateDirectory($folder)
try {
    $report = Join-Path $folder 'bundle.json'
    $manifest = Join-Path $folder 'ReverseProxy.deps.json'
    $assembly = [Uri].Assembly
    $app = @{ RelativePath = 'ReverseProxy.dll'; Extension = '.dll'; FullPath = $assembly.Location }
    $deps = @{ RelativePath = 'ReverseProxy.deps.json'; Extension = '.json'; FullPath = $manifest }
    $items = @{
        FilesToBundle = @($app, $deps)
        OmittedFrameworkAssembly = @(@{ Filename = 'Optional.Feature' })
    }
    $runtime = @{ 'lib/net10.0/ReverseProxy.dll' = @{} }
    $data = @{ runtimeTarget = @{ name = 'test' }; targets = @{ test = @{ app = @{ runtime = $runtime } } } }
    function Test-Report([string]$ExpectedError) {
        @{ Items = $items } | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $report
        $data | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $manifest
        try { & $verify -Report $report }
        catch {
            if ($ExpectedError -and $_.Exception.Message.Contains($ExpectedError)) { return }
            throw
        }
        if ($ExpectedError) { throw "Expected the verifier to reject $ExpectedError." }
    }

    Test-Report
    $items.OmittedFrameworkAssembly[0].Filename = $assembly.GetReferencedAssemblies()[0].Name
    Test-Report 'requires omitted assembly'
    $items.OmittedFrameworkAssembly[0].Filename = 'ReverseProxy'
    Test-Report 'Unexpected bundled assembly'
    $items.OmittedFrameworkAssembly[0].Filename = 'Optional.Feature'
    $runtime['Optional.Feature.dll'] = @{}
    Test-Report 'dependency manifest and bundled assemblies differ'
    $items.FilesToBundle += $app
    Test-Report 'Duplicate bundle file'
    Write-Host 'Bundle verification checks passed.'
} finally {
    [IO.Directory]::Delete($folder, $true)
}
