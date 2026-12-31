#Requires -Version 7.2
# Inspect the exact publish inputs before signing. Read metadata without loading any application code.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Report)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$items = (Get-Content -LiteralPath $Report -Raw | ConvertFrom-Json).Items
$omitted = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($item in $items.OmittedFrameworkAssembly) { [void]$omitted.Add($item.Filename) }
$assemblies = @($items.FilesToBundle | Where-Object Extension -eq '.dll')
$names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($file in $assemblies) {
    if (!$names.Add($file.RelativePath)) { throw "Duplicate bundle file $($file.RelativePath)." }
}
if (!$names.Contains('ReverseProxy.dll') -or !$omitted.Count) { throw 'Incomplete bundle report.' }
foreach ($name in $omitted) {
    if ($names.Contains("$name.dll")) { throw "Unexpected bundled assembly $name." }
}

$manifest = @($items.FilesToBundle | Where-Object RelativePath -eq 'ReverseProxy.deps.json')
if ($manifest.Count -ne 1) { throw 'Expected one publish dependency manifest.' }
$deps = Get-Content -LiteralPath $manifest[0].FullPath -Raw | ConvertFrom-Json -AsHashtable
$target = $deps.targets[$deps.runtimeTarget.name]
$runtime = foreach ($library in $target.Values) {
    if ($library.Contains('runtime')) {
        # NuGet records lib/<tfm>/... paths. This single-file app flattens them at publish time.
        foreach ($path in $library.runtime.Keys) { [IO.Path]::GetFileName($path) }
    }
}
if (!$names.SetEquals([string[]]$runtime)) { throw 'The dependency manifest and bundled assemblies differ.' }

foreach ($file in $assemblies) {
    $stream = [IO.File]::OpenRead($file.FullPath)
    try {
        $pe = [Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            if (!$pe.HasMetadata) { continue }
            $metadata = [Reflection.Metadata.PEReaderExtensions]::GetMetadataReader($pe)
            foreach ($handle in $metadata.AssemblyReferences) {
                $name = $metadata.GetString($metadata.GetAssemblyReference($handle).Name)
                # Compatibility facades can also reference optional packages outside the runtime packs.
                if ($omitted.Contains($name)) { throw "$($file.RelativePath) requires omitted assembly $name." }
            }
        } finally { $pe.Dispose() }
    } finally { $stream.Dispose() }
}
Write-Host "Checked $($names.Count) bundled assemblies for references to $($omitted.Count) omitted framework assemblies."
