#Requires -Version 5.1
# Check the SDK selected by the CLI separately from the runtime loaded by the published executable.
function Assert-HyProxySdk([string] $Selected) {
    $pin = (Get-Content -LiteralPath (Join-Path $PSScriptRoot '../global.json') -Raw | ConvertFrom-Json).sdk
    if ($Selected -cnotmatch '\A10\.0\.4[0-9]{2}\z' -or [version]$Selected -lt [version]$pin.version -or
        $pin.rollForward -cne 'latestPatch' -or $pin.allowPrerelease -ne $false) {
        throw 'Use the stable .NET 10 SDK feature band and minimum patch in global.json.'
    }
}

function Get-HyProxySdk {
    Push-Location -LiteralPath (Join-Path $PSScriptRoot '..')
    try {
        $selected = dotnet --version
        if ($LASTEXITCODE -ne 0) { throw 'Could not resolve the SDK from global.json.' }
        Assert-HyProxySdk $selected
        return $selected
    } finally { Pop-Location }
}
