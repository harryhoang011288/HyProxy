#Requires -Version 5.1
#Requires -PSEdition Desktop
#Requires -RunAsAdministrator

<#
.SYNOPSIS
Removes the reverse proxy from this server. Settings, password and logs stay.
For a virtual account pilot, review retained permissions and remove individual pilot key grants
with the certificate administrator first. Recreating the service reuses its SID.

.PARAMETER RemoveData
Deletes the settings, the password and all traffic logs as well.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy AllSigned -File "C:\Program Files\ReverseProxy\uninstall.ps1"
#>
[CmdletBinding()]
param([switch] $RemoveData)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$ServiceName = 'ReverseProxy'
$ProgramFolder = Join-Path $env:ProgramFiles 'ReverseProxy'
$DataFolder = Join-Path $env:ProgramData 'ReverseProxy'

$service = Get-CimInstance Win32_Service -Filter "Name = '$ServiceName'"
if ($service) {
    if ($service.PathName.Trim('"') -ne (Join-Path $ProgramFolder 'ReverseProxy.exe')) {
        Write-Host "The service $ServiceName belongs to another program: $($service.PathName). Nothing was changed." -ForegroundColor Red
        exit 1
    }

    Write-Host 'Stopping the service...'
    Stop-Service $ServiceName
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "The service could not be removed (sc.exe reported error $LASTEXITCODE)." -ForegroundColor Red
        exit 1
    }
}

Get-NetFirewallRule -Name $ServiceName -ErrorAction SilentlyContinue | Remove-NetFirewallRule
if (Test-Path "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$ServiceName") {
    Remove-EventLog -Source $ServiceName
}

# A window that is still in the folder keeps Windows from deleting it, so at least this one leaves.
Set-Location $env:windir
[Environment]::CurrentDirectory = $env:windir
if (Test-Path $ProgramFolder) {
    foreach ($file in Get-ChildItem $ProgramFolder -File | Where-Object { $_.Name -like 'ReverseProxy*.exe' -or $_.Name -in 'README.md', 'uninstall.ps1', 'renew-certificate.ps1' }) {
        # Windows can hold on to the program for a moment after the service has stopped.
        for ($i = 1; Test-Path $file.FullName; $i++) {
            try {
                Remove-Item $file.FullName -Force
            }
            catch {
                if ($i -eq 10) {
                    throw
                }

                Start-Sleep -Seconds 1
            }
        }
    }

    $guide = Join-Path $ProgramFolder 'docs\sync.md'
    if (Test-Path -LiteralPath $guide -PathType Leaf) {
        Remove-Item -LiteralPath $guide -Force
    }

    try {
        $docs = Join-Path $ProgramFolder 'docs'
        if (Test-Path -LiteralPath $docs -PathType Container) {
            [System.IO.Directory]::Delete($docs)
        }
        [System.IO.Directory]::Delete($ProgramFolder) # Unlike Remove-Item, never deletes other files.
    }
    catch {
        Write-Host "The folder $ProgramFolder is still in use or contains other files, so it was not deleted."
    }
}

if ($RemoveData -and (Test-Path $DataFolder)) {
    Remove-Item $DataFolder -Recurse -Force
}

Write-Host 'The reverse proxy was removed.' -ForegroundColor Green
if (Test-Path $DataFolder) {
    Write-Host "Your settings, password and logs are still in $DataFolder. Delete that folder if you don't need them any more."
}
