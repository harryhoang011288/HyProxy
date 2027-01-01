#Requires -Version 7.2
<#
.SYNOPSIS
Run HyProxy's Windows verification or one selected suite. Installer runs offline fixtures. LinuxTimeout runs the Linux-only test.
.PARAMETER Filter
A VSTest filter for -Suite DotNet. A run that executes no tests fails.
.PARAMETER PassThru
Return the validated Passed, Failed and Skipped counts for -Suite DotNet to the calling PowerShell script.
#>
[CmdletBinding()]
param(
    [ValidateSet('All', 'DotNet', 'JavaScript', 'Installer', 'PowerShell', 'Browser', 'LinuxTimeout')]
    [string]$Suite = 'All',
    [ValidateNotNullOrEmpty()][string]$Filter,
    [switch]$PassThru
)

# Compatibility entry point for existing skill commands.
& (Join-Path $PSScriptRoot '../../../../tests/scripts/verify.ps1') @PSBoundParameters
