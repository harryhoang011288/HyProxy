#Requires -Version 7.2
# Compatibility entry point for existing calls to the release skill.
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()][string]$OutputDirectory,
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+$')][string]$ExpectedVersion,
    [ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$ReleaseSignerSha256,
    [ValidateNotNullOrEmpty()][uri]$TimestampServer
)

$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot '../../../../scripts/package.ps1') @PSBoundParameters
