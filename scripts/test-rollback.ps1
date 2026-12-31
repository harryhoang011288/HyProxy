#Requires -Version 5.1
<#
.SYNOPSIS
Rehearse a rollback with local copies of one approved HyProxy single-file executable and settings backup.

.DESCRIPTION
Take both file digests, the version and the listener settings from the same trusted recovery record.
Use local storage and a private local temp directory. Zero means a disabled public port. The tool runs
only version, check and show on isolated copies. It never starts a service or binds any ports.
Cleanup retries short-lived file locks. A cleanup failure invalidates the rehearsal even if validation passed.
This checks CLI compatibility. Rehearse actual service recovery and certificate access on Windows staging.
Use PowerShell 7.3 or later on Linux for private temporary directories.

.EXAMPLE
.\scripts\test-rollback.ps1 -ProxyPath $binary -ConfigPath $backup -ExpectedProxySha256 $exeHash -ExpectedConfigSha256 $configHash -ExpectedVersion 1.1.0 -ExpectedAddress '*' -ExpectedHttpPort 80 -ExpectedHttpsPort 443 -ExpectedAdminPort 9900
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string] $ProxyPath,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string] $ConfigPath,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string] $ExpectedProxySha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string] $ExpectedConfigSha256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9]+\.[0-9]+\.[0-9]+\z')][string] $ExpectedVersion,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string] $ExpectedAddress,
    [Parameter(Mandatory)][ValidateRange(0, 65535)][int] $ExpectedHttpPort,
    [Parameter(Mandatory)][ValidateRange(0, 65535)][int] $ExpectedHttpsPort,
    [Parameter(Mandatory)][ValidateRange(1, 65535)][int] $ExpectedAdminPort
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$windows = [IO.Path]::DirectorySeparatorChar -eq '\'

function Get-LocalPath([string] $Path) {
    if (![IO.Path]::IsPathRooted($Path)) {
        if ($PWD.Provider.Name -ne 'FileSystem') { throw }
        $Path = [IO.Path]::Combine($PWD.ProviderPath, $Path)
    }
    if ($windows) {
        if ($Path -notmatch '\A[A-Z]:[\\/][^:]*\z' -or [IO.DriveInfo]::new($Path.Substring(0, 3)).DriveType -ne 'Fixed') { throw }
    } elseif ($Path -notmatch '\A/(?!/)' -or $Path.Contains('\')) { throw }

    # Inspect ancestors before accessing their children, including the temporary directory.
    $full = [IO.Path]::GetFullPath($Path)
    $part = [IO.Path]::GetPathRoot($full)
    foreach ($name in $full.Substring($part.Length).Split([IO.Path]::DirectorySeparatorChar)) {
        if (!$name) { continue }
        $part = [IO.Path]::Combine($part, $name)
        if ([IO.File]::GetAttributes($part) -band [IO.FileAttributes]::ReparsePoint) { throw }
    }
    return $full
}

function New-RehearsalFolder {
    $temp = Get-LocalPath ([IO.Path]::GetTempPath())
    if (!$windows) { return [IO.Directory]::CreateTempSubdirectory('HyProxy-') }
    $folder = [IO.DirectoryInfo]::new([IO.Path]::Combine($temp, 'HyProxy-' + [guid]::NewGuid().ToString('N')))
    if ($folder.Exists) { throw }
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;$owner)", 'Access')
    if ($PSEdition -eq 'Desktop') { $folder.Create($security) }
    else { [IO.FileSystemAclExtensions]::Create($folder, $security) }
    return $folder
}

function Remove-RehearsalFolder([IO.DirectoryInfo] $Directory, [string] $ValidationFailure) {
    # A scanner or Windows may briefly hold the executable after the process exits.
    for ($attempt = 1; ; $attempt++) {
        try {
            $Directory.Delete($true)
            return
        } catch {
            $cause = $_.Exception.GetBaseException()
            $denied = $cause -is [UnauthorizedAccessException]
            if ($attempt -lt 5 -and ($cause.GetType() -eq [IO.IOException] -or ($windows -and $denied))) {
                Start-Sleep -Milliseconds (100 * $attempt)
                continue
            }

            # Report the system error without disclosing paths or replacing a failed validation stage.
            $reason = if ($denied) { 'access denied' } elseif ($cause -is [IO.IOException]) { 'I/O error' } else { 'unexpected error' }
            $code = '0x{0:X8}' -f $cause.HResult
            $message = "Could not remove the private rollback rehearsal directory on attempt $attempt ($reason, HRESULT $code)."
            throw "$ValidationFailure $message".TrimStart()
        }
    }
}

function Copy-ApprovedFile([string] $Source, [string] $Destination, [string] $Digest) {
    # Stream only the default contents. Verify the actual private copy before any process starts.
    $inputFile = [IO.File]::OpenRead((Get-LocalPath $Source))
    try {
        if (!$inputFile.Length) { throw }
        $copy = [IO.File]::Open($Destination, 'CreateNew', 'Write', 'None')
        try { $inputFile.CopyTo($copy) } finally { $copy.Dispose() }
    } finally { $inputFile.Dispose() }
    if ((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash -ne $Digest) { throw }
}

function Invoke-RollbackCommand([string] $Command) {
    $process = New-Object System.Diagnostics.Process
    try {
        $start = $process.StartInfo
        $start.FileName = $exe
        $start.WorkingDirectory = $folder.FullName
        $start.Arguments = "$Command --data data"
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $start.RedirectStandardError = $start.RedirectStandardInput = $true
        # Do not inherit synchronization, runtime hooks or diagnostics settings.
        $start.EnvironmentVariables.Clear()
        if ($windows) { $start.EnvironmentVariables['SystemRoot'] = [Environment]::GetFolderPath('Windows') }
        $start.EnvironmentVariables['DOTNET_EnableDiagnostics'] = '0'
        $start.EnvironmentVariables['DOTNET_BUNDLE_EXTRACT_BASE_DIR'] = $folder.FullName
        foreach ($key in 'TEMP', 'TMP', 'TMPDIR') { $start.EnvironmentVariables[$key] = $folder.FullName }
        if (!$process.Start()) { throw }
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(30000)) {
            $process.Kill()
            $process.WaitForExit()
            throw
        }
        if ($process.ExitCode -ne 0 -or $stderr.GetAwaiter().GetResult().Length) { throw }
        return $stdout.GetAwaiter().GetResult()
    } finally { $process.Dispose() }
}

$folder = $null
$validationFailure = ''
$stage = 'private directory creation'
try {
    $folder = New-RehearsalFolder
    $exe = [IO.Path]::Combine($folder.FullName, 'ReverseProxy.exe')
    $data = $folder.CreateSubdirectory('data')
    $stage = 'binary verification'
    Copy-ApprovedFile $ProxyPath $exe $ExpectedProxySha256
    $stage = 'settings verification'
    Copy-ApprovedFile $ConfigPath ([IO.Path]::Combine($data.FullName, 'config.json')) $ExpectedConfigSha256
    if (!$windows) { [IO.File]::SetUnixFileMode($exe, [IO.UnixFileMode]'UserRead,UserExecute') }

    $stage = 'version verification'
    if ((Invoke-RollbackCommand version).Trim() -cne $ExpectedVersion) { throw }
    $stage = 'settings validation'
    [void](Invoke-RollbackCommand check)
    $stage = 'reading validated settings'
    $settings = Invoke-RollbackCommand show | ConvertFrom-Json
    $stage = 'listener verification'
    $listen = $settings.listen
    if ($listen.address -isnot [string] -or !$listen.address.Equals($ExpectedAddress)) { throw }
    $ports = @{ httpPort = $ExpectedHttpPort; httpsPort = $ExpectedHttpsPort; adminPort = $ExpectedAdminPort }
    foreach ($name in $ports.Keys) {
        $actual = $listen.$name
        if ($null -eq $actual -and $ports[$name] -eq 0) { continue }
        if (($actual -isnot [int] -and $actual -isnot [long]) -or $actual -ne $ports[$name]) { throw }
    }
} catch {
    # Suppress private paths, CLI messages and settings, including JSON parser errors.
    $validationFailure = "Rollback rehearsal failed during $stage."
    throw $validationFailure
} finally {
    if ($folder) { Remove-RehearsalFolder $folder $validationFailure }
}

[pscustomobject]@{
    Validation = 'Passed'
    Version = $ExpectedVersion
    ProxySha256 = $ExpectedProxySha256.ToLowerInvariant()
    ConfigSha256 = $ExpectedConfigSha256.ToLowerInvariant()
}
