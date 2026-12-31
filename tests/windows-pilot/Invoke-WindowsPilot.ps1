#Requires -Version 7.2
<#
.SYNOPSIS
Run HyProxy staging checks, benchmarks and tuning on a disposable Windows x64 host.
.DESCRIPTION
The portable kit contains both trusted verification helpers and the pinned test ZIP.
Building from source and IIS Express checks require a clean fc8071f checkout.
No service is installed.
.EXAMPLE
.\Invoke-WindowsPilot.ps1 -RepoRoot C:\Trusted\HyProxy -Archive C:\Staging\HyProxy-1.1.0-fc8071f-test-win-x64.zip
#>
[CmdletBinding(PositionalBinding = $false, DefaultParameterSetName = 'PinnedZip')]
param(
    [Parameter(ParameterSetName = 'PinnedZip')]
    [Parameter(ParameterSetName = 'Build', Mandatory)][string] $RepoRoot,
    [Parameter(ParameterSetName = 'PinnedZip')][string] $Archive,
    [Parameter(ParameterSetName = 'Build', Mandatory)][switch] $BuildFromSource,
    [string] $IisExpressPath,
    [string] $Results = (Join-Path $PWD 'windows-results')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$revision = 'fc8071fee572263d48915455ea6f011ddd520d9b'
$countryDigest = 'de7425ccfdaebff2576050f855079368be869365b1ac87359d783bfbe46804db'
$pinnedName = 'HyProxy-1.1.0-fc8071f-test-win-x64.zip'
$ExpectedSha256 = 'a0257eddf195254370cd256b9e9b7266359a9d4a285c3dcc33e32d0dbf4d7d93'
if (!$IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'A native Windows x64 staging host is required.'
}
if ($env:HYPROXY_SYNC_ROLE -or $env:HYPROXY_SYNC_DIRECTORY) {
    throw 'Run in a staging session without HyProxy sync settings.'
}
if ($IisExpressPath -and !$RepoRoot) { throw 'The IIS Express fixture requires -RepoRoot.' }
if (!$Archive) { $Archive = Join-Path $PSScriptRoot $pinnedName }
& python -B -c "import psutil, sys; sys.exit(0 if sys.version_info >= (3,12) else 1)"
if ($LASTEXITCODE -ne 0) { throw 'Python 3.12+ with psutil is required.' }

function Get-LocalPath([string] $Path) {
    if (![IO.Path]::IsPathRooted($Path)) {
        if ($PWD.Provider.Name -ne 'FileSystem') { throw 'Use a local filesystem path.' }
        $Path = [IO.Path]::Combine($PWD.ProviderPath, $Path)
    }
    if ($Path -notmatch '\A[A-Z]:[\\/][^:]*\z' -or [IO.DriveInfo]::new($Path.Substring(0, 3)).DriveType -ne 'Fixed') {
        throw 'Use a local fixed drive for the checkout, archive and TEMP.'
    }
    $full = [IO.Path]::GetFullPath($Path)
    $part = [IO.Path]::GetPathRoot($full)
    foreach ($name in $full.Substring($part.Length).Split([IO.Path]::DirectorySeparatorChar)) {
        if (!$name) { continue }
        $part = [IO.Path]::Combine($part, $name)
        if ([IO.File]::GetAttributes($part) -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Use paths without reparse points.'
        }
    }
    return $full
}

function New-StageDirectory {
    $temp = Get-LocalPath ([IO.Path]::GetTempPath())
    $folder = [IO.DirectoryInfo]::new([IO.Path]::Combine($temp, 'HyProxy-Stage-' + [guid]::NewGuid().ToString('N')))
    if ($folder.Exists) { throw 'Expected a new scratch directory.' }
    $owner = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;$owner)", 'Access')
    [IO.FileSystemAclExtensions]::Create($folder, $security)
    return $folder
}

function Expand-StagePackage([string] $Path, [string] $Digest, [string] $Destination) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $stream = [IO.File]::OpenRead($Path)
    try {
        if ((Get-FileHash -InputStream $stream -Algorithm SHA256).Hash -ne $Digest) {
            throw 'The ZIP does not match the expected SHA-256. Nothing was extracted.'
        }
        $stream.Position = 0
        $zip = [IO.Compression.ZipArchive]::new($stream)
        try {
            # Only these fixed paths can be written, even for an alternate test build.
            $names = 'ReverseProxy.exe', 'install.ps1', 'uninstall.ps1', 'renew-certificate.ps1', 'README.md', 'docs/sync.md'
            if ($zip.Entries.Count -ne $names.Count) { throw 'Unexpected ZIP entry count.' }
            [void][IO.Directory]::CreateDirectory([IO.Path]::Combine($Destination, 'docs'))
            foreach ($name in $names) {
                $entry = $zip.GetEntry($name)
                if (!$entry -or !$entry.Length) { throw "Missing or empty package file $name." }
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, [IO.Path]::Combine($Destination, $name))
            }
        } finally { $zip.Dispose() }
    } finally { $stream.Dispose() }
}

function Invoke-StageCommand([ValidateSet('version','init','check','show','country-db')][string] $Command) {
    # Keep settings, single-file extraction and temporary files inside the disposable directory.
    $process = [Diagnostics.Process]::new()
    try {
        $start = $process.StartInfo
        $start.FileName = $exe
        $start.WorkingDirectory = $scratch.FullName
        $start.Arguments = "$Command --data data"
        if ($Command -eq 'init') {
            $start.Arguments += ' --address 127.0.0.1 --http-port 18080 --https-port 0 --admin-port 19900'
        }
        $start.UseShellExecute = $false
        $start.RedirectStandardOutput = $start.RedirectStandardError = $start.RedirectStandardInput = $true
        $start.EnvironmentVariables.Clear()
        $start.EnvironmentVariables['SystemRoot'] = [Environment]::GetFolderPath('Windows')
        $start.EnvironmentVariables['DOTNET_EnableDiagnostics'] = '0'
        foreach ($key in 'DOTNET_BUNDLE_EXTRACT_BASE_DIR', 'TEMP', 'TMP', 'TMPDIR') {
            $start.EnvironmentVariables[$key] = $scratch.FullName
        }
        if (!$process.Start()) { throw "Could not start the $Command check." }
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (!$process.WaitForExit(30000)) {
            $process.Kill()
            $process.WaitForExit()
            throw "The $Command check timed out."
        }
        if ($process.ExitCode -ne 0 -or $stderr.GetAwaiter().GetResult().Length) { throw "The $Command check failed." }
        return $stdout.GetAwaiter().GetResult()
    } finally { $process.Dispose() }
}

$resultPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Results)
$resultParent = Get-LocalPath ([IO.Path]::GetDirectoryName($resultPath))
$Results = [IO.Path]::Combine($resultParent, [IO.Path]::GetFileName($resultPath))
if (Test-Path -LiteralPath $Results) { throw 'Choose a new results directory.' }
if ($RepoRoot) {
    $root = Get-LocalPath $RepoRoot
    $head = & git -C $root rev-parse HEAD
    if ($LASTEXITCODE -ne 0 -or $head -ne $revision) { throw "Expected source revision $revision." }
    $changed = & git -C $root status --porcelain
    if ($LASTEXITCODE -ne 0 -or $changed) { throw 'A clean source checkout is required.' }
    $database = Get-LocalPath ([IO.Path]::Combine($root, 'src/ReverseProxy/Access/user-country.mmdb'))
    if ((Get-FileHash -LiteralPath $database -Algorithm SHA256).Hash -ne $countryDigest) {
        throw 'The country database differs from the pinned checkout.'
    }
} else {
    $root = Get-LocalPath $PSScriptRoot
}
if (!$BuildFromSource) { $source = Get-LocalPath $Archive }
if ($IisExpressPath) { $IisExpressPath = Get-LocalPath $IisExpressPath }
$verifier = Get-LocalPath ([IO.Path]::Combine($root, 'scripts/verify-package.ps1'))
$rollback = Get-LocalPath ([IO.Path]::Combine($root, 'scripts/test-rollback.ps1'))
# Pin the trusted helpers from the reviewed revision, allowing Git's LF and CRLF checkouts.
if ((Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash -notin @(
    'dc70336b2e023933cb2b63e0998ae26d6bf5209c9ccf956a4379adf5a8b761e7',
    '4a2f2d21af01174b258d5dc7c3e46933f75e34164088540f1b1557490b2a716a'
)) { throw 'Unexpected package verifier. Use the trusted fc8071f checkout.' }
if ((Get-FileHash -LiteralPath $rollback -Algorithm SHA256).Hash -notin @(
    'fb49b796b3f286f76df76cbb705be1473d53477edc042f2041cbac93f76b8f52',
    'b51095f7a744e03d6e1fc08144c7757648db43519b37ef7fb0e534f8bec7abdb'
)) { throw 'Unexpected rollback helper. Use the trusted fc8071f checkout.' }

$scratch = $null
try {
    $scratch = New-StageDirectory
    if ($BuildFromSource) {
        $packager = Join-Path $root '.agents/skills/hyproxy-release/scripts/package.ps1'
        $package = & $packager -ExpectedVersion '1.1.0' -OutputDirectory $scratch.FullName
        if ($package.SignaturesVerified -ne 0) { throw 'Expected an unsigned test package.' }
        $source = $package.Archive
        $ExpectedSha256 = $package.SHA256
    }
    $packageFolder = $scratch.CreateSubdirectory('package').FullName
    Expand-StagePackage $source $ExpectedSha256 $packageFolder
    $verified = & $verifier -Archive $source -ExpectedSha256 $ExpectedSha256 -PackageFolder $packageFolder
    if ($verified.FilesVerified -ne 6 -or $verified.SHA256 -ne $ExpectedSha256) { throw 'Package verification failed.' }
    $exe = [IO.Path]::Combine($packageFolder, 'ReverseProxy.exe')
    $version = (Invoke-StageCommand version).Trim()
    if ($version -cne '1.1.0') { throw 'Expected HyProxy version 1.1.0.' }
    [void](Invoke-StageCommand init)
    [void](Invoke-StageCommand check)
    $listen = (Invoke-StageCommand show | ConvertFrom-Json).listen
    if ($listen.address -ne '127.0.0.1' -or $listen.httpPort -ne 18080 -or
        $null -ne $listen.httpsPort -or $listen.adminPort -ne 19900) {
        throw 'The initialized listener settings differ from the requested settings.'
    }
    $country = Invoke-StageCommand country-db | ConvertFrom-Json
    if ($country.source -cne 'Bundled' -or $null -ne $country.problem -or !$country.updated -or
        $country.sha256 -ne $countryDigest) {
        throw 'The bundled country database differs from the pinned revision.'
    }

    $settings = [IO.Path]::Combine($scratch.FullName, 'data/config.json')
    $recovery = @{
        ProxyPath = $exe
        ConfigPath = $settings
        ExpectedProxySha256 = $verified.ExecutableSha256
        ExpectedConfigSha256 = (Get-FileHash -LiteralPath $settings -Algorithm SHA256).Hash
        ExpectedVersion = $version
        ExpectedAddress = '127.0.0.1'
        ExpectedHttpPort = 18080
        ExpectedHttpsPort = 0
        ExpectedAdminPort = 19900
    }
    $result = & $rollback @recovery
    if ($result.Validation -cne 'Passed' -or $result.ProxySha256 -ne $verified.ExecutableSha256) {
        throw 'Rollback rehearsal failed for the verified executable.'
    }

    if ($BuildFromSource -and $verified.ExecutableSha256 -ne $package.ExecutableSha256) {
        throw 'The packaged executable differs from the verified build.'
    }
    $output = (New-Item -ItemType Directory -Path $Results -ErrorAction Stop).FullName
    $evidence = [ordered]@{
        Revision = $revision
        System = [Runtime.InteropServices.RuntimeInformation]::OSDescription
        Architecture = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        LogicalProcessors = [Environment]::ProcessorCount
        Package = $PSCmdlet.ParameterSetName
        Version = $version
        ArchiveSha256 = $verified.SHA256
        ExecutableSha256 = $verified.ExecutableSha256
        FilesVerified = $verified.FilesVerified
        SignaturesVerified = $verified.SignaturesVerified
        BundledCountryDate = $country.updated
        BundledCountrySha256 = $country.sha256
        RollbackFixture = $result.Validation
        IISExpress = 'Not requested'
        Fixtures = 'Pending'
    }
    $native = Join-Path $output 'native.json'
    if ($IisExpressPath) { $evidence.IISExpress = 'Pending' }
    $evidence | ConvertTo-Json | Set-Content -LiteralPath $native -Encoding utf8
    if ($IisExpressPath) {
        # Only the optional IIS fixture needs literal 443. Fail before starting IIS if a bind is unavailable.
        foreach ($address in '127.0.0.1','127.0.0.2','127.0.0.3') {
            $probe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Parse($address),443)
            try { $probe.ExclusiveAddressUse = $true; $probe.Start() } finally { $probe.Stop() }
        }
        # The original test expected an explicit :443 even though the server address is canonicalized.
        # Use the corrected test in a disposable export. Keep the source checkout and package intact.
        $testZip = Join-Path $scratch.FullName 'iis-source.zip'
        $testRoot = Join-Path $scratch.FullName 'iis'
        & git -C $root archive --format=zip "--output=$testZip" $revision
        if ($LASTEXITCODE -ne 0) { throw 'Could not export the pinned IIS test source.' }
        [IO.Compression.ZipFile]::ExtractToDirectory($testZip, $testRoot)
        $fixture = Get-LocalPath (Join-Path $PSScriptRoot '../ReverseProxy.Tests/SharedHttpsTests.cs')
        Copy-Item -LiteralPath $fixture -Destination (Join-Path $testRoot 'tests/ReverseProxy.Tests/SharedHttpsTests.cs')
        $evidence.IISFixtureSha256 = (Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash.ToLowerInvariant()
        & (Join-Path $testRoot 'tests/scripts/verify-iis.ps1') -IisExpressPath $IisExpressPath | Out-Host
        $evidence.IISExpress = 'Passed'
        $evidence | ConvertTo-Json | Set-Content -LiteralPath $native -Encoding utf8
    }
    # Python otherwise prefers an inherited TMPDIR over the validated Windows TEMP path.
    $previousPilotTemp = $env:HYPROXY_PILOT_TEMP
    try {
        $env:HYPROXY_PILOT_TEMP = $scratch.FullName
        & (Join-Path $PSScriptRoot 'Run-Fixtures.ps1') -Proxy $exe -Results $output
    } finally {
        $env:HYPROXY_PILOT_TEMP = $previousPilotTemp
    }
    $evidence.Fixtures = 'Passed'
    $evidence.CompletedUtc = [DateTime]::UtcNow.ToString('o')
    $evidence | ConvertTo-Json | Set-Content -LiteralPath $native -Encoding utf8
    Get-Content -LiteralPath $native
    Get-Content -LiteralPath (Join-Path $output 'summary.md')
} finally {
    if ($scratch) { $scratch.Delete($true) }
}
