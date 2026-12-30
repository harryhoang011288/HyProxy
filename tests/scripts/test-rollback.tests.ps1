#Requires -Version 5.1
# Only synthetic, inert files. Stand in for the native process and inspect its exact launch parameters.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$tool = Join-Path $PSScriptRoot '../../scripts/test-rollback.ps1'
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('HyProxy rollback ' + [guid]::NewGuid().ToString('N'))
$binary = Join-Path $fixture 'previous.exe'
$backup = Join-Path $fixture 'reviewed.json'
$private = 'sensitive-fixture-value'
$json = '{"listen":{"address":"127.0.0.1","httpPort":18080,"httpsPort":null,"adminPort":19900},"secret":"sensitive-fixture-value"}'

function New-Object([string] $TypeName) {
    if ($TypeName -ne 'System.Diagnostics.Process') { throw 'Unexpected object.' }
    $mock = [pscustomobject]@{
        StartInfo = [Diagnostics.ProcessStartInfo]::new()
        StandardInput = [IO.StringWriter]::new()
        StandardOutput = $null
        StandardError = $null
        ExitCode = 0
    }
    $mock | Add-Member ScriptMethod Start {
        $info = $this.StartInfo
        $work = $info.WorkingDirectory
        $state.scratch = $work
        $command = $info.Arguments.Split(' ')[0]
        $state.commands += $command
        if ($work -eq $fixture -or $info.FileName -ne (Join-Path $work 'ReverseProxy.exe') -or
            $info.Arguments -ne "$command --data data" -or $info.UseShellExecute -or
            !$info.RedirectStandardOutput -or !$info.RedirectStandardError -or !$info.RedirectStandardInput -or
            $info.EnvironmentVariables['HYPROXY_SYNC_DIRECTORY'] -or
            $info.EnvironmentVariables['DOTNET_BUNDLE_EXTRACT_BASE_DIR'] -ne $work) { throw 'Not isolated.' }
        if ([IO.File]::ReadAllText($info.FileName) -cne 'fixture binary' -or
            [IO.File]::ReadAllText((Join-Path $work 'data/config.json')) -cne $private -or
            [IO.Directory]::GetFiles($work, '*', 'AllDirectories').Count -ne 2) { throw 'Incorrect copies.' }
        $output = switch ($command) {
            version { '1.1.0' }
            check { $private }
            show { $state.show }
            default { throw 'Unexpected CLI command.' }
        }
        if ($state.fail -eq $command) { $this.ExitCode = 1 }
        $errorText = if ($state.fail -eq 'stderr') { $private } else { '' }
        $this.StandardOutput = [IO.StringReader]::new($output)
        $this.StandardError = [IO.StringReader]::new($errorText)
        return $true
    }
    $mock | Add-Member ScriptMethod WaitForExit { return $state.fail -ne 'timeout' }
    $mock | Add-Member ScriptMethod Kill { $state.killed = $true }
    $mock | Add-Member ScriptMethod Dispose {}
    return $mock
}

function Assert-Rehearsal([string] $ExpectedStage, [string] $Commands) {
    $state.commands = @()
    $state.scratch = $null
    $outcome = try { & $tool @options *>&1 } catch { $_.Exception.Message }
    if (@($outcome).Count -ne 1 -or ($outcome | ConvertTo-Json -Compress) -match "$private|previous.exe|reviewed.json|127.0.0.1") {
        throw 'Unexpected output or disclosure.'
    }
    if ($state.scratch -and [IO.Directory]::Exists($state.scratch)) { throw 'Temporary directory was retained.' }
    if (($state.commands -join ',') -ne $Commands) { throw 'Unexpected commands.' }
    if ($ExpectedStage) {
        if ($outcome -ne "Rollback rehearsal failed during $ExpectedStage.") { throw "Expected a failure during $ExpectedStage." }
    } elseif ($outcome.Validation -ne 'Passed' -or $outcome.Version -ne '1.1.0' -or
        $outcome.ProxySha256 -ne $options.ExpectedProxySha256 -or $outcome.ConfigSha256 -ne $options.ExpectedConfigSha256) {
        throw 'Incorrect success report.'
    }
}

try {
    [void][IO.Directory]::CreateDirectory($fixture)
    [IO.File]::WriteAllText($binary, 'fixture binary')
    [IO.File]::WriteAllText($backup, $private)
    [IO.File]::WriteAllText((Join-Path $fixture 'admin-password.json'), $private)
    $options = @{
        ProxyPath = $binary; ConfigPath = $backup; ExpectedVersion = '1.1.0'
        ExpectedProxySha256 = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
        ExpectedConfigSha256 = (Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash
        ExpectedAddress = '127.0.0.1'; ExpectedHttpPort = 18080; ExpectedHttpsPort = 0; ExpectedAdminPort = 19900
    }
    $state = @{ show = $json; fail = ''; killed = $false }
    $all = 'version,check,show'
    Assert-Rehearsal '' $all
    foreach ($key in 'ExpectedProxySha256','ExpectedConfigSha256','ExpectedVersion','ExpectedAddress',
        'ExpectedHttpPort','ExpectedHttpsPort','ExpectedAdminPort') {
        $original = $options[$key]
        if ($key -like '*Sha256') {
            $options[$key] = '0' * 64
            $expected = if ($key -eq 'ExpectedProxySha256') { 'binary verification' } else { 'settings verification' }
            Assert-Rehearsal $expected ''
        } elseif ($key -eq 'ExpectedVersion') {
            $options[$key] = '1.0.0'
            Assert-Rehearsal 'version verification' 'version'
        } else {
            $options[$key] = if ($key -eq 'ExpectedAddress') { '*' } else { 12345 }
            Assert-Rehearsal 'listener verification' $all
        }
        $options[$key] = $original
    }

    # The same input bytes reached through a directory link must also be rejected.
    $original = Join-Path $fixture 'original'
    [void][IO.Directory]::CreateDirectory($original)
    [IO.File]::WriteAllText((Join-Path $original 'config.json'), $private)
    $link = Join-Path $fixture 'alias'
    $kind = if ($env:OS -eq 'Windows_NT') { 'Junction' } else { 'SymbolicLink' }
    New-Item -Path $link -ItemType $kind -Value $original | Out-Null
    try {
        $options.ConfigPath = Join-Path $link 'config.json'
        Assert-Rehearsal 'settings verification' ''
    } finally {
        [IO.Directory]::Delete($link)
        $options.ConfigPath = $backup
    }

    $state.show = $private
    Assert-Rehearsal 'reading validated settings' $all
    $state.show = $json.Replace('"httpsPort":null,','')
    Assert-Rehearsal 'listener verification' $all
    $state.show = $json.Replace('18080','"18080"')
    Assert-Rehearsal 'listener verification' $all
    $state.show = $json
    foreach ($failure in 'version','stderr','timeout','check','show') {
        $state.fail = $failure
        switch ($failure) {
            check { Assert-Rehearsal 'settings validation' 'version,check' }
            show { Assert-Rehearsal 'reading validated settings' $all }
            default { Assert-Rehearsal 'version verification' 'version' }
        }
    }
    if (!$state.killed) { throw 'The timed-out process was not stopped.' }
    if ([IO.File]::ReadAllText($binary) -cne 'fixture binary' -or [IO.File]::ReadAllText($backup) -cne $private) {
        throw 'A source file changed.'
    }
    Write-Output 'Rollback rehearsal checks passed.'
} finally {
    if ([IO.Directory]::Exists($fixture)) { [IO.Directory]::Delete($fixture, $true) }
}
