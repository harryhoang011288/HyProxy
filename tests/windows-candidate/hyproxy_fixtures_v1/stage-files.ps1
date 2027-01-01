#Requires -Version 7.2
# Private package staging for disposable Windows candidate checks.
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
