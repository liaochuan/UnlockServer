param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Zip')]
    [string]$Zip,
    [Parameter(Mandatory = $true, ParameterSetName = 'Directory')]
    [string]$Directory
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$expectedFiles = @(
    'UnlockServer.exe',
    'UnlockServer.exe.config',
    'UnlockServer.Provider.dll',
    'InTheHand.Net.Bluetooth.dll',
    'Interop.TaskScheduler.dll',
    'System.Runtime.WindowsRuntime.dll',
    'Windows.winmd',
    '使用说明.txt',
    'SHA256SUMS.txt'
)
$manifestName = 'SHA256SUMS.txt'

function Get-BytesSha256Hex([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
        return ([BitConverter]::ToString($hash)).Replace('-', '').ToUpperInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-StreamSha256Hex([IO.Stream]$Stream) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Stream)
        return ([BitConverter]::ToString($hash)).Replace('-', '').ToUpperInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Assert-ExactSet([string[]]$Actual, [string[]]$Expected, [string]$Context) {
    $actualUnique = @($Actual | Sort-Object -Unique)
    $missing = @($Expected | Where-Object { $Actual -notcontains $_ })
    $extra = @($Actual | Where-Object { $Expected -notcontains $_ })
    $hasDuplicates = $actualUnique.Count -ne $Actual.Count
    if ($missing.Count -gt 0 -or $extra.Count -gt 0 -or $hasDuplicates -or $actualUnique.Count -ne $Expected.Count) {
        throw "$Context entries mismatch. Missing: [$($missing -join ', ')] Extra: [$($extra -join ', ')] Duplicate: $hasDuplicates"
    }
}

function Convert-ManifestText([string]$Text) {
    if ($null -eq $Text) { return '' }
    return $Text.TrimStart([char]0xFEFF)
}

function Assert-Manifest([string]$ManifestText, [hashtable]$ActualHashes, [string]$Context) {
    $text = Convert-ManifestText $ManifestText
    if (!$text.EndsWith("`n")) {
        throw "$Context $manifestName is missing a trailing newline."
    }
    $lines = @($text -split "`r?`n")
    if ($lines.Count -lt 1 -or $lines[$lines.Count - 1] -ne '') {
        throw "$Context $manifestName format is invalid."
    }
    $lines = @($lines[0..($lines.Count - 2)])
    $manifestEntries = @{}
    foreach ($line in $lines) {
        if ($line -notmatch '^([0-9A-Fa-f]{64})  (.+)$') {
            throw "$Context $manifestName has an invalid line: $line"
        }
        $hash = $Matches[1].ToUpperInvariant()
        $relPath = $Matches[2]
        if ($manifestEntries.ContainsKey($relPath)) {
            throw "$Context $manifestName lists duplicate entry: $relPath"
        }
        $manifestEntries[$relPath] = $hash
    }

    $expectedManifestFiles = @($expectedFiles | Where-Object { $_ -ne $manifestName })
    $manifestNames = @($manifestEntries.Keys)
    Assert-ExactSet $manifestNames $expectedManifestFiles "$Context $manifestName"

    foreach ($file in $expectedManifestFiles) {
        if (!$ActualHashes.ContainsKey($file)) {
            throw "$Context is missing file referenced by $manifestName`: $file"
        }
        if ($ActualHashes[$file] -ne $manifestEntries[$file]) {
            throw "$Context hash mismatch for ${file}: manifest $($manifestEntries[$file]), actual $($ActualHashes[$file])"
        }
    }
}

if ($PSBoundParameters.ContainsKey('Directory')) {
    if (!(Test-Path -LiteralPath $Directory -PathType Container)) {
        throw "Artifact directory not found: $Directory"
    }
    $resolvedDir = (Resolve-Path -LiteralPath $Directory).Path
    $entries = @(Get-ChildItem -LiteralPath $resolvedDir -Force)
    $directories = @($entries | Where-Object { $_.PSIsContainer })
    if ($directories.Count -gt 0) {
        throw "Unexpected directory in artifact directory: $($directories[0].Name)"
    }
    $names = @($entries | ForEach-Object { $_.Name })
    Assert-ExactSet $names $expectedFiles 'Artifact directory'

    $actualHashes = @{}
    foreach ($file in $expectedFiles) {
        if ($file -eq $manifestName) { continue }
        $actualHashes[$file] = (Get-FileHash -LiteralPath (Join-Path $resolvedDir $file) -Algorithm SHA256).Hash.ToUpperInvariant()
    }
    $manifestText = [IO.File]::ReadAllText((Join-Path $resolvedDir $manifestName), [Text.Encoding]::UTF8)
    Assert-Manifest $manifestText $actualHashes 'Artifact directory'
    Write-Host "Verified directory: $resolvedDir"
    Write-Host "Files: $($expectedFiles.Count); SHA256SUMS.txt matches all file hashes."
    return
}

if (!(Test-Path -LiteralPath $Zip -PathType Leaf)) {
    throw "Artifact zip not found: $Zip"
}
$resolvedZip = (Resolve-Path -LiteralPath $Zip).Path
$archive = [IO.Compression.ZipFile]::OpenRead($resolvedZip)
try {
    $names = New-Object System.Collections.Generic.List[string]
    $entriesByName = @{}
    foreach ($entry in $archive.Entries) {
        $entryName = $entry.FullName.Replace('\', '/')
        if ($entryName.EndsWith('/') -or $entryName.Contains('/') -or $entryName -eq '.' -or $entryName -eq '..' -or $entryName.Contains('..')) {
            throw "Unexpected zip entry path: $entryName"
        }
        $names.Add($entryName)
        if ($entriesByName.ContainsKey($entryName)) {
            throw "Duplicate zip entry: $entryName"
        }
        $entriesByName[$entryName] = $entry
    }
    Assert-ExactSet $names.ToArray() $expectedFiles 'Zip archive'

    $actualHashes = @{}
    foreach ($entryName in $expectedFiles) {
        if ($entryName -eq $manifestName) { continue }
        $stream = $entriesByName[$entryName].Open()
        try {
            $actualHashes[$entryName] = Get-StreamSha256Hex $stream
        } finally {
            $stream.Dispose()
        }
    }

    $manifestStream = $entriesByName[$manifestName].Open()
    try {
        $reader = New-Object System.IO.StreamReader($manifestStream, [Text.UTF8Encoding]::new($false), $true)
        try {
            $manifestText = $reader.ReadToEnd()
        } finally {
            $reader.Dispose()
        }
    } finally {
        $manifestStream.Dispose()
    }
    Assert-Manifest $manifestText $actualHashes 'Zip archive'
} finally {
    $archive.Dispose()
}

Write-Host "Verified zip: $resolvedZip"
Write-Host "Entries: $($expectedFiles.Count); SHA256SUMS.txt matches all file hashes."
