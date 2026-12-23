param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = Split-Path $PSScriptRoot -Parent
$wpfOut = Join-Path $root "UnlockServer.Wpf\bin\$Configuration"
$packageScript = Join-Path $root 'scripts\package-portable.ps1'
$verifyScript = Join-Path $root 'scripts\verify-artifacts.ps1'
$dist = Join-Path $root 'dist'
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('unlock-artifacts-test-' + [guid]::NewGuid())
$createdFiles = New-Object System.Collections.Generic.List[string]
$createdDirs = New-Object System.Collections.Generic.List[string]
$failures = New-Object System.Collections.Generic.List[string]
$passed = 0

function Invoke-PowerShellFile([string]$Script, [string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Script @Arguments 2>&1
        $exitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    return @{ ExitCode = $exitCode; Output = ($output | Out-String) }
}

function Assert-True([bool]$Condition, [string]$Name, [string]$Detail) {
    if ($Condition) {
        $script:passed++
        Write-Host "PASS: $Name"
    } else {
        $script:failures.Add("$Name :: $Detail")
        Write-Host "FAIL: $Name :: $Detail"
    }
}

function Add-SyntheticFile([string]$Path, [string]$Content) {
    if (!(Test-Path -LiteralPath $Path)) {
        $parent = Split-Path $Path -Parent
        if (!(Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Force $parent | Out-Null
            $script:createdDirs.Add($parent)
        }
        Set-Content -LiteralPath $Path -Value $Content -Encoding ASCII
        $script:createdFiles.Add($Path)
    }
}

function Copy-Fixture([string]$Source, [string]$Destination) {
    if (Test-Path -LiteralPath $Destination) { Remove-Item -LiteralPath $Destination -Recurse -Force }
    Copy-Item -LiteralPath $Source -Destination $Destination -Recurse -Force
}

function Set-ZipEntryContent([string]$ZipPath, [string]$EntryName, [string]$Content, [bool]$Create) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::Open($ZipPath, 'Update')
    try {
        $entry = $archive.GetEntry($EntryName)
        if ($null -eq $entry -and $Create) {
            $entry = $archive.CreateEntry($EntryName)
        }
        if ($null -eq $entry) { throw "Zip entry not found: $EntryName" }
        $stream = $entry.Open()
        try {
            $stream.SetLength(0)
            $bytes = [Text.Encoding]::UTF8.GetBytes($Content)
            $stream.Write($bytes, 0, $bytes.Length)
        } finally {
            $stream.Dispose()
        }
    } finally {
        $archive.Dispose()
    }
}

function Remove-ZipEntry([string]$ZipPath, [string]$EntryName) {
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::Open($ZipPath, 'Update')
    try {
        $entry = $archive.GetEntry($EntryName)
        if ($null -eq $entry) { throw "Zip entry not found: $EntryName" }
        $entry.Delete()
    } finally {
        $archive.Dispose()
    }
}

if (!(Test-Path -LiteralPath $wpfOut -PathType Container)) {
    throw "Build output not found: $wpfOut. Run scripts\build-wpf.ps1 -Configuration $Configuration -WithProvider first."
}
New-Item -ItemType Directory -Force $tempRoot | Out-Null

try {
    # Synthetic runtime-local files that must never be packaged.
    Add-SyntheticFile (Join-Path $wpfOut 'devices.json') '{"devices":[]}'
    Add-SyntheticFile (Join-Path $wpfOut 'unlockserver.ini') '; synthetic test placeholder'
    Add-SyntheticFile (Join-Path $wpfOut 'local.cred') 'synthetic test placeholder'
    Add-SyntheticFile (Join-Path $wpfOut 'package-test.log') 'synthetic test log'
    Add-SyntheticFile (Join-Path $wpfOut 'secrets.dat') 'synthetic test placeholder'
    Add-SyntheticFile (Join-Path $wpfOut 'Logs\provider.log') 'synthetic test log'

    $package = Invoke-PowerShellFile $packageScript @('-Configuration', $Configuration, '-SkipBuild')
    Assert-True ($package.ExitCode -eq 0) 'package-portable.ps1 -SkipBuild succeeds with synthetic files present' $package.Output

    $assemblyInfo = Join-Path $root 'UnlockServer.Wpf\Properties\AssemblyInfo.cs'
    $versionLine = Select-String -Path $assemblyInfo -Pattern 'AssemblyFileVersion\("([^"]+)"\)' | Select-Object -First 1
    $version = $versionLine.Matches[0].Groups[1].Value
    $zip = Join-Path $dist "UnlockServer-$version-portable.zip"
    $stage = Join-Path $dist "UnlockServer-$version-portable"
    Assert-True (Test-Path -LiteralPath $zip -PathType Leaf) 'portable zip was created' $zip

    $verifyZip = Invoke-PowerShellFile $verifyScript @('-Zip', $zip)
    Assert-True ($verifyZip.ExitCode -eq 0) 'verify-artifacts.ps1 accepts generated zip' $verifyZip.Output

    $verifyDir = Invoke-PowerShellFile $verifyScript @('-Directory', $stage)
    Assert-True ($verifyDir.ExitCode -eq 0) 'verify-artifacts.ps1 accepts generated directory' $verifyDir.Output

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $entryNames = @($archive.Entries | ForEach-Object { $_.FullName })
    } finally {
        $archive.Dispose()
    }
    $excluded = @('devices.json', 'unlockserver.ini', 'local.cred', 'secrets.dat', 'package-test.log', 'Logs/provider.log', 'UnlockServer.pdb', 'InTheHand.Net.Bluetooth.xml', 'System.Runtime.WindowsRuntime.xml')
    $foundExcluded = @($excluded | Where-Object { $entryNames -contains $_ })
    Assert-True ($entryNames.Count -eq 9 -and $foundExcluded.Count -eq 0) 'zip contains exactly 9 allowlisted/generated entries and no local/sensitive files' ("Entries: " + ($entryNames -join ', '))

    # Zip fixtures: tampered file, extra file, missing file, tampered manifest.
    $tamperedZip = Join-Path $tempRoot 'tampered.zip'
    Copy-Fixture $zip $tamperedZip
    Set-ZipEntryContent $tamperedZip 'UnlockServer.exe' 'tampered content' $false
    $result = Invoke-PowerShellFile $verifyScript @('-Zip', $tamperedZip)
    Assert-True ($result.ExitCode -ne 0) 'verify-artifacts.ps1 fails on tampered zipped file' $result.Output

    $extraZip = Join-Path $tempRoot 'extra.zip'
    Copy-Fixture $zip $extraZip
    Set-ZipEntryContent $extraZip 'devices.json' '{"devices":[]}' $true
    $result = Invoke-PowerShellFile $verifyScript @('-Zip', $extraZip)
    Assert-True ($result.ExitCode -ne 0) 'verify-artifacts.ps1 fails on extra zip entry' $result.Output

    $missingZip = Join-Path $tempRoot 'missing.zip'
    Copy-Fixture $zip $missingZip
    Remove-ZipEntry $missingZip 'Windows.winmd'
    $result = Invoke-PowerShellFile $verifyScript @('-Zip', $missingZip)
    Assert-True ($result.ExitCode -ne 0) 'verify-artifacts.ps1 fails on missing zip entry' $result.Output

    $manifestZip = Join-Path $tempRoot 'manifest.zip'
    Copy-Fixture $zip $manifestZip
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        $reader = New-Object System.IO.StreamReader($archive.GetEntry('SHA256SUMS.txt').Open(), [Text.UTF8Encoding]::new($false))
        try { $manifestText = $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally {
        $archive.Dispose()
    }
    $tamperedManifest = $manifestText -replace '(?m)^[0-9A-F]{64}  UnlockServer\.exe', ('0' * 64 + '  UnlockServer.exe')
    Set-ZipEntryContent $manifestZip 'SHA256SUMS.txt' $tamperedManifest $false
    $result = Invoke-PowerShellFile $verifyScript @('-Zip', $manifestZip)
    Assert-True ($result.ExitCode -ne 0) 'verify-artifacts.ps1 fails on SHA256SUMS.txt mismatch' $result.Output

    # Directory fixtures: tampered file, extra file, tampered manifest.
    $dirTampered = Join-Path $tempRoot 'dir-tampered'
    Copy-Fixture $stage $dirTampered
    [IO.File]::AppendAllText((Join-Path $dirTampered 'UnlockServer.exe'), 'tamper')
    $result = Invoke-PowerShellFile $verifyScript @('-Directory', $dirTampered)
    Assert-True ($result.ExitCode -ne 0) 'verify-artifacts.ps1 fails on tampered directory file' $result.Output

    $dirExtra = Join-Path $tempRoot 'dir-extra'
    Copy-Fixture $stage $dirExtra
    Set-Content -LiteralPath (Join-Path $dirExtra 'devices.json') -Value '{"devices":[]}' -Encoding ASCII
    $result = Invoke-PowerShellFile $verifyScript @('-Directory', $dirExtra)
    Assert-True ($result.ExitCode -ne 0) 'verify-artifacts.ps1 fails on extra directory file' $result.Output

    $dirMissing = Join-Path $tempRoot 'dir-missing'
    Copy-Fixture $stage $dirMissing
    Remove-Item -LiteralPath (Join-Path $dirMissing 'Windows.winmd') -Force
    $result = Invoke-PowerShellFile $verifyScript @('-Directory', $dirMissing)
    Assert-True ($result.ExitCode -ne 0) 'verify-artifacts.ps1 fails on missing directory file' $result.Output
} finally {
    foreach ($file in $createdFiles) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
    }
    foreach ($dir in $createdDirs) {
        if ((Test-Path -LiteralPath $dir) -and @(Get-ChildItem -LiteralPath $dir -Force).Count -eq 0) {
            Remove-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Passed: $passed; Failed: $($failures.Count)"
if ($failures.Count -gt 0) {
    foreach ($failure in $failures) { Write-Host "  $failure" }
    throw 'package-artifacts tests failed.'
}
