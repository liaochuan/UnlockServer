param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [switch]$WithProvider
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$packages = Join-Path $root 'packages'

# Pinned SHA-256 hashes of official NuGet .nupkg files (retrieved from nuget.org on 2026-12-22).
# InTheHand.Net.Bluetooth 4.0.30:
#   https://api.nuget.org/v3-flatcontainer/inthehand.net.bluetooth/4.0.30/inthehand.net.bluetooth.4.0.30.nupkg
# Microsoft.Net.Compilers.Toolset 4.12.0 (fallback compiler toolset):
#   https://api.nuget.org/v3-flatcontainer/microsoft.net.compilers.toolset/4.12.0/microsoft.net.compilers.toolset.4.12.0.nupkg
$pinnedHashes = @{
    'InTheHand.Net.Bluetooth|4.0.30' = 'C65662DC12DE66AD50BC4E27BC79F1C39C7C33C6F69C2873DC8E80393CF09702'
    'Microsoft.Net.Compilers.Toolset|4.12.0' = 'FE24EF31A6FFCB7C49383D2FD362763DEE291AD9B9D98CC0C19EF80203B99EBC'
}

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

function Restore-Package([string]$id, [string]$version) {
    $key = "$id|$version"
    if (!$pinnedHashes.ContainsKey($key)) {
        throw "No pinned SHA-256 for NuGet package $id $version."
    }
    $expected = $pinnedHashes[$key]
    $destination = Join-Path $packages "$id.$version"
    $packageCache = Join-Path $packages '_nupkgs'
    $nupkg = Join-Path $packageCache "$id.$version.nupkg"
    New-Item -ItemType Directory -Force $packageCache | Out-Null

    # Verify the cached .nupkg on every run. A corrupted cached package fails instead of being trusted.
    if (Test-Path -LiteralPath $nupkg -PathType Leaf) {
        $actual = Get-Sha256Hex $nupkg
        if ($actual -ne $expected) {
            Remove-Item -LiteralPath $nupkg -Force -ErrorAction SilentlyContinue
            throw "SHA-256 mismatch for cached NuGet package $id $version. Expected $expected, got $actual. The corrupted cache file was removed."
        }
    } else {
        $temp = Join-Path ([IO.Path]::GetTempPath()) ("$id-" + [guid]::NewGuid() + '.nupkg')
        try {
            $lower = $id.ToLowerInvariant()
            Invoke-WebRequest "https://api.nuget.org/v3-flatcontainer/$lower/$version/$lower.$version.nupkg" -OutFile $temp -UseBasicParsing
            $actual = Get-Sha256Hex $temp
            if ($actual -ne $expected) {
                throw "SHA-256 mismatch for downloaded NuGet package $id $version. Expected $expected, got $actual."
            }
            Move-Item -LiteralPath $temp -Destination $nupkg -Force
        } finally {
            Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
        }
    }

    # Re-extract from the verified .nupkg every time instead of trusting a mutable extraction folder.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $extractTemp = Join-Path $packages (".extract-$id-$version-" + [guid]::NewGuid())
    try {
        [IO.Compression.ZipFile]::ExtractToDirectory($nupkg, $extractTemp)
        if (Test-Path -LiteralPath $destination) { Remove-Item -LiteralPath $destination -Recurse -Force }
        Move-Item -LiteralPath $extractTemp -Destination $destination
    } finally {
        if (Test-Path -LiteralPath $extractTemp) {
            Remove-Item -LiteralPath $extractTemp -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    return $destination
}

$null = Restore-Package 'InTheHand.Net.Bluetooth' '4.0.30'
$arguments = @((Join-Path $root 'UnlockServer.Wpf\UnlockServer.Wpf.csproj'), '/t:Rebuild', "/p:Configuration=$Configuration", '/v:minimal', '/nologo')
$msbuild = (Get-Command MSBuild.exe -ErrorAction SilentlyContinue).Source
if (!$msbuild) {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $msbuild = & $vswhere -latest -products '*' -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\MSBuild.exe' | Select-Object -First 1
    }
}
if (!$msbuild) {
    if ($WithProvider) { throw 'The native x64 Provider requires Visual Studio with the v143 C++ toolchain.' }
    # Build WPF with the installed Framework targets plus a modern C# compiler.
    # This fallback does not install VS or change registry/system configuration.
    $msbuild = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe"
    $sdkTools = "${env:ProgramFiles(x86)}\Microsoft SDKs\Windows\v10.0A\bin\NETFX 4.8 Tools"
    if (!(Test-Path $msbuild) -or !(Test-Path "$sdkTools\TlbImp.exe")) {
        throw 'Install Visual Studio .NET desktop build tools and the .NET Framework 4.8 targeting pack.'
    }
    $compiler = Restore-Package 'Microsoft.Net.Compilers.Toolset' '4.12.0'
    $arguments += @("/p:CscToolPath=$compiler\tasks\net472", "/p:TargetFrameworkSDKToolsDirectory=$sdkTools", '/p:LangVersion=latest')
}
if ($WithProvider) {
    & $msbuild (Join-Path $root 'UnlockServer.Provider\UnlockServer.Provider.vcxproj') /t:Build "/p:Configuration=$Configuration" /p:Platform=x64 /v:minimal /nologo
    if ($LASTEXITCODE -ne 0) { throw "Provider build failed: $LASTEXITCODE" }
}
& $msbuild @arguments
if ($LASTEXITCODE -ne 0) { throw "WPF build failed: $LASTEXITCODE" }
Write-Host "Built: $root\UnlockServer.Wpf\bin\$Configuration\UnlockServer.exe"
if (!$WithProvider) { Write-Host 'WPF only. Use -WithProvider to include the native x64 Credential Provider (VS v143 required).' }
