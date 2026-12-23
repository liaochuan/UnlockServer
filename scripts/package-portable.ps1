param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [switch]$SkipBuild
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = Split-Path $PSScriptRoot -Parent
$wpfOut = Join-Path $root "UnlockServer.Wpf\bin\$Configuration"
$assemblyInfo = Join-Path $root 'UnlockServer.Wpf\Properties\AssemblyInfo.cs'
$verifyScript = Join-Path $PSScriptRoot 'verify-artifacts.ps1'

# Explicit runtime allowlist. Only these files may be copied from the build output;
# configs, device stores, logs, credentials, symbols, XML docs and local files are excluded.
$allowlistFiles = @(
    'UnlockServer.exe',
    'UnlockServer.exe.config',
    'UnlockServer.Provider.dll',
    'InTheHand.Net.Bluetooth.dll',
    'Interop.TaskScheduler.dll',
    'System.Runtime.WindowsRuntime.dll',
    'Windows.winmd'
)
$readmeName = '使用说明.txt'
$manifestName = 'SHA256SUMS.txt'
$expectedStageFiles = @($allowlistFiles + $readmeName + $manifestName)

function Get-AppVersion {
    $line = Select-String -Path $assemblyInfo -Pattern 'AssemblyFileVersion\("([^"]+)"\)' | Select-Object -First 1
    if (!$line) { throw "Cannot read AssemblyFileVersion from $assemblyInfo" }
    return $line.Matches[0].Groups[1].Value
}

function Get-Sha256Hex([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
}

function Get-StageEntries([string]$Path) {
    $entries = @(Get-ChildItem -LiteralPath $Path -Force)
    $dirs = @($entries | Where-Object { $_.PSIsContainer })
    if ($dirs.Count -gt 0) {
        throw "Unexpected directory in staging folder: $($dirs[0].Name)"
    }
    return @($entries | ForEach-Object { $_.Name })
}

function Assert-ExactFiles([string[]]$Actual, [string[]]$Expected, [string]$Context) {
    $actualUnique = @($Actual | Sort-Object -Unique)
    $missing = @($Expected | Where-Object { $Actual -notcontains $_ })
    $extra = @($Actual | Where-Object { $Expected -notcontains $_ })
    $hasDuplicates = $actualUnique.Count -ne $Actual.Count
    if ($missing.Count -gt 0 -or $extra.Count -gt 0 -or $hasDuplicates -or $actualUnique.Count -ne $Expected.Count) {
        throw "$Context file set mismatch. Missing: [$($missing -join ', ')] Extra: [$($extra -join ', ')] Duplicate: $hasDuplicates"
    }
}

if (!$SkipBuild) {
    & (Join-Path $PSScriptRoot 'build-wpf.ps1') -Configuration $Configuration -WithProvider
    if ($LASTEXITCODE -ne 0) { throw "Build failed with exit code $LASTEXITCODE" }
}

if (!(Test-Path -LiteralPath $wpfOut -PathType Container)) {
    throw "Build output not found: $wpfOut. Run without -SkipBuild first."
}

$missingOutputs = @($allowlistFiles | Where-Object {
    !(Test-Path -LiteralPath (Join-Path $wpfOut $_) -PathType Leaf)
})
if ($missingOutputs.Count -gt 0) {
    throw "Missing allowlisted build output file(s) in ${wpfOut}: $($missingOutputs -join ', '). Build with -WithProvider or verify the Release output."
}

$version = Get-AppVersion
$dist = Join-Path $root 'dist'
$name = "UnlockServer-$version-portable"
$stage = Join-Path $dist $name
$zip = Join-Path $dist "$name.zip"

if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force $stage | Out-Null

foreach ($file in $allowlistFiles) {
    Copy-Item -LiteralPath (Join-Path $wpfOut $file) -Destination (Join-Path $stage $file) -Force
}

$readme = @"
UnlockServer $version 便携包

系统要求
- Windows 10/11 x64
- .NET Framework 4.8（Windows 10 1903 及以上、Windows 11 已自带）

安装位置（重要）
- 请将本包安装/解压到 C:\Program Files\UnlockServer 或其他管理员独占目录（需要管理员权限），不要解压到桌面、下载目录、D 盘等普通用户可写的目录运行，也不要直接在压缩包内运行。
- 本包不是安装程序；请以管理员身份运行 UnlockServer.exe，并在「解锁」页点击「启用本机解锁」安装凭据提供程序。

安全提示
- 本包中的程序未做 Authenticode 代码签名。若出现未知发布者或签名异常提示，请停止运行并向发布者确认，不要绕过安全警告。
- 运行前可用 SHA256SUMS.txt 核对包内文件哈希。

使用步骤
1. 以管理员身份运行 C:\Program Files\UnlockServer\UnlockServer.exe，按提示允许管理员权限。
2. 在「解锁」页填写 Windows 用户名和密码，点「启用本机解锁」。
3. 在「设备」页添加蓝牙设备，或配对手机认证广播。
4. 在「规则」页开启自动锁定 / 自动解锁，保存。

更新
- 更新时请重新以管理员身份运行安装/启用步骤（在「解锁」页重新执行本机解锁安装），不要只替换部分文件。
- 重启 Windows，让 LogonUI 重新加载新的凭据提供程序。

配置、日志与凭据
- 配置、设备列表、本机凭据、远程机密和日志由管理员管理，仅 SYSTEM/Administrators 可访问。
- 本包不包含 unlockserver.ini、devices.json、local.cred、日志或任何旧凭据迁移的明文；旧凭据不会随包携带，请在升级后以管理员身份重新填写并保存。

卸载 / 清理
1. 以管理员身份运行 UnlockServer.exe --uninstall-local-unlock 注销本机解锁组件。
2. 删除安装目录（默认 C:\Program Files\UnlockServer）。
3. 按需以管理员身份删除 C:\ProgramData\UnlockServer。

说明
- 程序需要管理员权限，UAC 提示是正常的。
- 本机解锁组件仅支持 x64 Windows。
"@
[IO.File]::WriteAllText(
    (Join-Path $stage $readmeName),
    $readme,
    [Text.UTF8Encoding]::new($true)
)

$preManifestFiles = @($allowlistFiles + $readmeName)
Assert-ExactFiles (Get-StageEntries $stage) $preManifestFiles 'Staging folder before manifest'

$manifestLines = foreach ($file in $preManifestFiles) {
    "$(Get-Sha256Hex (Join-Path $stage $file))  $file"
}
[IO.File]::WriteAllText(
    (Join-Path $stage $manifestName),
    (($manifestLines -join "`r`n") + "`r`n"),
    [Text.UTF8Encoding]::new($false)
)

Assert-ExactFiles (Get-StageEntries $stage) $expectedStageFiles 'Staging folder after manifest'
& $verifyScript -Directory $stage
if (!$?) { throw 'Staging verification failed.' }

if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -CompressionLevel Optimal

# Re-open the archive and require the zip entries to be exactly the allowlist plus generated files,
# with every hash matching SHA256SUMS.txt.
& $verifyScript -Zip $zip
if (!$?) { throw 'Zip verification failed.' }

Write-Host "Portable folder: $stage"
Write-Host "Portable zip:    $zip"
Write-Host "SHA256:          $(Get-Sha256Hex $zip)"
