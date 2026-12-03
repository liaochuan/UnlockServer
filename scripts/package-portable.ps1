param(
    [ValidateSet('Debug', 'Release')][string]$Configuration = 'Release',
    [switch]$SkipBuild
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = Split-Path $PSScriptRoot -Parent
$wpfOut = Join-Path $root "UnlockServer.Wpf\bin\$Configuration"
$assemblyInfo = Join-Path $root 'UnlockServer.Wpf\Properties\AssemblyInfo.cs'

function Get-AppVersion {
    $line = Select-String -Path $assemblyInfo -Pattern 'AssemblyFileVersion\("([^"]+)"\)' | Select-Object -First 1
    if (!$line) { throw "Cannot read AssemblyFileVersion from $assemblyInfo" }
    return $line.Matches[0].Groups[1].Value
}

if (!$SkipBuild) {
    & (Join-Path $PSScriptRoot 'build-wpf.ps1') -Configuration $Configuration -WithProvider
    if ($LASTEXITCODE -ne 0) { throw "Build failed with exit code $LASTEXITCODE" }
}

if (!(Test-Path $wpfOut)) {
    throw "Build output not found: $wpfOut. Run without -SkipBuild first."
}

$version = Get-AppVersion
$dist = Join-Path $root 'dist'
$name = "UnlockServer-$version-portable"
$stage = Join-Path $dist $name
$zip = Join-Path $dist "$name.zip"

if (Test-Path $stage) { Remove-Item $stage -Recurse -Force }
New-Item -ItemType Directory -Force $stage | Out-Null

Get-ChildItem $wpfOut -Force | Copy-Item -Destination $stage -Recurse -Force

Get-ChildItem $stage -Recurse -File | Where-Object {
    ($_.Extension -in @('.pdb', '.xml', '.ini', '.log')) -or ($_.Name -like '*.vshost.*')
} | Remove-Item -Force

Get-ChildItem $stage -Recurse -Directory |
    Sort-Object { $_.FullName.Length } -Descending |
    Where-Object { !(Get-ChildItem $_.FullName -Recurse -File) } |
    Remove-Item -Force -Recurse

$required = @(
    'UnlockServer.exe',
    'UnlockServer.Provider.dll',
    'InTheHand.Net.Bluetooth.dll',
    'Interop.TaskScheduler.dll'
)
foreach ($file in $required) {
    if (!(Test-Path (Join-Path $stage $file))) {
        throw "Missing required file: $file. Build with -WithProvider."
    }
}

$readme = @"
UnlockServer $version 便携版

系统要求
- Windows 10/11 x64
- .NET Framework 4.8（Windows 10 1903 及以上、Windows 11 已自带）

使用步骤
1. 将压缩包解压到本地可写目录，不要直接在压缩包内运行。
2. 双击 UnlockServer.exe，按提示允许管理员权限。
3. 在「解锁」页填写 Windows 用户名和密码，点「启用本机解锁」。
4. 在「设备」页添加蓝牙设备。
5. 在「规则」页开启自动锁定 / 自动解锁，保存。

卸载 / 清理
1. 运行 UnlockServer.exe --uninstall-local-unlock 注销本机解锁组件。
2. 删除本目录。
3. 按需删除 C:\ProgramData\UnlockServer。

说明
- 本包为便携版，不包含安装程序。
- 程序需要管理员权限，UAC 提示是正常的。
- 如果 SmartScreen 提示未知发布者，选择「更多信息」→「仍要运行」。
- 配置和日志会写入程序目录及 C:\ProgramData\UnlockServer。
- 本机解锁组件仅支持 x64 Windows。
"@
[IO.File]::WriteAllText(
    (Join-Path $stage '使用说明.txt'),
    $readme,
    [Text.UTF8Encoding]::new($true)
)

if (Test-Path $zip) { Remove-Item $zip -Force }
Compress-Archive -Path $stage -DestinationPath $zip -CompressionLevel Optimal

Write-Host "Portable folder: $stage"
Write-Host "Portable zip:    $zip"
Write-Host "SHA256:          $((Get-FileHash $zip -Algorithm SHA256).Hash)"
