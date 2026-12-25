# AGENTS.md

本仓库是 [zixing131/UnlockServer](https://github.com/zixing131/UnlockServer) 的个人 fork（`origin` 指向 `liaochuan/UnlockServer`）。项目主体是 .NET Framework 4.8 WPF 应用，另含原生 C++ 凭据提供程序和旧版 WinForms 程序。

## 个人 fork 开发约定

### 分支规则

- `main` 只读：仅用于同步 upstream（`zixing131/UnlockServer`）和发起 PR。
- 个人改动一律提交到个人分支 `liaocl`。
- 不向 `upstream` 推送；个人分支默认也不推送，除非明确需要。
- 个人分支从 `main` 创建，不在其他分支上派生。

### 构建与打包

- 解决方案：`UnlockServer.sln`。
- 主程序：`UnlockServer.Wpf`（.NET Framework 4.8，WinExe，AnyCPU）；旧版 WinForms 程序在 `UnlockServer`；原生 x64 凭据提供程序在 `UnlockServer.Provider`。
- 构建脚本：`scripts/build-wpf.ps1`
  - `-Configuration Debug|Release`，默认 `Release`。
  - `-WithProvider`：额外构建原生 x64 凭据提供程序，需要 Visual Studio v143 C++ 工具链。
  - 自动从 NuGet 还原 `InTheHand.Net.Bluetooth 4.0.30` 到 `packages/`；fallback 编译器工具集 `Microsoft.Net.Compilers.Toolset 4.12.0` 同样按固定 SHA-256 校验。
  - `scripts/build-wpf.ps1` 内置 `$pinnedHashes`（来源为 nuget.org 官方 `.nupkg`，2026-12-22 核对）；每次运行校验 `packages/_nupkgs/` 缓存包或新下载包的 SHA-256，不匹配时删除损坏/临时文件并抛错；`packages/<id>.<version>/` 每次从已校验的 `.nupkg` 重新解压，不无条件信任旧提取目录。
  - MSBuild 查找顺序：`PATH` 中的 `MSBuild.exe` → `vswhere` 找到的 Visual Studio MSBuild → `%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe` 配合 `NETFX 4.8 Tools` 和 `Microsoft.Net.Compilers.Toolset 4.12.0`。
  - 产物：`UnlockServer.Wpf\bin\<Configuration>\UnlockServer.exe`。
  - 示例：`powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release`。
- 测试脚本：
  - `scripts/test-provider-protocol.ps1`：需要 Visual Studio v143，编译并运行 `tests/UnlockServer.Provider.Tests`。
  - `scripts/test-windows-service.ps1 -Configuration <Debug|Release>`：依赖已构建的 WPF 输出。
  - `tests/package-artifacts.test.ps1 -Configuration Release`：依赖已构建的 WPF Release 输出，临时在构建输出放置合成敏感文件并运行 `package-portable.ps1 -SkipBuild`，断言白名单/哈希与篡改/额外/缺失夹具，结束后清理合成文件。
- 便携包脚本：`scripts/package-portable.ps1`
  - 默认先执行 `scripts/build-wpf.ps1 -Configuration Release -WithProvider`，再打包。
  - `-Configuration Debug|Release`，默认 `Release`；`-SkipBuild` 跳过构建，直接打包现有输出。
  - 产物：`dist\UnlockServer-<版本>-portable\` 和同名 `.zip`（zip 根目录直接包含文件，条目严格等于白名单 + `使用说明.txt` + `SHA256SUMS.txt`）。
  - 显式白名单：`UnlockServer.exe`、`UnlockServer.exe.config`、`UnlockServer.Provider.dll`、`InTheHand.Net.Bluetooth.dll`、`Interop.TaskScheduler.dll`、`System.Runtime.WindowsRuntime.dll`、`Windows.winmd`，以及生成的 `使用说明.txt`（UTF-8 BOM，要求管理员独占安装目录、无 SmartScreen 绕过引导、说明更新/重启与管理员配置日志）和 `SHA256SUMS.txt`（UTF-8 无 BOM，`<hash>  <相对路径>`）；只逐文件复制白名单，不包含 `devices.json`、`unlockserver.ini`、`*.ini`、`*.log`、`Logs/`、`*.pdb`、`*.xml`、`*.vshost.*`、`local.cred` 或任何其他文件/目录。缺失白名单文件、stage 或 zip 条目集合不符、哈希不符均失败。
  - 打包后用 `scripts\verify-artifacts.ps1 -Zip <zip>`（或 `-Directory <stage>`）复核允许文件集合与 `SHA256SUMS.txt`；`verify-artifacts.ps1` 对多余/缺失/篡改文件返回非 0。
  - 示例：`powershell -ExecutionPolicy Bypass -File scripts\package-portable.ps1`
- 仓库没有 MSIX / Inno Setup 安装包脚本，也没有 Authenticode 代码签名配置；`package-portable.ps1` 只生成便携 zip，不是安装程序，当前以管理员独占目录 ACL 与 `SHA256SUMS.txt` 为基线（安装/签名支持由后续子计划预留）；`scripts/verify-artifacts.ps1` 校验 zip/目录条目与哈希。
- 本机（2026-12-03）已验证环境：VS Build Tools 2026 安装在 `E:\Code\SDK\VSBuildTools2026`，含 v143 14.44.35207 和 Windows SDK 10.0.26100.0；.NET Framework 4.8 targeting pack / SDK 已安装；.NET SDK 11.0.100 可用。
- 已验证：`scripts/package-portable.ps1` 成功构建 Release + Provider，生成 `dist\UnlockServer-2.4.1.0-portable.zip`；`scripts/test-provider-protocol.ps1` 全部通过。
- 补齐方式：安装 Visual Studio Build Tools（.NET 桌面生成工具 + .NET Framework 4.8 targeting pack）；需要构建 Provider 时再勾选「使用 C++ 的桌面开发」（v143）。安装后运行上面的示例命令验证。

### README 维护

- 新增、修改或删除对上游可感知的行为（功能、构建方式、文档结构、默认行为）时，在**同一个提交**里更新 README 顶部的「相较上游的修改点」清单。
- 清单只写对上游可感知的变化，不写分支创建、命令执行等过程。
- 修改点被上游吸收后，从清单中删除，不留过时描述。
- 构建 / 测试结论必须来自实际执行；未执行的项标注「未验证」。

### 当前版本与协议约定

- 当前程序集版本为 `2.6.3.0`（`UnlockServer.Wpf/Properties/AssemblyInfo.cs`）；2.6.3.0 在 2.6.2.0 基础上增加：日志启动/跨日/滚动后自动清理（仅匹配 `log_yyyyMMdd.txt` / `log_yyyyMMdd_HHmmss.txt`，保留最近 100 个历史日志文件并删除超过 30 天的旧日志，不删当前活动日志、非日志文件与重解析点）；扫描列表中已验证的已配对解锁广播手机显示「已配对」与「解锁广播」徽标（未配对候选仍为「待配对」）。2026-12-25 已执行 `scripts\package-portable.ps1 -Configuration Release` 生成 `dist\UnlockServer-2.6.3.0-portable.zip`（1,841,079 字节，SHA256 `AB46E5AD6BB22E48FD7E03BD08BFC6EE77FA6559BF8546561C6AE14A923C77F2`；stage/zip 各 9 项且哈希匹配）；RegressionTests、WPF Release+Provider 构建、`test-windows-service.ps1 -Configuration Release`、`tests\install-acl.test.ps1` 71/71、`tests\package-artifacts.test.ps1 -Configuration Release` 12/12 均通过；2.6.3.0 尚未发布 Release。此前 `dist\UnlockServer-2.6.2.0-portable.zip` 为上一轮产物，不要与 2.6.3.0 混淆。
- `UnlockPhone` 配对认证主广播保持 `USP2` 22 字节不变；scan response 的 Manufacturer Data 为 Company ID `0xFFFF`、`USPN`（`55 53 50 4E`）+ UTF-8 设备名（1..20 字节，默认 `解锁广播`，按 Unicode 码点截断）。`USPN` 仅用于列表显示/保存名称，不参与认证。`BluetoothService` 按原始 BLE 地址短时缓存最近 `USP2` 载荷（约 10 秒）与 `USPN` 名称（约 30 秒），以合并 WinRT 分次上报的主广播与 scan response；缓存 `USP2` 仅在 10 秒内且载荷内 `slot` 仍处于 `[-1,+1]` 窗口时注入（`PhoneBeaconAdvertisementResolver.CanInjectCachedPayload`），只含 `USPN`（含畸形 `USPN`）的扫描响应返回 `Ignored` 不生成普通 BLE 设备条目。未验证的 `USP2` 按原始地址限频（10 秒）记录诊断日志 `未验证 USP2 广播: [脱敏地址] slot偏移=N，RSSI=XdBm`（`PhoneBeaconDiagnostics`），不得输出密钥、KeyId 或设备名，不改变验证窗口与在场判定。`BluetoothLEAdvertisementWatcher` 不得设置 `SignalStrengthFilter`：WinRT 会按 RSSI 采样合并/抑制同一地址的重复广播，手机端采用 `setAdvertisingData`/`setScanResponseData` 就地刷新保持地址稳定后会周期性漏事件（状态显示“信号已过期/已离开”再恢复）；RSSI 有效性与阈值/滞回由应用层处理。
- 形状合法但未配对/未知密钥的 `USP2` 返回 `UnpairedV2`，仅以原始 BLE 地址作为扫描列表「待配对」候选（`IsUnlockPhone=true`、`IsUnpairedPhoneBeacon=true`），不得计入在场、自动解锁或回退 `USP1`；未配对候选按 `PhoneCandidatePolicy` 仅保留约 10 秒（`GetDevices` 立即隐藏过期项、清理定时器移除），同名候选只保留最新原始地址，避免改名或广播地址轮换累积重复设备；点击候选设备应弹出配对码对话框，用该设备最近一次 `USP2` 载荷验证配对码，成功后按手机名称保存密钥与逻辑地址 `phone:<KeyId>`，失败（格式/不匹配或过期/重复/落盘失败）不得保留未回滚密钥或泄露配对码与密钥。已配对手机通过 `USPN` 改名时由 `BluetoothService.PhoneNameChanged` 通知 `MainViewModel` 更新 `BoundDevices` 名称并保存（不回显密钥）。设备列表筛选类型 `BluetoothType = 3` 表示「解锁广播」。
- 配对码只能经配对对话框的 `PasswordBox` 输入并在验证后清空，不写入日志、通知、界面文本或 `devices.json`；相关回归测试在 `tests/UnlockServer.RegressionTests`。

### 敏感数据

- 禁止入库：`unlockserver.ini`（含 AES 加密的账号密码、服务器地址、设备 MAC）、`*.log`、`bin/`、`obj/`、`packages/`、签名证书与私钥（`*.pfx`、`*.snk`、`*.pem`、`*.key`）、真实账号密码 / token。
- 提交前自查：

  ```powershell
  git status --short
  git diff --cached
  Select-String -Path <改动文件> -Pattern 'ghp_|github_pat_|sk-[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|BEGIN [A-Z ]*PRIVATE KEY|(password|secret|token|api[_-]?key)\s*[:=]'
  ```

- 发现密钥或真实凭据：移除并改为占位符，同时轮换已泄露的凭据。

### 同步上游

```bash
git fetch upstream
git switch main
git merge --ff-only upstream/main
git switch liaocl
git merge main
```

同步后重新构建 / 验证，并修正 README 修改点清单。
