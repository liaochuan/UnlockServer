# D. 打包/安装可信基线与 Android 低风险加固计划

> 子计划，依赖并遵守 [安全修复索引](2026-12-22-security-remediation-index.md) 的全局约束、共享契约与覆盖矩阵。
> **执行进度文件（执行时创建）：** `docs/superpowers/plans/2026-12-22-security-remediation-packaging-hardening-ledger.md`
> **工作仓库：** `UnlockServer`（`liaocl`）+ `UnlockPhone`（`main`），在 A/B/C 完成后执行。

**Goal:** 让发布物只包含白名单文件并带可校验的哈希清单，构建依赖固定哈希，安装/升级只信任管理员独占的 `Program Files` 目录与任务路径；同时完成 Android 低风险加固（BootReceiver 非导出、敏感剪贴板标记、通知锁屏隐藏、时间段数量上限与边界计算优化）。

**Architecture:** 打包脚本改为显式 allowlist + `SHA256SUMS.txt` + 统一安装脚本 `install-local.ps1`/验证脚本 `verify-install-acl.ps1`；Provider 自动安装只信任受保护安装目录内的同名 DLL 并校验哈希/签名；Android 只需小幅调整清单、通知通道与 UI 上限，不增加权限。

**Tech Stack:** PowerShell 5.1（Windows PowerShell）、Visual Studio MSBuild / v143、.NET Framework 4.8；Android Kotlin/Compose/JVM 单测。

**Spec:** 本文件 + 索引 §5/§6；`UnlockServer/AGENTS.md`、`UnlockPhone/AGENTS.md`。

---

## Global Constraints（本计划）

- 不处理 Android 发布签名密钥保护（用户暂缓决定）；`package.ps1` 既有签名/A BI/验签流程必须保持可用，且不把真实口令写入任何文件/日志。
- 不引入新的 Android 依赖或权限；`BroadcastTuning` 的间隔/功率映射不得改动；时间段语义（左闭右开、跨午夜、`start==end` 全天、DST/回拨）不得回归。
- 不提交、不推送；所有 PowerShell 修改后需实际执行并记录退出码/输出；未执行的实机项标「未验证」。
- 安装脚本只能部署到管理员独占目录（默认 `C:\Program Files\UnlockServer`），拒绝部署到用户可写目录。
- 修改构建/打包/行为后按 `UnlockServer/AGENTS.md` 与 `UnlockPhone/AGENTS.md` 更新 README（含修改点清单）。

---

### Task D1: 打包白名单、依赖哈希与构建产物清单（UnlockServer）

**Files:**
- Modify: `scripts/package-portable.ps1:1-96`
- Modify: `scripts/build-wpf.ps1:1-52`
- Create: `scripts/verify-artifacts.ps1`（校验 zip/目录的允许文件与 SHA256SUMS）
- Modify: `UnlockServer/README.md:11-24,34-59`（构建/打包文档与修改点）
- Modify: `UnlockServer/AGENTS.md:14-37`（构建/打包命令说明，若脚本参数/行为变化）
- Create: `tests/package-artifacts.test.ps1` 或使用现有脚本手工断言（见 Step 3）

**Interfaces:**
- `package-portable.ps1` 允许清单（按当前 Release 实际运行所需确认；至少包含，最终以能完成启动/本机解锁联调为准）：
  ```
  UnlockServer.exe
  UnlockServer.exe.config
  UnlockServer.Provider.dll
  InTheHand.Net.Bluetooth.dll
  Interop.TaskScheduler.dll
  System.Runtime.WindowsRuntime.dll
  Windows.winmd
  使用说明.txt（脚本生成）
  SHA256SUMS.txt（脚本生成）
  ```
  明确排除：`devices.json`、`unlockserver.ini`、`*.ini`、`*.log`、`Logs/`、`*.pdb`、`*.xml`、`*.vshost.*` 以及任何未在 allowlist 的目录/文件。若允许清单需调整，更新脚本常量与 README 说明，并写明原因。
- `package-portable.ps1` 流程：
  1. 构建（或 `-SkipBuild` 使用已有 Release 输出；先检查 `$wpfOut` 与允许文件存在）；
  2. 只从 `$wpfOut` 复制 allowlist 中文件到 stage（不要 `Copy-Item -Recurse` 全目录后删除）；生成 `使用说明.txt`；
  3. 对 stage 中每个文件计算 SHA-256 写入 `SHA256SUMS.txt`（格式 `<hash>  <相对路径>`），并对 stage 内意外文件/缺失文件直接失败；
  4. 打包 zip 后重新检查 zip 条目集合严格等于 allowlist + `使用说明.txt` + `SHA256SUMS.txt`；输出 zip SHA-256。
- `build-wpf.ps1`：
  - `Restore-Package` 对 `InTheHand.Net.Bluetooth 4.0.30`（以及走 fallback 时的 `Microsoft.Net.Compilers.Toolset 4.12.0`）下载后校验固定 SHA-256（常量表 `$pinnedHashes`）；不匹配时删除临时文件并抛错。哈希取自 NuGet 官方包并在实现时核对后写入脚本/注释来源（不写凭据）。
  - 若包已缓存，仍可校验或不重新下载（记录策略）；避免每次无条件信任缓存。
- `使用说明.txt` 内容更新：
  - 要求安装到 `C:\Program Files\UnlockServer` 或管理员独占目录，**不要**解压到桌面/下载/D 盘可写目录运行；
  - 删除“SmartScreen 选择仍要运行”的引导；改为“若出现未知发布者/签名异常请停止并向发布者确认”；
  - 说明更新需重新以管理员运行安装/启用步骤，重启 Windows 让 LogonUI 加载 Provider；
  - 说明配置/日志由管理员管理，不含旧凭据迁移的明文。

- [ ] **Step 1: 先写失败的打包校验**

在 `package-portable.ps1` 改为 allowlist 前，先手工验证当前脚本会复制 `devices.json`（如果存在于构建输出）：在 Release 输出临时放一个合成 `devices.json`（仅测试占位，不放真实设备）然后运行 `package-portable.ps1 -SkipBuild` 检查 zip 包含它；或直接写测试脚本断言当前 zip 条目集合不符合 allowlist。预期 FAIL。

- [ ] **Step 2: 实现白名单/哈希/说明**

实现上述脚本；确认 `build-wpf.ps1` 下载哈希校验逻辑。注意 PowerShell 5.1 编码：`使用说明.txt` 继续 UTF-8 BOM 写入；`SHA256SUMS.txt` UTF-8 无 BOM/ASCII 均可，脚本校验时统一读取编码。

- [ ] **Step 3: 构建与打包验证**

Run:
```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release -WithProvider
powershell -ExecutionPolicy Bypass -File scripts\package-portable.ps1 -Configuration Release -SkipBuild
powershell -ExecutionPolicy Bypass -File scripts\verify-artifacts.ps1 -Zip dist\UnlockServer-<版本>-portable.zip
```
Expected:
- 退出码 0；zip 条目只含 allowlist 文件 + `使用说明.txt` + `SHA256SUMS.txt`；
- 不含 `devices.json`、`unlockserver.ini`、`local.cred`、`*.log`、`Logs/`、`*.pdb`；
- `SHA256SUMS.txt` 每项与实际文件哈希一致；篡改 zipped 文件或额外放入文件时 `verify-artifacts.ps1` 退出码非 0；
- 另测试缓存损坏/哈希不匹配时 `build-wpf.ps1` 失败（可临时改测试哈希或在临时副本验证，不改仓库脚本）。

- [ ] **Step 4: 更新 README 修改点与 ledger**

记录脚本命令、输出、未签名状态说明（Authenticode 代码签名支持在 D2 预留/实现，当前无私钥时以 ACL/清单为基线）。

---

### Task D2: 可信安装脚本、Provider 自动安装约束与安装 ACL/任务验证

**Files:**
- Create: `scripts/install-local.ps1`
- Create: `scripts/verify-install-acl.ps1`
- Modify: `UnlockServer.Wpf/Utils/LocalUnlock.cs:367-387,497-545,606-652,666-685`（`EnsureInstalled`/`FindProviderDll`/`RunElevatedInstall`/`RegisterProvider`）
- Modify: `UnlockServer.Wpf/Utils/AutoStartHelper.cs:17-56`（可选：任务 Action 使用已验证进程路径；不指向临时/可写目录）
- Modify: `UnlockServer.Wpf/Utils/IpcSecurity.cs`（复用 D 所需 `RestrictFileToAdmins`/`IsUnderTrustedInstallRoot`）
- Modify: `UnlockServer/README.md`（安装/升级步骤）
- Modify: `tests/UnlockServer.RegressionTests/PlatformDoubles.cs`、`Program.cs`（若新增纯路径校验函数）

**Interfaces:**
- `install-local.ps1`：
  ```powershell
  param(
      [Parameter(Mandatory=$true)][string]$SourceDir,          # 解压后的包目录或 dist stage
      [string]$InstallDir = (Join-Path $env:ProgramFiles 'UnlockServer'),
      [switch]$PreserveExistingConfig                         # 保留目标已有 unlockserver.ini/devices.json/secrets（默认保留；仅程序文件更新）
  )
  ```
  行为：
  1. 要求管理员；拒绝 `$InstallDir` 位于用户可写位置（默认 Program Files 下；如自定义目录，需验证 ACL 仅 SYSTEM/Administrators 可写，否则抛错退出非 0）；
  2. 检查 `$SourceDir` 包含 allowlist 必需文件、无 `devices.json`/`unlockserver.ini`/`*.log`；验证源目录文件哈希若有 `SHA256SUMS.txt`；
  3. 创建/收紧 `$InstallDir` ACL：`SYSTEM/Administrators FullControl`、`Users ReadAndExecute`、禁用继承/保护 DACL（严格移除继承的 Users 写权限）；不向目标复制配置/设备/日志；
  4. 若目标已有配置/密钥/日志，仅收紧其 ACL（仅 SYSTEM/Administrators），不覆盖内容；保留旧配置兼容迁移（由 B 负责加密迁移）；
  5. 复制 allowlist 程序文件（先停止/提示关闭正在运行的 UnlockServer；若文件被占用失败并说明）；复制后校验哈希；
  6. 输出下一步：以管理员启动程序并重新启用本机解锁，重启 Windows，运行 `verify-install-acl.ps1`。
- `verify-install-acl.ps1`：
  ```powershell
  param([string]$InstallDir = (Join-Path $env:ProgramFiles 'UnlockServer'))
  ```
  检查并以退出码报告：目录在受信任根下、目录 ACL 不含普通用户写权限、必需文件存在且非重解析点、`unlockserver.ini`/`devices.json`/`phone-keys.dat`/`Logs` 仅管理员可读写、计划任务 `UnlockServer`（若存在）Action 路径位于 `$InstallDir` 下且不在用户可写目录、Provider 注册表 `InprocServer32` 路径位于 `$InstallDir` 下。任何一项失败退出 1；无需管理员可读 DACL 时若权限不足提示用管理员运行。
- `LocalUnlock`：
  ```csharp
  internal static bool IsTrustedProviderSource(string providerPath); // 位于 BaseDirectory、非重解析、IpcSecurity.IsTrustedAdminFile、位于 trusted install root
  ```
  - `FindProviderDll()` 生产路径只返回 `Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ProviderDllName)`；删除 `..\..\..\UnlockServer.Provider\bin\...` 开发目录回退（如测试需要，用 `#if DEBUG` 且仅允许工作区 path；Release 不编译）。
  - `EnsureInstalled()`：
    - 若当前目录不在 trusted install root（`IpcSecurity.IsUnderTrustedInstallRoot` 为 false）→ 记录“从可写目录运行，跳过自动安装/更新 Provider”，不复制；
    - 只在源 DLL 通过 `IsTrustedProviderSource` 且 SHA-256 与目标 DLL 不同（替换时间戳比较）时调用提权安装；源不可信/重解析/无管理员所有者直接拒绝；
    - `RunElevatedInstall` 复制前再次验证源文件与目标目录 ACL/重解析；设置目标文件 ACL 后注册；若 Authenticode 可用，优先校验签名（`WinVerifyTrust` 或 PowerShell 验证）但无私钥/未签名发布时允许以目录 ACL + 哈希基线继续，不伪造“已签名”。
    - 保留目标目录安装在 `C:\Program Files\UnlockServer` 的 Provider 注册路径；升级后 README/UI 提示重启 LogonUI。

- [ ] **Step 1: 写失败验证**

在测试机（当前状态）运行待实现的验证逻辑前，先记录：
```powershell
Get-ScheduledTask -TaskName UnlockServer | Select-Object -ExpandProperty Actions
Get-Acl 'C:\Program Files\UnlockServer\unlockserver.ini' | Format-List
```
当前预期问题：A0 已完成（任务已指向 `C:\Program Files\UnlockServer\UnlockServer.exe`）；配置文件/日志 ACL 仍继承 Users 只读，应由 B/D 继续收紧。新 `verify-install-acl.ps1` 仍必须对任务位于用户可写目录/旧 `D:\` 路径、配置或日志非管理员独占的情况退出 1；修复后退出 0。把输出记录到 ledger。

- [ ] **Step 2: 实现脚本与 `LocalUnlock` 变更**

按上述接口实现；确保 `install-local.ps1` 在目标已有用户配置时不泄露/不打印内容；`verify-install-acl.ps1` 只输出路径/状态，不输出文件内容。

- [ ] **Step 3: 验证**

Run（管理员）：
```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-local.ps1 -SourceDir .\dist\UnlockServer-<版本>-portable
powershell -ExecutionPolicy Bypass -File scripts\verify-install-acl.ps1
powershell -ExecutionPolicy Bypass -File scripts\verify-ipc-acl.ps1
```
再用普通用户 PowerShell 尝试写入安装目录/配置/日志，预期拒绝；`EnsureInstalled` 从受保护安装目录复制 Provider 后注册路径正确；从临时目录运行程序副本时不自动安装 Provider 并记录跳过原因。记录命令输出；未实测项标注。

- [ ] **Step 4: 更新 README 修改点与 ledger**

---

### Task D3: Android 低风险加固（非导出 Receiver、敏感剪贴板、通知隐藏、时间段上限/性能）

**Files:**
- Modify: `UnlockPhone/app/src/main/AndroidManifest.xml:57-68`
- Modify: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/ui/UnlockPhoneScreen.kt`（若仍有剪贴板复制文本则提取 helper；C2 已删除虚拟地址复制，此任务确保无敏感值默认复制并加入 API33 标记 helper 供未来/现有复制入口使用）
- Modify: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/service/BleBroadcastService.kt:226-273`（通知可见性/通道）
- Modify: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/core/Models.kt`、`SettingsCodec.kt`、`ScheduleEngine.kt`
- Modify: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/ui/UnlockPhoneScreen.kt:200-450`（添加规则入口达到上限提示/禁用；若在 UI 另有位置处理）
- Modify: `UnlockPhone/app/src/main/res/values/strings.xml`
- Create/modify tests: `UnlockPhone/app/src/test/java/com/liaocl/unlockphone/core/SettingsCodecTest.kt`、`ScheduleEngineTest.kt`

**Interfaces / 具体变更：**
1. `BootReceiver`：`android:exported="false"`；保留现有 5 个 action 的 intent-filter 与 `AppReceivers.ALLOWED_ACTIONS` 白名单（系统受保护广播仍可到达；构建后真机开机/时间变更如未验证标注）。
2. 剪贴板：新增 `copySensitiveText(context, label, text)`（API 33+ 在 `ClipData` 的 `ClipDescription.extras` 设置 `EXTRA_IS_SENSITIVE=true`；低版本保持现有 `setPrimaryClip`）。若 C2 已去掉全部复制按钮，保留工具函数并在代码搜索确认没有未标记的敏感复制；配对码不提供复制按钮（优先）。
3. 通知：
   - 通道使用新 ID（如 `broadcast_status_v2`，废弃旧 `broadcast_status`：在 `createNotificationChannel` 创建后 `deleteNotificationChannel("broadcast_status")`），`lockscreenVisibility = Notification.VISIBILITY_PRIVATE`；
   - `NotificationCompat.Builder` 增加 `.setVisibility(NotificationCompat.VISIBILITY_PRIVATE)`；通知标题/正文不包含配对码、KeyId、虚拟地址/设备名；旧通道升级后不再公开显示原状态。
4. 时间段上限与边界优化：
   - 在 `ScheduleRule`/`ScheduleEngine` 定义 `const val MAX_RULES = 64`（或 `Models.kt` 顶层 `const val MAX_SCHEDULE_RULES = 64`）；
   - `SettingsCodec.decodeRules` 只取前 `MAX_RULES` 条合法规则（保持容错，不崩溃）；`encodeRules` 不导出超出上限的列表（或由调用方保证）；
   - `UnlockPhoneScreen` 的添加规则入口在 `rules.size >= MAX_SCHEDULE_RULES` 时禁用/提示「最多 64 个时间段」；不得静默丢弃用户新增。
   - `ScheduleEngine.nextBoundaryMillis`：从「逐分钟扫描最多 8 天」改为对每个已启用规则计算下一次状态切换候选（开始边界/结束边界，包含跨午夜、DST/回拨、当前活动状态），取严格大于 now 的最小值；无穷/无启用规则返回 null；保持现有所有边界测试语义。
   - 新增 JVM 测试：`decodeRules` 超上限截断；64 条规则下 `nextBoundaryMillis` 返回正确且耗时明显低于旧逐分钟扫描（可加宽松时间上限断言，避免 flaky 时只做正确性）；`ScheduleEngineTest` 原 21 个用例全通过；跨午夜/全天/DST 保持。

- [ ] **Step 1: 写失败测试**

在 `SettingsCodecTest` 增加：65 条规则编码后解码只保留 64 条且前 64 条原样；`ScheduleEngineTest` 增加多规则下一次边界（含跨午夜、全天的下一边界、DST）用例。Run:
```powershell
.\gradlew.bat :app:testDebugUnitTest --console=plain
```
Expected: 新用例 FAIL（尚无上限/新算法仍可能通过但上限失败）。

- [ ] **Step 2: 实现 Android 变更**

按上述接口实现；注意 `AppReceivers`/系统广播、通知通道兼容性、`string` 资源；不要改 `BroadcastTuning`。

- [ ] **Step 3: 构建、单测、Lint**

Run:
```powershell
.\gradlew.bat :app:testDebugUnitTest :app:assembleDebug :app:lintDebug --console=plain
```
Expected: 单测全部 `PASS`（含原 35+ 新用例），构建成功，lint 0 error；检查 lint 是否对 `exported="false"`、通知通道或权限有新警告（应为无 error）。

- [ ] **Step 4: 更新 ledger**

记录真机开机/时间变化恢复、锁屏通知显示、剪贴板敏感标记（Android 13+ 需真机）的执行状态；未执行标未验证。

---

### Task D4: 文档、最终验证与后续项记录

**Files:**
- Modify: `UnlockServer/README.md`（汇总 A/B/C/D 修改点、安装/配对步骤、远程与 BLE 残余风险、日志/配置管理员权限、时间线；`使用说明.txt` 源在 `package-portable.ps1`）
- Modify: `UnlockPhone/README.md`（协议 v2/配对、权限不变、低风险项、已知限制与未验证项；由 C5 共同更新）
- Modify: `UnlockPhone/AGENTS.md`（协议硬约束、验证命令、打包注意；已由 C5 更新，核对一致）
- Optional: `docs/security-remediation-status.md`（若要归档各子计划实测结果；或只写各 ledger；不新增重复计划）

- [ ] **Step 1: 确认所有必需 README/AGENTS 更新**

检查 `UnlockServer/README.md` 顶部修改点已覆盖：主程序/Provider ACL、凭据熵、IPC nonce/事件、人工锁屏规则、远程 TLS/回退、DPAPI 配置、日志脱敏、打包白名单/哈希、安装脚本、BLE v2 配对与 v1 默认拒绝、残余中继风险。`UnlockPhone/README.md` 与 `AGENTS.md` 已覆盖 `USP2` 协议/配对码/无虚拟地址复制/低风险项/测试输出/未验证项。

- [ ] **Step 2: 全量回归矩阵（按 A→D 修改后的主工作区）**

Run:
```powershell
# UnlockServer
dotnet run --project tests\UnlockServer.RegressionTests -c Debug
powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1
powershell -ExecutionPolicy Bypass -File scripts\test-windows-service.ps1 -Configuration Release
powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release -WithProvider
powershell -ExecutionPolicy Bypass -File scripts\package-portable.ps1 -Configuration Release -SkipBuild
powershell -ExecutionPolicy Bypass -File scripts\verify-install-acl.ps1
powershell -ExecutionPolicy Bypass -File scripts\verify-ipc-acl.ps1
# UnlockPhone
.\gradlew.bat :app:testDebugUnitTest :app:assembleDebug :app:lintDebug --console=plain
```
（`verify-*`/Provider ACL 用例在管理员会话运行；`UnlockPhone` 若发布打包改动涉及 `package.ps1` 则额外执行 `.\package.ps1 -Clean` 并记录 ABI/签名/SHA256。）

Expected: 所有实际执行的命令退出码 0，Unit/回归/协议用例全部 `PASS`，lint 0 error，安装/IPC ACL 校验 passed；无法在当前环境执行的实机项逐条写入 ledger 并标「未验证」。

- [ ] **Step 3: 记录暂缓/范围外项**

在 ledger 明确记录用户已接受/暂缓项，避免后续误以为遗漏：
- Android 发布签名密钥强度、keystore 云同步位置、跨项目复用证书：暂缓（个人使用）；分发前必须更换高强度随机口令/独立密钥库并移出云同步。
- `package.ps1` 输出本机 keystore 路径/别名与 `.gitignore` 无扩展名密钥库模式：随签名密钥决定暂缓。
- Release 未启用 R8/混淆：低风险，暂不启用（无硬编码秘密；启用后需补 Compose/Keep 规则并回归）。
- 远程协议 v2 的服务端配合改造：客户端已支持/文档化，外部服务端未升级前默认 `legacy` 兼容模式；残余限制已写入 README。
- BLE 主动中继/RSSI 欺骗：方案 C 无法彻底消除，README 保留「保留 Windows 密码、不把自动解锁当唯一防线」的提示；若需抗中继再评估 GATT 挑战应答/距离约束方案。
- 真机/真 Windows 的验证项（计划任务修复后首次重启 LogonUI、锁屏人工 Win+L、BLE 端到端、开机恢复、通知隐藏等）：按实际执行结果勾选，未执行不宣称通过。

- [ ] **Step 4: 完成 ledger 并汇报**

不改分支、不提交；汇报每个子计划的文件/行号摘要、实际测试输出、未验证项、是否存在任何阻塞（如 `verify-ipc-acl.ps1` 失败必须先修复再宣称完成）。
