# 安全修复状态汇总（2026-12-22，A–D 子计划）

本文档汇总 2026-12-22 安全修复与打包加固各子计划的改动范围、实际验证结果、暂缓/接受项和未验证项。逐项修改说明见仓库根 `README.md` 顶部的「相较上游的修改点」；远程协议 v2 细节见 [`remote-unlock-protocol-v2.md`](remote-unlock-protocol-v2.md)。

> 仅记录实际执行过的命令与结果；未执行的管理员/真机/外部服务端步骤均标注「未验证」，不代表通过。
>
> 2026-12-23 后续 `UnlockServer` 2.6.0.0 / `UnlockPhone` 1.2.0 改动（`USPN` 设备名称、未配对 `USP2` 列表候选与点击配对码对话框、复制配对码按钮、解锁广播筛选、解锁页滚动修复）以两端 `README.md` 顶部清单与最新验证块为准；本文档中 D3 的「helper 当前无调用入口/配对码不提供复制」及 C 的旧手输配对入口描述为当时历史状态。

## 1. 子计划与状态

| 子计划 | 范围 | 主要修改 | 验证状态 |
|---|---|---|---|
| A（Windows 本机信任） | 主程序/Provider 文件与 IPC ACL、事件 DACL、凭据与熵、人工锁屏判定 | `IpcSecurity`、`SessionUnlockChannel`、`LocalUnlock`、`SessionSwitchClass`、`Provider.cpp`、`AESUtil` 移除后的凭据迁移等 | 回归/构建通过；真实管理员 ACL/DPAPI/迁移、重启 LogonUI、实机 Win+L 未验证 |
| B（远程/凭据/日志） | 远程 TLS/SPKI pin、协议模式与回退默认值、DPAPI `secrets.dat`、日志脱敏、配置/日志 ACL、诊断脚本 | `SslTcpClient`、`WanClient`、`RemoteUnlockProtocol`、`SecretStore`、`LogHelper`/`LogRedactor`、`collect-unlock-diagnostics.ps1` 等 | 回归/构建通过；非管理员诊断脚本按预期退出码 2；真实远程服务端联调、管理员 DPAPI/ACL/诊断收集未验证 |
| C（BLE 认证广播 v2） | `USP2` 时间片 HMAC、配对码/密钥库、`USP1` 默认拒绝、两端固定向量 | 服务端 `UnlockPhoneBeacon`/`PhoneBeaconVerifier`/`PhoneKeyStore`、设备列表配对入口；Android `USP2` 广播、Keystore、配对码 UI | 两端回归/单测/构建通过；真机配对、BLE 端到端、重放/篡改、管理员密钥库 DPAPI/ACL 未验证 |
| D1（打包白名单/依赖哈希） | 便携包严格白名单、`SHA256SUMS.txt`、`verify-artifacts.ps1`、NuGet 固定 SHA-256 | `package-portable.ps1`、`build-wpf.ps1`、`verify-artifacts.ps1`、`tests/package-artifacts.test.ps1` | Release+Provider 构建、打包、zip 校验、12/12 夹具通过；真实管理员安装、Authenticode 签名未验证 |
| D2（可信安装/Provider 信任） | 安装脚本、安装 ACL 校验、Provider 源路径/注册信任、计划任务路径校验 | `install-local.ps1`、`verify-install-acl.ps1`、`LocalUnlock`/`AutoStartHelper`、`tests/install-acl.test.ps1` | 回归 127 PASS、71/71 夹具通过、非管理员入口按预期退出 2；管理员正向安装/Program Files 与 ProgramData ACL/任务与 Provider runtime/签名校验未验证 |
| D3（Android 低风险加固） | 非导出 `BootReceiver`、敏感剪贴板 helper、通知私有通道、时间段规则上限与边界优化 | `AndroidManifest.xml`、`ClipboardHelper.kt`、`BleBroadcastService.kt`、`Models.kt`/`SettingsCodec.kt`/`ScheduleEngine.kt`、`UnlockPhoneScreen.kt`、相关单测 | JVM 70 PASS、`assembleDebug`/`lintDebug` 通过；真机 Receivers/通知/剪贴板标记/64 条 UI 未验证 |
| D4（文档与最终验证） | 两端文档一致性、状态汇总、全量回归矩阵 | `README.md`（两端）、`UnlockPhone/AGENTS.md`、本状态文档 | 见下方第 2 节；管理员/真机/外部依赖项保持未验证 |

## 2. 最终验证矩阵（2026-12-22，D4，Medium 非管理员会话）

### UnlockServer（worktree 根目录）

| 命令 | 退出码 | 结果摘要 |
|---|---|---|
| `dotnet run --project tests\UnlockServer.RegressionTests -c Debug` | 0 | 129 个回归场景 `PASS`，0 失败（含最终审查修复后的 Provider 注册校验/原地升级迁移 2 个新增场景） |
| `powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release -WithProvider` | 0 | WPF Release 与原生 x64 Provider 构建成功；仅既有 `taskschd.dll` MSB3305 警告 |
| `powershell -ExecutionPolicy Bypass -File scripts\package-portable.ps1`（2026-12-23 重建 `2.5.0.0` 发布包） | 0 | 生成 `dist\UnlockServer-2.5.0.0-portable.zip`（1,819,015 字节）；stage 与 zip 均为 9 项：7 个白名单运行文件 + `使用说明.txt` + `SHA256SUMS.txt`。zip 容器哈希会随重新打包/测试夹具重跑而变化，发布核对以 `verify-artifacts.ps1` 与 `SHA256SUMS.txt` 为准 |
| `powershell -ExecutionPolicy Bypass -File scripts\verify-artifacts.ps1 -Zip dist\UnlockServer-2.5.0.0-portable.zip` | 0 | `Entries: 9; SHA256SUMS.txt matches all file hashes.`；2026-12-23 包（1,819,015 字节，当前修改时间 2026-12-23 11:06:40）SHA-256 为 `90D87A9BA4982B83572684AB9B3D34C158DAC37E6AEAD67BBEE34B720CBBCCAE`（该哈希仅为当前产物快照，重新打包会变化） |
| `powershell -ExecutionPolicy Bypass -File tests\package-artifacts.test.ps1 -Configuration Release` | 0 | `Passed: 12; Failed: 0`（白名单/篡改/额外/缺失/清单不匹配负向夹具） |
| `powershell -ExecutionPolicy Bypass -File tests\install-acl.test.ps1` | 0 | `Passed: 71; Failed: 0`；脚本末尾提示管理员正向安装/ACL/任务/Provider runtime 未验证 |
| `powershell -ExecutionPolicy Bypass -File scripts\test-ipc-acl.ps1` | 0 | `IPC ACL negative fixture tests passed (12 case(s)).`；夹具内部按预期报告宽松 ACL 34 项问题后以退出码 0 完成负向测试 |
| `powershell -ExecutionPolicy Bypass -File scripts\verify-install-acl.ps1` | 2 | 非管理员按预期提示需要管理员权限；正向通过与失败退出 1 的 core 夹具见 `tests\install-acl.test.ps1` |
| `powershell -ExecutionPolicy Bypass -File scripts\verify-ipc-acl.ps1` | 2 | 非管理员读取 ACL 被拒并按预期提示提升为管理员（未验证正向通过路径） |
| `powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1` | 1 | 非管理员按预期被拒绝（`Provider protocol tests require an elevated administrator session`） |
| `powershell -ExecutionPolicy Bypass -File scripts\collect-unlock-diagnostics.ps1` | 2 | 非管理员按预期拒绝（`Administrator privileges are required`） |
| `powershell -ExecutionPolicy Bypass -File scripts\test-windows-service.ps1 -Configuration Release` | 1 | **既有测试夹具失败（非本次 A–D 修改引入）**：`WindowsServiceSmoke` 通过反射调用 `BluetoothService.Upsert` 时仍传 6 个参数，而基线 `HEAD`（提交 `444c8f2`）已把 `Upsert` 改为 7 个参数（新增可选 `isUnlockPhone = false`），导致 `TargetParameterCountException`；前 5 项 smoke 检查已 `PASS`。D4 为文档/验证任务未修改该测试文件，smoke 其余场景标注未验证 |

### UnlockPhone（worktree 根目录，`JAVA_HOME=E:\Code\SDK\jdk\corretto-17.0.17`、`ANDROID_HOME=ANDROID_SDK_ROOT=E:\Code\SDK\android`）

| 命令 | 退出码 | 结果摘要 |
|---|---|---|
| `.\gradlew.bat :app:testDebugUnitTest :app:assembleDebug :app:lintDebug --console=plain` | 0 | `BUILD SUCCESSFUL`；`testDebugUnitTest`、`assembleDebug` 复用当前源码缓存（UP-TO-DATE） |
| `.\gradlew.bat :app:testDebugUnitTest --rerun-tasks --console=plain` | 0 | `BUILD SUCCESSFUL`（26 tasks executed）；7 个测试类共 70 个 JVM 用例全部通过 |

- 单测分布：`AdvertisingPayloadTest` 6、`BroadcastTuningTest` 4、`ScheduleEngineTest` 26、`SettingsCodecTest` 6、`PhoneBeaconProtocolTest` 16、`PairingCodeDisplayTest` 5、`BroadcastStatePolicyTest` 7。
- 调试 APK：`app\build\outputs\apk\debug\app-debug.apk`，19,252,892 字节，SHA-256 `6ABD58EF202A3DBF872F784B82F1D68BC6AAEF23C350F6B16B526DC0553CC36D`（全部 ABI，包含当前 `USP2` 与 D3 改动）。
- Lint：0 errors，4 warnings（既有 `OldTargetApi` 1、`NewerVersionAvailable` 2、`ObsoleteSdkInt` 1），无新增 warning。
- `.\package.ps1 -Clean` **未执行**：C 与 D3 未修改签名、ABI、`app/build.gradle.kts`、打包脚本或版本策略，worktree 中未生成新的 release APK；release 签名/ABI/SHA-256 未由本工作树重新验证。发布前需重新执行 `.\package.ps1 -Clean` 并核对 ABI、签名与 SHA-256；若本地 `dist\` 保留旧包，它是 v1（`USP1`）构建，不包含当前改动。

## 3. 暂缓 / 已接受项（避免误认为遗漏）

- **Android 发布签名密钥强度、keystore 云同步位置、跨项目复用证书**：暂缓（个人使用阶段接受）。正式分发前必须更换高强度随机口令、使用独立密钥库并移出云同步。
- **`package.ps1` 输出本机 keystore 路径/别名，以及 `.gitignore` 的无扩展名密钥库模式**：随签名密钥决定一起暂缓；无扩展名密钥库在决定前不得放入仓库。
- **Release 未启用 R8/混淆（`isMinifyEnabled = false`）**：低风险，暂不启用（当前无硬编码秘密；后续启用需补 Compose/Keep 规则并回归）。
- **远程协议 v2 服务端配合改造**：服务端不在本仓库，属于外部依赖；客户端已支持/文档化 v2，但外部服务端未升级前默认 `legacy` 兼容模式，存在响应重放/伪造的既有残余限制。
- **BLE 主动中继 / RSSI 欺骗 / 物理距离欺骗**：单向广播无法彻底消除；README 保留「保留 Windows 登录密码、不要把自动解锁当作唯一防线」的提示。若需要抗中继，再评估 GATT 双向挑战应答/距离约束方案（不在本次范围）。
- **Authenticode 代码签名**：未实现，当前以管理员独占安装目录 ACL + `SHA256SUMS.txt` + `verify-artifacts.ps1` 为基线；出现未知发布者/签名异常时停止运行。

## 4. 未验证项（管理员 / 真机 / 外部依赖）

- 真实管理员会话：`verify-ipc-acl.ps1` 正向通过路径、`phone-keys.dat`/`phone-keys.entropy` 的 DPAPI 与 ACL、`secrets.dat`/`local.cred` 的 DPAPI 加密/解密与首次 INI 迁移、真实 `Program Files`/`ProgramData` 配置/日志/机密 ACL 收紧与管理员诊断收集。
- 真实管理员运行 `install-local.ps1`（成功安装/失败占用/回滚清理）与 `verify-install-acl.ps1` 正向退出 0；计划任务注册与 Provider `InprocServer32` runtime 联调；Provider 运行时协议测试（`test-provider-protocol.ps1` 管理员通过路径）；Provider `WinVerifyTrust` 已签名路径。
- 重启 Windows 后 LogonUI 重新加载新 Provider；实机人工 Win+L 不被自动解开、程序软件锁屏可自动解锁；远程解锁真实服务端 TLS/legacy/v2 联调。
- WPF 手工 UI：pin/协议模式/回退开关/密码状态/迁移提示/布局、手机配对输入/错误/重复/移除二次确认与标签显示。
- Android 真机：配对码显示/隐藏/自动隐藏/重新生成、Android Keystore AES-256-GCM；BLE 端到端与每 5 秒时间片变化、三档唤醒/蓝牙重开/时间段外停广播/开机恢复；抓取载荷在 `slot±2` 后重放与错误密钥/篡改 `tag` 忽略；旧版 v1 APK 默认不触发及显式 `allowlegacyphonebeacon=1` 兼容。
- D3 真机项：`exported="false"` 的 `BootReceiver` 在开机/应用更新/系统时间时区变化/精确闹钟权限变化广播下是否仍被送达；锁屏通知私有通道显示与旧 `broadcast_status` 通道被删除；Android 13+ 剪贴板 `EXTRA_IS_SENSITIVE` 标记效果（helper 当前无调用入口）；64 条规则上限的 UI 交互与可访问性。
- 不同厂商后台保活（MIUI / HyperOS、ColorOS、OriginOS 等）、Doze 下时间段切换、精确闹钟授权页/电池优化与不同屏幕尺寸/字体/深色模式观感。
- `test-windows-service.ps1` 的 `WindowsServiceSmoke` 其余场景（原因见第 2 节既有反射参数不匹配）；修复该测试夹具后需重新运行。
