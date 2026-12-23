# UnlockServer / UnlockPhone 安全修复计划（索引）

> **工作流说明：** 本索引锁定子计划顺序、共享协议与全局约束；子计划只引用本索引，不重复定义共享契约。全部内容为本地工作流文档，执行时按 `dev-rules` 在独立 worktree 实施；未经用户明确要求不 commit、不 push、不 merge。

**Goal:** 在保留远程解锁功能、暂不处理 Android 发布签名密钥的前提下，按优先级修复 Windows 端本地信任边界、远程传输、配置/日志泄露、锁屏状态绕过与 BLE 在场协议伪造/重放问题，并建立可验证的安装、打包与回归基线。

**Architecture:** Windows 端以「仅 SYSTEM/Administrators 可写的安装目录与 IPC 目录 + DPAPI 保护的凭据/配置 + 完整 TLS 校验」作为本地信任边界；Android 与 Windows 两端把未认证的 `USP1` 固定地址广播升级为时间片 HMAC 认证的 `USP2` 轮换广播，配对密钥通过带外配对码一次性导入，广播保持 legacy、不可连接、无网络权限。

**Tech Stack:** .NET Framework 4.8 WPF、C++ x64 Credential Provider、WinRT BLE / Socket TLS、Windows DPAPI/SDDL；Android Kotlin + Compose + BLE AdvertisingSet；PowerShell 打包与验证脚本；现有 `UnlockServer.RegressionTests` / `UnlockServer.Provider.Tests` / `UnlockPhone` JVM 单测。

**Spec:** 本索引（含共享契约与覆盖矩阵）+ 四份子计划：
- [A. Windows 本机信任边界与凭据](2026-12-22-security-remediation-windows-local-trust.md)
- [B. 远程解锁、配置加密与日志](2026-12-22-security-remediation-remote-secrets-log.md)
- [C. BLE 认证广播 v2](2026-12-22-security-remediation-ble-v2.md)
- [D. 打包/安装可信基线与 Android 低风险加固](2026-12-22-security-remediation-packaging-hardening.md)

---

## 0. 当前状态、用户决定与实测补充（2026-12-22）

| 项 | 当前结论 | 处理归属 |
|---|---|---|
| 便携目录可被普通用户改写 | **已完成主要处置**：用户已把程序移到 `C:\Program Files\UnlockServer`；实测目录 ACL 为 `SYSTEM/Administrators (OI)(CI)(F)`、`Users (OI)(CI)(RX)`。`unlockserver.ini`、`devices.json`、`Logs\*` 继承 Users 只读，仍会被本地用户读取（配置加密与日志问题见 B）。 | 仅保留 B/D 的文档、配置/日志 ACL 与打包验证 |
| 旧便携目录 | 实测 `D:\UnlockServer-2.4.1.0-L` 已不存在。 | 无需恢复 |
| 残留高风险：计划任务曾指向旧目录（**已修复**） | 2026-12-22 初次实测时任务 Action 仍为 `D:\UnlockServer-2.4.1.0-L\UnlockServer.exe hide`；**用户已修正，2026-12-22 复查确认**：Action 为 `C:\Program Files\UnlockServer\UnlockServer.exe`、参数 `hide`、`RunLevel=Highest`、`LogonType=Interactive`、`Delay=PT15S`、任务启用，旧目录不存在。 | 已完成（A0）；D2 增加安装/任务路径自动校验 |
| `C:\ProgramData\UnlockServer` ACL | 当前非管理员会话读取被拒绝，无法仅凭只读检查确认是否已按新模型收紧；现有 `LocalUnlock.cs` 仍给 `Users` 目录 `CreateFiles`，`SessionUnlockChannel`/Provider 仍把「当前用户 SID」当可信属主。 | A1–A3，需管理员执行验证脚本 |
| 远程解锁功能 | **用户决定保留，不关闭**。按「必须修复 TLS 证书/主机名校验、请求序列化、响应边界，并收紧自动回退」处理；协议 v2 需要外部远程服务配合，客户端同时保留兼容模式并明确限制。 | B1–B3 |
| BLE 在场信号 | **推荐采用时间片 HMAC 认证广播（v2）+ 带外配对码**；不采用把广播改成全时 GATT 连接的第一阶段方案。原生 v1 广播默认拒绝。 | C |
| Android 发布签名密钥 | **用户决定暂缓（目前仅个人使用）**；不列入修复任务。`package.ps1` 输出路径/别名、`.gitignore` 对无扩展名密钥库的遗漏一并随该决定暂缓；分发前必须重新评估。 | 范围外/已接受风险 |
| 未发现密钥被利用证据 | 审计仅静态/只读；本计划不要求大规模轮换所有口令，但若本机为多用户机器，建议在 A/B 完成后评估是否轮换曾落盘到可读目录的远程凭据与 Windows 密码。 | 风险评估项 |

### 0.1 立即执行与已完成项

1. **已完成（2026-12-22 复核）：修正残留计划任务**。`UnlockServer` 任务已指向 `C:\Program Files\UnlockServer\UnlockServer.exe`（参数 `hide`），旧 `D:\UnlockServer-2.4.1.0-L` 不存在；D2/Verify 仍需把任务路径与安装目录纳入自动校验，避免回归。
2. 用管理员会话确认 `C:\ProgramData\UnlockServer` 当前 ACL；在 A 完成前不要依赖旧目录、桌面或下载目录中的任何 `UnlockServer` 副本。
3. 完成 A/B/C 前继续保留 Windows 登录密码，不把蓝牙自动解锁当作唯一防线。

---

## 1. 目标、非目标与边界

**目标**
- 本机解锁 IPC 与凭据仅由 SYSTEM/Administrators 创建、修改和读取；普通用户（含同账户中完整性进程）不能伪造解锁请求、取消/提示文件或读取 `local.cred`。
- 远程解锁保留可用：TLS 严格校验、真实 SNI/主机名、可选证书/SPKI 固定；请求 JSON 安全序列化；响应有上限与超时；默认不因本机失败自动回退。
- 配置中的远程账号密码不再使用硬编码 BaseKey + AES-ECB + `System.Random`；日志不再包含原始响应、完整账号名/设备标识。
- 「不干预人工锁定」不再因启动 90 秒宽限期被 Win+L 绕过。
- BLE 在场广播能抵抗被动嗅探后的长期重放与任意伪造，固定虚拟地址不再长期可追踪；对主动中继保留明确残余风险说明。
- 打包可重复：显式白名单、依赖哈希校验、产物哈希、无 `devices.json`/配置/日志入库；安装目录与任务路径可验证。

**非目标（本轮不做）**
- 不关闭或移除远程解锁功能；不重写外部 `FileManagerService` / `remoteUnlock` 服务端（协议 v2 定义规范并提供客户端支持，服务端改造需要其源码或另行实施）。
- 不处理 Android 发布签名密钥强度、密钥库目录、`package.ps1` 本机路径/别名的输出脱敏（仅作为已接受风险记录）。
- 不启用 R8/代码混淆（应用无硬编码秘密，收益低；后续需要时另立计划）。
- 不引入 Android `INTERNET`、位置、相机、存储权限；不引入 Room、Navigation-Compose、WorkManager。
- 不改变现有凭据提供程序还需要 Windows 密码校验的事实；BLE 只解决「设备在场信号可信与抗重放」，不能替代 Windows 密码/账户策略。

---

## 2. BLE 方案选型（推荐与理由）

| 方案 | 抗伪造 | 抗重放 | 可追踪性 | 对现有架构影响 | 结论 |
|---|---|---|---|---|---|
| A. 仅 BLE 传统配对 + GATT 挑战应答 | 强 | 强（每次随机挑战） | 连接地址仍可见，但可轮换 | 需要手机做 `BluetoothGattServer`、Windows 做 GATT 客户端与配对；破坏「仅广播、不连接」设计，功耗/后台保活/OEM 兼容性成本高；无距离界定时仍可中继 | **不作为第一阶段默认方案**；若以后确认存在主动中继威胁再另立计划 |
| B. 仅轮换 ID（无认证） | 弱：ID 可从观察中预测/直接重放 | 弱 | 改善 | 两端改动较小 | 不采用，不能解决伪造与当前窗口重放 |
| C. 时间片 HMAC 认证广播 + 带外配对码（`USP2`） | 强（128-bit 共享密钥 + 64/80-bit MAC） | 受限重放：令牌仅在当前/相邻 5 秒时间片有效，重放窗口有限 | 强：广播内无固定地址/ID；逻辑 KeyId 不广播 | 两端改广播载荷与验证逻辑；手机仍只做 legacy 广播，不加权限；Windows 扫描时按已配对密钥验证 | **推荐，立即实施** |
| D. 非对称签名广播（ECDSA P-256） | 强 | 时间戳防旧包 | 轮换 ID 可隐藏 | 签名约 64 字节，超出 legacy 31 字节广播；需扩展广播与 WinRT 兼容性验证；手机签名耗电 | 不采用（不适合当前 31 字节 legacy 广告） |

**推荐方案 C 的残余风险（必须写进 README/界面说明）：**
- 实时中继（攻击者在手机附近接收并立即转发，或反过来）无法靠单向广播彻底消除；RSSI 也可被攻击者控制。方案 C 只把「过期令牌长期重放、静态 ID 长期追踪、随意伪造」降到受限窗口，不能证明物理距离。
- 共享密钥在手机与电脑两端存储；任一端被攻破或配对码泄露可伪造。手机端使用 Android Keystore AES-GCM 加密保存，电脑端使用 DPAPI + 仅管理员可读的目录；配对码只在配对时短暂显示。
- 时间片依赖两端时钟大致同步；允许 `[-1, +1]` 个时间片（±5 秒）容差，验证端需在令牌窗口外拒绝。

---

## 3. 共享协议契约（BLE v2）

以下常量与算法由 C 子计划在 Android（Kotlin）和 Windows（C#）各实现一份，两端共用同一组固定测试向量；任何一端修改必须同步另一端与两边测试。

```
Company ID: 0xFFFF（沿用）
旧协议 v1: Manufacturer Data payload = ASCII "USP1" + 6 字节虚拟地址（02:55:4C 开头）
新协议 v2: Manufacturer Data payload = 22 字节，legacy 广播，不可连接、不可扫描

Key:       16 字节随机共享密钥（每台手机一份，可配对多台电脑时复用同一配对码）
Pairing:   配对码 = 16 字节密钥的大写十六进制（32 个 hex 字符，可带手输分隔空格/连字符），仅带外输入
KeyId:     lowercase_hex( SHA-256( ASCII("UnlockPhone-v2-key") || key )[0..7] )  (16 个 hex 字符)
           仅本地存储/配置使用，广播中不出现
逻辑地址:  BoundDevice.Address = "phone:" + KeyId
时间片:    SLOT_SECONDS = 5
           slot = floor(unixMillis / 5000) mod 2^32（uint32）
           时间片用 4 字节大端

payload 布局（共 22 字节）:
  0..3   55 53 50 32                      ("USP2")
  4..7   slot_be4                         时间片，无符号 32 位大端
  8..11  rotatingId = HMAC-SHA256(key, ASCII("UnlockPhone-v2-id") || slot_be4)[0..3]
  12..21 tag        = HMAC-SHA256(key, ASCII("UnlockPhone-v2-tag") || payload[0..11])[0..9]

验证:
  - Company ID 必须为 0xFFFF，payload 长度必须为 22，前 4 字节必须为 "USP2"
  - 允许时间片 = floor(nowUnixMs / 5000) 的 [-1, 0, +1]
  - 对每个候选时间片用已绑定密钥重算 rotatingId 与 tag，常量时间比较
  - tag/MAC 校验失败、时间窗外、未绑定密钥 → 忽略，不当作任何在场信号
  - 同时间片可重复广播同一令牌（手机每 1/0.25/0.1 秒重复，取决于功耗档）
  - 推荐一次验证命中逻辑地址后仍沿用现有 RSSI 平滑/出场窗口逻辑；解锁延迟与人工锁定规则不变
旧协议开关:
  AllowLegacyPhoneBeacon = false（默认；仅显式高级选项可临时开启，开启时界面/日志警告）
```

**跨端测试向量（必须两端一致，放在各自测试中）：**
- `key = 000102030405060708090A0B0C0D0E0F`
- `slot = 1000` 与 `slot = 1001`
- 预期 `payload` 16 进制值由实现按上式生成并写入两端测试；C1 步骤中先固定并交叉核对，不通过不得合并两端。

**共享接口命名（子计划实现需保持）：**
- Kotlin：`PhoneBeaconProtocol.slotAt(epochMillis: Long): Long`、`PhoneBeaconProtocol.payload(key: ByteArray, slot: Long): ByteArray`、`PhoneBeaconProtocol.verify(key: ByteArray, payload: ByteArray, epochMillis: Long): Long?`、`PhoneBeaconProtocol.encodePairingCode(key: ByteArray): String`、`PhoneBeaconProtocol.decodePairingCode(text: String): ByteArray?`
- C#：`UnlockPhoneBeacon.SlotAt(long unixMs)`、`UnlockPhoneBeacon.TryVerify(byte[] key, byte[] payload, long nowUnixMs, out uint matchedSlot)`、`UnlockPhoneBeacon.TryParsePairingCode(string text, out byte[] key)`、`UnlockPhoneBeacon.KeyId(byte[] key)`；`PhoneBeaconVerifier.TryMatch(payload, nowUnixMs, out string logicalAddress, out string displayName, out uint slot)` 按已绑定密钥表匹配。

---

## 4. 子计划、执行顺序与交付边界

| 顺序 | 子计划 | 仓库/主要路径 | 独立交付物 | 依赖 | 计划进度文件（执行时创建） |
|---|---|---|---|---|---|
| 0/A0 | 立即修正残留计划任务（**已完成**） | Windows 本机 | 任务已指向 `C:\Program Files\UnlockServer\UnlockServer.exe` 并复核旧目录不存在 | 无 | 已完成，无需另建 ledger |
| A | [Windows 本机信任边界与凭据](2026-12-22-security-remediation-windows-local-trust.md) | `UnlockServer` | 管理员独占 IPC/凭据、事件 ACL、人工锁屏状态修复、验证脚本 | A0 | `2026-12-22-security-remediation-windows-local-trust-ledger.md` |
| B | [远程解锁、配置加密与日志](2026-12-22-security-remediation-remote-secrets-log.md) | `UnlockServer` | TLS 严格校验远程客户端、fallback 策略、DPAPI 密钥存储迁移、日志脱敏与 ACL | A（复用管理员目录/DPAPI 基础） | `2026-12-22-security-remediation-remote-secrets-log-ledger.md` |
| C | [BLE 认证广播 v2](2026-12-22-security-remediation-ble-v2.md) | `UnlockPhone` + `UnlockServer` | 两端 `USP2` 认证广播、手机密钥库、Windows 配对与验证、v1 默认拒绝 | B（Windows 密钥存储复用配置保护） | `2026-12-22-security-remediation-ble-v2-ledger.md` |
| D | [打包/安装可信基线与 Android 低风险加固](2026-12-22-security-remediation-packaging-hardening.md) | `UnlockServer` + `UnlockPhone` | 白名单打包/依赖哈希/清单、安装与 ACL 验证脚本、Android 低风险项与时间段上限 | A/B/C（最终文档与打包验证） | `2026-12-22-security-remediation-packaging-hardening-ledger.md` |

> 执行时一次只选一个子计划在独立 worktree 完成并回流；A/B/C/D 触碰同仓库不同文件时也按顺序执行，避免并发冲突。每个任务开始前重读本索引与对应子计划。

---

## 5. 全局约束

- **分支与隔离**：`UnlockServer` 个人改动只在 `liaocl`（当前 HEAD `444c8f2`）；`UnlockPhone` 在 `main`。写操作默认在各自仓库根下 `.worktree/<task>`；不 commit / push / merge / tag；不清理未成功回流的 worktree。用户未要求时不要执行 `git add`。
- **文档同步**：`UnlockServer/README.md` 顶部「相较上游的修改点」在每次用户可感知行为变化时同一提交更新；`UnlockPhone` 改协议/权限/打包时同步 `README.md` 与 `AGENTS.md`。执行阶段之前先不要改 README，计划步骤中会列出。
- **敏感信息**：`unlockserver.ini`、`devices.json`、`local.cred`、`*.log`、真实账号密码/配对密钥/证书私钥不得写入仓库、日志、计划、测试 fixture 或命令行参数；测试只用合成/固定测试向量。
- **兼容性**：保留 Windows 10/11 x64 与 .NET Framework 4.8；Android `minSdk 26` / `targetSdk 36` / `compileSdk 37`；不新增 Android 运行时权限（C 的配对码为手输/复制，不引相机）。
- **失败处理**：安全校验（证书、ACL、密钥、MAC、解析）一律 fail closed；不允许“解析异常则放行”或“证书错误则 return true”。配置迁移失败时应保留旧数据并提示管理员，不静默丢配置或降级为明文。
- **测试命令（基线）**：
  - `UnlockServer`：`dotnet run --project tests\UnlockServer.RegressionTests -c Debug`；`powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1`（涉及 ACL 的用例需管理员）；`powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release -WithProvider`；打包与安装验证见 D。
  - `UnlockPhone`：`.\gradlew.bat :app:testDebugUnitTest --console=plain`、`.\gradlew.bat :app:assembleDebug --console=plain`、`.\gradlew.bat :app:lintDebug --console=plain`；涉及打包/签名时运行 `.\package.ps1 -Clean`（用户签名暂缓，不代表可跳过 ABI/签名校验）。
- **验证声明**：真机 BLE 联调、LogonUI 重启加载、计划任务与 ACL 实测必须实际执行后才能写「通过」；未执行的标注「未验证」。任何「完成」结论必须带 `文件:行` 或命令输出证据。

---

## 6. 审计项覆盖矩阵

| 审计发现 | 处置决定 | 对应任务 |
|---|---|---|
| 高风险 1：便携目录可被普通用户改写 → 提权/SYSTEM | 主处置完成（已迁移 `C:\Program Files\UnlockServer`，实测目录 ACL）；补充发现的旧计划任务指向 `D:\...` 已修复并复核（2026-12-22：指向 `C:\Program Files\UnlockServer\UnlockServer.exe`、`hide`、旧目录不存在）；文档/打包改为可信安装路径；Provider 自动安装只信安装目录 | A0（已完成）、A1、D1、D2 |
| 高风险 2：远程 TLS 不校验证书、SNI=Localhost、JSON 拼接、回退泄露 | 保留远程功能；严格 TLS/主机名校验/可选 pin、安全 JSON、响应上限/超时、成功判定与协议 v2（服务端配合）；默认关闭自动回退 | B1、B2、B3 |
| 高风险 3：IPC 信任同用户 SID，普通进程可伪造解锁/取消/提示 | IPC 目录改为仅 SYSTEM/Administrators；Provider 校验属主/DACL/重解析点；改为高熵随机 token；结果/提示写入收紧 | A1、A3 |
| 高风险 4：`local.cred` 预置目录/文件与 DPAPI LocalMachine | 提权后安全创建目录；拒绝重解析/不可信属主；DPAPI + 目录保护额外熵；写入用 CREATE_NEW/临时文件原子替换；迁移旧凭据 | A1、A2 |
| 高风险 5：BLE 在场信号无认证，可重放/伪造/中继 | 推荐 `USP2` 时间片 HMAC 认证广播 + 带外配对码；v1 默认拒绝；限制重放窗口；记录中继残余风险 | C1–C5 |
| 高风险 6：UnlockPhone 发布签名密钥保护不足 | **用户接受/暂缓**（个人使用）；不列任务；分发前重新评估 | 范围外 |
| 中风险：配置加密形同混淆（固定 BaseKey + AES-ECB + Random） | 移除 `AESUtil` 密钥方案；迁移到 DPAPI 机器范围保护 + 目录保护额外熵的版本化 secret store；配置/日志 ACL 收紧 | B4、B5 |
| 中风险：其他用户 IPC DoS/伪造 cancel/warn/hint、解锁事件 Everyone 可写 | IPC 目录仅管理员/SYSTEM；事件 DACL 收紧为 SYSTEM/Administrators；Provider 与 WPF 双向校验 | A1、A3 |
| 中风险：「不干预人工锁定」启动 90 秒宽限期绕过 | 删除时间宽限启发式；只信任本进程刚刚发出的锁屏标记（短窗口），启动时已锁视为人工锁 | A4 |
| 中风险：发布二进制未签名、依赖无哈希、打包未排除 `devices.json` | 显式白名单 + 哈希清单 + NuGet 包哈希钉住；Provider 只从可信安装目录自动安装；支持 Authenticode 签名/校验（无私钥时以目录 ACL+清单为基线）；文档引导不绕过 SmartScreen | D1、D2 |
| 低风险 Android：BootReceiver 导出 | `exported="false"`，保留 action 白名单 | D3 |
| 低风险 Android：虚拟地址可被剪贴板收集 | API 33+ 标记 `EXTRA_IS_SENSITIVE`；v2 后该值不再是安全令牌但保留最小化 | D3 |
| 低风险 Android：通知 lockscreenVisibility=PUBLIC 暴露设备名/状态 | 改为 `VISIBILITY_PRIVATE`，通知不显示密钥/完整设备名 | D3 |
| 低风险 Android：Release 未混淆 | 不启用 R8（记录已接受低风险；无硬编码秘密）；后续另行评估 | 范围外/记录 |
| 低风险 Android：打包输出本机 keystore 路径/别名、`.gitignore` 无扩展名密钥库 | 随签名密钥决定暂缓；分发前处理 | 范围外 |
| 低风险 Android：时间段数量无上限、逐分钟扫描 | 限制规则数量（上限 64）+ UI/解码校验 + 优化 `nextBoundaryMillis` | D3 |
| 低风险 Server：日志含账号名/蓝牙 MAC/服务器原始响应 | 日志脱敏、禁记原始响应/凭据、Logs 目录仅管理员读取；诊断脚本同步 | B5 |
| 低风险 Server：远程 JSON 拼接、响应无限读、成功只看本地锁状态 | JSON 序列化、读取上限与总超时、v2 nonce 响应校验；兼容模式标注残余限制 | B1、B3 |
| 低风险 Server：`verify-ipc-acl.ps1` 只查广泛组，不查属主/重解析点 | 重写校验：属主、DACL、重解析点、Users 无创建权限；新增安装 ACL/任务路径校验 | A1、A3、D2 |

---

## 7. Review Focus（最易遗漏的验收点）

1. **Android/C# 协议漂移**：`USP2` 的域分隔字符串、大小端、时间片取整、tag 截断长度两端必须由同一固定向量钉死；任何一端单改会让在场信号静默失效。
2. **时钟偏移与重放边界**：`[-1, +1]` 时间片下，过期令牌最多能延长多少在场时间、`presenceTimeout`/延迟与人工锁定是否可能被旧令牌触发；测试必须覆盖 `slot±1`、`slot±2`、时钟回拨/跨越边界。
3. **IPC 迁移兼容**：已有 `C:\ProgramData\UnlockServer`、`local.cred`、旧 IPC 文件与旧事件 ACL 的机器升级后是否仍能解锁；失败时不得把不可信文件当可信，也不得静默丢掉已保存凭据。
4. **远程兼容性与 fail-closed**：旧远程服务没有 v2 响应时，客户端如何显式选择兼容模式而不是自动降级跳过校验；自签证书配置 pin 后是否仍校验有效期/主机名/指纹格式，错误证书不能放行。
5. **安装路径与计划任务**：升级/重装后计划任务、Provider 注册路径、`LocalUnlock.FindProviderDll` 是否全部指向 `C:\Program Files\UnlockServer`；任何用户可写目录或旧 `D:\` 路径均判失败。
6. **ACL 测试环境**：非管理员/非 SYSTEM 的测试进程创建的临时文件天然属主不是 SYSTEM/Administrators；回归测试的双击与 Provider 真实 ACL 测试需分别验证，不能用“测试通过”替代管理员实测脚本。
