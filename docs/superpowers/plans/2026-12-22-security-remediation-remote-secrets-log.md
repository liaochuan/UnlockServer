# B. 远程解锁、配置加密与日志安全修复计划

> 子计划，依赖并遵守 [安全修复索引](2026-12-22-security-remediation-index.md) 的全局约束、共享契约与覆盖矩阵。
> **执行进度文件（执行时创建）：** `docs/superpowers/plans/2026-12-22-security-remediation-remote-secrets-log-ledger.md`
> **工作仓库：** `UnlockServer`（`liaocl` 分支），在 A 完成后执行。

**Goal:** 保持远程解锁功能可用，同时消除 TLS 中间人、明文凭据回退与 JSON/响应解析风险；把配置中的远程账号密码迁移出固定 BaseKey + AES-ECB；日志不再泄露账号、设备标识与服务器原始响应，相关文件仅管理员可读。

**Architecture:** `SslTcpClient` 改为严格 TLS（系统链+主机名，或显式 SPKI 固定）+ 有界超时读取，返回结果由 `RemoteUnlockProtocol` 处理；`WanClient` 不再在静态字段中缓存明文密码，不因本机解锁失败自动回退（除非用户显式开启）。`SecretStore` 使用 DPAPI + A 的目录保护附加熵保存远程凭据与 TLS pin，首次加载自动迁移旧 INI 密文；日志统一经 `LogRedactor` 或明确不记录敏感字段，`Logs`/配置文件 ACL 收紧为仅 SYSTEM/Administrators。

**Tech Stack:** .NET Framework 4.8、`System.Net.Security.SslStream`、`DataContractJsonSerializer`、DPAPI (`ProtectedData`)、Win32 ACL（复用 `IpcSecurity`）、现有回归测试控制台工程 + 新增纯协议/本地 TLS 测试。

**Spec:** 本文件 + 索引 §5/§6。远程服务端实现不在本仓库；本计划提供兼容 TLS 修复与 v2 协议规范，服务端升级是 v2 模式的外部依赖。

---

## Global Constraints（本计划）

- **保留远程解锁功能**：不删除配置项/界面入口，不默认禁用；仅修改默认回退策略与传输安全。远程未配置时不出现新错误。
- 不记录、不输出远程密码、完整服务器响应体、完整账号名；测试使用合成值。
- 证书校验失败必须关闭连接并返回失败，不能降级为明文或忽略错误。
- 兼容已有 `unlockserver.ini` 的读取/迁移；迁移失败不删除原始加密配置，不写入明文临时文件。
- 修改对用户可感知行为时同步更新 `UnlockServer/README.md` 顶部修改点清单（见 B6）。
- 沿用 A 的 `IpcSecurity`（管理员独占目录/文件、重解析点校验）；不直接使用全局 ACL 宽松写入。

---

## 共享接口（本计划定义，供 C 复用）

新增 `UnlockServer.Wpf/Services/SecretStore.cs`（或 `Utils/`，与项目风格一致）：

```csharp
public interface IDataProtector
{
    byte[] Protect(byte[] plaintext, byte[] entropy);
    byte[] Unprotect(byte[] ciphertext, byte[] entropy);
}

public sealed class SecretStore
{
    // 默认路径 C:\ProgramData\UnlockServer\secrets.dat + secrets.entropy（均仅 SYSTEM/Administrators）
    public SecretStore(string secretsPath = null, string entropyPath = null, IDataProtector protector = null);

    public RemoteSecrets Load();                 // 不存在返回空对象；损坏抛 InvalidDataException，不返回半份数据
    public void Save(RemoteSecrets secrets);     // 原子写、临时文件同目录、保护 DACL
    public bool TryMigrateFromLegacyIni(string iniPath, out string message); // 旧 AES 密文 -> SecretStore，成功后清理旧密文键
}

public sealed class RemoteSecrets
{
    public string ServerUsername { get; set; } = "";
    public string ServerPassword { get; set; } = "";
    public string TlsSpkiPinSha256 { get; set; } = ""; // 可选，64 hex；空=系统链+主机名校验
}
```
- `RemoteSecrets` 只存内存；`ConfigService`/`WanClient` 需要时从 `SecretStore.Load` 读取或缓存并监听配置刷新；不要将密码放进 `AppSettings` 明文属性序列化到 INI/日志。
- C 子计划的 `PhoneKeyStore` 复用 `SecretStore` 的路径保护/DPAPI/熵机制（可为独立类，不把手机密钥混入远程凭据文件，或扩展 `RemoteSecrets` 不推荐；见 C4）。

新增 `UnlockServer.Wpf/Utils/RemoteUnlockProtocol.cs`（纯逻辑）：

```csharp
public static class RemoteUnlockProtocol
{
    public const int MaxResponseBytes = 4096;
    public static string BuildRequest(string username, string password, string nonceHex);
    public static bool TryParseV2Response(string body, string expectedNonceHex, out bool ok, out string error);
    public static string NormalizePin(string pin); // 允许 : 空格/小写；非 64hex 返回空并拒绝
}
```
- v1 请求保持字段 `{oriMac:"",username,passwd}`（用序列化器转义，服务端兼容）；v2 请求附加 `"v":2,"nonce":"<32hex>"`，服务端响应约定 `{"v":2,"nonce":"<echo>","ok":true|false}`（见 B3）。

---

### Task B1: TLS 严格校验、有界通信与 JSON 序列化

**Files:**
- Modify: `UnlockServer.Wpf/Utils/SslTcpClient.cs:16-94`
- Create: `UnlockServer.Wpf/Utils/RemoteUnlockProtocol.cs`
- Modify: `UnlockServer.Wpf/Utils/WanClient.cs:146-240`
- Modify: `UnlockServer.Wpf/Utils/UnlockManager.cs` 仅调用接口适配（见 B2）
- Modify: `UnlockServer.Wpf/UnlockServer.Wpf.csproj`
- Modify: `tests/UnlockServer.RegressionTests/UnlockServer.RegressionTests.csproj`（链接 `RemoteUnlockProtocol.cs`、`SslTcpClient.cs`、必要时 `RemoteUnlockClient` 纯类）
- Modify: `tests/UnlockServer.RegressionTests/Program.cs`、`PlatformDoubles.cs`
- Create: `tests/UnlockServer.RegressionTests/RemoteTlsTests.cs`（若 Program.cs 过大则拆分；加入 csproj Compile）

**Interfaces:**
```csharp
public static class SslTcpClient
{
    public const int MaxResponseBytes = 4096;
    public const int ConnectTimeoutMs = 5000;
    public const int TotalTimeoutMs = 10000;

    // 返回 true 仅表示 TLS 握手、发送、完整接收有界响应成功；业务结果由调用方解析。
    // host: 配置的真实服务器主机名/IP；spkiPinSha256: 空=系统信任链+主机名校验，非空=固定 SPKI。
    public static bool RunClient(string host, int port, string requestJson, string spkiPinSha256,
        out string responseText, out string error);
}
```
- 证书校验规则：
  - `spkiPinSha256` 为空：不使用自定义“全部放行”回调；`AuthenticateAsClient(host, null, SslProtocols.Tls12, checkCertificateRevocation: true)`（或自定义回调仅在 `sslPolicyErrors == SslPolicyErrors.None` 时通过，并额外检查 `NotBefore/NotAfter`）。任何链/主机名错误 → 失败并返回通用错误。
  - pin 非空：`NormalizePin` 必须为 64 个 hex；用 `X509Certificate2`/`certificate.GetPublicKey()` 计算 SPKI 的 SHA-256（不是仅证书 DER；若改用证书 DER 需在界面/文件统一说明同一算法）与 pin 常量时间比较，**同时**检查证书有效期；过期/未生效拒绝。pin 模式允许自签服务器但必须在日志/UI 明确“已使用证书固定”。
  - SNI 使用实际 `host`，删除 `"Localhost"` 固定值。
- 网络/IO：
  - 使用 `TcpClient` + 连接超时（`BeginConnect`/`WaitOne(ConnectTimeoutMs)` 或 `ConnectAsync`+取消）；失败关闭；`SslStream.ReadTimeout/WriteTimeout` 设置；总截止时间 `Stopwatch` ≤ `TotalTimeoutMs`，读取循环每次检查剩余时间与累计字节数；超过 `MaxResponseBytes` 立即失败（不能省略剩余内容后当成成功）；读到 EOF 或服务端关闭；`finally` 释放 stream/client。
  - 删除 `Thread.Sleep(2000)`；不再用 `WanClient.IsSessionLocked()==false` 作为 `SslTcpClient` 自身返回值（结果判断移到 `WanClient`/协议层）。
- JSON：`RemoteUnlockProtocol.BuildRequest` 用 `DataContractJsonSerializer`（或 `JavaScriptSerializer` 同库）序列化 DTO，禁止字符串拼接；`username/password` 中的引号、反斜杠、控制字符必须正确转义；请求体大小限制（例如 ≤ 8KB）超限失败。
- 日志：仅记录 `TLS握手成功/失败（不含证书内容）`、`响应字节数`、`协议版本/解析结果`；**禁止打印 `responseText` 全文**（删除 `SslTcpClient.cs:79`）。

- [ ] **Step 1: 写失败测试（纯协议 + 本地 TLS）**

在 `RemoteTlsTests.cs` 添加：
```csharp
// 1) JSON 转义：用户名 user"name、密码 p@ss\"\n 必须可被 DataContractJsonSerializer 还原；输出不能是手工拼接。
// 2) 响应超限：本地测试服务器发送 >4096 字节，RunClient 必须返回 false 且不阻塞超过总超时。
// 3) 证书：测试内动态生成自签证书（EKU ServerAuthentication）：
//    - pin 为空 -> 握手失败（系统不信任自签）
//    - pin = 正确 SPKI -> 成功
//    - pin = 错误/过期证书 -> 失败
// 4) 服务端只发一半后沉默：在总超时内返回失败。
// 5) 非法 host/port -> 立即失败，不发起连接。
```
Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 新增测试 FAIL（旧 `RunClient` 校验全部放行/无限读/无 pin 接口）。

- [ ] **Step 2: 实现 `RemoteUnlockProtocol`、改造 `SslTcpClient`**

按上述接口实现；`ValidateServerCertificate` 不再公开为无条件 true。建议保留一个内部 `TlsValidator` 纯类便于测试；所有错误返回通用 `error`（不含密码/响应）。

- [ ] **Step 3: 改造 `WanClient`**

- 移除静态字段保存明文 `pd` 的做法（或仅保留短生命周期局部变量；`Reload` 时从 `SecretStore` 读取到内存并及时清零 byte[]）。`TestServer` 用 `SslTcpClient` 做一次 TLS 握手（不发送凭据）并在成功时返回“TLS 校验通过”。
- `UnlockPc`：
  - 从安全存储取 username/password；生成随机 nonce（32hex）；`BuildRequest` 按配置的协议模式构造请求；
  - 调 `SslTcpClient.RunClient(ip, port, requestJson, pin, out response, out error)`；
  - **成功判断**：若配置 `RemoteProtocolMode=v2`，必须 `TryParseV2Response(response, nonce, out ok)` 且 `ok` 才返回 true；若为 `legacy`（默认兼容旧服务），在 TLS 成功且收到非空响应后，仍以 `WanClient.IsSessionLocked() == false` 判断（保持旧服务兼容），日志注明 legacy 判定局限；TLS 失败永不触发该判断。
  - 配置新增 `RemoteProtocolMode`（`legacy`/`v2`，默认 `legacy`；见 B3）与 `AllowRemoteFallback`（B2）。
- 同步 `ConfigService`/`MainViewModel` 中调用 `WanClient.reloadConfig()` 的位置，保证它们加载新 `SecretStore`。

- [ ] **Step 4: 运行测试验证通过**

Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 全部 `PASS`，包括新增本地 TLS 与 JSON 测试；测试结束后端口/临时证书对象销毁。

- [ ] **Step 5: 更新 ledger**

---

### Task B2: 遥控回退策略与解锁调用链

**Files:**
- Modify: `UnlockServer.Wpf/Models/AppSettings.cs`（新增 `AllowRemoteFallback` 默认 false；如 `RemoteProtocolMode`/pin 不放入安全存储则由本任务加界面字段）
- Modify: `UnlockServer.Wpf/Services/ConfigService.cs:22-143`（读写新设置；新字段向后兼容旧 INI 默认值）
- Modify: `UnlockServer.Wpf/Utils/UnlockManager.cs:747-771`
- Modify: `UnlockServer.Wpf/ViewModels/MainViewModel.cs`（设置界面数据绑定/保存；`TestServer` 提示 TLS 结果）
- Modify: `UnlockServer.Wpf/Views/MainWindow.xaml`（远程设置区增加“本机解锁失败时自动回退远程（默认关）”；若已通过现有配置文件管理 pin 则至少显示状态）
- Modify: `tests/UnlockServer.RegressionTests/PlatformDoubles.cs`、`Program.cs`

**Interfaces:**
- `UnlockManager.DoUnlock(uint? targetSession = null)` 行为矩阵：
  1. `targetSession.HasValue`（锁屏/点击本机）：只走本机解锁，**绝不**回退远程（保持现有安全语义）；
  2. `useLocalUnlock && LocalUnlock.CanUnlock()`：调用本机；成功返回 true；失败时仅当 `allowRemoteFallback && WanClient.isConfigVal()` 才尝试远程，否则返回 false；
  3. 未启用本机/未安装：若远程已配置，使用远程；否则 false。
- `WanClient` 新增/改用 `TryUnlockRemote(out bool ok, out string error)`，`UnlockManager` 通过 `allowRemoteFallback` 决策；测试替身更新。

- [ ] **Step 1: 写失败测试**

在 `Program.cs` 新增：
```csharp
Test("local failure does not auto-fallback remote by default", ...); // LocalUnlock.UnlockResult=false, isConfigVal=true, fallback=false -> WanClient.Unlocks==0
Test("explicit fallback setting allows remote after local failure", ...); // -> ==1
Test("remote remains available when local unlock is disabled", ...);
Test("console click never falls back remote", ...); // 已有用例保持
```
Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 前两条新用例 FAIL（旧 DoUnlock 无条件回退）。

- [ ] **Step 2: 实现策略并接入 UI/配置**

- `AppSettings` 增 `AllowRemoteFallback`（`[DataMember]`/普通属性默认 false），`ConfigService.LoadSettings/SaveSettings` 以 INI 键 `remotefallback`（缺省 0）读写；`MainViewModel` 暴露与保存。
- 更新 `DoUnlock` 矩阵；更新 PlatformDoubles 的 `WanClient` 提供可配置 `IsConfigValid`/调用计数，但 `HandleClickUnlock` 仍应保持无远程回退。
- UI 上在远程服务器设置旁展示说明：“关闭时仅在本机解锁不可用/未启用时使用远程；本机失败不会自动改走远程”。

- [ ] **Step 3: 运行测试验证通过**

Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 新旧用例全部 `PASS`。

- [ ] **Step 4: 更新 ledger**

---

### Task B3: 远程协议 v2（nonce 响应校验）规范与客户端模式

**Files:**
- Create: `UnlockServer/docs/remote-unlock-protocol-v2.md`（服务端实现规范，中文；不含任何真实地址/凭据）
- Modify: `UnlockServer.Wpf/Utils/RemoteUnlockProtocol.cs`（v2 请求/响应）
- Modify: `UnlockServer.Wpf/Utils/WanClient.cs`（`RemoteProtocolMode` 分支，`legacy` 与 `v2` 互斥）
- Modify: `UnlockServer.Wpf/Models/AppSettings.cs`、`ConfigService.cs`、`MainViewModel.cs`、`MainWindow.xaml`（配置项/界面提示）
- Modify: `tests/UnlockServer.RegressionTests/Program.cs`（v2 解析测试）

**Interfaces（协议 v2，客户端 + 服务端约定）：**
- 请求 UTF-8 JSON（TLS 内）：
  ```json
  {"v":2,"action":"unlock","oriMac":"","username":"<escaped>","passwd":"<escaped>","nonce":"<32hex>","ts":<unix秒>}
  ```
- 响应 UTF-8 JSON，长度 ≤4096，服务端必须回显同一 `nonce`：
  ```json
  {"v":2,"nonce":"<原样回显>","ok":true|false,"ts":<unix秒>}
  ```
- 客户端校验：JSON 解析成功、`v==2`、`nonce` 常量时间比较相等、`ok` 存在且为布尔、`ts` 与服务端时间差 ≤ 120 秒（若服务端不返回 ts 则版本不匹配）；任一失败按 `ok=false` 处理；不得仅凭本地会话未锁判定成功。
- `RemoteProtocolMode`：`legacy`（默认，兼容未升级服务端；TLS 修复仍生效，成功判定保留 `IsSessionLocked()==false` 并记录一条“legacy 判定”日志）与 `v2`（必须校验响应）。文档明确 v2 需要服务端升级；在服务端未升级前本项目默认 `legacy` 不冒充已修复响应重放，界面/README 标注建议升级。

- [ ] **Step 1: 写失败测试**

在 `Program.cs`/`RemoteTlsTests.cs` 增加：
```csharp
// BuildRequest 包含合法 v2 字段且转义正确；
// TryParseV2Response：正确 nonce+ok=true -> true；nonce 不匹配/缺失/伪造 v1 文本/响应 >4096/非法 JSON -> false；
// ts 超出 ±120 秒 -> false；
// RemoteProtocolMode=v2 且服务端回显错误 nonce 时 WanClient 不把本地 IsSessionLocked()==false 当成功。
```
Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: FAIL（v2 函数未实现）。

- [ ] **Step 2: 实现协议与文档**

- 实现 v2 请求/响应；`WanClient.UnlockPc` 在 `v2` 模式下要求解析通过；`legacy` 模式记录明确日志，不混用。
- 写 `docs/remote-unlock-protocol-v2.md`：字段、编码、TLS 要求、nonce/ts 规则、错误码、服务端必须校验客户端身份/限流/禁止重放（服务端需保存最近 nonce 或在 TLS 会话唯一性基础上校验 ts）；列出服务端必须的最小改动（不在本仓库实施，标注外部依赖）。
- 建议后续若服务端可改造，服务端不要保存/接收可重放明文 Windows 密码，而是使用本机解锁代理或一次性令牌；此建议写入文档的“后续方向”，不改变当前客户端兼容要求。

- [ ] **Step 3: 运行测试验证通过**

Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 全部 `PASS`。

- [ ] **Step 4: 更新 ledger**

---

### Task B4: 配置机密迁移到 DPAPI（移除 AES-ECB 固定密钥）

**Files:**
- Create: `UnlockServer.Wpf/Services/SecretStore.cs`
- Delete/停用: `UnlockServer.Wpf/Utils/AESUtil.cs`（从 `.csproj` 移除；如旧 WinForms 仍需它则保留文件仅给旧项目，并确保 WPF 不再引用）
- Modify: `UnlockServer.Wpf/Utils/OperateIniFile.cs:69-92`（`ReadSafeString`/`WriteSafeString` 不再走 AESUtil；或只保留非敏感读写并逐步删除调用）
- Modify: `UnlockServer.Wpf/Services/ConfigService.cs:22-143,148-205`（INI 只存非敏感设置；远程凭据/TLS pin 通过 `SecretStore` 读写）
- Modify: `UnlockServer.Wpf/Utils/WanClient.cs:189-202`（从 `SecretStore`/配置缓存读取）
- Modify: `UnlockServer.Wpf/Utils/LogHelper.cs:18-25`（配置文件 ACL 由 B5 处理；路径不硬编码秘密）
- Modify: `tests/UnlockServer.RegressionTests/UnlockServer.RegressionTests.csproj`、`PlatformDoubles.cs`、`Program.cs`（链接 `SecretStore.cs`/纯迁移辅助）

**Interfaces:**
- `SecretStore` 如共享接口节；默认用 `DpapiDataProtector`：
  - `ProtectedData.Protect(plaintext, entropy, DataProtectionScope.LocalMachine)`；熵从 `secrets.entropy`（32B，创建于 `IpcSecurity.EnsureAdminOnlyDirectory(DataDir)` 后，DACL 仅 SYSTEM/Administrators）读取；**加密文件本身也仅管理员可读**。
  - `secrets.dat` 二进制格式：magic `"ULSEC1\0"` + 长度前缀 + DPAPI blob（或 UTF-8 JSON 整体加密）；写入经同目录临时文件 + 保护 DACL + atomic replace；读取限制文件 ≤ 64KB。
  - `TryMigrateFromLegacyIni(iniPath, out message)`：通过旧 `AESUtil` 兼容函数（保留为 private/legacy 迁移内部类，或实现最小解密代码）读取 `setting.base`、`setting.us`、`setting.pd`；成功解密后写入 `SecretStore`，再从 INI 删除 `setting.base/us/pd`（保留 `ip/pt` 等非敏感设置）；如果 `SecretStore` 已有值或解密失败则保留原 INI 并返回 false + 提示，不写明文。
  - **不再**使用硬编码 `BaseKey`/AES-ECB/`System.Random` 生成密钥；新随机数统一 `RandomNumberGenerator`。
- `WanClient`/`ConfigService` 接口变化：`AppSettings` 不再携带真实 `Password` 明文用于持久化；界面读写通过 `SecretStore` 或内存对象，保存后清零敏感临时变量。

- [ ] **Step 1: 写失败测试**

新增纯逻辑/替身测试（不依赖真实 DPAPI 的测试用 `IDataProtector` 替身）：
```csharp
// SecretStore Save/Load 往返；损坏文件抛错；超过 64KB 拒绝；临时文件不残留。
// 迁移：旧 AES 合成配置（固定测试密钥）能迁移，迁移后 INI 不再含 us/pd/base，SecretStore 可读出；已有数据或解密失败时不改写 INI。
// 加密输出不包含明文密码/用户名（扫描序列化文件字节）。
```
Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: FAIL（`SecretStore` 未定义）。

- [ ] **Step 2: 实现 `SecretStore` 与迁移**

- 实现 `SecretStore`、`DpapiDataProtector`、旧 INI 迁移；`.csproj` 移除 WPF 对 `AESUtil.cs` 的 Compile（若保留旧项目文件则不要在 WPF 编译中引用）；`OperateIniFile.ReadSafeString/WriteSafeString` 若无调用则删除，避免未来误用。
- `ConfigService.LoadSettings` 顺序：读取非敏感 INI → 构造 `AppSettings` 不含机密；调用 `SecretStore.TryMigrateFromLegacyIni`（首次）→ `SecretStore.Load()` 填充运行时远程配置（可放在 `RemoteSecrets` 缓存/新服务，不写回 INI）；`SaveSettings` 只写非敏感项，机密由单独设置保存入口写 `SecretStore`。
- `MainViewModel` 远程用户名/密码输入框：密码框保存到 `SecretStore`（写入后不得出现在日志/绑定错误信息中）；界面上显示是否已保存密码（布尔状态），不显示明文；旧配置迁移成功提示管理员确认。
- 启动/保存时调用 `IpcSecurity.RestrictFileToAdmins` 收紧 `unlockserver.ini`/`devices.json`（见 B5）。

- [ ] **Step 3: 运行测试验证通过**

Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 全部 `PASS`。再用管理员实机确认首次启动迁移后远程解锁测试成功、INI 不再含 `base/us/pd`（测试用合成凭据记录，不读取用户真实值）。

- [ ] **Step 4: 更新 ledger**

---

### Task B5: 日志脱敏、日志/配置文件 ACL 与诊断脚本

**Files:**
- Create: `UnlockServer.Wpf/Utils/LogRedactor.cs`（纯函数）
- Modify: `UnlockServer.Wpf/Utils/LogHelper.cs:18-25,48-85`
- Modify: `UnlockServer.Wpf/Utils/LocalUnlock.cs:219,327-331`、`UnlockServer.Wpf/Utils/SslTcpClient.cs:56,79,89`、`UnlockServer.Wpf/Utils/WanClient.cs:198-200`、`UnlockServer.Wpf/Services/BluetoothService.cs`（设备名/地址日志）、`UnlockServer.Wpf/Utils/BluetoothDiscover.cs:235,511,1077,1104`、`UnlockServer.Wpf/Utils/SessionSwitchClass.cs:64`
- Modify: `UnlockServer.Wpf/Services/ConfigService.cs` / `App.xaml.cs` 启动时收紧文件 ACL（使用 `IpcSecurity.RestrictFileToAdmins`）
- Modify: `scripts/collect-unlock-diagnostics.ps1:89-122`
- Modify: `scripts/verify-ipc-acl.ps1` 可扩展检查日志/配置不属普通用户可写（D2 亦验证）
- Modify: `tests/UnlockServer.RegressionTests/UnlockServer.RegressionTests.csproj`、`Program.cs`

**Interfaces:**
```csharp
public static class LogRedactor
{
    public static string MaskAccount(string account);       // "DOMAIN\\user" -> 仅保留域首字符/用户名首尾或 "u***"
    public static string MaskAddress(string address);       // "AA:BB:CC:DD:EE:FF" -> "AA:**:**:EE:FF" 或 hash 前缀；不输出完整地址
    public static string MaskPhoneKeyId(string keyId);      // 仅前 4 位 + "..."
    public static string ForException(Exception ex);        // 只保留类型/错误码，剔除可能含路径/账号的 message 中敏感片段
}
```
- 日志规则：
  - `SslTcpClient` 不记录响应体；只记录 `响应字节数`、TLS 校验模式/结果；异常只记录类型与安全错误码（不直接拼可能带服务端内容的 message）。
  - `LocalUnlock` 不打印 `domain\user`；只记 session id、成功/失败。
  - 蓝牙设备名/地址日志使用 `LogRedactor.MaskAddress`/不打印设备名（或仅长度/类型）；v2 逻辑地址 `phone:<kid>` 只显示截断 KeyId。
  - `LogHelper` 初始化/写入前：`Directory.CreateDirectory` 后调用 `IpcSecurity.EnsureAdminOnlyDirectory(LogsDir)`；日志文件创建/打开后 `IpcSecurity.RestrictFileToAdmins(logFilePath)`；如当前非管理员导致失败，不应崩溃，但记录到事件/控制台并保持最小可用（生产要求管理员运行，测试用替身不受影响）。
- 配置/设备/密钥文件：WPF 启动时（`App.OnStartup` 在 `EnsureInstalled` 前/后）以及 `ConfigService.SaveSettings/SaveDevices` 后调用 `IpcSecurity.RestrictFileToAdmins` 对 `unlockserver.ini`、`devices.json`（以及 B4/C4 的 secrets/keys 文件）设置 `AdminFileSddl`，确保 `Users` 不再继承只读查看配置；既有文件需从旧 ACL 收紧。
- 诊断脚本：运行前检查管理员权限；收集日志时明确日志已脱敏且仅管理员可读；不再输出原始 INI/JSON 内容（保持 91 行注释约束）；对已有旧日志可提示清理但脚本本身不删除。

- [ ] **Step 1: 写失败测试**

纯函数测试：
```csharp
Assert(LogRedactor.MaskAccount(@"CORP\alice") == "u***" 或选定的固定脱敏格式);
Assert(LogRedactor.MaskAddress("AA:BB:CC:DD:EE:FF") != "AA:BB:CC:DD:EE:FF");
Assert(LogRedactor.MaskAddress("phone:0123456789abcdef") 不含完整 KeyId);
Assert(LogRedactor.ForException(new Exception("password=secret")) 不含 "secret");
```
Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: FAIL（未定义）。

- [ ] **Step 2: 实现并替换敏感日志语句**

按文件逐项替换；搜索命令确认生产代码不再存在直接记录完整账号/MAC/响应体的语句：
```powershell
Select-String -Path UnlockServer.Wpf\**\*.cs -Pattern 'domain\\|服务器响应|device\.Address|\[address\]|\{address\}' 
```
预期剩余仅为脱敏函数调用/测试。`LogHelper`/配置 ACL 逻辑在管理员会话实机验证。

- [ ] **Step 3: 运行测试与管理员验证**

Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 全部 `PASS`。
管理员在测试机启动一次程序后运行 `icacls "C:\Program Files\UnlockServer\unlockserver.ini" "C:\Program Files\UnlockServer\devices.json" "C:\Program Files\UnlockServer\Logs"`，确认不含 `BUILTIN\Users` 读写权限（或仅管理员/SYSTEM/Administrators/RX for app binaries not config）。记录输出（不读取文件内容）。

- [ ] **Step 4: 更新 ledger**

---

### Task B6: README 修改点、回归与收口

**Files:**
- Modify: `UnlockServer/README.md:11-24,34-49,58-70`（远程解锁说明、TLS/pin/回退默认、配置迁移、日志/诊断管理员权限、协议 v2 默认 legacy 与升级建议）
- 不修改 `AGENTS.md` 的分支约定；如新增脚本命令需同步 AGENTS 构建说明。

- [ ] **Step 1: 更新 README 修改点清单**

必须写入：
- 远程 TLS 校验改为严格模式/可选 SPKI pin，SNI 使用真实主机；请求 JSON 序列化、读取有上限/超时；
- 默认关闭“本机失败自动回退远程”，远程功能本身保留；可通过设置显式开启；
- 远程凭据迁移到 DPAPI + 仅管理员目录，INI 不再存旧 AES 密文；旧配置自动迁移失败时处理说明；
- 日志脱敏、配置/日志 ACL 仅管理员可读；诊断脚本需管理员运行；
- v2 协议需服务端支持，当前默认 legacy 兼容并标注判定局限。

- [ ] **Step 2: 全量回归**

Run:
```powershell
dotnet run --project tests\UnlockServer.RegressionTests -c Debug
powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1
powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release -WithProvider
```
Expected: 退出码 0，测试全部 `PASS`；编译无新警告/错误；管理员实机验证项（自签 pin、日志 ACL、迁移后远程 TestServer）逐项写入 ledger，未执行标「未验证」。

- [ ] **Step 3: 更新 ledger**

不提交；报告改动文件、命令输出、迁移风险与遗留外部依赖（远程服务端升级 v2）。
