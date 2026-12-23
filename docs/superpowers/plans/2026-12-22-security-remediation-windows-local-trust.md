# A. Windows 本机信任边界与凭据安全修复计划

> 子计划，依赖并遵守 [安全修复索引](2026-12-22-security-remediation-index.md) 的全局约束、共享契约与覆盖矩阵。
> **执行进度文件（执行时创建）：** `docs/superpowers/plans/2026-12-22-security-remediation-windows-local-trust-ledger.md`
> **工作仓库：** `UnlockServer`（`liaocl` 分支）

**Goal:** 让本机解锁 IPC、凭据文件、解锁事件与锁屏状态判断只信任 SYSTEM/Administrators 和本进程显式发出的软件锁屏动作，普通用户/同账户中完整性进程既不能伪造解锁也不能读取 `local.cred`。

**Architecture:** 新建 `IpcSecurity` 统一创建/校验管理员独占目录与文件；`LocalUnlock` 与 Provider 对 `local.cred` 使用 `DPAPI LocalMachine + 目录保护的附加熵`；IPC 文件改为高熵随机 nonce 协议并由 Provider 校验属主/DACL/重解析点；解锁事件 DACL 收紧；`SessionSwitchClass` 去掉启动 90 秒宽限，只接受刚刚发出的软件锁屏标记。

**Tech Stack:** .NET Framework 4.8、C++/Win32（`GetSecurityInfo`/`SetNamedSecurityInfo`/`GetFileAttributes`、DPAPI）、xUnit 风格的现有控制台回归测试、`UnlockServer.Provider.Tests`、现有构建脚本。

**Spec:** 本文件 + 索引 §3/§5/§6。

---

## Global Constraints（本计划）

- 主程序 `UnlockServer.Wpf` 的清单要求 `requireAdministrator`，计划任务为 `Highest`；本计划不允许为非提权调用者保留 IPC 写权限。
- 不新增第三方 NuGet 包；P/Invoke 所需 Win32 API 在现有 `advapi32`/`kernel32` 范围内。
- 所有安全拒绝路径必须记录不含敏感值的可诊断日志，不得把密码、密文、完整 token 写进日志。
- 未执行的实际机器验证标注「未验证」；不能以回归测试替代管理员 ACL 实测。
- 不执行 `git commit`/`push`；不修改与任务无关的 WPF 界面布局（除非测试/提示文案必要）。

---

### Task A0: 修正残留计划任务与安装路径（**已完成，2026-12-22 复核**）

**状态：** 用户已修正；2026-12-22 复查任务 Action 为 `C:\Program Files\UnlockServer\UnlockServer.exe`、参数 `hide`，`RunLevel=Highest`、`LogonType=Interactive`、`Delay=PT15S`、任务启用；`D:\UnlockServer-2.4.1.0-L` 不存在。以下步骤保留为复核记录与回归验证依据，不再阻塞后续任务。

**Files:**
- 无仓库代码改动（操作项）
- 验证参考：`UnlockServer.Wpf/Utils/AutoStartHelper.cs:17-56`、`scripts/package-portable.ps1:59-89`

**Interfaces:**
- 无新增接口；任务 `UnlockServer` 的 Action 必须指向 `C:\Program Files\UnlockServer\UnlockServer.exe`，参数 `hide`，`RunLevel=Highest`，登录后延迟 `PT15S`。

- [x] **Step 1: 管理员 PowerShell 记录当前任务状态（已完成复核）**

运行：
```powershell
Get-ScheduledTask -TaskName 'UnlockServer' |
  Select-Object TaskName, State, @{n='Execute';e={$_.Actions.Execute}},
    @{n='Arguments';e={$_.Actions.Arguments}}, @{n='RunLevel';e={$_.Principal.RunLevel}}
```
修复前实测（历史）：`Execute = D:\UnlockServer-2.4.1.0-L\UnlockServer.exe`，`Arguments = hide`。
2026-12-22 复查：`Execute = C:\Program Files\UnlockServer\UnlockServer.exe`，`Arguments = hide`，`RunLevel = Highest`，`LogonType = Interactive`，`UserId = 22797`，`Delay = PT15S`，`State = Ready`，触发器 `Enabled = True`。

- [x] **Step 2: 删除旧任务并由新安装位置重新注册（由用户完成）**

修复方式记录：由用户完成（未记录具体命令），当前任务已指向新安装目录。后续重装或修复时仍须保证任务 Action 不在用户可写目录。

- [x] **Step 3: 验证（2026-12-22 复核通过）**

运行：
```powershell
$t = Get-ScheduledTask -TaskName 'UnlockServer'
$t.Actions | Select-Object Execute, Arguments
if ($t.Actions[0].Execute -ne 'C:\Program Files\UnlockServer\UnlockServer.exe') { throw 'task action still untrusted' }
if (Test-Path -LiteralPath 'D:\UnlockServer-2.4.1.0-L') { throw 'old portable path exists' }
```
预期/实测：Action 指向 `C:\Program Files\UnlockServer\UnlockServer.exe`；旧目录不存在。

---

### Task A1: `IpcSecurity` 与管理员独占目录/文件权限

**Files:**
- Create: `UnlockServer.Wpf/Utils/IpcSecurity.cs`
- Modify: `UnlockServer.Wpf/UnlockServer.Wpf.csproj`（加入 Compile Include）
- Modify: `UnlockServer.Wpf/Utils/LocalUnlock.cs:23-24,508-604,606-652`（替换 `HardenDataDirectory`/`ProtectIpcFile`/`ProtectDllAcl` 的旧逻辑）
- Modify: `tests/UnlockServer.RegressionTests/PlatformDoubles.cs`（提供测试用 `IpcSecurity` 替身时保持接口）

**Interfaces:**
```csharp
namespace UnlockServer
{
    public static class IpcSecurity
    {
        public const string DataDirectorySddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        public const string AdminFileSddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

        // 创建或验证目录仅 SYSTEM/Administrators 完全控制；拒绝重解析点与不可信属主。
        public static void EnsureAdminOnlyDirectory(string path);

        // 文件校验：非重解析点、属主为 SYSTEM/Administrators、DACL 不含非 SYSTEM/Administrators 的写 ACE。
        public static bool IsTrustedAdminFile(string path, out string reason);

        // 设置显式受保护 DACL（SYSTEM/Administrators FullControl），用于配置/日志/凭据等。
        public static void RestrictFileToAdmins(string path);

        // 仅当路径位于 Program Files/Windows 等管理员安装目录时返回 true（目录链校验到盘符）。
        public static bool IsUnderTrustedInstallRoot(string path);
    }
}
```
- `DataDir = %ProgramData%\UnlockServer`，保留现有常量路径；不改 Provider 硬编码根路径（除非两端同步并在测试中覆盖）。

- [ ] **Step 1: 写失败测试（回归测试中先覆盖纯逻辑/替身行为）**

在 `tests/UnlockServer.RegressionTests/Program.cs` 增加断言（`IpcSecurity` 真身需管理员/ACL，纯逻辑与真实 ACL 分别验证）：
```csharp
// 目录/路径判定（不创建系统目录，用临时路径）
Assert(!IpcSecurity.IsUnderTrustedInstallRoot(Path.Combine(Path.GetTempPath(), "evil", "UnlockServer.exe")),
    "temp directory must not be a trusted install root");
Assert(IpcSecurity.IsUnderTrustedInstallRoot(@"C:\Program Files\UnlockServer\UnlockServer.exe"),
    "Program Files install path must be trusted");
```
同时在 `PlatformDoubles.cs` 为 `IpcSecurity` 提供仅测试用的 `IsTrustedAdminFile` 替身（返回 true 仅作用于回归测试临时目录），避免把“当前用户创建的临时文件”伪装成管理员文件。

- [ ] **Step 2: 运行测试确认失败**

Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 编译失败（`IpcSecurity` 未定义）或断言失败。

- [ ] **Step 3: 实现 `IpcSecurity`**

实现要求：
- 使用 P/Invoke `GetFileAttributesW`/`GetNamedSecurityInfoW`/`SetNamedSecurityInfoW` 或 `DirectorySecurity`/`FileSecurity`；创建时带 SDDL，不能先 `Directory.CreateDirectory` 再补 ACL（避免预置目录/TOCTOU）。
- `EnsureAdminOnlyDirectory`：
  1. 逐段检查父路径（至少 `ProgramData` 根到目标）无重解析点/符号链接；目标已存在时检查属主为 SYSTEM 或 Administrators、DACL 无普通用户/Users/Authenticated Users/Everyone 写权限、无 `FILE_ATTRIBUTE_REPARSE_POINT`。
  2. 不存在时以 `DataDirectorySddl` 创建并设置属主为 Administrators（若当前令牌无法设置则失败，不降级）。
  3. 校验 `Users` 对该目录没有 `CreateFiles/CreateDirectories/Write/Modify/Delete/ChangePermissions/TakeOwnership`。
- `IsTrustedAdminFile` 检查：存在、非目录、非重解析点（打开句柄用 `FILE_FLAG_OPEN_REPARSE_POINT` 后读取属性）、属主 SID 为 `S-1-5-18` 或 `S-1-5-32-544`、DACL 中 Allow 的写类权限（`FILE_WRITE_DATA|FILE_APPEND_DATA|DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL`）仅授予这两个 SID；拒绝 `Everyone`/`Users`/`Authenticated Users` 等写入。
- `RestrictFileToAdmins` 用 `AdminFileSddl` 设置保护 DACL，并对已存在文件校验非重解析；写入用 `FileStream` 时设置 `FileShare.None`。
- 删除 `LocalUnlock.HardenDataDirectory` 中“保留原属主并给其 FullControl”的逻辑；`ProtectIpcFile` 改为：不可信属主/重解析点直接失败并记录路径（不入库/不打印内容），可信文件调用 `RestrictFileToAdmins`。

- [ ] **Step 4: 运行测试通过**

Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 现有用例 + 新路径断言全部 `PASS`。

- [ ] **Step 5: 更新 ledger（不提交）**

记录改动文件、测试命令输出摘要；创建 ledger 文件。

---

### Task A2: `local.cred` 防预置与 DPAPI 附加熵

**Files:**
- Modify: `UnlockServer.Wpf/Utils/LocalUnlock.cs:23-24,149-157,209-227,340-387,497-545`
- Modify: `UnlockServer.Provider/Provider.cpp:463-521`（`DpapiUnprotectFile`）
- Modify: `tests/UnlockServer.Provider.Tests/ProtocolTests.cpp:76-91`（`SaveDummyCredential`）
- Modify: `tests/UnlockServer.RegressionTests/Program.cs`（凭据迁移/拒绝预置目录的纯逻辑测试）

**Interfaces:**
- 新增：`LocalUnlock.EnsureCredentialEntropy()` 返回 32 字节附加熵；`cred.entropy` 路径 `%ProgramData%\UnlockServer\cred.entropy`，由 `IpcSecurity.EnsureAdminOnlyDirectory` 后创建，DACL 仅 SYSTEM/Administrators。
- 修改：`LocalUnlock.SaveCredential` 写 `ProtectedData.Protect(payload, entropy, DataProtectionScope.LocalMachine)`；`LocalUnlock.HasSavedCredential` 需校验 `IpcSecurity.IsTrustedAdminFile(CredPath)`。
- Provider 新增静态函数 `ReadCredentialEntropy`（读取 `cred.entropy`，长度 32，最多 64 字节，要求安全文件/无重解析）；`DpapiUnprotectFile` 使用 `pOptionalEntropy` 调用 `CryptUnprotectData`。

- [ ] **Step 1: 写失败测试**

1. 回归测试：通过可注入内部 `DataDir`（只在 `#if DEBUG` 或 `internal` 可测属性提供）对预置临时目录（普通用户属主、宽松 ACL）调用 `SaveCredential` 的目录准备逻辑，断言拒绝且不写 `local.cred`。
2. Provider 测试：
```cpp
// 现有 SaveDummyCredential 改为：创建 cred.entropy（固定 32 字节测试熵）+ 用相同熵保护合成凭据。
// 新增用例：缺少 cred.entropy、错误熵、截断 blob、重解析/不可信属主文件均被拒绝。
```
先以旧实现/缺失熵运行：
Run: `powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1`
Expected: 新增“错误熵/缺少熵”用例 FAIL（旧实现忽略熵）。

- [ ] **Step 2: 实现写入与迁移**

`LocalUnlock`：
- `EnsureCredentialEntropy`：若 `cred.entropy` 不存在，用 `RandomNumberGenerator` 生成 32 字节，以 `FileMode.CreateNew` + 显式 `AdminFileSddl` 写入并刷新；若存在，用 `IpcSecurity.IsTrustedAdminFile` 校验后读取且长度必须为 32，否则拒绝保存并提示管理员。
- `SaveCredential`：
  1. `IpcSecurity.EnsureAdminOnlyDirectory(DataDir)`；
  2. 取熵；构造 UTF-8 `domain\nuser\npassword\nsid` 字节（保留现有分隔格式；写入后清零 byte[]）；
  3. 写临时文件 `local.cred.tmp`（`CreateNew`、保护 DACL、同目录、写入后 flush），仅在内容完整后替换到 `CredPath`；
  4. 目标已存在时先 `IpcSecurity.IsTrustedAdminFile`，不可信/重解析点则拒绝并保留现场供管理员排查；
  5. 日志改为 `已保存本机解锁凭据（会话 SID 已记录，不打印账户名）`，不要输出 `domain\user`。
- 旧凭据迁移：新增 `MigrateLegacyCredentialIfNeeded()`，在管理员启动 (`EnsureInstalled` / 设置页加载) 时若 `local.cred` 可被无熵 `ProtectedData.Unprotect` 解密且 `cred.entropy` 不存在，则生成熵、按新格式重写、删除旧文件前的备份；任何一步失败都记录“需要重新填写 Windows 密码”，不覆盖旧文件之外的凭据。
- `RunElevatedInstall` 在 `HardenDataDirectory` 之后确保 `local.cred` 若存在则通过 `IsTrustedAdminFile` 检查；`ProtectDllAcl` 保留但替换为 `IpcSecurity.RestrictFileToAdmins` + 目录 ACL 逻辑，确保 Program Files 目录 Users 只读执行。

`Provider.cpp`：
- `DpapiUnprotectFile` 先 `IsTrustedIpcFile(kCredPath)`（A3 实现；A2 可先加入 owner/重解析/DACL 检查函数），再读取上限 64KB 的 blob；读取 `cred.entropy`（限制 64B，实际必须 32B，禁止重解析）；`DATA_BLOB entropy = {32, entropyBytes}; CryptUnprotectData(..., &entropy, CRYPTPROTECT_UI_FORBIDDEN, &out)`；任何错误清理并清零缓冲区。
- 去掉不再使用的 `LocalUnlock` 导入依赖；`local.cred` 格式仍为 `domain\nuser\npassword\nsid`。

- [ ] **Step 3: 运行测试验证通过**

Run: `powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1`
Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: Provider 新用例全部 `PASS`；回归测试全部 `PASS`。

- [ ] **Step 4: 更新 ledger**

记录熵/迁移行为与未执行的实机安装验证。

---

### Task A3: IPC 协议随机 nonce、Provider/channel 信任校验与事件 ACL

**Files:**
- Modify: `UnlockServer.Wpf/Utils/SessionUnlockChannel.cs:29-124`
- Modify: `UnlockServer.Wpf/Utils/LocalUnlock.cs:229-248,250-316,318-338`
- Modify: `UnlockServer.Provider/Provider.cpp:148-240,242-254,364-414,427-461,681-685,760-785,797-845,881-909,1109-1174`
- Modify: `tests/UnlockServer.RegressionTests/Program.cs`（nonce/结果匹配/当前用户文件拒绝）
- Modify: `tests/UnlockServer.RegressionTests/PlatformDoubles.cs`（`LocalUnlock` 替身与 `IpcSecurity` 测试桩）
- Modify: `tests/UnlockServer.Provider.Tests/ProtocolTests.cpp`

**Interfaces:**
- IPC 文本格式（ASCII，无换行）：
  - `unlock.<session>.req`：`<unixNowDotNetTicks>|<nonce32hex>`
  - `unlock.<session>.now`：`<unixNowDotNetTicks>|<nonce32hex>`
  - `unlock.<session>.result`：`<nonce32hex>|submitted` / `<nonce32hex>|ok` / `<nonce32hex>|fail`
  - `unlock.<session>.presence`、`warn`：`<expiryDotNetTicks>`；`cancel`：`<ticks>`；`hint`：`away|fail|waiting|timeout`
- C# 新增内部静态：`SessionUnlockChannel.NewNonce()`（`RandomNumberGenerator.GetBytes(16)` → 小写 hex）、`ParseRequest(string, out long ticks, out string nonce)`；Provider 新增：`IsTrustedIpcFile(const std::wstring& path)`、`ReadNonceToken`。
- 事件 SDDL：`D:P(A;;GA;;;SY)(A;;GA;;;BA)`（仅 SYSTEM 与 Administrators 完全访问），用于 WPF 创建和 Provider 打开/校验。

- [ ] **Step 1: 写失败测试**

回归测试（替换当前 `WithChannels` 直接写文件的方式，使用新格式/随机 nonce）：
```csharp
// 1) 过期的 req（>=20 秒）拒绝；未来 req 拒绝；无 nonce/非 32hex 拒绝。
// 2) 结果必须精确匹配本次 nonce + "|ok"；其他 nonce 的 "|ok" 不会让 Request 成功。
// 3) ConsumeClick 过期/伪造路径拒绝。
```
Provider 测试需在管理员会话运行（脚本开头检查并提示）：
- 用 `SetNamedSecurityInfoW` 创建属主为 `BUILTIN\Administrators`、DACL 仅 SYSTEM/Administrators 的临时目录与 IPC 文件，验证正常请求/在场/结果可被接受；
- 反向用例：文件属主为当前普通用户 SID、目录对 Users 有 `CreateFiles`、文件带重解析属性（目录 junction 或模拟的 reparse 文件）、结果文件被篡改 → 全部拒绝且不提交凭据；
- 现有 `WriteTextFile` 测试辅助改为写 admin-owned 文件；若测试进程非管理员，脚本必须先报错要求管理员运行（不得静默放宽生产校验）。

先跑：
Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 新 nonce/格式断言失败（旧实现不接受）。

- [ ] **Step 2: 修改 `SessionUnlockChannel` 与 `LocalUnlock`**

- `SessionUnlockChannel`：
  - 删除 `IsTrustedWriter` 中的当前用户接受逻辑，改用 `IpcSecurity.IsTrustedAdminFile`（回归测试中以替身替换）；路径不存在/不可信时返回 false，不跟随重解析。
  - `Request`：生成 `nonce` 与 ticks；写入 req 前确保目录已是 `EnsureAdminOnlyDirectory`；文件不存在才创建，已存在则先验证为可信管理员文件后再覆盖（或删除后重建），写后校验；轮询 `result` 时验证文件安全和 `reply == nonce + "|ok"`；超时清理仅当 req 内容仍等于本次 `ticks|nonce`。
  - `ConsumeClick`：校验文件安全、解析 `ticks|nonce`、`ticks` 在 `now-20s..now` 内；删除仅在安全文件上。
- `LocalUnlock`：
  - `WriteUnlockWarn`/`WriteUnlockHint` 等写入前调用 `EnsureAdminOnlyDirectory`，创建/覆盖文件要求 `IsTrustedAdminFile`（新文件继承目录 DACL；必要时用显式 SDDL）。
  - `RequestUnlock` 日志不打印敏感 token（仅记录 session 与成功/失败）。
  - `EnsurePulseEvent`：使用 SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` 创建/打开事件；若打开已有事件，校验/重设 DACL（`EventWaitHandleAccessRule`），旧宽松 DACL 必须收紧；`Pulse()` 不再对 Everyone 开放。
  - 所有 `Directory.CreateDirectory(DataDir)` 调用改为 `IpcSecurity.EnsureAdminOnlyDirectory(DataDir)`；`RunElevatedUninstall` 删除文件前校验文件安全/非重解析。

- [ ] **Step 3: 修改 Provider**

- `IsTrustedIpcOwner` 删除/替换为 `IsTrustedIpcFile`：使用 `CreateFileW(..., FILE_FLAG_OPEN_REPARSE_POINT, ...)`/`GetFileAttributesW` 检查 `FILE_ATTRIBUTE_REPARSE_POINT`；`GetSecurityInfo(OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)` 验证 owner 是 `S-1-5-18`/`S-1-5-32-544`；遍历 DACL 的 Allow ACE，任何非上述 SID 拥有写/删除/改权限/取得所有权权限即拒绝；对目录路径同样验证。**绝不再接受 `expectedSid`/当前登录用户 SID。**
- `ReadUtf8File` 在每次读取敏感 IPC 文件前确认 `IsTrustedIpcFile(path)`；`IsUnlockRequested` 解析 `<ticks>|<nonce32hex>`，校验 ticks 在 `now-20s..now`（允许 1 秒容差）、nonce 为 32 个小写 hex；`HasFreshPresence`/`GetWarnRemain`/`HintCode`/`WriteNowFile` 同样校验文件安全；`WriteResult` 使用 `<nonce>|status`，`WriteTextFileSddl` 只授予 SYSTEM/Administrators（去掉 `g_sessionSid` 授权）。
- `CreatePulseEvent` 在 `CreateEventW` 带 SDDL 并使用 `SetSecurityInfo`/`SetKernelObjectSecurity` 确保已存在事件的 DACL 也是仅 SYSTEM/Administrators；`UnlockProvider` watcher 读取 req 前验证文件安全（不再合成输入给伪造 req）。
- 保持 `now` 只能在活动控制台会话写入/消费；保留 `GetSerialization` 仅匹配同一请求 nonce 的结果。

- [ ] **Step 4: 运行测试验证通过**

Run: `powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1`（管理员）
Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 全部新老用例 `PASS`，包含信任/拒绝矩阵。

- [ ] **Step 5: 手工验证事件 DACL（管理员 + 普通用户两个会话）**

管理员运行事件创建/程序启动后，在普通用户 PowerShell 尝试打开 `Global\UnlockServer.UnlockPulse` 的 `EVENT_MODIFY_STATE`，预期 `UnauthorizedAccessException`/拒绝；记录到 ledger（未执行则标未验证）。

---

### Task A4: 去除「不干预人工锁定」启动宽限期绕过

**Files:**
- Modify: `UnlockServer.Wpf/Utils/SessionSwitchClass.cs:22-116`
- Modify: `UnlockServer.Wpf/Utils/UnlockManager.cs:446-452,576-580,693-698,740-745`
- Modify: `tests/UnlockServer.RegressionTests/PlatformDoubles.cs:57-62`（保留替身接口）
- Modify: `tests/UnlockServer.RegressionTests/Program.cs`

**Interfaces:**
```csharp
public class SessionSwitchClass
{
    public bool isUnlockBySoft { get; private set; }
    public bool isLockBySoft { get; private set; }
    public bool IsLocked { get; private set; }
    public void MarkSoftwareLockIssued();       // DoLock 前调用，记录 UTC 时间与 pending 标记
    internal void ProcessSessionLock(DateTime nowUtc, bool softwareFlag); // 事件与测试共用
    internal void ProcessSessionUnlock(DateTime nowUtc, bool softwareFlag);
}
```
- `ProcessSessionLock` 仅当 `softwareFlag` 为真且 `nowUtc - issuedAtUtc <= 5s` 时 `isLockBySoft = true`；否则为 false。启动时 `IsLocked = WanClient.IsSessionLocked()`，`isLockBySoft = false`（无法确认上次锁屏来源时按人工锁处理）。
- 不保留 `_startedAt`/`BootGraceSeconds`；任何“启动后 90 秒内发生的锁屏”都不再自动视为软件锁屏。

- [ ] **Step 1: 写失败测试**

在 `RegressionTests/Program.cs` 增加/调整：
```csharp
Test("initial locked session is treated as manual lock", ...); // UnlockManager 不触发解锁
Test("manual lock within first 90s is not auto-unlocked", ...); // 新 SessionSwitchClass/替身状态
Test("software lock marker accepted only within 5s", ...);
Test("expired/stale software lock marker is rejected", ...);
```
把现有测试中直接设置 `sessionSwitchClass.isLockBySoft = true/false` 的地方改为通过模拟会话事件/方法驱动（避免测试绕过真实状态机）。

Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 新增启动宽限用例 FAIL（旧实现 `isLockBySoft=true` / 90 秒宽限）。

- [ ] **Step 2: 实现状态机**

- `SessionSwitchClass` 构造函数不再默认 `isLockBySoft=true`；`ProcessSessionLock` 读取并消费 `MarkSoftwareLockIssued` 的 pending 标记（带 `Environment.TickCount`/UTC 时间与线程锁）；其他事件（unlock/logoff/console connect/disconnect）清除未消费标记避免延迟误用。
- `UnlockManager.ExecuteAction(PendingKind.Lock)`：在调用 `DoLock()`（内部 `WanClient.LockPc`）**之前**调用 `sessionSwitchClass.MarkSoftwareLockIssued()`；`HandleClickUnlock`/ExecuteAction(Unlock) 清除 pending 锁标记；`DoLock` 不再自己猜测状态。
- 所有原 `sessionSwitchClass.isLockBySoft = false/true` 直接赋值改为状态机方法（`ProcessSessionUnlock`/`MarkSoftwareLockIssued`），避免跨线程竞态。
- 保持「不干预人工解锁」逻辑不变；新增/更新说明：人工 Win+L 在启动后任意时刻都不再被自动解开。

- [ ] **Step 3: 运行测试验证通过**

Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 全部用例 `PASS`；包括原有冷却、取消、离开锁屏、点击解锁与人工锁定抑制用例。

- [ ] **Step 4: 更新 ledger**

记录状态迁移和未做的实机 Win+L 验证（需实机后续执行）。

---

### Task A5: ACL 验证脚本、回归收口与文档

**Files:**
- Modify: `scripts/verify-ipc-acl.ps1`（重写）
- Modify: `UnlockServer/README.md:11-24,43-49,60-70`（修改点与使用说明）
- Modify: `tests/UnlockServer.Provider.Tests/ProtocolTests.cpp`（最终用例整理）
- Optional Create: `scripts/test-ipc-acl.ps1`（测试 fixture，可并入 Provider 测试脚本）

**Interfaces:**
- `verify-ipc-acl.ps1` 参数：`-Path`（默认 `%ProgramData%\UnlockServer`）；退出码 `0` 通过、`1` 失败、`2` 路径缺失；需要管理员权限以读取 DACL；输出每个文件/目录结果，不输出文件内容。

- [ ] **Step 1: 重写验证脚本检查项**

脚本必须检查并通过时才输出 `passed`：
1. 路径存在、目录不是重解析点（`Attributes -band ReparsePoint` 拒绝）；逐级路径无重解析点；
2. 目录属主为 `S-1-5-18` 或 `S-1-5-32-544`；
3. 目录 DACL：SYSTEM/Administrators FullControl；任何 `Users`/`Everyone`/`AuthenticatedUsers` 等非 SYSTEM/Administrators Allow ACE **不得**有 `CreateFiles/CreateDirectories/Write/Modify/Delete/ChangePermissions/TakeOwnership/FullControl`（旧版“允许创建”也应失败）；
4. 目录内文件（`unlock.*`、`local.cred`、`cred.entropy`、`provider.log` 等）：属主、非重解析、DACL 写权限仅 SYSTEM/Administrators；`provider.log` 只有 SYSTEM/Administrators 可读写（不再要求 Users 可读）；
5. 若存在 `C:\ProgramData\UnlockServer` 之外的旧 `unlockserver.ini` 配置路径，不在本脚本范围，由 D2 的安装校验处理。

- [ ] **Step 2: 用故意制造的失败 fixture 验证脚本**

用管理员在临时目录构造：普通用户属主目录、`Users:(OI)(CI)(CI)CreateFiles`、普通用户可写文件、目录 junction，分别运行脚本断言退出码 1；正常收紧目录断言退出码 0。记录命令与输出。

- [ ] **Step 3: 更新 README 修改点清单**

按 `AGENTS.md` 要求在同一改动中更新 `README.md` 顶部「相较上游的修改点」：
- IPC 目录改为仅 SYSTEM/Administrators 可写，Provider 校验属主/DACL/重解析点，请求使用随机 nonce；
- `local.cred` 增加目录保护附加熵与安全写入/迁移；旧版需管理员重新保存凭据或重启 LogonUI；
- 解锁事件 DACL 收紧；
- 人工锁定不再有启动后首次宽限，只有程序主动发出的锁屏可由自动解锁处理；
- 未验证的真机/实机步骤明确标注。

- [ ] **Step 4: 完整回归**

Run:
```powershell
dotnet run --project tests\UnlockServer.RegressionTests -c Debug
powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1
powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release -WithProvider
powershell -ExecutionPolicy Bypass -File scripts\verify-ipc-acl.ps1   # 管理员，先重新“启用本机解锁”
```
Expected: 前三条退出码 0，回归/协议测试所有 `PASS`；`verify-ipc-acl.ps1` 输出 passed。**实机需重启 Windows 让 LogonUI/SYSTEM 重新加载新 Provider，并在锁屏上测试一次人工 Win+L 不被自动解开、一次程序软件锁屏可自动解锁**；未执行前在 ledger 标记「未验证」。

- [ ] **Step 5: 更新 ledger 与交付摘要**

不提交；报告改动文件、测试输出、未验证项，并确认 A0 已完成且计划任务仍指向 `C:\Program Files\UnlockServer`。
