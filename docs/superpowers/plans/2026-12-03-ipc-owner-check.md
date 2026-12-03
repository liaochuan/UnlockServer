# IPC 请求属主校验 Implementation Plan（执行记录）

**Goal:** 阻止同机其他标准用户伪造 `C:\ProgramData\UnlockServer\unlock.<会话>.*` 指令，借 LogonUI 提交已保存的 Windows 密码。

**Architecture:** 目录 ACL 仍对 `BUILTIN\Users` 可写（多用户共享、改动 ACL 会破坏其他用户的正常写入），因此在读写两端校验文件属主：只接受 SYSTEM、Administrators 或当前用户/本次登录账户。

**Tech Stack:** 原生 C++ 凭据提供程序（`GetSecurityInfo` + `ConvertSidToStringSidW`）、.NET Framework 4.8（`FileSecurity.GetOwner`）。

## Global Constraints

- 不修改目录 ACL，避免多用户场景下其他用户无法写入自己的会话文件。
- 校验失败只拒绝并记日志，不删除他人文件（除请求本身按原逻辑清理）。
- 不影响正常路径：服务以登录用户身份写 `req`，Provider 以 SYSTEM 写 `now`/`result`。

## Tasks（已执行）

- [x] `Provider.cpp`：新增 `IsTrustedIpcOwner(path, expectedSid)`；`GetSerialization` 先解密凭据拿到 `fileSid`，再校验 `req`/`presence` 属主，不匹配则拒绝并回写 `fail`。
- [x] `SessionUnlockChannel.cs`：新增 `IsTrustedWriter(path)`；`ConsumeClick` 校验 `now` 属主；`RequestCore` 校验 `result` 属主。
- [x] 协议测试：凭据 SID 改用当前用户 SID；新增「保存的账户 SID 与请求属主不一致时拒绝」用例。
- [x] 回归测试保持不变（`now`/`result` 由测试进程写入，属当前用户，正常通过）。

## 未覆盖

- 无法在非管理员测试中创建「其他用户所有」的文件，因此没有直接的单测分支；只能通过 SID 不匹配模拟同一判定。

## 审查后的结论（重要）

- 属主校验在当前目录 ACL 下**不是安全边界**：`BUILTIN\Users` 对该目录有 `Modify`（含 `DELETE`/`FILE_DELETE_CHILD`），同机普通用户可以把属主为 SYSTEM/Administrators 的现有文件**重命名**为目标文件名并改写内容，属主校验仍会通过。
- `local.cred` 使用 `CRYPTPROTECT_LOCAL_MACHINE`，同机普通用户只要能读到该文件即可解密出保存的 Windows 密码；本轮没有改变这一点。
- 因此本轮的定位调整为「提高门槛的纵深防御」：保留属主校验、拒绝时删除伪造文件（避免持久 DoS），但不宣称已关闭伪造路径。

### 同时修复的既有内存安全问题

- `DpapiUnprotectFile(kCredPath, ..., fileSid, 256)` 传入 `fileSid[128]`，内部按 256 复制 —— `local.cred` 对 Users 可写，普通用户可构造超长第 4 行，导致 SYSTEM 的 LogonUI 栈溢出。已改为 `ARRAYSIZE(fileSid)`，并把 `fileSid`/`_sid` 扩到 256，避免长密码被截断。

### 待定的彻底方案（未实施）

1. 目录 ACL 收紧为「Users 只能创建文件（CreateFiles），不能删除/改写他人文件」，文件按创建者默认 DACL（属主 + SYSTEM + Administrators）落盘；provider 写出的 `now`/`result` 需显式给会话用户读权限。
2. 或改为按用户的子目录 `C:\ProgramData\UnlockServer\users\<SID>\`，各自 ACL 隔离。
3. 凭据存储改为仅 SYSTEM 可读（LSA secret / 由 SYSTEM 服务代理），否则拿到 `local.cred` 就等于拿到密码。

## 方案 1 实施记录

- [x] `LocalUnlock.HardenDataDirectory`：目录 DACL 改为受保护 + SYSTEM/Administrators 完全控制 + `BUILTIN\Users` 仅 `CreateFiles | CreateDirectories | Traverse | ReadAttributes | Synchronize`（不继承）；已有文件改为「属主 + SYSTEM + Administrators」，`provider.log` 额外给 Users 读。
- [x] `Provider.cpp`：新增 `WriteTextFileSddl`，`now`/`cancel`/`hint` 用 `FRSD`、`result` 用 `FR` 授予会话用户；`provider.log` 给 `AU` 读；写前先删除同名文件，避免复用攻击者预置文件的属主/DACL；`g_sessionSid` 由 `SetSid`/`SetUserArray` 维护，缺失时退化为 `AU`。
- [x] 新增 `scripts/verify-ipc-acl.ps1`；对本机现有安装检查为 FAIL（6 项），可作为修复前后对照。
- [ ] 未验证：ACL 应用需要管理员执行一次「启用本机解锁」；本机无法提权，实际效果待实机验证。
- [ ] 已知残余：攻击者仍可在目录内**新建**同名文件造成写入失败（DoS），但无法伪造内容（属主不符）或读取他人凭据。
