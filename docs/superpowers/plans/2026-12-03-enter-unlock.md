# 锁屏按 Enter 解锁 + 失败提示 Implementation Plan（执行记录）

**Goal:** 锁屏上设备在附近时，按 Enter 直接提交凭据；不再必须等待倒计时或点击解锁文字。

**Architecture:** 后台 `UnlockManager.Tick` 在「锁屏 + 信号新鲜」时写会话级 `unlock.<session>.presence`（8 秒有效，每 2 秒续期）；`Provider.cpp` 的 `GetSerialization` 在没有 `unlock.req` 时用该标记放行一次人工提交。自动解锁流程（`unlock.req` + 倒计时 + 合成上滑）保持不变。

**Tech Stack:** .NET Framework 4.8 WPF、原生 C++ 凭据提供程序、文件+事件 IPC（`C:\ProgramData\UnlockServer`）。

## Global Constraints

- 标记只对控制台会话写入（`WTSGetActiveConsoleSessionId`），RDP 会话不能借本机蓝牙解锁。
- 标记最多有效 8 秒，provider 只接受未来 15 秒内的到期值，防止伪造远期有效。
- 不改变自动解锁与「点击解锁」的既有行为。
- 未提交 git。

## Review Focus

- 会话解锁后标记必须立即清除，避免过期窗口内再次 Enter 通过。
- 标记写入不能每 tick 都落盘（2 秒节流）。
- `Provider` 的合成 token 不能污染 `result` 文件导致其他请求误判。
- 锁定/解锁/取消路径不应遗留 presence 文件。
- 自动解锁路径不变，关闭「自动解锁」后即纯 Enter 模式。

## Tasks（已执行）

- [x] `LocalUnlock`：`PresencePath`、`UpdatePresence(locked, present)`、`ClearPresence()`；卸载清理包含 `presence`。
- [x] `UnlockManager`：Tick 中写标记，锁屏/解锁回调清除。
- [x] `Provider.cpp`：`kPresencePath`、`HasFreshPresence()`、`GetSerialization` 人工提交、副标题提示、在场状态变化时刷新字段。
- [x] 测试：回归用例「锁屏发布在场标记 / 解锁后清除」；Provider 协议测试 4 条（无标记、新鲜标记、过期、远期）。
- [x] 失败提示：provider 文案改为「密码错误，或该账户只允许 Windows Hello 登录」，解锁页说明同步。

## 审查后修复（阻塞项）

- [x] 发布条件收紧为 `useLocalUnlock && LocalUnlock.CanUnlock() && islocked && !_userCancelledUnlock`：关掉「启用本机解锁」后 provider 不能再靠 Enter 提交。
- [x] 标记只写 `WanClient.CurrentSessionId`；provider 的 presence 分支增加「必须是非控制台会话拒绝」判断，与 `WriteNowFile` 一致。
- [x] presence 文件改为临时文件 + `File.Replace` 原子替换；有效期容差从 15 秒收紧到 10 秒。
- [x] `ReportResult` 失败后 30 秒内忽略 presence 并删除标记，避免连按 Enter 触发账户锁定；按 NTSTATUS 区分账户锁定/密码过期文案并记录状态码。
- [x] 倒计时期间副标题优先显示取消提示，不再被 presence 覆盖；取消后 `_userCancelledUnlock` 抑制 Enter，直到设备离开。
- [x] 协议测试恢复控制台会话、补充「非控制台拒绝」与 9s/11s 边界。
