# Enter 解锁失效：在场标记节流溢出（执行记录）

**现象：** 安装带提交按钮的 Provider 后，`provider.log` 出现
`GetSerialization: no request and no fresh presence`，即 Enter 已到达提交逻辑，但后台从未写出 `unlock.<会话>.presence`。

**根因：** `LocalUnlock.UpdatePresence` 用 `int` 做节流：

```csharp
private static int _lastPresenceTick = int.MinValue;
var now = Environment.TickCount;
if (unchecked(now - _lastPresenceTick) < 2000) return;
```

首次调用 `now - int.MinValue` 溢出为负数，条件恒成立直接返回，`_lastPresenceTick` 永不更新，
标记一次都不会写；早退分支也不打日志，所以应用日志里没有“写入在场标记失败”。

**修复：**
- [x] 新增 `PresenceThrottle.Due(nowTick, lastTick)`：`long.MinValue` 表示从未写过，其余用 `(uint)(now-last) >= 2000`，同时正确处理 `Environment.TickCount` 回绕。
- [x] `_lastPresenceTick` 改为 `long`，`ClearPresence` 同步重置。
- [x] 首次成功写入时记录 `已写入锁屏在场标记，可按 Enter 解锁`，方便下次排障。
- [x] 回归测试：首次必写、2 秒内跳过、2 秒后放行、TickCount 回绕不永久卡死。

**验证：** 回归测试通过；`build-wpf.ps1 -Release -WithProvider` 退出码 0。

**未验证：** 真实锁屏下按 Enter 是否解锁，需部署新包并重启后实测；`provider.log` 应出现 `manual submit with fresh presence`，应用日志应出现一次 `已写入锁屏在场标记`。
