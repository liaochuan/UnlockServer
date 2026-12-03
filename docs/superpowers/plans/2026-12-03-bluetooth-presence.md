# 蓝牙在场判定稳定性 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让「设备在场」不再因为几秒没有广播就翻成「离开」，同时保留「信号新鲜」作为解锁依据。

**Architecture:** `BluetoothDeviceModel` 提供两套时间窗：`HasRecentSignal`（配置的超时，用于 RSSI 显示与解锁）与 `HasRecentPresence`（按设备类型更长的在场窗口）。`UnlockManager.Tick` 用前者决定能否解锁、后者决定是否锁屏。`BluetoothService` 的 `Removed` 事件不再覆盖已持有的连接状态。

**Tech Stack:** .NET Framework 4.8 WPF + `Windows.Devices.Bluetooth`（WinRT）；回归测试为 net8.0 控制台程序（`tests/UnlockServer.RegressionTests`），用 `PlatformDoubles.cs` 替身跑生产逻辑。

**Spec:** 本轮无独立设计文档；依据 `docs/` 无对应文件，需求来自 2026-12-03 会话结论（上游 2.4.1 已做连接优先，剩余缺口为超时太短与口径混用）。

## Global Constraints

- 不改变 `Settings.PresenceTimeout` 的既有语义：它仍是「RSSI 新鲜窗口」，默认 8 秒，且是 `DeviceListViewModel` 显示依据（现有测试 `device dialog uses the configured signal timeout` 必须继续通过）。
- 在场窗口不得小于用户配置值：`Math.Max(configured, 30)`（BLE）/ `Math.Max(configured, 20)`（Classic）。
- 只有「连接中」或「在场窗口内」才允许阻止锁屏；解锁仍只认「连接中」或「新鲜信号」。
- 不新增设置项、不改 XAML、不引入新依赖。
- 不提交 git；改动只在 worktree 内，最终导出 patch。

## Review Focus

- 用户把 `PresenceTimeout` 调到 60 秒时，在场窗口应跟着变长而不是固定 30 秒。
- 设备类型为空字符串或 null 时按 BLE（30 秒）处理，不能抛异常。
- `Removed` 事件来自扫描重启时，已连接的设备不能被误判为断开。
- 列表、主界面状态、锁屏倒计时三处对同一设备的结论必须一致。
- 20 秒静默期间点击解锁应提示「不在附近」，不能误用过期 RSSI。

---

### Task 1: 模型提供按类型分档的在场窗口

**Files:**
- Modify: `UnlockServer.Wpf/Models/BluetoothDeviceModel.cs`
- Modify: `tests/UnlockServer.RegressionTests/PlatformDoubles.cs`
- Test: `tests/UnlockServer.RegressionTests/Program.cs`

**Interfaces:**
- Produces: `BluetoothDeviceModel.BlePresenceSilenceSeconds = 30`、`ClassicPresenceSilenceSeconds = 20`、`int PresenceSilenceSeconds { get; }`、`bool HasRecentPresence(DateTime now, int timeoutSeconds)`
- Produces: 测试替身 `BluetoothService.Connected`（bool，默认 false）

- [x] **Step 1: 写失败测试**

在 `Program.cs` 的 `Main()` 中、`All regression scenarios passed` 之前加入：

```csharp
Test("presence window is longer than the fresh-signal window for BLE", () =>
{
    var now = DateTime.Now;
    var ble = new BluetoothDeviceModel { Address = Address, Type = "BLE", LastSeen = now.AddSeconds(-20) };
    var classic = new BluetoothDeviceModel { Address = Address, Type = "Classic", LastSeen = now.AddSeconds(-20) };
    Assert(ble.HasRecentPresence(now, 8) && !ble.HasRecentSignal(now, 8), "BLE presence window did not extend silence");
    Assert(!classic.HasRecentPresence(now, 8) == false, "Classic presence window should also extend silence");
    Assert(!ble.HasRecentPresence(now.AddSeconds(11), 8), "BLE presence window must be bounded");
    Assert(!new BluetoothDeviceModel { Type = null, LastSeen = now }.HasRecentPresence(now, 8) == false,
        "null type must fall back to BLE");
    Assert(ble.PresenceSilenceSeconds == 30 && classic.PresenceSilenceSeconds == 20, "per-type windows wrong");
    Assert(new BluetoothDeviceModel { Type = "BLE", LastSeen = now.AddSeconds(-50) }.HasRecentPresence(now, 60),
        "configured timeout must extend the presence window");
});
```

- [x] **Step 2: 运行确认失败**

Run: `dotnet run --project tests\UnlockServer.RegressionTests`
Expected: 编译失败，`BluetoothDeviceModel` 不包含 `HasRecentPresence`。

- [x] **Step 3: 实现模型**

在 `BluetoothDeviceModel.cs` 里、`MinimumPresenceTimeoutSeconds` 之后加：

```csharp
public const int BlePresenceSilenceSeconds = 30;
public const int ClassicPresenceSilenceSeconds = 20;
public int PresenceSilenceSeconds => Type == "Classic" ? ClassicPresenceSilenceSeconds : BlePresenceSilenceSeconds;
public bool HasRecentPresence(DateTime now, int timeoutSeconds) =>
    LastSeen != DateTime.MinValue && LastSeen <= now &&
    (now - LastSeen).TotalSeconds <= Math.Max(timeoutSeconds, PresenceSilenceSeconds);
```

- [x] **Step 4: 测试替身支持连接状态**

`PlatformDoubles.cs` 中 `BluetoothService` 增加 `public bool Connected;`，并改 `IsAddressConnected` 为 `=> Connected;`；`Reset()` 里加 `BluetoothService.Shared.Connected = false;`。

- [x] **Step 5: 运行确认通过**

Run: `dotnet run --project tests\UnlockServer.RegressionTests`
Expected: 全部 `PASS`，最后一行 `All regression scenarios passed`。

---

### Task 2: 锁屏判定改用在场窗口

**Files:**
- Modify: `UnlockServer.Wpf/Utils/UnlockManager.cs:293-339`
- Test: `tests/UnlockServer.RegressionTests/Program.cs`

**Interfaces:**
- Consumes: `HasRecentPresence(DateTime, int)`、`HasRecentSignal(DateTime, int)`
- Produces: `Tick` 内 `isInRange` = 在场，`freshHere` = 新鲜信号；`UpdateDevicePresence` 的 bool 参数改为 `isInRange`

- [x] **Step 1: 写失败测试**

```csharp
Test("silent but present device does not start the lock countdown", () =>
{
    var manager = Manager();
    Nearby();
    BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddSeconds(-20);
    Tick(manager);
    Assert(Get(manager, "_pending").ToString() == "None" && Get(manager, "_deviceLeftTime") == null,
        "20s BLE silence started locking");
    Expire(manager); Tick(manager);
    Assert(WanClient.Locks == 0, "20s BLE silence locked the session");
});
Test("presence window still ends for a device that really left", () =>
{
    var manager = Manager();
    Nearby();
    BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddSeconds(-45);
    Tick(manager);
    Assert(Get(manager, "_deviceLeftTime") != null, "45s silence must count as away");
    Expire(manager); Tick(manager);
    Assert(WanClient.Locks == 1, "45s silence did not lock");
});
```

- [x] **Step 2: 运行确认失败**

Run: `dotnet run --project tests\UnlockServer.RegressionTests`
Expected: 第一条断言失败 `20s BLE silence started locking`。

- [x] **Step 3: 改 Tick**

把 `bool hasRecentSignal = found != null && found.HasRecentSignal(now, presenceTimeout);` 之后补：

```csharp
bool hasPresence = found != null && found.HasRecentPresence(now, presenceTimeout);
```

分支改为：`connected` → 在场且新鲜；`hasRecentSignal` → 迟滞判定（在场且新鲜）；`hasPresence && (!hadJudgement || previousInRange)` → `inRange = true; freshHere = false; reportPresent = true; status = "在附近 · 信号已过期";`（上一次已判离开时不得被静默翻回在场）；其余保持现有「扫描不健康时保持上次状态」逻辑。

- [x] **Step 4: 运行确认通过**

Run: `dotnet run --project tests\UnlockServer.RegressionTests`
Expected: 新旧用例全部 `PASS`。

---

### Task 3: 在场状态与信号新鲜度分开呈现

**Files:**
- Modify: `UnlockServer.Wpf/Utils/UnlockManager.cs:338-346`
- Test: `tests/UnlockServer.RegressionTests/Program.cs`

**Interfaces:**
- Consumes: Task 2 的 `isInRange`
- Produces: `UpdateDevicePresence(address, rssi, inRange, status)`、`UpdateGrs` 汇总使用 `inRangeCount`

- [x] **Step 1: 写失败测试**

```csharp
Test("device card reports presence while RSSI is stale", () =>
{
    var manager = Manager();
    bool? cardNearby = null;
    bool? summaryNearby = null;
    manager.UpdateDevicePresence = (_, _, nearby, _) => cardNearby = nearby;
    manager.UpdategRssi = (_, nearby) => summaryNearby = nearby;
    Nearby();
    BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddSeconds(-20);
    Tick(manager);
    Assert(cardNearby == true && summaryNearby == true, "presence was reported as absent");
});
Test("connected device stays present without any fresh advertisement", () =>
{
    var manager = Manager();
    bool? cardNearby = null;
    manager.UpdateDevicePresence = (_, _, nearby, _) => cardNearby = nearby;
    Nearby();
    BluetoothService.Shared.Connected = true;
    Tick(manager);
    Assert(cardNearby == true && Get(manager, "_deviceLeftTime") == null, "connected device reported absent");
});
```

- [x] **Step 2: 运行确认失败**

Run: `dotnet run --project tests\UnlockServer.RegressionTests`
Expected: `presence was reported as absent`。

- [x] **Step 3: 改回调与汇总**

`UpdateDevicePresence?.Invoke(bound.Address, rssi, reportPresent, status);`；`BuildPresenceSummary(enabled, presentCount, 混有在场但过期设备时传 -100, isPresent, scanHealthy)`；`UpdategRssi?.Invoke(title, isPresent);`。`bestRssi` 仍只在 `freshHere` 时更新（过期 RSSI 不显示为当前值）。注意扫描停摆时沿用上次状态只推迟锁屏，`reportPresent` 必须保持 false。

- [x] **Step 4: 运行确认通过**

Run: `dotnet run --project tests\UnlockServer.RegressionTests`
Expected: 全部 `PASS`。

---

### Task 4: `Removed` 不覆盖已持有的连接

**Files:**
- Modify: `UnlockServer.Wpf/Services/BluetoothService.cs:396-405`

**Interfaces:**
- Consumes: `IsConnected(string)`（已存在）
- Produces: 无公开接口变化

- [x] **Step 1: 改事件处理**

`Removed` 回调里保留 `endpoints.Remove(update.Id)`，把 `SetWatcherConnection(..., false)` 改为：仅当同一传输的已持有对象未报告连接时清除，即 `!IsHeldConnected(address, type)`。注意不能用 `IsConnected(address)` 判断——它会读同一个 watcher 标志而自证为真，永远清不掉。

- [x] **Step 2: 编译验证**

Run: `powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release`
Expected: 结束打印 `Built: ...UnlockServer.exe`，退出码 0。

---

### Task 5: 全量验证

- [x] **Step 1: 回归测试**

Run: `dotnet run --project tests\UnlockServer.RegressionTests`
Expected: `All regression scenarios passed`。

- [x] **Step 2: WPF Release + Provider 构建**

Run: `powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release -WithProvider`
Expected: 退出码 0，生成 `UnlockServer.Wpf\bin\Release\UnlockServer.exe`。

- [x] **Step 3: Provider 协议测试**

Run: `powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1`
Expected: 全部通过（输出无 `FAIL`）。
