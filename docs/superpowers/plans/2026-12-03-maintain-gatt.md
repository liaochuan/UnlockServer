# 保持 GATT 连接（MaintainConnection）Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans. Steps use checkbox syntax.

**Goal:** 让用户按设备开启「保持 GATT 连接」，让「已连接」成为稳定在场证据，而不是只靠广播静默推算。

**Architecture:** `BoundDevice.MaintainConnection`（持久化）→ `UnlockManager` 同步给 `BluetoothService` → 对已配对并持有的 BLE 设备创建 `GattSession` 并设 `MaintainConnection = true`；释放绑定/停止扫描时关闭会话。会话状态由 `BluetoothLEDevice.ConnectionStatus` 反映，现有 `IsConnected()` 无需改动。

**Tech Stack:** .NET Framework 4.8 + 仓库内 `References/Windows.winmd`（已含 `GattSession` / `BluetoothDeviceId` / `MaintainConnection`）。

**Spec:** 会话结论（2026-12-03）：② 单独做成按设备开关，需提示与手机 App 抢连接。

## Global Constraints

- 默认关闭，不改变现有用户行为。
- 只对 `BluetoothType != 1` 且已配对、已持有的 BLE 设备生效；失败只记日志，不抛到 UI。
- 关闭开关、移除设备、停止扫描时必须 `MaintainConnection=false` 并 `Dispose()`。
- 不新增 NuGet 依赖；不改 `Windows.winmd`。
- 不提交 git。

## Review Focus

- 手环不在范围内时 Windows 会持续重连，是否会造成明显耗电（需在 UI 文案提示）。
- 同一设备反复开关时会不会泄漏 `GattSession`。
- `devices.json` 旧文件没有该字段时应回退 false。
- 与手机 App 抢连接导致手环被手机抢走后，程序是否会把「断开」误判为离开（应仍按在场窗口处理）。
- 关闭「保持连接」后连接是否真的释放，而不是仅取消订阅。

---

### Task 1: 设备模型与 UI 开关

**Files:**
- Modify: `UnlockServer.Wpf/Models/BoundDevice.cs`
- Modify: `UnlockServer.Wpf/Views/MainWindow.xaml:244-258`
- Modify: `UnlockServer.Wpf/ViewModels/MainViewModel.cs:392-398`

- [x] **Step 1: 模型**

`BoundDevice` 增加：

```csharp
private bool _maintainConnection;

/// <summary>保持 GATT 连接（BLE）。断开即视为离开；会与手机 App 争用同一连接。</summary>
[DataMember]
public bool MaintainConnection
{
    get => _maintainConnection;
    set => SetProperty(ref _maintainConnection, value);
}
```

- [x] **Step 2: UI**

「启用」下方加「保持连接」复选框，仅 BLE 显示（`BluetoothType == 1` 时 Collapsed），带 ToolTip 说明抢连接副作用。

- [x] **Step 3: 变更传播**

`BoundDeviceOnPropertyChanged` 的过滤改为同时接受 `Enabled` 与 `MaintainConnection`。

---

### Task 2: 会话生命周期

**Files:**
- Modify: `UnlockServer.Wpf/Services/BluetoothService.cs`

**Interfaces:**
- Produces: `void SetMaintainedAddresses(IEnumerable<string> addresses)`

- [x] **Step 1: 字段与入口**

`_gattSessions`（address→GattSession）、`_maintained`（volatile HashSet）、`_lastSessionRetry`。`SetMaintainedAddresses` 重建集合、释放不再需要的会话、对现有 held 设备启动会话。

- [x] **Step 2: 创建**

`EnsureGattSessionAsync(address)`：`BluetoothDeviceId.FromId(device.DeviceId)` → `GattSession.FromDeviceIdAsync(id).AsTask()` → `MaintainConnection = true` → `TryAdd`；失败只记日志。`ApiInformation.IsTypePresent` 守卫。

- [x] **Step 3: 释放与重试**

`ReleaseGattSession(address)` 在 `ReleaseHeldLe` 中调用；`KeepAliveTimer_Elapsed` 每 30 秒为「需要但缺失」的地址重试一次；`AttachPairedLeAsync` 成功后立即尝试。

---

### Task 3: 绑定同步

**Files:**
- Modify: `UnlockServer.Wpf/Utils/UnlockManager.cs:112-118, 136-142`

- [x] **Step 1: 同步**

两处 `PinAddresses(...)` 之后追加：

```csharp
_bluetooth.SetMaintainedAddresses(_bound.Where(x => x.Enabled && x.MaintainConnection).Select(x => x.Address));
```

---

### Task 4: 测试替身与用例

**Files:**
- Modify: `tests/UnlockServer.RegressionTests/PlatformDoubles.cs`
- Test: `tests/UnlockServer.RegressionTests/Program.cs`

- [x] **Step 1: 替身**

`BluetoothService` 增加 `public readonly HashSet<string> Maintained = new(StringComparer.OrdinalIgnoreCase);`、`public void SetMaintainedAddresses(IEnumerable<string> addresses)` 重建集合；`Reset()` 清空。

- [x] **Step 2: 用例**

```csharp
Test("maintained addresses follow enabled devices only", () =>
{
    var manager = Manager();
    manager.SetBoundDevices(new[]
    {
        new BoundDevice { Address = Address, Enabled = true, MaintainConnection = true },
        new BoundDevice { Address = "11:22:33:44:55:66", Enabled = false, MaintainConnection = true },
        new BoundDevice { Address = "AA:AA:AA:AA:AA:AA", Enabled = true, MaintainConnection = false }
    });
    Assert(BluetoothService.Shared.Maintained.SetEquals(new[] { Address }),
        "maintained set must contain exactly the enabled+opted-in device");
});
Test("maintain connection defaults to off and round-trips through json", () =>
{
    var path = Path.Combine(Path.GetTempPath(), "unlock-device-" + Guid.NewGuid().ToString("N") + ".json");
    try
    {
        var ser = new System.Runtime.Serialization.Json.DataContractJsonSerializer(typeof(List<BoundDevice>));
        using (var fs = File.Create(path)) ser.WriteObject(fs, new List<BoundDevice> { new BoundDevice { Address = Address, MaintainConnection = true } });
        using (var fs = File.OpenRead(path))
        {
            var loaded = (List<BoundDevice>)ser.ReadObject(fs);
            Assert(loaded[0].MaintainConnection, "MaintainConnection did not persist");
        }
        File.WriteAllText(path, "[{\"Address\":\"AA:BB:CC:DD:EE:FF\",\"Enabled\":true}]");
        using (var fs = File.OpenRead(path))
        {
            var loaded = (List<BoundDevice>)ser.ReadObject(fs);
            Assert(!loaded[0].MaintainConnection, "missing field must default to false");
        }
    }
    finally { File.Delete(path); }
});
```

---

### Task 5: 验证

- [x] **Step 1:** `dotnet run --project tests\UnlockServer.RegressionTests` → `All regression scenarios passed`
- [x] **Step 2:** `powershell -File scripts\build-wpf.ps1 -Configuration Release -WithProvider` → 退出码 0
- [x] **Step 3:** `powershell -File scripts\test-provider-protocol.ps1` → 全部 PASS
