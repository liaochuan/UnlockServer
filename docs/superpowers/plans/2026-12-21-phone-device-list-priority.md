# UnlockPhone 设备列表优先展示 Implementation Plan

日期：2026-12-21
档位：轻量计划（bug 修复；根因已由 systematic-debugging 定位）
Spec：无独立设计文档；根因证据见下。

**Goal：** 让 UnlockServer 的“搜索蓝牙设备”窗口把 `UnlockPhone` 广播设备固定排在最前，并给出明确搜索提示与中文别名，避免被 100+ 个其他 BLE 设备淹没。

**Root Cause（已证实）：**
- 手机广播正常：Windows 日志记录了 `UnlockPhone-XXXX [02:55:4C:xx:xx:xx] -87dBm`，且之后一直未超时移除；独立 BLE 探针 20 秒内收到 10 个 `USP1` 广播，载荷与虚拟地址正确，手机同时连接着手环与蓝牙耳机。
- 问题在 UI：设备列表按“已配对 → RSSI 降序”排序，`UnlockPhone`（约 -87 dBm）排在大量更强设备之后；列表顶部只看到已配对设备和更强信号设备；提示文字只提手表/手环，没有告诉用户搜索 `UnlockPhone-XXXX` / `02:55:4C`；搜索也不识别“解锁广播”这个应用名。

**Architecture：** `BluetoothService` 解析 UnlockPhone 广播后给 `BluetoothDeviceModel.IsUnlockPhone` 打显式标记（不凭地址前缀推断）；`DeviceListViewModel` 排序时把 `IsUnlockPhone` 作为第一排序键、`MatchesSearch` 增加“解锁广播”别名、更新 `ScanHint`；`DeviceListWindow.xaml` 给该类设备加“解锁广播”徽标。

**Tech Stack：** .NET Framework 4.8 WPF；net8.0 控制台回归测试（PlatformDoubles 替身）。

## Global Constraints

- 只改设备列表的标记 / 排序 / 搜索 / 提示 / 徽标；不改 BLE 扫描、UnlockPhone 协议、绑定与解锁逻辑。
- 普通设备排序（已配对 → RSSI）与搜索行为保持不变。
- 文档与测试只使用合成地址（`02:55:4C:12:34:56` 等），不记录真实手机 / 附近设备地址或本机路径。
- 不修改 `UnlockPhone` Android 工程；本轮不提交 git。

## Review Focus

- 只有解析 UnlockPhone 载荷后显式标记的设备才置顶，前缀相似的真实 / 手动地址设备不受影响。
- 搜索 `3456`、`02:55:4c:12`、`解锁广播`、`UnlockPhone` 都能找到手机；搜索普通设备名仍正常。
- 没有 UnlockPhone 设备时，原排序与列表内容不变。
- 搜索状态与“全部 / 经典 / BLE”筛选组合不回归。

---

### Task 1：失败测试

**Files：** Modify `tests/UnlockServer.RegressionTests/Program.cs`

- [x] Step 1：新增“显式标记的 UnlockPhone 设备排在最前（高于已配对和更强 RSSI 设备）”“未标记的相似地址设备不置顶”“按后缀 / 虚拟地址 / 解锁广播 / UnlockPhone 搜索”“ScanHint 包含 UnlockPhone-XXXX 与 02:55:4C”用例。
- [x] Step 2：运行 `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`，确认新用例因现有行为失败（`UnlockPhone broadcast must be listed first`）。

### Task 2：实现

**Files：**
- Modify `UnlockServer.Wpf/Models/BluetoothDeviceModel.cs`（`IsUnlockPhone` 显式属性，`Copy()` 保留）
- Modify `UnlockServer.Wpf/Services/BluetoothService.cs`（解析载荷后传入并保留 `isUnlockPhone` 标记）
- Modify `UnlockServer.Wpf/ViewModels/DeviceListViewModel.cs`（排序、搜索别名、ScanHint）
- Modify `UnlockServer.Wpf/Views/DeviceListWindow.xaml`（“解锁广播”徽标，深色文字保证对比度）

- [x] Step 1：`BluetoothDeviceModel.IsUnlockPhone` 改为可写属性，`Copy()` 复制；不再让 Models 依赖 Services。
- [x] Step 2：`AdvWatcher_Received` 把解析结果作为 `isUnlockPhone` 传给 `Upsert`，更新已有条目时保留标记。
- [x] Step 3：`RefreshDeviceList` 排序键改为 `IsUnlockPhone desc → IsPaired desc → Rssi desc`。
- [x] Step 4：`MatchesSearch` 对 `IsUnlockPhone` 设备额外匹配“解锁广播”；`ScanHint` 增加手机广播搜索说明。
- [x] Step 5：XAML 在已配对徽标后增加“解锁广播”徽标（`SuccessBrush` 背景 + `#12121A` 前景）。
- [x] Step 6：运行回归测试全部通过（36 个 `PASS`）。

### Task 3：构建、回流、审查

- [x] Step 1：worktree 内 `scripts\build-wpf.ps1 -Configuration Release` 通过；导出 patch 并回流主工作区。
- [x] Step 2：主工作区回归测试与 Release 构建复验；独立 subagent 审查（不传 model，模型与会话一致）结论“通过但有建议”；按建议完成脱敏、README 修改点清单、徽标对比度、显式标记、文档与测试状态更新，并复测。
- [x] Step 3：更新 ledger，报告根因证据、修复、验证与“已安装副本未替换 / 未提交”的说明。
