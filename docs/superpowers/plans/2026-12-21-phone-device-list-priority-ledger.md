# UnlockPhone 设备列表优先展示 ledger

日期：2026-12-21

| Task | 状态 | 证据 / 备注 |
|---|---|---|
| 1 失败测试 | 完成 | 新增用例在实现前失败：`UnlockPhone broadcast must be listed first` |
| 2 实现 | 完成 | 显式 `IsUnlockPhone` 标记 + 排序置顶 + 徽标 + 别名搜索 + 提示；worktree 回归测试全部通过 |
| 3 构建 / 回流 / 审查 | 完成 | 主工作区回归测试 36 个 `PASS`，Release 构建成功；独立审查 1 轮“通过但有建议”，建议已处理并复测；patch 已回流，未提交 git |

## 根因证据（只读诊断，已脱敏）

- 安装副本的 `UnlockServer.exe` 与 `dist\UnlockServer-2.4.1.0-portable\UnlockServer.exe` 哈希一致，确认运行的是新打包版本。
- 安装目录日志记录了 `发现设备: UnlockPhone-XXXX [02:55:4C:xx:xx:xx] -87dBm`；之后日志中无该地址的超时移除记录，说明广播持续到达。
- 独立 WinRT BLE 探针（20 秒）：收到 10 个 `USP1` 广播，载荷 `55-53-50-31-02-55-4C-xx-xx-xx`，RSSI 约 -75 ~ -87；手机同时连接着手环与蓝牙耳机。
- 手机：Android 12 机型；`com.liaocl.unlockphone` 1.0.0（release）前台服务运行中。
- 设备列表窗口截图：搜索框为空、“全部”已选，列表顶部为已配对设备和信号更强的随机 BLE 设备；`UnlockPhone`（-87 dBm）被排到后面；提示文字只提手表/手环。
- 结论：广播、Windows 接收、UnlockPhone 解析均正常；根因是设备列表按已配对 / RSSI 排序导致目标被淹没，且缺少搜索提示与别名。

## 实现与审查修复

- `BluetoothService.AdvWatcher_Received` 解析 UnlockPhone 载荷后，把 `isUnlockPhone` 显式传给 `Upsert`；`BluetoothDeviceModel.IsUnlockPhone` 可写并在 `Copy()` 中保留。只有解析标记的设备置顶 / 显示徽标 / 命中“解锁广播”别名，前缀相似的手动或真实地址设备不会被误标。
- `DeviceListViewModel` 排序：`IsUnlockPhone desc → IsPaired desc → Rssi desc`；`ScanHint` 提示搜索 `UnlockPhone-XXXX` 或 `02:55:4C`。
- `DeviceListWindow.xaml` 徽标：`SuccessBrush` 背景 + `#12121A` 前景，修复浅绿底白字对比度低的问题。
- 独立审查建议已处理：README 顶部修改点清单新增“设备列表优化”；测试改用合成虚拟地址 `02:55:4C:12:34:56`；文档移除真实手机 / 附近设备地址与本机路径；计划 / ledger 状态与验证结果同步；新增“未标记的相似地址设备不置顶”用例。
- 未处理的理论边角：长名称 + 同时两个徽标时列表行可能偏挤；实际 `UnlockPhone-XXXX` 名称长度下正常。

## 验证与交付状态

- worktree 与主工作区回归测试：36 个 `PASS`（新增 4 个用例：置顶排序、显式标记、后缀/地址/别名搜索、提示文案）。
- `scripts\build-wpf.ps1 -Configuration Release` 在 worktree 与主工作区均构建成功。
- 审查 subagent：session `ses_d68b51249ffes6gYLL1JvPYPXz`，agent `general`，`session_v2.model` 为 `deepseek-v4.1-flash` / `opencode-go`，与会话模型一致，未换模型。
- **尚未替换已安装副本**：运行中的 `UnlockServer` 仍为旧二进制；需关闭后重新打包 / 替换（或重新运行 `scripts\package-portable.ps1` 后解压覆盖）才会生效。当前可先在设备列表搜索框输入手机上显示的 `UnlockPhone-XXXX` 后缀或 `02:55` 立即找到。
- 本轮改动未提交、未推送（用户本轮未要求）；worktree `phone-ui-20261221` 保留。
