# 锁屏 Enter 不生效：改为「选中磁贴即自动提交」（执行记录）

**证据：**
- 2026-12-10 14:02:33 应用日志 `已写入锁屏在场标记`，14:03–14:04 持续 `监控: 1/1 在范围内`；
- `provider.log` 在 14:03:16 `SetUsageScenario logon` 之后到 14:04:26 点击解锁之间**没有任何 `GetSerialization` 记录**（既无 `manual submit` 也无 `no request and no fresh presence`）。
- 结论：在场标记已正常，但这次 Enter 没有被 LogonUI 转给凭据提供程序；提交按钮不能保证 Enter 送达。

**修复：**
- [x] `SetSelected`：当存在新鲜在场标记（且控制台会话、属主可信）时返回 `*autoLogon = TRUE`，登录界面一出现就自动提交，不再依赖 Enter 事件。
- [x] 保留提交按钮与直接提交路径（若系统确实转发了 Enter，仍走 `GetSerialization`）。
- [x] `GetCredentialCount` 保持原样，避免在枚举阶段（可能在壁纸仍显示时）触发无交互自动登录。
- [x] 协议测试：有在场标记时 `SetSelected` 返回自动登录，无标记时保持手动。

**验证：** `build-wpf.ps1 -Release -WithProvider` 退出码 0；Provider 协议测试全部通过。

**未验证：** 真实锁屏下「按键划开壁纸 → 立即解锁」是否生效，需部署并重启后实测；`provider.log` 应出现 `SetSelected: auto submit with fresh presence`。
