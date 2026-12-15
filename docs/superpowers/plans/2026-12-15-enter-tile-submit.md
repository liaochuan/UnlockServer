# 锁屏 Enter 时灵时不灵与“单登录按钮”界面（执行记录）

**现象：** 有时显示“设备在附近，按 Enter 解锁”磁贴但按 Enter 无反应；有时出现只有“登录”按钮的界面，可直接按 Enter 解锁。

**证据：**
- `provider.log` 2026-12-15 09:37:32：`SetUsageScenario logon` 后立即 `SetSelected: auto submit with fresh presence`，之后 presence 有效期间无 `GetSerialization`；直到 09:43:54 才 `manual submit with fresh presence`。
- 2026-12-14 11:34:02：`SetSelected` 未返回 autoLogon（锁屏时无 presence，之后 presence 才变为新鲜），磁贴按 Enter 直接触发 `GetSerialization` 成功。
- 多个成功场景（08:59:55、16:36:52 等）都是 `SetSelected: auto submit with fresh presence` 后 1–4 秒才提交；Windows 10/11 会把 `SetSelected` 的 `pbAutoLogon = TRUE` 处理成“登录”按钮步进界面（speed bump），与用户看到的另一界面吻合。
- 磁贴的 `CPFT_SUBMIT_BUTTON` 挂在 `FID_TITLE` 上，而 `FID_TITLE` 带 `CPFG_CREDENTIAL_PROVIDER_LABEL`（应为隐藏的 provider tooltip 字段），既不符合独立提交按钮用法，也未提供 `GetStringValue(FID_SUBMIT)`。

**根因：**
- 在场标记走 `SetSelected` 的 `pbAutoLogon` 触发自动登录：Windows 只在部分时机显示单“登录”按钮 speed bump（Enter 可用），其余时机保留磁贴却不把 Enter 交给提交；同时磁贴提交按钮配置不规范，导致 Enter 提交不可靠。

**修复：**
- [x] `SetSelected` 不再因 presence 返回 `pbAutoLogon = TRUE`，仅保留明确的解锁请求（`IsUnlockRequested()`）；presence 只放行人工按 Enter/点击触发的 `GetSerialization`。
- [x] `FID_SUBMIT` 改为独立提交按钮：`guidFieldType = CPFG_STANDALONE_SUBMIT_BUTTON`，`GetSubmitButtonValue` 返回自身字段 ID，`GetStringValue` 返回“解锁”。
- [x] 修正字段元数据：`FID_PROVIDER_LABEL` 独立为隐藏的 `CPFT_SMALL_TEXT` + `CPFG_CREDENTIAL_PROVIDER_LABEL`，可见标题 `FID_TITLE` 不再带该扩展 GUID。
- [x] 协议测试覆盖：presence 不触发自动登录、请求会触发自动登录、独立提交按钮字段类型/相邻字段/按钮文本、字段数量。
- [x] 更新 README 修改点清单。

**验证：**
- `powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1`：全部通过（含新增用例）。
- `powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release -WithProvider`：退出码 0，生成 `UnlockServer.Wpf\bin\Release\UnlockServer.exe` 与 `UnlockServer.Provider\bin\Release\UnlockServer.Provider.dll`。
- `dotnet run --project tests\UnlockServer.RegressionTests\UnlockServer.RegressionTests.csproj`：全部通过。

**未验证：** 真实锁屏下两种界面是否统一为磁贴且按 Enter 稳定解锁，需部署新 Provider 并重启后实测；`provider.log` 不应再因 presence 出现 `SetSelected: auto submit with fresh presence`。
