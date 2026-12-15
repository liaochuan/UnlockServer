# 锁屏 Enter 无效与划屏动画修复（执行记录）

**现象：** 锁屏按 Enter 不解锁；解锁时仍出现合成鼠标上滑。

**根因（证据）：**
- 已安装 `C:\Program Files\UnlockServer\UnlockServer.Provider.dll` 与构建产物哈希一致（`D957A023…`），且 `provider.log` 从未出现 `manual submit with fresh presence`，说明 Enter 没有走到 `GetSerialization`。
- `Provider.cpp` 的磁贴只有图片/文字/两个命令链接，`GetSubmitButtonValue` 返回 `E_NOTIMPL`，缺少 `CPFT_SUBMIT_BUTTON`；锁屏的 Enter 需要激活提交按钮。
- 动画来自 `DismissLockWallpaper()`：倒计时出现与收到 `unlock.req` 时都会合成一次鼠标拖拽（`provider.log` 14:12:31 / 14:13:41 可见）。

**修复：**
- [x] 新增 `FID_SUBMIT`（`CPFT_SUBMIT_BUTTON`），`GetSubmitButtonValue(FID_SUBMIT) → S_OK`，`pdwAdjacentTo = FID_TITLE`，`FID_COUNT = 6`。
- [x] 用户刚有输入（`GetLastInputInfo` 2.5 秒内）时跳过 `DismissLockWallpaper()`；锁屏已被用户自己划开时不再合成鼠标动画。
- [x] `GetSerialization` 在「无请求且无在场标记」时写日志 `no request and no fresh presence`，便于下次区分「Enter 未到达」与「标记失效」。
- [x] 协议测试新增 4 条：提交字段相邻目标、非提交字段返回 `E_NOTIMPL`、字段数含提交按钮、字段类型为 `CPFT_SUBMIT_BUTTON`。

**验证：** `build-wpf.ps1 -Release -WithProvider` 退出码 0；`test-provider-protocol.ps1` 全部通过。

**未验证：** 真实锁屏下按 Enter 是否提交、合成划屏是否完全消失，需实机重装 Provider 并重启后确认；`GetLastInputInfo` 在安全桌面的返回值依赖系统实现。
