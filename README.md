# UnlockServer

> [!IMPORTANT]
> 本分支（`liaocl`）是基于上游（upstream）的自定义修改分支，不是上游官方代码。
>
> - 相较上游的修改点见下方清单。
> - 本分支会不定时同步上游，同步后需重新验证修改点。
> - 这些修改由 AI 辅助开发，未经完整代码审查，因此不向上游提交 PR，以免污染上游代码。
> - 后续新增修改点会同步补充到下方清单。

## 相较上游的修改点（`liaocl` 分支）

- 新增 `AGENTS.md`，记录个人 fork 的分支、构建、README 维护、敏感数据与同步上游约定。
- 合并远程 fork `main` 分支修复并保留 `liaocl` 的 UnlockPhone/安全实现：配置保存改为暂存+原子替换/锁/恢复并支持启动读取重试，Provider 使用线程安全回调/账户归属校验/单调倒计时并保留 nonce 安全 IPC，蓝牙设备使用单调时间戳与配对元数据并按 UTC 清理未配对手机候选，异步解锁请求支持取消/等待退出，点击反馈按 clickId 隔离并保留旧协议兼容。
- README 顶部新增本声明块和修改点清单。
- 新增 `scripts/package-portable.ps1`：构建 Release + Provider，或 `-SkipBuild` 使用已有输出，只按显式白名单复制运行文件（`UnlockServer.exe`、`UnlockServer.exe.config`、`UnlockServer.Provider.dll`、`InTheHand.Net.Bluetooth.dll`、`Interop.TaskScheduler.dll`、`System.Runtime.WindowsRuntime.dll`、`Windows.winmd`）并生成 UTF-8 BOM 的 `使用说明.txt`（要求安装到 `C:\Program Files\UnlockServer` 或管理员独占目录，删除 SmartScreen「仍要运行」引导，改为未知发布者/签名异常时停止并向发布者确认；说明更新需重新以管理员运行安装/启用并重启 Windows，配置/日志由管理员管理且包内不含旧凭据迁移明文）与 `SHA256SUMS.txt`（`<hash>  <相对路径>`），不包含 `devices.json`、`unlockserver.ini`、`local.cred`、`*.log`、`Logs/`、`*.pdb`、`*.xml` 等任何未在白名单的目录/文件；打包后严格校验 stage 与 zip 条目集合及哈希，输出 zip SHA-256。新增 `scripts/verify-artifacts.ps1` 校验 zip 或目录的允许文件集合与 `SHA256SUMS.txt`（多余/缺失/篡改返回非 0）及 `tests/package-artifacts.test.ps1` 负向夹具测试。`scripts/build-wpf.ps1` 对 `InTheHand.Net.Bluetooth 4.0.30` 与 fallback 编译器 `Microsoft.Net.Compilers.Toolset 4.12.0` 固定官方 NuGet 包 SHA-256，缓存和下载均校验，不匹配时删除损坏/临时文件并失败，提取目录每次从已校验包重建。当前构建与便携包未做 Authenticode 代码签名（由后续安装/签名策略预留，暂以管理员独占目录 ACL 与哈希清单为基线）。
- 蓝牙在场判定不再等同「广播新鲜度」：静默只在 BLE 30 秒 / 经典蓝牙 20 秒后才算离开，期间不会误锁屏；RSSI 新鲜窗口仍由「信号丢失超时」控制，用于显示与解锁。
- 设备卡片新增「保持连接」（仅 BLE，默认关闭）：用 `GattSession.MaintainConnection` 维持 GATT 链路，断开即视为离开；手环同时只能连一个设备，开启后手机 App 可能断开。
- 锁屏支持按 Enter 直接解锁：后台在锁屏且信号新鲜时写 8 秒有效的在场标记，凭据提供程序据此放行人工提交，省去等待倒计时或点击解锁文字；磁贴提供独立「解锁」提交按钮，按 Enter 或点击按钮都会提交，在场标记不再触发 `SetSelected` 自动登录（避免偶发只显示「登录」按钮的界面），自动解锁的合成划屏在检测到用户输入时会跳过。
- 本机解锁 IPC 与凭据改为管理员独占：`C:\ProgramData\UnlockServer` 及其中 `unlock.*`、`local.cred`、`cred.entropy`、`provider.log` 使用受保护的仅 SYSTEM/Administrators DACL（`provider.log` 也不再给 Users/Authenticated Users/Everyone 只读 ACE，普通用户不可读写）；Provider 校验文件与所在目录不是重解析点、属主为 SYSTEM/Administrators、DACL 只有 SYSTEM/Administrators 的 Allow ACE；`scripts/verify-ipc-acl.ps1` 可检查目录、文件、属主、DACL 与重解析点。旧版宽松目录/文件（含带 AU 只读 ACE 的旧 `provider.log`）会在管理员重新「启用本机解锁」或 Provider 打开日志时收紧，不可信旧文件按不跟随重解析点的方式清理。
- 本机解锁 IPC 请求改为 `<ticks>|<32 位随机 nonce>`，结果按本次 nonce 匹配；锁屏凭据提供程序只接受可信的请求/在场/凭据文件，否则 fail closed 拒绝提交。
- `local.cred` 使用 DPAPI（LocalMachine）+ 32 字节随机附加熵 `cred.entropy` 加密；写入采用两步移动（先写 `local.cred.tmp`，旧 `local.cred` 移到 `.prev` 后再移入新文件），替换失败会恢复旧凭据，中断残留的 `.prev` 在下次保存或管理员启动时恢复，并非单次原子替换；保存时校验配置的 Windows 账户 SID，界面会在凭据未保存或与当前账户不匹配时提示重新填写；旧版无熵凭据在管理员启动时自动迁移，失败则要求重新保存。
- 解锁事件 `Global\UnlockServer.UnlockPulse` 的 DACL 收紧为仅 SYSTEM/Administrators；旧版宽松事件在打开时会被收紧。
- 人工锁定不再有启动后 90 秒首次宽限：只有程序主动发出且在 5 秒内被锁屏事件确认的软件锁才可由自动解锁处理，启动后任意时刻的人工 Win+L 都不会被自动解开。
- 未验证（需管理员/实机/外部依赖）：真实管理员会话运行 `scripts\verify-ipc-acl.ps1` 的通过路径、真实管理员下 DPAPI 加密/解密与首次 INI 迁移、真实 `Program Files`/`ProgramData` 配置/日志/机密 ACL 收紧与管理员诊断收集、重启 Windows 后 LogonUI 重新加载新 Provider、实机人工 Win+L 不被自动解开及程序软件锁屏可自动解锁、真实远程服务端 TLS/legacy/v2 联调（服务端升级为外部依赖）、WPF 界面手工操作（pin/协议/回退/密码状态/迁移提示/布局/解锁页滚动）；相关逻辑已由回归/夹具测试覆盖，未执行实机步骤前不代表通过。手机认证广播（C5/2.6.0.0 清单）与 D3 低风险项（`BootReceiver` 开机/更新/时间变化广播送达、锁屏通知私有通道、Android 13+ 剪贴板敏感标记、64 条规则 UI）同样未执行真机/管理员验证：真实管理员下 `phone-keys.dat` / `phone-keys.entropy` 的 DPAPI 与 ACL、WPF 手工扫描列表展示未配对带 USPN 名称的解锁广播并点击弹出配对码对话框/错误/重复/移除二次确认、Android 真机配对码显示隐藏/复制/设备名保存与 Keystore、真机 BLE 广播每 5 秒时间片变化与 scan response `USPN`/RSSI/三档唤醒/蓝牙重开/时间段外停广播、抓取载荷在 `slot±2` 后重放及错误密钥/篡改 tag 不会通过认证、旧版 APK v1 默认不触发及显式 `AllowLegacyPhoneBeacon=1` 可识别并警告后恢复默认；主动中继无法通过功能测试证明安全，仅保留残余风险说明。D3/2.6.0.0 真机项未执行前不代表通过。
- UnlockPhone 手机认证广播迁移到 `USP2` 时间片 HMAC（Android `UnlockPhone` 同步实现，旧 `USP1` 默认拒绝）：`BluetoothService` 只对 Company ID `0xFFFF` 的 Manufacturer Data 走纯解析器 `PhoneBeaconAdvertisementResolver`；`USP2` 主载荷为 22 字节（`USP2` + 4 字节大端 `slot` + 4 字节 `rotatingId` + 10 字节 `tag`，`slot = floor(unixMs / 5000) mod 2^32`，每 5 秒切换），按已配对密钥验证当前时间片 `[-1, 0, +1]`，成功后映射为 `USPN` 中的手机设置名称与逻辑地址 `phone:<KeyId>` 参与现有 RSSI/在场/锁定逻辑；错误密钥、篡改 `tag`、时间片 `±2` 及未绑定密钥的 `USP2` 不会通过认证、不当作任何在场/解锁证据，也不降级到 `USP1`。形状合法但未配对/验证失败的 `USP2` 仅在扫描列表作为「待配对」候选置顶展示（`IsUnlockPhone=true`、`IsUnpairedPhoneBeacon=true`、原始 BLE 地址、不参与在场/解锁），点击后用其最近一次广播载荷验证用户输入的配对码；畸形 `USP2` 整包忽略。
  - 设备扫描列表直接展示解锁广播设备，设备名称由手机端设置（默认「解锁广播」，UTF-8 最多 20 字节，经 scan response 的 Manufacturer Data `USPN` = `55 53 50 4E` + UTF-8 名称广播；未收到 `USPN` 时回退默认「解锁广播」）；`BluetoothService` 按原始 BLE 地址短时缓存最近 `USP2` 载荷（约 10 秒）与 `USPN` 名称（约 30 秒），以合并 WinRT 可能分两次上报的主广播与 scan response；未配对候选只保留短时有效（约 10 秒），同名候选仅保留最新一条并立即移除旧地址条目，`GetDevices` 隐藏过期候选、清理定时器移除它们，避免安卓改名或广播地址轮换导致电脑端累积重复设备/旧名称；已配对手机通过 `PhoneNameChanged` 事件把最新 `USPN` 名称同步到 `BoundDevices` 并保存配置。点击待配对设备弹出配对码对话框（仅 32 位十六进制配对码，可含 `-`/空格，`PasswordBox` 不回显明文），确认时用该设备最近 `USP2` 载荷验证配对码；成功提示并添加 `phone:<KeyId>` 设备，失败提示格式错误/不匹配或广播过期/重复并清空密码框。配对密钥单独保存在管理员独占的 DPAPI + 附加熵文件 `C:\ProgramData\UnlockServer\phone-keys.dat` / `phone-keys.entropy`（与 `secrets.dat` 分离、原子替换与 `.prev` 恢复，损坏/不可信 fail closed，启动/重载失败时界面提示管理员修复密钥库权限/完整性后重新配对，成功重载后清除提示；配对保存设备列表失败会回滚本次新增密钥并允许同一配对码重试）。配对密钥（16 字节）与配对码不写入 `devices.json`、日志、通知或界面；`KeyId = lowercase_hex(SHA-256("UnlockPhone-v2-key" || key)[0..7])` 仅本地使用，不出现在广播，`devices.json` 只保存手机设置的名称与逻辑地址 `phone:<KeyId>`（日志对 KeyId 脱敏，不记录密钥）；移除设备时二次确认并同步删除密钥，之后该手机不再能通过认证广播解锁。
  - `AllowLegacyPhoneBeacon`（`setting.allowlegacyphonebeacon`，默认 `0`/`false`）默认拒绝旧版未认证 `USP1` 固定虚拟地址广播；仅可在管理员高级 INI 配置临时开启，开启或使用 legacy 时日志警告一次（不安全：可被伪造/重放，且无物理距离保证），配对完成后应关闭；即使开启 legacy，验证失败的 `USP2` 也不会通过认证，不降级到 `USP1` 或真实随机地址（形状合法时仅作为待配对候选展示，不参与在场/解锁）。`phone:` 逻辑地址与旧版虚拟地址（`02:55:4C`）不参与 MAC 规范化及 GATT/保持连接。物理距离与实时中继无法由单向广播彻底消除，仍应依赖 Windows 登录密码。
  - 两端回归测试锁定同一组固定测试向量（Android `PhoneBeaconProtocolTest` 与 Windows `USP2` 回归场景）：`key = 000102030405060708090A0B0C0D0E0F`、`KeyId = 918ef2367d1ea6d9`、slot 1000 载荷 `55535032000003e85261261cac553d50a9771a91bdeb`、slot 1001 载荷 `55535032000003e9be9ba1233f24d244f1c734f6c718`；并覆盖 `USP1` 默认拒绝、`USP2` 正常解析为 `phone:<KeyId>`/标签、旧设备及畸形载荷不误报。Android 工程在仓库同级目录 `../UnlockPhone`，该功能需真机与 Windows 实机联合验证。
- 设备列表优化：已配对手机设备（验证通过后显式标记 `IsUnlockPhone`，不凭名称或地址前缀推断）与未配对解锁广播候选项固定置顶；已配对手机设备显示「已配对」与「解锁广播」徽标及手机设置的名称，未配对候选显示「解锁广播」与「待配对」徽标；新增「解锁广播」筛选类型，列表显示 `USPN` 手机设置名称（缺失时回退默认「解锁广播」），支持按名称、逻辑地址或中文名「解锁广播」搜索（旧版 `UnlockPhone-XXXX` / `02:55:4C` 仅显式开启 legacy 时出现，默认禁用）。扫描提示以手机端设置名称、点击待配对设备输入配对码为主，避免被附近大量 BLE 设备淹没。
- 手机广播解析与诊断加固：扫描响应事件仅在同原始地址缓存不超过 10 秒且载荷内 `slot` 仍处于 `[-1,+1]` 窗口时才注入缓存的 `USP2` 载荷，避免过期载荷被误报为 `UnpairedV2` 待配对候选或普通 BLE 设备；只含 `USPN`（含畸形 `USPN`）没有合法 `USP2` 的扫描响应直接忽略，不再生成普通 BLE 设备条目。对未验证的 `USP2`（含已配对手机过期时间片、未配对/错误密钥）按原始地址限频（同一地址 10 秒最多一条）记录诊断日志 `未验证 USP2 广播: [脱敏地址] slot偏移=<差值>，RSSI=<dBm>`，仅含 slot 差值/RSSI，不输出密钥、KeyId 或设备名；不改变验证窗口与在场/解锁判定。
- 远程解锁协议 v2（nonce/ts 响应校验）客户端模式与规范 [`UnlockServer/docs/remote-unlock-protocol-v2.md`](UnlockServer/docs/remote-unlock-protocol-v2.md)：新增 `setting.protocolmode` 配置（`legacy`/`v2`，默认 `legacy`）及界面选项。`legacy` 兼容未升级服务端，TLS 严格校验仍生效，保留本地会话未锁判定并明确记录「legacy 判定」日志，不冒充已修复响应重放；`v2` 发送随机 nonce/ts 请求并要求服务端回显同一 nonce 与当前 ts（±120 秒）、`ok` 为布尔值，校验失败不降级且绝不参考本地会话状态。服务端升级与联调为外部依赖、未在本仓库实施也未验证；建议服务端升级后切换为 `v2`。
- 远程解锁传输加固：TLS 1.2 默认严格校验系统信任链与主机名（SNI 使用实际服务器主机名）；可选在「解锁」页填写 64 位十六进制 SHA-256 SPKI pin（保存在管理员加密存储；配置后校验证书 SPKI 且仍校验证书有效期，自签证书可仅凭 pin 通过，不再要求证书链/主机名匹配）；请求改用 JSON 序列化（`DataContractJsonSerializer`，上限 8192 字节），响应读取上限 4096 字节、连接超时 5 秒、总超时 10 秒，超时/超限/非法 UTF-8 一律按失败处理；日志不记录响应内容或凭据；远程服务区新增可选 pin 输入框与不发送凭据的「测试远程服务」TLS 测试。
- 默认关闭「本机解锁失败自动回退远程」（`setting.remotefallback` 默认 `0`）：远程解锁功能保留，本机解锁未启用/不可用时仍可使用远程；仅在本机解锁失败且设置中显式开启（`1`）时才回退远程；按会话寻址的锁屏点击即使开启回退也不会调用远程。界面新增对应开关。
- 远程凭据改为 DPAPI 加密存储：新增 `SecretStore`，用 Windows DPAPI（LocalMachine）+ 32 字节随机附加熵将远程用户名、密码和 TLS pin 保存到 `C:\ProgramData\UnlockServer\secrets.dat` / `secrets.entropy`（目录与文件仅 SYSTEM/Administrators 可访问）；`unlockserver.ini` 不再写入 `setting.base/us/pd/tlsspki` 等旧 AES 密文/凭据，旧 AES-ECB 兼容解密仅用于迁移旧 `setting.base/us/pd/tlsspki`，旧加密的 `ip/pt/address` 转为明文保留；WPF 项目删除 `AESUtil`。管理员启动时自动迁移并清理旧键，迁移失败/部分写入失败尽量保留原 INI 并在界面提示，需管理员检查机密文件权限后重试或重新保存密码。
- 远程/本机密码输入与保存行为：密码框不回填已保存密码，仅显示状态文字（未保存 / 尚未保存 / 已保存 / 保存失败）；输入只在内存暂存，仅在失焦、按 Enter 或点击安装/测试等显式操作时保存，普通设置自动保存不会写入密码；保存失败保留输入并提示重试；读取损坏或不可信机密文件时停止保存且不覆盖（fail closed）。
- 日志与配置权限收紧：应用 `Logs` 目录及日志文件、`unlockserver.ini`、`devices.json`、远程机密、本机凭据与 `provider.log` 均收紧为仅 SYSTEM/Administrators 的受保护 DACL；启动时与保存时自动收紧属主可信的旧文件，不可信属主/重解析点跳过并记录；日志对账号固定掩码、MAC/手机 KeyId 脱敏，异常只记录类型/安全错误码而不输出 Message/堆栈；日志按大小/行数滚动为 `log_yyyyMMdd_HHmmss.txt`，启动、跨日与滚动后自动删除超过 30 天或超过 100 个历史日志文件的旧日志（仅清理 `log_yyyyMMdd.txt` / `log_yyyyMMdd_HHmmss.txt`，不删当前活动日志、非日志文件与重解析点）；旧版本遗留日志可能尚未脱敏。
- 诊断与 ACL 脚本：`scripts\collect-unlock-diagnostics.ps1` 需管理员权限运行（非管理员退出码 2），不收集原始 INI/JSON/机密/凭据内容，只收集元数据/状态、脱敏日志与 ACL 信息（不删除旧日志）；`scripts\verify-ipc-acl.ps1` 支持 `-InstallDirectory` 与 `-ExtraPaths` 检查配置/日志文件及目录属主、受保护 DACL 与重解析点；新增 `scripts\test-ipc-acl.ps1` 提供 12 个无需管理员的负向夹具用例。
- 新增可信安装与安装校验脚本：`scripts\install-local.ps1` 需管理员权限，只接受 D1 便携包 allowlist 文件与可选 `SHA256SUMS.txt` 校验，拒绝 `devices.json`/`unlockserver.ini`/`*.log`/凭据等文件；安装目录必须位于受信任安装根下的专用子目录（拒绝等于 `Program Files`/`Windows` 根以及 `System32`、`SysWOW64`、`Common Files` 等共享系统目录）且不可被普通用户写入，目录 ACL 收紧为受保护 `SYSTEM/Administrators FullControl` + `Users ReadAndExecute`；目标已有配置/设备/密钥/日志仅收紧为仅 `SYSTEM/Administrators` 且不覆盖内容，不向目标复制配置/设备/日志；源文件先复制到安装目录内管理员独占暂存目录并按预检/清单基线校验全部 SHA-256，再经目标临时文件校验后替换程序文件（失败清理暂存/临时文件与本次新建目标文件，不直接从用户可写源目录复制到目标）；输出重新启用本机解锁、重启 Windows、运行校验脚本的步骤（`-PreserveExistingConfig` 显式声明保留已有配置，默认同样保留）。`scripts\verify-install-acl.ps1` 入口要求管理员权限（非管理员退出 2），并检查安装目录位于受信任根下的专用子目录（同样拒绝根目录/共享系统目录）、目录 ACL 不含普通用户写权限、必需文件存在且非重解析点、`unlockserver.ini`/`devices.json`/`phone-keys.dat`/`Logs` 仅管理员可读写、计划任务 `UnlockServer`（若存在）Action 与 Provider 注册表 `InprocServer32` 路径位于安装目录且不在用户可写目录；任何一项失败退出 1，权限不足提示管理员运行（退出 2）；任务查询权限/异常与“确实不存在”区分处理（不把查询错误当成不存在），路径存在性使用显式属性查询而非静默 `File.Exists`/`Directory.Exists`；`-DataDir` 可指定密钥数据目录（默认 `%ProgramData%\UnlockServer`）。`tests\install-acl.test.ps1` 提供 71 个无需管理员的源校验/暂存/ACL/路径/任务 mock/负向夹具用例。`LocalUnlock` 移除源码树 Provider 开发回退，`FindProviderDll` 只返回程序 `BaseDirectory` 下的 `UnlockServer.Provider.dll`；从可写目录运行时跳过自动安装/更新 Provider 并记录原因；仅当源 DLL 位于 `BaseDirectory`、通过 `IpcSecurity.IsTrustedAdminFile`（管理员属主、无普通用户写权限）且位于受信任安装根、非重解析点，并且 SHA-256 与目标 DLL 不同（不再比较时间戳）时才提权更新；`RunElevatedInstall` 复制前复验源文件与目标目录 ACL/重解析点、优先用 `WinVerifyTrust` 校验 Authenticode 签名（已签名但校验失败拒绝；未签名发布以目录 ACL + SHA-256 哈希基线继续并明确记录，不冒充“已签名”），复制后校验哈希并收紧目标 ACL 后再注册。开机自启任务只接受位于受信任安装目录内的当前进程路径，不把任务指向临时/用户可写目录。

> 构建状态：已验证（2026-12-03）。使用 VS Build Tools 2026（v143 14.44.35207）构建 Release + Provider 成功，生成 `dist\UnlockServer-2.4.1.0-portable.zip`；Provider 协议测试通过。2026-12-22 安全修复 A 子计划：回归 66/66 PASS，WPF Debug 构建、WPF Release + Provider 构建、Provider 测试工程编译 PASS；管理员会话的 Provider 运行时协议测试、`scripts/verify-ipc-acl.ps1` 通过路径及真机锁屏步骤未执行（未验证）。2026-12-22 安全修复 B 子计划：回归 105/105 PASS，WPF Debug 构建、WPF Release + Provider 构建 PASS，ACL 负向夹具 12/12 PASS，诊断脚本非管理员按预期退出码 2，`scripts/test-provider-protocol.ps1` 非管理员按预期被拒、`scripts/verify-ipc-acl.ps1` 正向通过路径在非管理员会话被拒（退出码 2）；真实管理员 DPAPI/ACL/迁移、管理员诊断收集、真实远程服务端 TLS/legacy/v2 联调及 WPF 手工 UI 操作未执行（未验证）。2026-12-22 安全修复 C 子计划（BLE v2）：回归 125/125 PASS（含 `USP1` 默认拒绝、`USP2` 正常解析、旧设备不误报及固定向量），C4 WPF Debug 构建 PASS，C5 WPF Release + Provider 构建 PASS，ACL 负向夹具 12/12 PASS；`scripts/test-provider-protocol.ps1` 非管理员按预期被拒（exit 1）、`scripts/verify-ipc-acl.ps1` 正向路径在非管理员会话被拒（exit 2）；Android `UnlockPhone` 63 个 JVM 单测、`assembleDebug`、`lintDebug` 通过（未执行 `package.ps1 -Clean`：无签名/ABI/打包改动，release APK 未重建）；真机配对/BLE 时间片/重放/legacy 开关/管理员 DPAPI/ACL 与 WPF 手工 UI 未执行（未验证）。2026-12-22 安全修复 D1 子计划（打包白名单/依赖哈希/产物清单）：`scripts/build-wpf.ps1 -Configuration Release -WithProvider` 构建 PASS；`scripts/package-portable.ps1 -Configuration Release -SkipBuild` 与 `scripts/verify-artifacts.ps1` 校验 PASS（zip 共 9 项：7 个白名单运行文件 + `使用说明.txt` + `SHA256SUMS.txt`，无 `devices.json`/`unlockserver.ini`/`local.cred`/日志/`Logs/`/`*.pdb`/`*.xml`）；`tests/package-artifacts.test.ps1` 12/12 PASS（有效 zip/目录、篡改 zipped 文件、额外/缺失 zip 条目、`SHA256SUMS.txt` 不匹配、目录篡改/额外/缺失文件）；NuGet 缓存损坏与下载哈希不匹配均在临时夹具中按预期失败并清除损坏/临时文件（未修改仓库脚本）；真实管理员安装/Program Files 运行、Provider 实机步骤与 Authenticode 代码签名未执行（未验证）。2026-12-22 安全修复 D2 子计划（可信安装脚本/Provider 自动安装约束/安装 ACL 与任务验证，含 review round 1 修复）：回归 127/127 PASS（新增 Provider 源路径信任与哈希比较场景），WPF Debug 构建、WPF Release + Provider 构建 PASS，`tests\install-acl.test.ps1` 71/71 PASS（有效/缺文件/禁止文件/清单篡改/畸形清单/多余文件/子目录/重解析源目录、受信任路径/根目录与共享系统目录拒绝、暂存哈希校验/篡改/复制失败与清理 helper、ACL 规则、非管理员安装拒绝且不写目标、verify-install-acl 非管理员入口退出 2、core 不可信安装目录/配置日志非管理员独占/重解析点退出 1、任务查询权限/ObjectNotFound/通用异常/返回 Action 的 mock 区分）；当前 Medium 会话运行 `scripts\verify-install-acl.ps1` 按入口管理员前置检查退出 2；管理员 core 夹具退出 1 证明仍可捕获 `unlockserver.ini`/`devices.json`/`Logs` 继承 Users 只读且 DACL 未受保护（132 项问题）；真实管理员运行 `install-local.ps1`、Program Files/ProgramData ACL 收紧、计划任务/Provider 注册 runtime 联调与重启 LogonUI、Authenticode 签名均未执行（未验证）。2026-12-22 安全修复 D3 子计划（Android 低风险加固）：`BootReceiver` 改为 `android:exported="false"`（保留受保护广播 action 与白名单），新增 `copySensitiveText` 剪贴板 helper（API 33+ 设置 `EXTRA_IS_SENSITIVE`；2026-12-23 1.2.0 起配对码卡「复制配对码」按钮调用），通知改用 `broadcast_status_v2` 私有通道（`VISIBILITY_PRIVATE`）并删除旧公开通道，时间段规则上限 64（编解码与 UI 一致，不静默丢弃新增）并优化 `nextBoundaryMillis` 候选边界计算（保持左闭右开/并集/跨午夜/全天/DST 语义）；Android `UnlockPhone` JVM 单测 70/70 PASS（`ScheduleEngineTest` 26、`SettingsCodecTest` 6 等 7 个测试类），`assembleDebug`、`lintDebug` 通过（0 error、4 条既有 warning）；真机开机/时间变化 Receiver、锁屏通知、剪贴板敏感标记与 64 条规则 UI 未验证。2026-12-22 安全修复 D4 最终验证（非管理员 Medium 会话）：回归 127/127 PASS，WPF Release + Provider 构建 PASS，便携包与 `verify-artifacts.ps1` 校验 PASS（9 项），`tests\package-artifacts.test.ps1` 12/12 PASS，`tests\install-acl.test.ps1` 71/71 PASS，`scripts\test-ipc-acl.ps1` 12/12 负向夹具 PASS，`verify-install-acl.ps1`/`verify-ipc-acl.ps1`/`test-provider-protocol.ps1`/`collect-unlock-diagnostics.ps1` 在非管理员会话分别按预期退出 2/2/1/2；Android 70 个 JVM 单测、`assembleDebug`、`lintDebug` 通过（`package.ps1 -Clean` 未执行：无签名/ABI/打包改动，release 包未重建）；`test-windows-service.ps1` 因基线已有的 `WindowsServiceSmoke` 反射 `Upsert` 参数个数不匹配而失败（非本次修改引入，smoke 其余场景未验证）。完整分项结果、暂缓/接受项与未验证清单见 [`UnlockServer/docs/security-remediation-status.md`](UnlockServer/docs/security-remediation-status.md)。

> **2026-12-23 v2.5.0.0 发布包**：安全加固版已重新构建，`dist\UnlockServer-2.5.0.0-portable.zip`（1,819,015 字节，SHA256 `90D87A9BA4982B83572684AB9B3D34C158DAC37E6AEAD67BBEE34B720CBBCCAE`）；程序集版本 `2.5.0.0`。与 `UnlockPhone` v1.1.0（`USP2`）配套；旧 `UnlockPhone-XXXX` / 虚拟地址广播默认拒绝，仅管理员可在 INI 显式开启 `allowlegacyphonebeacon=1` 临时兼容。

> **2026-12-25 v2.6.3.0 打包（尚未发布 Release）**：程序集版本 `2.6.3.0`，在 2.6.2.0 基础上增加：日志启动/跨日/滚动后自动清理（仅匹配 `log_yyyyMMdd.txt` / `log_yyyyMMdd_HHmmss.txt`，保留最近 100 个历史日志文件并删除超过 30 天的旧日志，不删当前活动日志、非日志文件与重解析点）；扫描列表中已验证的已配对解锁广播手机显示「已配对」与「解锁广播」徽标（未配对候选仍为「待配对」）。已验证：`UnlockServer.RegressionTests` 全部通过；`scripts\build-wpf.ps1 -Configuration Release -WithProvider` 与 `scripts\package-portable.ps1 -Configuration Release` 成功，`dist\UnlockServer-2.6.3.0-portable.zip`（1,841,079 字节，SHA256 `0C1E1390A977088D575A10AD207240F71E687333798037E4FBC83B1F87E7C789`），stage 与 zip 各 9 项且哈希匹配；`scripts\test-windows-service.ps1 -Configuration Release`、`tests\install-acl.test.ps1` 71/71、`tests\package-artifacts.test.ps1 -Configuration Release` 12/12 通过。真机 BLE 接收与 WPF 界面未验证。

> **2026-12-24 v2.6.2.0 打包（尚未发布 Release）**：程序集版本 `2.6.2.0`，在 2.6.1.0 基础上增加：扫描响应事件仅在同地址缓存不超过 10 秒且 `slot` 仍在 `[-1,+1]` 窗口时注入缓存 `USP2` 载荷，只含 `USPN`（含畸形 `USPN`）的扫描响应忽略而不生成普通 BLE 设备条目；未验证 `USP2` 按原始地址限频（10 秒）记录 `slot偏移`/`RSSI` 诊断日志（不输出密钥、KeyId、设备名）。已验证：`UnlockServer.RegressionTests` 148/148 PASS；`scripts\build-wpf.ps1 -Configuration Release` 与 `scripts\package-portable.ps1 -Configuration Release`（含 Provider）成功，`dist\UnlockServer-2.6.2.0-portable.zip`（1,840,276 字节，SHA256 `ECA2406ADD74366F92D7217350B6323086AF8A54E20152B328552F71682BD924`），stage 与 zip 各 9 项且哈希匹配；`scripts\test-windows-service.ps1 -Configuration Release` 通过。真机 BLE 接收与 WPF 界面未验证。

> **2026-12-24 v2.6.1.0 打包（尚未发布 Release）**：程序集版本 `2.6.1.0`，合并远程 fork `main` 分支修复并完成冲突解消（配置原子保存/恢复与启动读取重试、Provider 账户归属/线程安全回调/单调倒计时与点击反馈隔离、蓝牙单调时间戳/配对元数据/UTC 候选清理、异步解锁取消与等待退出等），保留 `liaocl` 的 UnlockPhone `USP2`/`USPN` 与安全加固实现。已验证：`UnlockServer.sln` Release 构建成功（WPF、旧 WinForms、Provider DLL）；Provider 协议测试工程编译通过（管理员运行时测试未执行，未验证）；`UnlockServer.RegressionTests` 144/144 PASS；`scripts\test-windows-service.ps1` 81 PASS、3 项依赖管理员可信 IPC DACL 跳过；`scripts\package-portable.ps1 -Configuration Release` 生成 `dist\UnlockServer-2.6.1.0-portable.zip`（1,839,604 字节，SHA256 `992420EE67B6FDA249A2C1FC339D59CBB649B9D4AE59F24B1E01AE3B7080A1CA`），stage 与 zip 各 9 项且 `verify-artifacts.ps1` 哈希匹配；尚未创建/上传 Release 资产。

> **2026-12-23 v2.6.0.0 打包（尚未发布 Release）**：程序集版本 `2.6.0.0`。设备扫描列表展示解锁广播（含未配对/未知密钥但格式合法的 `USP2` 作为「待配对」候选，不参与在场/解锁），通过 `USPN` scan response 显示手机端设置的设备名称（默认「解锁广播」，最多 20 字节 UTF-8，缺失时回退默认）；点击未配对解锁广播设备弹出配对码对话框，确认时用该设备最近 `USP2` 载荷校验配对码并提示成功/失败，成功后按手机名称保存密钥与逻辑地址 `phone:<KeyId>`。设备列表新增「解锁广播」筛选；移除电脑端手动名称/配对码面板；解锁页改为可滚动，避免底部按钮被遮挡。已验证：`dotnet run --project tests\UnlockServer.RegressionTests -c Debug` 132/132 PASS；`scripts\build-wpf.ps1 -Configuration Debug` 构建成功；`scripts\package-portable.ps1`（Release + Provider 构建、便携包与 `verify-artifacts.ps1` 目录/zip 校验）成功：`dist\UnlockServer-2.6.0.0-portable.zip`，1,821,935 字节，SHA256 `62EC387589319AB96B11E574C2B17BCC752446348520A74144C039CA50E2469D`，stage 与 zip 各 9 项且哈希匹配；重新打包包含未配对候选同名去重/10 秒过期、USPN 改名同步绑定设备名称，以及移除 `BluetoothLEAdvertisementWatcher.SignalStrengthFilter` 修复（该滤波器会抑制同一 BLE 地址的重复广播，配合手机端就地刷新后导致配对设备状态周期性“信号已过期/已离开”再恢复；本机临时 WinRT 探测：保留滤波器 60 秒仅 3 条、最大间隔 21.5 秒，移除后 120 秒 118 条、最大间隔 6.1 秒）；尚未创建/上传 Release 资产。WPF 手工界面（待配对列表/配对弹窗/滚动布局）与真机 BLE（`USPN`/未配对候选/配对验证/改名去重）未验证。

用附近的蓝牙设备自动锁定 / 解锁 Windows 的小工具。

WPF 版（v2.3.2）在 [`UnlockServer.Wpf`](UnlockServer.Wpf)：支持多设备、本机直接解锁（凭据提供程序），以及 BLE 广播近场检测。

Issue 整理与处理说明见 [`docs/issues.md`](docs/issues.md)。

## 怎么解锁这台电脑

普通程序不能直接解开 Windows 锁屏。v2.2 提供两条路径：

| 方式 | 作用 |
|------|------|
| **本机解锁（推荐）** | 安装凭据提供程序后，靠近绑定设备即可自动解锁，**不需要** FileManagerService。 |
| **远程解锁服务（备用）** | `FileManagerService.exe` / `remoteUnlock`（默认 `127.0.0.1:2084`），本机解锁未启用/不可用时使用；本机解锁失败后默认不回退远程，需在设置中显式开启。 |

**只锁屏**可以不装任何解锁组件，锁屏走系统 `LockWorkStation`。

> 远程解锁协议说明：默认 `protocolmode=legacy` 用于兼容尚未升级的服务端，仅按本地会话状态判定并记录「legacy 判定」日志，不能防止响应重放/伪造；协议 v2 要求服务端回显同一 nonce 并校验 ts（±120 秒）与 ok，需先升级远程服务端，详见 [`UnlockServer/docs/remote-unlock-protocol-v2.md`](UnlockServer/docs/remote-unlock-protocol-v2.md)。

> 远程解锁安全说明：
> - 传输：TLS 1.2 默认严格校验系统信任链与主机名（SNI 使用实际服务器主机名）；可在「解锁」页填写 64 位十六进制 SHA-256 SPKI pin（保存在管理员加密存储，旧版 INI 的 `setting.tlsspki` 随迁移转入；配置后校验证书 SPKI 与有效期，自签证书可仅凭 pin 通过，不再要求证书链/主机名匹配）。请求使用 JSON 序列化（上限 8192 字节），响应上限 4096 字节，连接超时 5 秒 / 总超时 10 秒；TLS/超时/超限/编码失败均按失败处理。
> - 回退：`setting.remotefallback` 默认 `0`（关闭），本机解锁失败不会自动改走远程；勾选「本机解锁失败时自动回退远程」或设为 `1` 才开启。本机解锁未启用/不可用时仍可使用已配置的远程解锁。
> - 凭据：远程用户名、密码和 TLS pin 使用 DPAPI（LocalMachine）+ 随机附加熵保存在仅管理员可访问的 `C:\ProgramData\UnlockServer\secrets.dat` / `secrets.entropy`；`unlockserver.ini` 不再保存旧 AES 密文或明文凭据。

推荐步骤：

1. 在「解锁」页填写要解锁的 Windows 账户用户名和密码（不是 PIN；建议写成 `域或计算机名\用户名`，用其他管理员账户提权时请填写实际要解锁的账户），点「启用本机解锁」（需管理员权限一次；凭据需要管理员权限才能写入并校验目标账户 SID）。密码框不会回填已保存的密码，只显示「未保存 / 尚未保存 / 已保存 / 保存失败」状态；输入后按 Enter、移出输入框或点击按钮等显式操作才会保存，普通设置自动保存不会写入密码。
2. 手机配对（`UnlockPhone` 认证广播）：升级顺序必须是**先更新电脑端到包含 `USP2`/`USPN` 支持的版本，再更新/安装手机端 `UnlockPhone` 并配对**。手机打开「解锁广播」→「配对码」→ 设置设备名称（默认「解锁广播」，最多 20 字节 UTF-8，可选）→「显示配对码」；电脑端进入「设备」页并保持搜索，点选列表上方「解锁广播」筛选（或直接看置顶设备），**点击扫描列表中带「待配对」标记的解锁广播设备**（名称来自手机 `USPN`，旧版手机回退默认「解锁广播」），在弹出的配对码对话框输入手机显示的 32 位配对码（可含 `-`/空格，`PasswordBox` 不显示明文）→「确认配对」。配对成功会弹出提示，设备列表出现手机设置的名称并带「解锁广播」徽标，再扫描确认 RSSI 正常更新；配对只需一次，电脑端不再输入设备名称。
   - 配对失败按提示处理：格式错误提示「配对码格式不正确：请输入手机显示的 32 位十六进制配对码（可含 - 或空格）」；与当前广播载荷不匹配或广播过期时靠近手机并确认显示的是最新配对码后重试；同一台电脑重复配对同一配对码会提示「该配对码已存在（KeyId 已配对）」，不会覆盖原密钥。
   - 配对码就是密钥：不要拍照或发给他人；在手机端可点击「复制配对码」主动复制（Android 13+ 标记为敏感剪贴板内容），复制后请及时清空系统剪贴板，电脑端输入时也不要在截图、聊天或日志中传播。
   - 手机端「重新生成」经二次确认后旧配对码立即失效，需在电脑端移除旧设备并用新码重新配对；电脑端「移除设备」经二次确认后会同步删除该手机配对密钥。
   - `USP2` 主载荷为 22 字节时间片 HMAC（Company ID `0xFFFF`，`USP2` + 4 字节大端 `slot` + 4 字节 `rotatingId` + 10 字节 `tag`，每 5 秒切换一次），Windows 仅按已配对密钥验证当前时间片前后各 1 个时间片（`[-1, +1]`）；两端时钟需大致同步（偏差应在约 1 个时间片 ≈5 秒内），捕获到的过期载荷最多约 10 秒后失效。`USPN` 仅在 scan response 中携带设备名（`USPN` + UTF-8 名称，最多 20 字节），不参与认证。逻辑地址 `phone:<KeyId>` 仅本地识别，不是可连接 MAC，不要勾选「保持连接」。
   - 旧版 `USP1` 固定虚拟地址（`02:55:4C`）广播默认拒绝。仅在必须临时兼容旧版手机端时，可由管理员编辑 `unlockserver.ini` 的 `[setting]` 下 `allowlegacyphonebeacon=1` 并重启程序（不推荐；旧协议未认证，可被伪造/重放，且无物理距离保证），配对完成后应改回 `0` 并重启；即使开启该开关，验证失败的 `USP2` 仍不会通过认证，不降级到 `USP1` 或真实随机地址。
   - 残余中继风险：单向广播与 HMAC 只能限制过期重放/伪造并避免固定 ID 长期追踪，不能防止实时中继或证明物理距离，RSSI 也可被攻击者控制；请保留 Windows 登录密码，不要把自动解锁当作唯一安全防线。
3. 在「设备」页添加一台或多台蓝牙设备（手机、手表等）。默认任一设备靠近即可解锁；也可勾选「需要全部设备都在附近」。
4. 在「规则」页打开自动锁定 / 自动解锁，保存。

> **升级与权限收紧**：更新到包含权限收紧/DPAPI 迁移的版本后，请以管理员身份启动一次程序并重新点一次「启用本机解锁」：
> - 请将程序安装/解压到管理员独占目录（如 `C:\Program Files\UnlockServer`），不要放在桌面、下载目录、D 盘等普通用户可写目录运行；更新时重新以管理员身份运行安装/启用步骤，并重启 Windows 让 LogonUI 加载新 Provider。当前程序未做 Authenticode 代码签名，出现未知发布者或签名异常提示请停止运行并向发布者确认。
> - 旧版 `UnlockPhone`（v1 `USP1`）升级时：先升级电脑端，再升级手机端并重新配对；旧版 `UnlockPhone-XXXX` / `02:55:4C` 绑定不会收到 v2 广播，应在 v2 手机配对完成后从设备列表移除或停用（否则在「需要全部设备都在附近」模式下会阻止解锁）。
> - 旧版 `local.cred` 会自动迁移到附加熵格式；迁移失败或凭据与当前账户不匹配时请重新填写 Windows 密码。
> - 旧版 `unlockserver.ini` 中的 `setting.base/us/pd/tlsspki`（旧 AES 密文/凭据）会自动迁移到 `C:\ProgramData\UnlockServer\secrets.dat` / `secrets.entropy` 并清理旧键（旧加密的 `ip/pt/address` 转为明文保留）。迁移失败或仅部分写入时界面会提示并尽量保留原 INI；请确认以管理员运行、检查机密文件权限后重试，必要时重新填写并保存远程密码。迁移完成前不要删除原 INI。
> - 重启 Windows 让 LogonUI 重新加载组件；否则旧的宽权限 ACL 或旧 Provider 仍然有效。
> - 配置、设备列表、机密、本机凭据、Provider 日志和应用日志均收紧为仅 SYSTEM/Administrators 可读；旧版本遗留日志可能尚未脱敏且不会自动删除，请管理员自行评估归档或清理。
> - 可用管理员 PowerShell 运行 `scripts\verify-ipc-acl.ps1` 检查 IPC 目录与文件权限；加 `-InstallDirectory <安装目录>` 可同时检查 `unlockserver.ini`、`devices.json` 与 `Logs`，加 `-ExtraPaths <路径...>` 可检查其他配置/日志路径。`scripts\test-ipc-acl.ps1` 可运行无需管理员的负向夹具测试。`scripts\collect-unlock-diagnostics.ps1` 需要管理员权限（非管理员退出码 2），只收集元数据/状态、脱敏日志和 ACL 信息，不收集原始 INI/JSON/机密/凭据内容。

## 下载

- GitHub：[Releases](https://github.com/zixing131/UnlockServer/releases)
- 历史蓝奏云：https://wwt.lanzouy.com/ieds50a0g7gf 密码 `52pj`

源码编译请打开 `UnlockServer.Wpf`（.NET Framework 4.8）。

生成便携包：`powershell -ExecutionPolicy Bypass -File scripts\package-portable.ps1`

校验便携包：`powershell -ExecutionPolicy Bypass -File scripts\verify-artifacts.ps1 -Zip dist\UnlockServer-<版本>-portable.zip`（或将 `-Zip` 换成 `-Directory dist\UnlockServer-<版本>-portable`）。

便携包只包含白名单运行文件、`使用说明.txt` 与 `SHA256SUMS.txt`（`使用说明.txt` 源文本在 `scripts\package-portable.ps1` 中维护），不包含 `unlockserver.ini`、`devices.json`、`local.cred`、日志或旧凭据；请安装到 `C:\Program Files\UnlockServer` 或其他管理员独占目录，不要解压到桌面/下载/D 盘等普通用户可写目录运行。当前包未做 Authenticode 代码签名，若出现未知发布者或签名异常提示请停止运行并向发布者确认。

使用可信安装脚本安装/升级（管理员 PowerShell）：

```powershell
powershell -ExecutionPolicy Bypass -File scripts\install-local.ps1 -SourceDir dist\UnlockServer-<版本>-portable
```

- `-SourceDir` 可指向 D1 便携包 stage（`dist\UnlockServer-<版本>-portable`）或解压后的便携包根目录；脚本需管理员权限，拒绝用户可写/非受信任安装目录以及含 `devices.json`/`unlockserver.ini`/`*.log`/凭据的源目录，存在 `SHA256SUMS.txt` 时校验源文件哈希。
- 默认安装到 `C:\Program Files\UnlockServer`（可用 `-InstallDir` 指定受信任根下的专用子目录且仅管理员可写；禁止等于 `Program Files`/`Windows` 根或 `System32`/`SysWOW64`/`Common Files` 等共享系统目录）；已有 `unlockserver.ini`、`devices.json`、密钥/日志不会被覆盖，只会把 ACL 收紧为仅 `SYSTEM/Administrators`；源文件先进入管理员独占暂存目录并校验 SHA-256，再经目标临时文件校验后替换，失败清理暂存/临时文件；目录 ACL 设为受保护 `SYSTEM/Administrators FullControl` + `Users ReadAndExecute`。`-PreserveExistingConfig` 仅用于显式声明保留已有配置，默认行为同样保留。
- 安装完成后以管理员启动 `UnlockServer.exe` 并重新启用本机解锁，重启 Windows 让 LogonUI 重新加载 Provider，再以管理员运行：`powershell -ExecutionPolicy Bypass -File scripts\verify-install-acl.ps1`（入口要求管理员权限，非管理员退出 2；检查安装目录 ACL/必需文件/配置日志管理员独占/计划任务 Action/Provider `InprocServer32`；失败退出 1，权限不足提示管理员运行退出 2）。`tests\install-acl.test.ps1` 可运行无需管理员的负向夹具测试。

## 使用要点

- 手表 / 手环请选 **BLE** 或 **全部**。搜不到时：断开与手机的蓝牙，打开可被发现或心率广播，或手动输入 MAC。
- 手机（`UnlockPhone`）请更新到 1.2.0 并在手机端「配对码」卡片设置设备名称（默认「解锁广播」，最多 20 字节 UTF-8），然后显示或复制配对码；电脑端「设备」页保持搜索，点击置顶的「解锁广播/待配对」设备（名称来自手机 `USPN`，缺失时回退默认「解锁广播」），在弹出的对话框输入 32 位配对码（可含 `-`/空格）并确认。配对成功后列表显示手机设置的名称（带「解锁广播」徽标），不再使用旧版 `UnlockPhone-XXXX` / `02:55:4C` 虚拟地址流程，也不要再在电脑端输入名称；列表上方可用「解锁广播」筛选只显示此类设备。配对码即密钥，不要在截图、聊天或日志中传播；旧版 v1 广播默认拒绝，仅可临时在 `unlockserver.ini` 的 `[setting]` 中设 `allowlegacyphonebeacon=1`（不推荐，完成配对后改回 `0`）。手机逻辑地址 `phone:<KeyId>` 不能建立 GATT 连接，不要勾选「保持连接」。`USP2` 需要两端时钟大致同步（约 ±5 秒内），过期的捕获广播会在约 10 秒后失效；但仍无法防止实时中继，请保留 Windows 登录密码。
- 信号阈值越接近 0 越强。想「更近才解锁」把阈值调大（例如 `-55`）。
- **滞后**避免在阈值附近反复锁/解锁；**信号丢失超时**决定多久没广播就不再显示 RSSI、不能据此解锁（默认 8 秒）。判「离开」另按设备类型等更久（BLE 30 秒、经典 20 秒），所以手环短暂静默不会误锁屏。
- **锁定 / 解锁延迟**是离开或进入后要持续多久才动作（解锁默认 3 秒）。
- 手环连着手机时电脑扫不到广播，可在设备卡片勾选「保持连接」让电脑主动维持 GATT 链路；该开关会抢占手环连接，手机 App 会同时断开。
- 锁屏时设备在附近，直接按 Enter 即可解锁。自动解锁开启时，倒计时开始的瞬间会合成一次鼠标上滑来露出锁屏磁贴；不想要这个动画就关掉「自动解锁」，改用 Enter 或「点击解锁」。
- 「不干预人工锁定」时，人工 Win+L 在启动后任意时刻（包括首次）都不会被自动解开；只有程序主动发出的软件锁屏（5 秒内收到系统锁屏事件确认）才可由自动解锁处理。
- 远程解锁默认 `protocolmode=legacy`（兼容未升级服务端，仅按本地会话状态判定，不能防响应重放/伪造）；服务端升级后建议在「解锁」页切换为 `v2`（校验 nonce/ts/ok，失败不降级）。远程 TLS 默认严格校验系统信任链与主机名，也可在「解锁」页填写 SPKI pin 固定自签证书公钥（仍校验证书有效期）。
- 「本机解锁失败时自动回退远程」默认关闭；远程解锁本身保留，本机解锁未启用/不可用时仍可用远程。锁屏点击等按会话寻址的解锁不会走远程。
- 远程/本机密码输入后按 Enter、移出输入框或点击按钮保存；密码框不回填已保存密码，状态文字会提示未保存/已保存/保存失败。配置、日志和机密文件仅管理员可读，日志已脱敏（旧日志可能未脱敏）；诊断收集脚本需管理员运行。

## 安全修复状态与暂缓项（2026-12-22）

A–D 子计划的修改点摘要见顶部清单，逐项实测结果、暂缓/接受项与未验证清单见 [`UnlockServer/docs/security-remediation-status.md`](UnlockServer/docs/security-remediation-status.md)。其中已记录、避免误认为遗漏的暂缓/残余项：

- Android 发布签名密钥强度、keystore 云同步位置与跨项目复用证书：暂缓（个人使用）；正式分发前必须更换高强度随机口令/独立密钥库并移出云同步。
- `package.ps1` 输出本机 keystore 路径/别名与 `.gitignore` 无扩展名密钥库模式：随签名密钥决定暂缓。
- Android Release 未启用 R8/混淆：低风险，暂不启用（无硬编码秘密；启用后需补 Compose/Keep 规则并回归）。
- 远程协议 v2 服务端升级：外部依赖，未在本仓库实施也未验证；服务端未升级前默认 `legacy` 兼容模式，不能防止响应重放/伪造。
- BLE 主动中继/RSSI/物理距离欺骗：单向广播无法彻底消除，请保留 Windows 登录密码，不把自动解锁当唯一防线；如需抗中继再评估 GATT 挑战应答/距离约束。
- 管理员/真机验证项（真实管理员 ACL/DPAPI/安装/任务/Provider 运行时/LogonUI、实机锁屏、远程服务端联调、Android 真机配对/BLE/通知/剪贴板/开机恢复、`WindowsServiceSmoke` 其余场景）未执行，均标注「未验证」，未执行前不代表通过。

常见限制：部分设备配对后不再广播，或连着手机时电脑扫不到，需要解除与手机的连接后再试。

## 更新

**v2.3.2**

- 修复远程桌面保持连接时，回本机“点击解锁”被后台误判为已解锁而忽略
- 锁屏指令与结果按会话隔离，只接受目标组件返回的同一请求认证结果
- 增加失败/超时反馈，远程与控制台连接切换后恢复扫描
- 本版需要同时更新主程序和凭据提供程序；更新后重启 Windows，让 LogonUI 重新加载组件

升级与实机验证见 [远程桌面解锁修复说明](docs/rdp-unlock-testing.md)。

**v2.3.1**

- 修复暂停自动锁屏结束后，倒计时与界面更新互相等待导致卡死
- 修复关闭搜索窗口会停止主监控扫描，经典 / BLE 过滤改为独立的列表筛选
- 蓝牙数据与界面模型隔离，每 500 毫秒合并刷新，避免广播积压后集中更新
- BLE 停止或持续静默时限频恢复；缓存枚举不再当作新信号，长时间无广播仍能判定离开
- 倒计时结束前重新检查设备与规则；快速启停不会留下重复监控循环

构建、验证结果与实机测试步骤见 [蓝牙稳定性回归说明](docs/bluetooth-stability-testing.md)。

**v2.3**

- 解锁倒计时只上滑一次，用来显示倒计时
- 解锁测试结束后恢复顶部状态
- 增加「有信号时仍锁屏」，以及锁屏上的「点击解锁」
- 顶部显示程序集版本号

**v2.2**

- 多设备绑定：任一设备靠近即可解锁（或要求全部在附近）
- 本机直接解锁：安装凭据提供程序后，不再依赖 FileManagerService
- 主界面改为「设备 / 解锁 / 规则」分页

**v2.1**

- BLE 以广播 RSSI 判断远近，不再用经典蓝牙 RFCOMM 连接测试当主依据
- 信号平滑、滞后区间、新鲜度超时（关机可锁屏）
- 设备列表支持全部扫描、已配对枚举、手动 MAC
- 解锁服务测试连接；仅锁屏时不必填服务器账号
- 开机自启改为最高权限、登录后延迟启动

**v2.0**

- WPF 重构

**v1.4**

- 锁屏 / 解锁超时
