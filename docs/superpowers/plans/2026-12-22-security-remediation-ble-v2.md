# C. BLE 认证广播 v2（UnlockPhone + UnlockServer 两端）

> 子计划，依赖并遵守 [安全修复索引](2026-12-22-security-remediation-index.md) 的全局约束、共享协议契约（§3）与覆盖矩阵。
> **执行进度文件（执行时创建）：** `docs/superpowers/plans/2026-12-22-security-remediation-ble-v2-ledger.md`
> **工作仓库：** `UnlockPhone`（`main`）+ `UnlockServer`（`liaocl`）；两端需同批交付，先完成 A/B 再执行本计划。

**Goal:** 将未认证的 `USP1` + 固定虚拟地址广播替换为 `USP2` 时间片 HMAC 认证广播，消除被动嗅探后的长期重放、任意伪造与固定 ID 长期追踪；配对密钥通过带外配对码一次性导入，手机端继续保持 legacy、不可连接广播，不新增运行时权限。

**Architecture:** 手机端用 Android Keystore 保护 16 字节配对密钥，前台广播服务每 5 秒时间片重算 `USP2` 载荷（魔数 + slot + 轮换 ID + 80-bit MAC）并重启 legacy advertising；Windows 端保存配对密钥到仅管理员可读的 DPAPI 密钥库，扫描到 `USP2` 时只在已配对密钥中按 ±1 时间片验证，验证通过后映射到稳定逻辑地址 `phone:<KeyId>` 参与现有在场/锁定逻辑；旧 `USP1` 默认忽略。

**Tech Stack:** Kotlin/JCA (`Mac.HmacSHA256`、`SecureRandom`)、Android Keystore AES/GCM、Android BLE `AdvertisingSet`；C# .NET Framework 4.8 (`HMACSHA256`、`CryptographicOperations.FixedTimeEquals` 不可用时用常量时间比较实现)、WinRT `BluetoothLEAdvertisementWatcher`；两端共享固定测试向量。

**Spec:** 本文件 + 索引 §3 共享协议契约 + `UnlockPhone/AGENTS.md` 协议硬约束。

---

## 固定测试向量（两端测试必须一致）

```text
key        = 000102030405060708090A0B0C0D0E0F (16 bytes, 配对码 "0001-0203-0405-0607-0809-0A0B-0C0D-0E0F")
KeyId      = 918ef2367d1ea6d9
slot 1000  = 55535032000003e85261261cac553d50a9771a91bdeb
slot 1001  = 55535032000003e9be9ba1233f24d244f1c734f6c718
```
（载荷为 22 字节：`USP2` + 4B slot 大端 + 4B rotatingId + 10B tag；逻辑地址分别为 `phone:918ef2367d1ea6d9`。）

---

## Global Constraints（本计划）

- 不得引入 Android `INTERNET`、位置、相机、存储权限；配对码由用户在 Windows 上手输/粘贴到输入框，手机端只展示。
- 密钥/配对码不得出现在日志、通知、崩溃信息、广播明文或 `devices.json` 中。
- 两端必须共用同一算法/域字符串/字节序；改其中一端必须同步改另一端与固定向量测试。
- 旧 `USP1` 默认关闭；任何 legacy 开关必须是显式配置并带警告，不能因 v2 验证失败而回退 v1。
- 版本/包名/ABI/签名规则改动的验证按 `UnlockPhone/AGENTS.md`；签名密钥事项按用户决定暂缓，但 `package.ps1 -Clean` 构建与验签流程不得被破坏。
- 实机 BLE 联调（真机 + Windows 实机）未执行前一律标「未验证」。

---

### Task C1: 协议 v2 纯实现与两端固定向量测试

**Files:**
- Create: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/core/PhoneBeaconProtocol.kt`
- Create: `UnlockPhone/app/src/test/java/com/liaocl/unlockphone/core/PhoneBeaconProtocolTest.kt`
- Create: `UnlockServer/UnlockServer.Wpf/Services/UnlockPhoneBeacon.cs`
- Modify: `UnlockServer/UnlockServer.Wpf/Services/UnlockPhoneAdvertisement.cs`（保留旧 `USP1` 解析，但标记为 legacy；不删除以免 legacy 开关测试丢失）
- Modify: `UnlockServer.Wpf/UnlockServer.Wpf.csproj`（加入 `UnlockPhoneBeacon.cs`）
- Modify: `tests/UnlockServer.RegressionTests/UnlockServer.RegressionTests.csproj`（链接 `UnlockPhoneBeacon.cs`）
- Modify: `tests/UnlockServer.RegressionTests/Program.cs`

**Interfaces（索引 §3 的落地签名）：**
```kotlin
object PhoneBeaconProtocol {
    const val COMPANY_ID = 0xFFFF
    const val SLOT_SECONDS = 5L
    const val PAYLOAD_LENGTH = 22
    val MAGIC: ByteArray = byteArrayOf(0x55, 0x53, 0x50, 0x32) // "USP2"

    fun slotAt(epochMillis: Long): Long
    fun nextSlotDelayMillis(epochMillis: Long): Long
    fun payload(key: ByteArray, slot: Long): ByteArray
    fun payloadForTime(key: ByteArray, epochMillis: Long): ByteArray
    fun verify(key: ByteArray, payload: ByteArray, epochMillis: Long): Long? // 命中返回 slot，否则 null
    fun encodePairingCode(key: ByteArray): String  // 大写 hex，每 4 字符可加 "-" 仅展示用
    fun decodePairingCode(text: String): ByteArray? // 忽略空白/连字符/大小写；仅接受 16 字节
}
```
```csharp
public static class UnlockPhoneBeacon
{
    public const ushort CompanyId = 0xFFFF;
    public const long SlotSeconds = 5;
    public const int PayloadLength = 22;
    public static readonly byte[] Magic; // 55 53 50 32

    public static long SlotAt(long unixMs);
    public static byte[] ExpectedPayload(byte[] key, uint slot); // 测试/向量用
    public static bool TryParse(byte[] payload, out uint slot, out byte[] rotatingId, out byte[] tag);
    public static bool TryVerify(byte[] key, byte[] payload, long nowUnixMs, out uint matchedSlot);
    public static bool TryParsePairingCode(string text, out byte[] key);
    public static string KeyId(byte[] key); // 16 hex lowercase
    public static string FormatPairingCode(byte[] key);
}
```

- [ ] **Step 1: 写失败测试（两端先写）**

Kotlin `PhoneBeaconProtocolTest.kt`：
```kotlin
// 固定向量：key 上述值，slot 1000/1001 -> exact hex；KeyId 918ef2367d1ea6d9
// payloadForTime 在 slot 边界/边界前 1ms 返回正确 slot 载荷
// 验证窗口：slot-1/0/+1 通过；slot-2/+2 拒绝；篡改任一字节、错误 key、错误长度/魔数拒绝
// decodePairingCode：含 "-"、空格、小写可解析；31/33 位或非 hex 返回 null
// nextSlotDelayMillis：返回 (0, 5000] 且下一 tick 落到下一时间片
```
C# `Program.cs` 用同一固定 hex 断言 `ExpectedPayload`/`TryVerify`/`KeyId`/`TryParsePairingCode`，并验证 `TryVerify` 窗口与拒绝条件。

Run:
```powershell
# UnlockPhone
.\gradlew.bat :app:testDebugUnitTest --console=plain
# UnlockServer
dotnet run --project ..\UnlockServer\tests\UnlockServer.RegressionTests -c Debug
```
Expected: 两端新用例 FAIL（类型/方法未实现）。

- [ ] **Step 2: 实现 Android 纯算法**

`PhoneBeaconProtocol`：
- 使用 `javax.crypto.Mac.getInstance("HmacSHA256")` + `SecretKeySpec(key, "HmacSHA256")`；域字符串严格为 ASCII `UnlockPhone-v2-id` / `UnlockPhone-v2-tag`；slot 4 字节大端；先算 `rotatingId`，再用 `MAGIC||slotBE||rotatingId`（12 字节）算 tag 前 10 字节；输出 22 字节。
- `verify`：检查长度/魔数，对允许 slot（`nowSlot-1, nowSlot, nowSlot+1`）重算并比较（`MessageDigest.isEqual`）；返回匹配 slot 或 null；`slot` 为 `Long` 但写入时取 `slot and 0xFFFFFFFFL`。
- `encodePairingCode` 返回 32 位大写 hex（展示时由 UI 每 4 位加 `-`）；`decodePairingCode` 去除 `-`/空白/冒号等下划线? **只允许** `-` 和空白分隔，其余字符必须为 hex；长度必须 32 hex；大小写不敏感。

- [ ] **Step 3: 实现 C# 算法**

`UnlockPhoneBeacon` 使用 `HMACSHA256`；常量时间字节比较（`FixedTimeEquals` 不可用则固定长度循环异或累积）；`TryParse` 拒绝 null/长度不符/魔数不符；`TryVerify` 遍历 `nowSlot-1..nowSlot+1`；`TryParsePairingCode` 去除 `-`/空白并仅接受 hex，长度必须恰好为 32 个 hex 字符（16 字节）。

- [ ] **Step 4: 两端测试通过**

Run:
```powershell
.\gradlew.bat :app:testDebugUnitTest --console=plain   # 在 UnlockPhone
dotnet run --project tests\UnlockServer.RegressionTests -c Debug   # 在 UnlockServer
```
Expected: 全部 `PASS`，固定向量完全一致；记录输出到 ledger。

- [ ] **Step 5: 更新 ledger**

---

### Task C2: Android 配对密钥存储与配对码界面

**Files:**
- Create: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/core/BeaconKeyStore.kt`（或 `service/BeaconKeyStore.kt`，按现有目录归属）
- Modify: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/ui/UnlockPhoneScreen.kt:195-208`（移除虚拟地址复制卡片，改为配对码卡片）
- Modify: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/core/Models.kt`（`virtualMac` 保留仅兼容旧 SharedPreferences 解码，注释标记弃用；不新增网络/相机字段）
- Modify: `UnlockPhone/app/src/main/res/values/strings.xml`（新增配对码文案；移除/替换虚拟地址提示）
- Create: `UnlockPhone/app/src/test/java/com/liaocl/unlockphone/core/PairingCodeDisplayTest.kt`（纯格式化/校验测试）

**Interfaces:**
```kotlin
object BeaconKeyStore {
    const val PREFS_NAME = "unlockphone_beacon"
    fun loadOrNull(context: Context): ByteArray?
    fun ensureKey(context: Context): ByteArray // 不存在则 SecureRandom 16B 生成并用 Android Keystore AES/GCM 加密存储
    fun save(context: Context, key: ByteArray) // 仅接受 16B
    fun clear(context: Context) // 仅用于用户确认重置配对；不自动调用
}
```
- Android Keystore：alias `unlockphone_beacon_key_v1`；AES/GCM/NoPadding；每次加密生成新 IV，存储 `Base64(iv || ciphertext)` 于私有 SharedPreferences；不记录密钥/IV/明文；若解密失败（密钥被清除/备份恢复）返回 null 并允许用户重新生成（旧密钥失效需在电脑重新配对，界面提示）。
- 不做 Android 备份（`allowBackup=false` 已存在）；不把配对码放进日志/通知/剪贴板默认动作。

- [ ] **Step 1: 写失败测试/编译检查**

纯 Kotlin 测试格式化函数：`formatPairingCode(key)` 输出 `XXXX-XXXX-...` 8 组，解码去除分隔后可还原；`decodePairingCode` 非法输入返回 null。Android Keystore 分支用真机冒烟（模拟器无 Keystore 硬件的部分行为差异标注）。

Run: `.\gradlew.bat :app:testDebugUnitTest --console=plain`
Expected: FAIL（新类型/函数缺失）。

- [ ] **Step 2: 实现密钥库与界面**

- `BeaconKeyStore` 实现上述接口；KeyStore 操作放在 try/catch 中，失败返回 null/抛可读异常给 UI；不打印敏感异常内容。
- `UnlockPhoneScreen`：
  - 删除 `onCopyAddress` 与 `settings.virtualMac` 展示/复制操作；
  - 新增「配对码」卡片：默认显示 `••••••••`，点击「显示配对码」才显示 `PhoneBeaconProtocol.encodePairingCode(key)` 分组文本；30 秒后自动隐藏（`LaunchedEffect(show)`）；点击「重新生成」需二次确认（会要求电脑重新配对，且不能泄露旧 key）。
  - 首次进入/服务启动时调用 `BeaconKeyStore.ensureKey(context)`；界面显示“请把配对码一次性输入电脑端 UnlockServer 的「配对解锁广播」”。
  - 配对码不提供复制按钮（避免剪贴板泄露；如未来提供，需标 `EXTRA_IS_SENSITIVE`）。
- 更新 `strings.xml`；文案提示配对码就是密钥，不要拍照/发给他人。

- [ ] **Step 3: 跑测试与构建**

Run:
```powershell
.\gradlew.bat :app:testDebugUnitTest :app:assembleDebug :app:lintDebug --console=plain
```
Expected: 单测全部 `PASS`，构建成功，lint 无新 error；记录到 ledger。

- [ ] **Step 4: 更新 ledger**

---

### Task C3: Android 广播服务改为时间片 v2 并移除 v1 默认广播

**Files:**
- Modify: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/service/PhoneAdvertiser.kt`
- Modify: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/service/BleBroadcastService.kt`
- Modify: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/service/BroadcastCoordinator.kt`（如启动前需要确保 key）
- Modify: `UnlockPhone/app/src/main/java/com/liaocl/unlockphone/service/BroadcastRuntime.kt` / `Models.kt`（如运行时状态需要显示“未配对/缺少密钥”）
- Modify: `UnlockPhone/app/src/test/java/com/liaocl/unlockphone/core/...`（nextSlotDelay 纯测试可复用 C1）
- 不改 `BroadcastTuning.kt` 的间隔/功率映射；不加新权限。

**Interfaces:**
```kotlin
class PhoneAdvertiser(...) {
    fun start(payload: ByteArray, powerMode: PowerMode, slot: Long)
    fun isAdvertisingFor(payload: ByteArray, powerMode: PowerMode, slot: Long): Boolean
    fun stop()
}
```
- `AdvertiseData` 只放 Manufacturer Data：`PhoneBeaconProtocol.COMPANY_ID` + `payload`（22 字节），`setIncludeDeviceName(false)`, `setIncludeTxPowerLevel(false)`；`AdvertisingSetParameters` 保持 legacy/connectable=false/scannable=false + `BroadcastTuning` 间隔与功率。
- `BleBroadcastService` 新增 slot 调度：
  - 启动广播前 `val key = BeaconKeyStore.loadOrNull(this) ?: run { 记录错误/通知，不广播； }`；
  - 计算当前 slot 载荷并启动；用 `Handler`/协程在 `PhoneBeaconProtocol.nextSlotDelayMillis(System.currentTimeMillis()) + 50` 后刷新，刷新时若仍启用且时间片变化则用同一 key 计算新载荷并调用 `advertiser.start(newPayload, powerMode, newSlot)`（内部 stop/start；回调用实例相等判断忽略旧回调）。
  - 10 秒看门狗 `reconcile()` 保留，并在每次 `reconcile` 中校验当前 slot/载荷，遗漏刷新时补一次；蓝牙重开/换档位/服务重启仍走现有逻辑。
  - 不因切换时间片触发频繁 UI 差量/通知更新；通知内容不包含配对码/KeyId。
- 移除 `AdvertisingPayload.manufacturerData(mac)` 在广播路径的所有调用（保留旧类供 legacy 测试/工具）。

- [ ] **Step 1: 写时间片/状态测试或先编译失败**

对 `nextSlotDelayMillis` 的边界测试在 C1 已覆盖；在 `BleBroadcastService` 相关纯函数可加 JVM 测试（若逻辑在 Android 组件中不可单测，则把 slot 计算抽到 `PhoneBeaconProtocol` 并测试）。

Run: `.\gradlew.bat :app:testDebugUnitTest --console=plain`
Expected: 更新后的测试 FAIL（旧 `PhoneAdvertiser.start(AppSettings)` 不匹配）。

- [ ] **Step 2: 实现**

按上述接口修改；注意 `BroadcastCoordinator.updateSettings` 不应在未加载 key 时启动广播；服务销毁时取消 slot 任务；`stop()` 释放 callback 引用（现有模式保持）。

- [ ] **Step 3: 跑 Android 测试/构建/lint**

Run:
```powershell
.\gradlew.bat :app:testDebugUnitTest :app:assembleDebug :app:lintDebug --console=plain
```
Expected: 通过且 lint 无新 error；记录。

- [ ] **Step 4: 真机冒烟（未验证则标记）**

安装 Debug APK 到 Android 真机：显示配对码；启用广播后用 BLE 扫描工具确认 Manufacturer Data 以 `55535032` 开头、长度 22 字节、每 5 秒载荷变化、无固定 `02:55:4C` 虚拟地址字段；锁屏/息屏/蓝牙开关后恢复；记录「实测/未验证」。

- [ ] **Step 5: 更新 ledger**

---

### Task C4: Windows 密钥库、配对入口、验证器与蓝牙集成

**Files:**
- Create: `UnlockServer.Wpf/Services/PhoneKeyStore.cs`
- Create: `UnlockServer.Wpf/Services/PhoneBeaconVerifier.cs`
- Modify: `UnlockServer.Wpf/Services/BluetoothService.cs:579-644,1118-1145`（广播接收与 Upsert）
- Modify: `UnlockServer.Wpf/Services/UnlockPhoneAdvertisement.cs`（legacy 解析保留，标注仅 legacy）
- Modify: `UnlockServer.Wpf/Models/BoundDevice.cs:30-46,87-94`（`PhoneKeyId`/协议识别，`NormalizedAddress` 对 `phone:` 原样返回）
- Modify: `UnlockServer.Wpf/Models/AppSettings.cs`（`AllowLegacyPhoneBeacon` 默认 false）
- Modify: `UnlockServer.Wpf/Services/ConfigService.cs`（读写 `allowlegacyphonebeacon`；设备列表仍存 `devices.json`，不含密钥）
- Modify: `UnlockServer.Wpf/ViewModels/DeviceListViewModel.cs`（新增 `PairPhoneBeaconCommand`/`TryPairPhoneBeacon(label, code, out error)`；搜索文案更新）
- Modify: `UnlockServer.Wpf/Views/DeviceListWindow.xaml`、`Views/DeviceListWindow.xaml.cs`、`Views/MainWindow.xaml.cs`、`ViewModels/MainViewModel.cs`（配对对话框/按钮：名称 + 配对码输入 → 保存密钥库并加入绑定设备；错误提示不回显配对码）
- Modify: `UnlockServer.Wpf/Utils/UnlockManager.cs`（保持连接/连接只针对真实 MAC，`phone:` 逻辑地址不尝试 GATT）
- Modify: `UnlockServer.Wpf/Services/IBluetoothService.cs`（如增加 `ReloadPhoneKeys`）
- Modify: `tests/UnlockServer.RegressionTests/UnlockServer.RegressionTests.csproj`、`PlatformDoubles.cs`、`Program.cs`

**Interfaces:**
```csharp
public sealed class PairedPhone
{
    public string KeyId { get; set; }   // 16 hex
    public string Label { get; set; }
    public byte[] Key { get; set; }     // 16 bytes, never serialized to devices.json/日志
}

public sealed class PhoneKeyStore
{
    // %ProgramData%\UnlockServer\phone-keys.dat（DPAPI + A 的目录保护熵；仅 SYSTEM/Administrators 可读写）
    public IReadOnlyList<PairedPhone> LoadAll();
    public bool TryAdd(string label, string pairingCode, out PairedPhone phone, out string error);
    public bool TryAddKey(string label, byte[] key, out PairedPhone phone, out string error); // 测试/内部
    public bool Remove(string keyId);
    public void SaveAll(IEnumerable<PairedPhone> phones);
}

public sealed class PhoneBeaconVerifier
{
    public PhoneBeaconVerifier(IEnumerable<PairedPhone> phones);
    public void Replace(IEnumerable<PairedPhone> phones);
    public bool TryMatch(byte[] manufacturerPayload, long nowUnixMs, out PairedPhone phone, out uint slot);
}
```
- 密钥存储：密钥库文件与 `secrets.dat` 分开（避免与远程凭据耦合），文件用 `IpcSecurity.EnsureAdminOnlyDirectory` + 原子写 + `RestrictFileToAdmins`；DPAPI/熵实现复用 B 的 `IDataProtector` 或同样的 `SecretStore` 模式；解析 JSON 校验 hex 长度/KeyId 与 key 匹配（防手动篡改导致错误配对）；损坏时拒绝加载并提示重新配对，不返回空集合伪装无设备。
- 配对入口：`DeviceListViewModel.TryPairPhoneBeacon(label, code, out error)`：
  - 解码配对码（C1）→ 32 hex / 16B；失败提示“配对码应为 32 位十六进制（可含 - 分隔）”；
  - 查重 KeyId；保存 `PairedPhone`；创建/更新 `BoundDevice { Name=label, Address="phone:"+keyId, BluetoothType=2, Enabled=true, MaintainConnection=false }`；通知 BluetoothService 重载密钥；保存设置；UI 不显示密钥/完整配对码；
  - 移除设备时同步移除密钥（二次确认；删除后该手机无法再被验证）。
- `BluetoothService.AdvWatcher_Received`：
  - 遍历 `advertisement.ManufacturerData` 中 CompanyId==0xFFFF 的项，先复制 `byte[] data`：
    - 若 `data` 以 `USP2`（4 字节）开头：只走 `PhoneBeaconVerifier.TryMatch(data, nowUnixMs, out phone, out slot)`；成功 → `address = "phone:"+phone.KeyId`, `name = phone.Label`, `isUnlockPhone=true`；失败 → **忽略该包**（不要落到 v1 或真实随机地址解析）；`CompanyId` 必须仍为 0xFFFF。
    - 否则若 `AllowLegacyPhoneBeacon==false`：忽略 `USP1`；为 true 时才调用旧 `UnlockPhoneAdvertisement.TryParse`，保持旧行为并打一次“legacy 未认证广播已启用”警告日志。
  - 同一广播包含多条 Manufacturer Data 时，按“发现任一合法 v2 即命中；发现 USP2 但验证失败不得降级”处理；不把未验证的广播地址送入 `Upsert`。
  - `isUnlockPhone` 标记保持；`Upsert` 的逻辑地址 `phone:` 正常更新 RSSI/LastSeen。
- `UnlockManager`/`BluetoothService` 对所有 `Address.StartsWith("phone:", OrdinalIgnoreCase)` 或 `IsUnlockPhone` 的虚拟/逻辑地址跳过 GATT/保持连接；`BoundDevice.NormalizedAddress` 不对 `phone:` 做 MAC 规范化；`DeviceList` 搜索/置顶逻辑按 `IsUnlockPhone` 适配。
- 旧版 `USP1` 兼容开关只存在于 INI/配置模型（默认 false），不提供普通 UI 开关；README 说明其不安全。

- [ ] **Step 1: 写失败测试**

在 `Program.cs` 增加（纯验证器/设备状态）：
```csharp
// PhoneBeaconVerifier: 固定向量 slot 1000 在 now=1000*5000+1000ms 时命中 phone:918ef2367d1ea6d9/label；
// 错误 key、篡改 tag、now 对应 slot 超出 ±1、旧 USP1 payload 默认不命中。
// 解析分支：USP2 未知 key 的载荷不会回退解析为 USP1/真实地址（抽 pure helper 测试）。
// UnlockManager：Address="phone:..." 且 MaintainConnection=true 的设备不会加入 BluetoothService.Maintained 或调用连接。
// BoundDevice JSON 序列化结果不含 Key/配对码（只含 Address/Name 等）。
```
Run: `dotnet run --project tests\UnlockServer.RegressionTests -c Debug`
Expected: 新用例 FAIL。

- [ ] **Step 2: 实现密钥库/验证器/服务集成/UI**

按上述接口实现；`PhoneKeyStore` 的 DPAPI 测试用替身 protector 路径（或只测 codec/KeyId 校验）；真实 DPAPI/ACL 管理员实测。
- `MainViewModel.SaveSettings`/`ConfigService.SaveDevices` 保存后调用 `BluetoothService.ReloadPhoneKeys()`（或由 `PhoneKeyStore` 变更事件触发）。
- UI 布局仅新增必要控件；保持现有 Compose/WPF 设计风格（WPF 现有 `MessageDialog` 等）。

- [ ] **Step 3: 运行测试、构建与回归**

Run:
```powershell
dotnet run --project tests\UnlockServer.RegressionTests -c Debug
powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release -WithProvider
powershell -ExecutionPolicy Bypass -File scripts\verify-ipc-acl.ps1  # 管理员
```
Expected: 回归全部 `PASS`（含原 UnlockPhone 解析/设备列表优先用例更新后通过），构建成功；管理员验证 `phone-keys.dat` 仅 SYSTEM/Administrators 可读写且无明文 KeyId? KeyId 非秘密但密钥密文受保护。

- [ ] **Step 4: 更新 ledger**

---

### Task C5: 默认拒绝 v1、文档迁移与端到端验证清单

**Files:**
- Modify: `UnlockPhone/README.md`（协议 v2、配对步骤、权限/WiFi/无网络说明、删除虚拟地址复制流程、残余中继风险、安全提示）
- Modify: `UnlockPhone/AGENTS.md`（协议硬约束由 `USP1`+虚拟地址更新为 `USP2`+KeyId/配对码；保留 `BroadcastTuning` 约束；打包验证要求）
- Modify: `UnlockServer/README.md:11-24,43-49,60-70`（修改点：BLE v2 配对、v1 默认拒绝、`USP2` 解析、测试向量；使用说明配对步骤）
- Modify: `tests/UnlockServer.RegressionTests/Program.cs`（覆盖 v1 默认拒绝、v2 正常、旧设备不误报）
- Modify: `UnlockPhone/README.md` 已执行验证/未验证项按真实结果更新（未做真机不能写通过）

- [ ] **Step 1: 确认 fail-closed 行为**

代码检查/测试：
- `AllowLegacyPhoneBeacon` 默认 false；旧 `USP1` 广播在默认配置下不会生成 `IsUnlockPhone` 设备、不会参与在场/解锁；
- `PhoneAdvertiser` 不再使用 `settings.virtualMac` 生成广播；`AdvertisingPayload.manufacturerData(mac)` 无生产调用（`grep`/`Select-String` 证据）；
- `UnlockPhone` 的 `virtualMac` 不再显示/复制/用于广播；`UnlockServer` 搜索提示/README 不再把虚拟地址当推荐配对方式。

Run:
```powershell
Select-String -Path UnlockPhone\app\src\main\java\com\liaocl\unlockphone\**\*.kt -Pattern 'virtualMac|manufacturerData'
Select-String -Path UnlockServer\UnlockServer.Wpf\**\*.cs -Pattern 'UnlockPhoneAdvertisement\.TryParse|AllowLegacyPhoneBeacon'
```
Expected: 只剩兼容字段/legacy 开关/测试引用，不存在生产默认 v1 广播或解析。

- [ ] **Step 2: 更新文档与修改点清单**

按 `UnlockServer/AGENTS.md` 与 `UnlockPhone/AGENTS.md`：
- 记录配对流程：手机显示配对码 → 电脑「设备」页「配对解锁广播」输入名称与配对码 → 保存后扫描验证；
- 说明 `USP2` 载荷长度/时间片/验证窗口、v1 默认拒绝、时钟同步容差、残余中继风险、多设备可共享同一配对码；
- 记录 Android 无新权限/无网络；说明升级顺序：先更新电脑端（含 v2 支持），再更新手机端并配对；必要时可临时在 INI 开启 `AllowLegacyPhoneBeacon=1`（不推荐，配对完成后关闭）；
- 更新测试命令和真机验证状态。

- [ ] **Step 3: 全量构建与测试**

Run（UnlockPhone）:
```powershell
.\gradlew.bat :app:testDebugUnitTest :app:assembleDebug :app:lintDebug --console=plain
.\package.ps1 -Clean   # 仅在发布/打包相关改动需要时执行；签名配置保持本地忽略
```
Run（UnlockServer）:
```powershell
dotnet run --project tests\UnlockServer.RegressionTests -c Debug
powershell -ExecutionPolicy Bypass -File scripts\test-provider-protocol.ps1
powershell -ExecutionPolicy Bypass -File scripts\build-wpf.ps1 -Configuration Release -WithProvider
```
Expected: 全部退出码 0；`package.ps1` 输出 ABI/签名/SHA256（若执行）；记录到 ledger。

- [ ] **Step 4: 实机端到端清单（执行后逐项记录，否则标未验证）**

1. Android 真机配对码显示/隐藏；Windows 输入配对码添加设备成功，输入错误/重复码提示正确。
2. Windows 设备列表出现用户填写的标签（不是固定 `UnlockPhone-XXXX`/虚拟地址），未配对设备广播不出现。
3. 真机每 5 秒时间片改变载荷，Windows RSSI 更新/自动解锁与之前功能一致（省电/均衡/灵敏三档待机恢复、蓝牙重开、时间段外停广播）。
4. 抓取一次当前时间片载荷，用 BLE 外设/脚本在 `slot±2` 之后重放：Windows 忽略；使用错误密钥/篡改 tag 广播忽略。
5. 旧版 APK（v1 广播）在默认配置下不触发现场判定/解锁；显式 `AllowLegacyPhoneBeacon=1` 时可被识别并有警告（测试后恢复默认）。
6. 主动中继无法通过功能测试证明安全，文档保留残余风险提示。

- [ ] **Step 5: 更新 ledger 与交付摘要**

不提交；记录两端改动、测试输出、真机验证项状态与残余风险。
