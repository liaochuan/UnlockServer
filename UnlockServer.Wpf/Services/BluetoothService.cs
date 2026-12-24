using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using UnlockServer.Models;
using UnlockServer;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Enumeration;
using Windows.Foundation.Metadata;
using Windows.Security.Cryptography;
using InTheHand.Net.Sockets;

namespace UnlockServer.Services
{
    /// <summary>
    /// 设备发现：DeviceWatcher + BLE 广播扫描 + 已配对枚举。
    /// 蓝牙类型 0=全部, 1=经典, 2=BLE。
    /// </summary>
    public class BluetoothService : IBluetoothService, IDisposable
    {
        private static readonly string[] RequestedProperties =
        {
            "System.Devices.Aep.DeviceAddress",
            "System.Devices.Aep.IsConnected",
            "System.Devices.Aep.IsPaired",
            SignalStrengthProperty,
            "System.ItemNameDisplay"
        };

        private const string SignalStrengthProperty = "System.Devices.Aep.SignalStrength";
        private const string LastSeenProperty = "System.Devices.Aep.Bluetooth.LastSeenTime";
        private const string DeviceAddressProperty = "System.Devices.Aep.DeviceAddress";
        private const string IsPairedProperty = "System.Devices.Aep.IsPaired";
        private const string IsConnectedProperty = "System.Devices.Aep.IsConnected";
        private const string BluetoothClassicId = "(System.Devices.Aep.ProtocolId:=\"{e0cbf06c-cd8b-4647-bb8a-263b43f0f974}\")";
        private const string BluetoothLEId = "(System.Devices.Aep.ProtocolId:=\"{bb7bb05e-5972-42b5-94fc-76eaa7084d49}\")";

        private const int DeviceTimeoutSeconds = 45;

        private static readonly BluetoothService _shared = new BluetoothService();
        public static BluetoothService Shared => _shared;

        private DeviceWatcher _classicWatcher;
        private DeviceWatcher _leWatcher;
        private BluetoothLEAdvertisementWatcher _advWatcher;
        private readonly ConcurrentDictionary<string, BluetoothDeviceModel> _devices;
        // Replace the whole set when bindings change so scans never see a half-updated list.
        private volatile HashSet<string> _pinned = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, BluetoothLEDevice> _heldLe =
            new ConcurrentDictionary<string, BluetoothLEDevice>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, BluetoothDevice> _heldClassic =
            new ConcurrentDictionary<string, BluetoothDevice>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, byte> _leConnections =
            new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, byte> _classicConnections =
            new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        // 按设备保持 GATT 连接：让“已连接”成为稳定在场证据。
        private readonly ConcurrentDictionary<string, GattSession> _gattSessions =
            new ConcurrentDictionary<string, GattSession>(StringComparer.OrdinalIgnoreCase);
        private volatile HashSet<string> _maintained = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, byte> _sessionPending =
            new ConcurrentDictionary<string, byte>(StringComparer.OrdinalIgnoreCase);
        private readonly ConcurrentDictionary<string, bool> _sessionActive =
            new ConcurrentDictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private readonly object _scanLock = new object();
        private readonly System.Timers.Timer _cleanupTimer;
        private readonly System.Timers.Timer _keepAliveTimer;
        private int _bluetoothType = 2;
        private bool _isDisposed;
        private int _scanUsers;
        private int _discoveryUsers;
        private volatile int _scanGeneration;
        private readonly PhoneKeyStore _phoneKeyStore = new PhoneKeyStore();
        private readonly PhoneBeaconVerifier _phoneBeaconVerifier = new PhoneBeaconVerifier(null);
        // 按原始 BLE 地址缓存 USP2 主广播与 USPN scan response，供 WinRT 分开上报两类事件时合并。
        private sealed class PhoneAdvertisementHistory
        {
            public byte[] Payload;
            public long PayloadAtMs;
            public string Name;
            public long NameAtMs;
            public long? RejectedLogAtMs;
        }
        private readonly Dictionary<ulong, PhoneAdvertisementHistory> _phoneAdvertisementHistory =
            new Dictionary<ulong, PhoneAdvertisementHistory>();
        private const long PhonePayloadCacheMs = 10000;
        private const long PhoneNameCacheMs = 30000;
        private volatile bool _allowLegacyPhoneBeacon;
        private volatile bool _phoneKeyLoadFailed;
        private int _legacyPhoneBeaconWarningLogged;
        private int EffectiveBluetoothType => _discoveryUsers > 0 ? 0 : _bluetoothType;
        private long _lastAdvertisement = NoTimestamp;
        private long _lastWatcherActivity = NoTimestamp;
        private long _startedAt = NoTimestamp;
        private long _lastAdvRestart = NoTimestamp;
        private long _lastWatcherRestart = NoTimestamp;
        private long _lastPinnedAttach = NoTimestamp;
        private long _lastSessionRetry = NoTimestamp;
        private long _holdUntil = NoTimestamp;
        private long _stallSince = NoTimestamp;
        private int? _pinnedAttachGeneration;
        private bool _attachPinnedAgain;
        private const long NoTimestamp = long.MinValue;
        private const int StallHoldSeconds = 12;
        private const int RecoveryIntervalSeconds = 30;
        private const int ScanSilenceThresholdSeconds = 20;

        public bool IsScanning { get; private set; }

        /// <summary>0=全部 1=经典 2=BLE</summary>
        public int BluetoothType
        {
            get => _bluetoothType;
            set
            {
                lock (_scanLock)
                {
                    var oldType = EffectiveBluetoothType;
                    _bluetoothType = value;
                    if (IsScanning && oldType != EffectiveBluetoothType)
                        SyncWatchers();
                }
            }
        }

        public event EventHandler<BluetoothDeviceModel> DeviceDiscovered;
        public event EventHandler<BluetoothDeviceModel> DeviceUpdated;
        public event EventHandler<string> DeviceLost;
        /// <summary>已配对手机通过 USPN 上报的新名称（逻辑地址 phone:&lt;KeyId&gt;，新名称）。</summary>
        public event Action<string, string> PhoneNameChanged;

        public BluetoothService()
        {
            _devices = new ConcurrentDictionary<string, BluetoothDeviceModel>(StringComparer.OrdinalIgnoreCase);
            _cleanupTimer = new System.Timers.Timer(5000);
            _cleanupTimer.Elapsed += CleanupTimer_Elapsed;
            _keepAliveTimer = new System.Timers.Timer(3000);
            _keepAliveTimer.Elapsed += KeepAliveTimer_Elapsed;
            ReloadPhoneKeys();
        }

        public bool AllowLegacyPhoneBeacon
        {
            get => _allowLegacyPhoneBeacon;
            set
            {
                _allowLegacyPhoneBeacon = value;
                if (value) WarnLegacyPhoneBeaconOnce();
            }
        }

        public bool PhoneKeyLoadFailed => _phoneKeyLoadFailed;

        /// <summary>
        /// 重新加载手机认证广播密钥库；读取/解析失败时清空已加载密钥并 fail closed 忽略全部 USP2。
        /// </summary>
        public void ReloadPhoneKeys()
        {
            try
            {
                _phoneBeaconVerifier.Replace(_phoneKeyStore.LoadAll());
                _phoneKeyLoadFailed = false;
            }
            catch (Exception ex)
            {
                _phoneBeaconVerifier.Replace(null);
                _phoneKeyLoadFailed = true;
                LogHelper.WriteLine("加载手机配对密钥失败，已拒绝认证广播: " + ex.GetType().Name);
            }
            if (_allowLegacyPhoneBeacon) WarnLegacyPhoneBeaconOnce();
        }

        private void WarnLegacyPhoneBeaconOnce()
        {
            if (Interlocked.Exchange(ref _legacyPhoneBeaconWarningLogged, 1) == 0)
                LogHelper.WriteLine("legacy 未认证广播已启用：USP1 固定虚拟地址广播不抗伪造/重放，仅作临时兼容");
        }

        public bool IsAdvertisementAlive
        {
            get
            {
                if (HasConnectedPinned()) return true;
                // Device enumeration metadata is not proof that BLE advertisements are arriving.
                var newest = EffectiveBluetoothType == 1 ? _lastWatcherActivity : _lastAdvertisement;
                if (newest == NoTimestamp)
                    newest = _startedAt;
                return ElapsedSeconds(newest) <= ScanSilenceThresholdSeconds;
            }
        }

        public bool IsRefreshing => Stopwatch.GetTimestamp() < _holdUntil;

        public int ScanSilenceSeconds
        {
            get
            {
                var from = _lastAdvertisement != NoTimestamp ? _lastAdvertisement : _startedAt;
                return (int)Math.Min(int.MaxValue, ElapsedSeconds(from));
            }
        }

        /// <summary>绑定设备不会被超时清理</summary>
        public void PinAddress(string address)
        {
            var n = BluetoothDiscover.NormalizeAddress(address);
            if (string.IsNullOrEmpty(n)) return;
            lock (_scanLock)
                PinAddresses(_pinned.Append(n));
        }

        public void PinAddresses(IEnumerable<string> addresses)
        {
            lock (_scanLock)
            {
                _pinned = new HashSet<string>(
                    (addresses ?? Enumerable.Empty<string>()).Select(BluetoothDiscover.NormalizeAddress)
                        .Where(n => !string.IsNullOrEmpty(n)),
                    StringComparer.OrdinalIgnoreCase);
                ReleaseUnpinnedHolds();
                AttachPinnedDevices();
            }
        }

        /// <summary>
        /// 需要保持 GATT 连接的地址（与绑定设备的「保持连接」开关同步）。
        /// 默认空集合，关闭时不改变原有广播检测行为。
        /// </summary>
        public void SetMaintainedAddresses(IEnumerable<string> addresses)
        {
            var next = new HashSet<string>(
                (addresses ?? Enumerable.Empty<string>()).Select(BluetoothDiscover.NormalizeAddress)
                    .Where(n => !string.IsNullOrEmpty(n) && !BoundDevice.IsNonConnectablePhoneAddress(n)),
                StringComparer.OrdinalIgnoreCase);
            var same = next.SetEquals(_maintained);
            _maintained = next;

            foreach (var address in _gattSessions.Keys.ToArray())
            {
                if (!next.Contains(address))
                    ReleaseGattSession(address);
            }

            if (!same)
                LogHelper.WriteLine($"保持连接设备: {(next.Count == 0 ? "无" : string.Join(", ", next.Select(LogRedactor.MaskAddress)))}");

            foreach (var address in next)
                StartGattSession(address);
        }

        public bool IsAddressConnected(string address)
        {
            if (!IsConnectableAddress(address)) return false;
            var n = BluetoothDiscover.NormalizeAddress(address);
            return !string.IsNullOrEmpty(n) && IsConnected(n);
        }

        private static bool IsConnectableAddress(string address)
        {
            return !string.IsNullOrWhiteSpace(address) && !BoundDevice.IsNonConnectablePhoneAddress(address);
        }

        private bool IsConnected(string n)
        {
            if (!IsConnectableAddress(n)) return false;
            if (!IsScanning) return false;
            if (_heldLe.TryGetValue(n, out var le))
            {
                try
                {
                    if (le.ConnectionStatus == BluetoothConnectionStatus.Connected)
                        return true;
                }
                catch { }
            }
            else if (_leConnections.ContainsKey(n)) return true;

            if (_heldClassic.TryGetValue(n, out var classic))
            {
                try
                {
                    if (classic.ConnectionStatus == BluetoothConnectionStatus.Connected)
                        return true;
                }
                catch { }
            }
            else if (_classicConnections.ContainsKey(n)) return true;
            return false;
        }

        /// <summary>该传输上已持有对象报告的链路状态。扫描事件不能覆盖这里的真实连接。</summary>
        private bool IsHeldConnected(string n, string type)
        {
            if (string.IsNullOrEmpty(n)) return false;
            if (type == "BLE")
                return _heldLe.TryGetValue(n, out var le) && IsLeConnected(le);
            return _heldClassic.TryGetValue(n, out var classic) && IsClassicConnected(classic);
        }

        private static bool IsLeConnected(BluetoothLEDevice device)
        {
            if (device == null) return false;
            try { return device.ConnectionStatus == BluetoothConnectionStatus.Connected; }
            catch { return false; }
        }

        private static bool IsClassicConnected(BluetoothDevice device)
        {
            if (device == null) return false;
            try { return device.ConnectionStatus == BluetoothConnectionStatus.Connected; }
            catch { return false; }
        }

        // A bounded presence grace, not the watchdog's retry condition. Silence
        // may mean the last device really left; recovery continues after grace ends.
        public bool LooksLikeScanStall()
        {
            lock (_scanLock)
            {
                if (HasConnectedPinned())
                {
                    ClearStall();
                    return false;
                }

                if (IsAdvertisementAlive)
                {
                    ClearStall();
                    return IsRefreshing;
                }

                if (_stallSince == NoTimestamp)
                    _stallSince = Stopwatch.GetTimestamp();

                return ElapsedSeconds(_stallSince) < StallHoldSeconds;
            }
        }

        private void ClearStall()
        {
            _stallSince = NoTimestamp;
        }

        private void NoteWatcherActivity()
        {
            _lastWatcherActivity = Stopwatch.GetTimestamp();
        }

        public void AddScanUser(bool discovery = false)
        {
            lock (_scanLock)
            {
                if (_isDisposed) throw new ObjectDisposedException(nameof(BluetoothService));
                var oldType = EffectiveBluetoothType;
                _scanUsers++;
                if (discovery) _discoveryUsers++;
                if (!IsScanning) StartScan();
                else if (oldType != EffectiveBluetoothType)
                    SyncWatchers();
            }
        }

        public void RemoveScanUser(bool discovery = false)
        {
            lock (_scanLock)
            {
                if (_scanUsers == 0 || (discovery && _discoveryUsers == 0)) return;
                var oldType = EffectiveBluetoothType;
                _scanUsers--;
                if (discovery) _discoveryUsers--;
                if (_scanUsers == 0) StopScan();
                else if (oldType != EffectiveBluetoothType)
                    SyncWatchers();
            }
        }

        public void NotifySessionLocked()
        {
            if (!IsAdvertisementAlive)
                RestartAdvertisementWatcher("session lock");
        }

        public void NotifySessionUnlocked()
        {
            RestartWatchers("session unlock");
        }

        public void StartScan()
        {
            lock (_scanLock)
            {
                if (IsScanning || _isDisposed) return;
                StopWatchers();
                RetainPinnedAndPaired();
                _startedAt = Stopwatch.GetTimestamp();
                _lastAdvertisement = NoTimestamp;
                _lastWatcherActivity = NoTimestamp;
                _lastAdvRestart = NoTimestamp;
                _lastWatcherRestart = NoTimestamp;
                _lastPinnedAttach = NoTimestamp;
                _holdUntil = NoTimestamp;
                ClearStall();
                IsScanning = true;
                SyncWatchers();
                LoadPairedDevices(_scanGeneration, EffectiveBluetoothType);
                AttachPinnedDevices();
                _cleanupTimer.Start();
                _keepAliveTimer.Start();
                LogHelper.WriteLine($"设备扫描已启动，类型: {TypeLabel(EffectiveBluetoothType)}");
            }
        }

        public void StopScan()
        {
            lock (_scanLock)
            {
                IsScanning = false;
                _scanGeneration++;
                _attachPinnedAgain = false;
                _holdUntil = NoTimestamp;
                _cleanupTimer.Stop();
                _keepAliveTimer.Stop();
                StopWatchers();
                ReleaseHeldDevices();
                LogHelper.WriteLine("蓝牙扫描已停止");
            }
        }

        public void RestartWatchers(string reason = "refresh", bool force = false)
        {
            lock (_scanLock)
            {
                if (!IsScanning || _isDisposed) return;
                if (!force && ElapsedSeconds(_lastWatcherRestart) < 8) return;
                _lastWatcherRestart = _lastAdvRestart = Stopwatch.GetTimestamp();
                // Repeated recovery must not indefinitely extend presence of an absent device.
                if (_stallSince == NoTimestamp) _holdUntil = Stopwatch.GetTimestamp() + 4 * Stopwatch.Frequency;
                LogHelper.WriteLine($"重启蓝牙扫描: {reason}");
                StopWatchers();
                SyncWatchers();
            }
        }

        public List<BluetoothDeviceModel> GetDevices()
        {
            var now = DateTime.UtcNow;
            return _devices.Values
                .Where(d => PhoneCandidatePolicy.IsFreshUnpairedCandidate(d, now))
                .OrderByDescending(d => d.IsPaired)
                .ThenByDescending(d => d.Rssi)
                .ToList();
        }

        public BluetoothDeviceModel GetDeviceByAddress(string address)
        {
            if (string.IsNullOrEmpty(address)) return null;
            var normalizedAddress = BluetoothDiscover.NormalizeAddress(address);
            if (string.IsNullOrEmpty(normalizedAddress)) return null;
            if (_devices.TryGetValue(normalizedAddress, out var device) &&
                PhoneCandidatePolicy.IsFreshUnpairedCandidate(device, DateTime.UtcNow))
                return device;
            return null;
        }

        public BluetoothDeviceModel AddManualDevice(string address, string name = "", int? type = null)
        {
            var normalized = BluetoothDiscover.NormalizeAddress(address);
            if (string.IsNullOrEmpty(normalized)) return null;

            var selectedType = type ?? _bluetoothType;
            if (selectedType == 0)
                return GetDeviceByAddress(normalized);

            var deviceType = selectedType == 1 ? "Classic" : "BLE";
            var timestamp = Stopwatch.GetTimestamp();
            var device = new BluetoothDeviceModel
            {
                Name = string.IsNullOrEmpty(name) ? "手动添加" : name,
                Address = normalized,
                Rssi = -100,
                Type = deviceType,
                IsPaired = false,
                LastSeen = DateTime.MinValue,
                MetadataTimestamp = timestamp
            };

            device = _devices.AddOrUpdate(normalized, device, (_, existing) =>
            {
                var copy = existing.Copy();
                if (!string.IsNullOrEmpty(name)) copy.Name = name;
                if (type.HasValue) copy.Type = deviceType;
                copy.MetadataTimestamp = timestamp;
                return copy;
            });

            DeviceDiscovered?.Invoke(this, device);
            return device;
        }

        #region 扫描实现

        private DeviceWatcher CreateWatcher(string selector, string type)
        {
            var properties = ApiInformation.IsApiContractPresent("Windows.Foundation.UniversalApiContract", 5)
                ? RequestedProperties.Concat(new[] { LastSeenProperty })
                : RequestedProperties;
            var watcher = DeviceInformation.CreateWatcher(
                selector, properties, DeviceInformationKind.AssociationEndpoint);
            var endpoints = new Dictionary<string, DeviceInformation>(StringComparer.OrdinalIgnoreCase);

            watcher.Added += (s, info) =>
            {
                lock (_scanLock)
                {
                    if (!IsCurrentWatcher(watcher, type)) return;
                    endpoints[info.Id] = info;
                    OnWatcherAdded(info, type);
                }
            };
            watcher.Updated += (s, update) =>
            {
                lock (_scanLock)
                {
                    if (!IsCurrentWatcher(watcher, type) ||
                        !endpoints.TryGetValue(update.Id, out var info)) return;
                    OnWatcherUpdated(info, update, type);
                }
            };
            watcher.Removed += (s, update) =>
            {
                lock (_scanLock)
                {
                    if (!IsCurrentWatcher(watcher, type) ||
                        !endpoints.TryGetValue(update.Id, out var info)) return;
                    var address = GetAddressFromDeviceInfo(info);
                    endpoints.Remove(update.Id);
                    // 端点从枚举里消失不等于链路断开（扫描重启、驱动缓存都会触发）。
                    // 该传输上已持有的设备以 ConnectionStatus 为准，避免把仍在连接的手机判成离线。
                    if (!IsHeldConnected(address, type))
                        SetWatcherConnection(address, type, false);
                }
            };
            watcher.EnumerationCompleted += (s, e) =>
                LogHelper.WriteLine($"{type} 枚举完成，当前 {_devices.Count} 个设备");
            watcher.Stopped += (s, e) =>
            {
                lock (_scanLock)
                {
                    if (IsCurrentWatcher(watcher, type))
                        ClearWatcherConnections(type);
                }
            };
            return watcher;
        }

        private bool IsCurrentWatcher(DeviceWatcher watcher, string type)
        {
            return IsScanning && ReferenceEquals(watcher, type == "BLE" ? _leWatcher : _classicWatcher);
        }

        private void SyncWatchers()
        {
            var type = EffectiveBluetoothType;
            SyncDeviceWatcher(ref _classicWatcher, BluetoothClassicId, "Classic", type != 2);
            SyncDeviceWatcher(ref _leWatcher, BluetoothLEId, "BLE", type != 1);
            if (type == 1)
                StopAdvertisementWatcher();
            else if (_advWatcher == null)
                StartAdvertisementWatcher();
        }

        private void SyncDeviceWatcher(ref DeviceWatcher watcher, string selector, string type, bool enabled)
        {
            if (!enabled)
            {
                StopDeviceWatcher(ref watcher, type);
                return;
            }
            if (!WatcherStopped(watcher)) return;

            StopDeviceWatcher(ref watcher, type);
            try
            {
                watcher = CreateWatcher(selector, type);
                watcher.Start();
            }
            catch (Exception ex)
            {
                StopDeviceWatcher(ref watcher, type);
                LogHelper.WriteLine($"启动 {type} 枚举失败: {LogRedactor.ForException(ex)}");
            }
        }

        private void StartAdvertisementWatcher()
        {
            try
            {
                _advWatcher = new BluetoothLEAdvertisementWatcher
                {
                    ScanningMode = BluetoothLEScanningMode.Active
                };

                // 不要给 BluetoothLEAdvertisementWatcher 设置 SignalStrengthFilter：
                // WinRT 会按 RSSI 采样合并/抑制同一 BLE 地址的重复广播；手机端采用就地刷新并保持
                // 广播地址稳定后，保留该滤波器会导致配对设备十几秒收不到事件（显示“信号已过期/已离开”），
                // 随后触发扫描停摆重启又恢复。RSSI 有效性、阈值与滞回由应用层自行判断。
                TryApplyLowLatency(_advWatcher);
                _advWatcher.Received += AdvWatcher_Received;
                _advWatcher.Start();
                LogHelper.WriteLine("BLE 广播扫描（Active，接收全部广播事件）已启动");
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"启动广播扫描失败: {LogRedactor.ForException(ex)}");
            }
        }

        private static void TryApplyLowLatency(BluetoothLEAdvertisementWatcher watcher)
        {
            try
            {
                var prop = watcher.GetType().GetProperty("ScanParameters");
                if (prop == null) return;
                var method = prop.PropertyType.GetMethod("LowLatency",
                    System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static);
                if (method == null) return;
                prop.SetValue(watcher, method.Invoke(null, null));
                LogHelper.WriteLine("BLE 扫描参数: LowLatency");
            }
            catch { }
        }

        private void RestartAdvertisementWatcher(string reason)
        {
            lock (_scanLock)
            {
                if (!IsScanning || _isDisposed || EffectiveBluetoothType == 1) return;
                if (ElapsedSeconds(_lastAdvRestart) < RecoveryIntervalSeconds) return;
                _lastAdvRestart = Stopwatch.GetTimestamp();
                LogHelper.WriteLine($"恢复 BLE 广播扫描: {reason}");
                StopAdvertisementWatcher();
                StartAdvertisementWatcher();
            }
        }

        private void AdvWatcher_Received(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
        {
            // WinRT reports 127 for out-of-range devices.
            if (!IsValidRssi(args.RawSignalStrengthInDBm)) return;
            var rawAddress = BluetoothDiscover.FormatFromUlong(args.BluetoothAddress);
            if (string.IsNullOrEmpty(rawAddress)) return;

            var observedAt = args.Timestamp.UtcDateTime;
            lock (_scanLock)
            {
                if (!IsScanning || !ReferenceEquals(sender, _advWatcher)) return;
                var signalTime = GetSignalTimestamp(observedAt, DateTime.UtcNow, Stopwatch.GetTimestamp());
                if (!signalTime.HasValue) return;
                if (signalTime.Value > _lastAdvertisement)
                {
                    _lastAdvertisement = signalTime.Value;
                    if (ElapsedSeconds(_lastAdvertisement) <= ScanSilenceThresholdSeconds)
                        ClearStall();
                }

                var nowUnixMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                var resolution = ResolveAdvertisement(args.Advertisement, args.BluetoothAddress, nowUnixMs);
                if (resolution.Kind == PhoneBeaconResolutionKind.Ignored) return;

                var address = rawAddress;
                var name = args.Advertisement?.LocalName;
                var isUnlockPhone = resolution.Kind == PhoneBeaconResolutionKind.MatchedV2 ||
                    resolution.Kind == PhoneBeaconResolutionKind.MatchedLegacy ||
                    resolution.Kind == PhoneBeaconResolutionKind.UnpairedV2;
                var isUnpaired = resolution.Kind == PhoneBeaconResolutionKind.UnpairedV2;
                string phoneNameNotifyAddress = null;
                string phoneNameNotify = null;
                if (resolution.Kind == PhoneBeaconResolutionKind.MatchedV2)
                {
                    address = resolution.Address;
                    name = resolution.Name;
                    bool phoneNameChanged = !_devices.TryGetValue(address, out var existingPhone) ||
                        !string.Equals(existingPhone.Name, name, StringComparison.Ordinal);
                    if (_devices.TryGetValue(rawAddress, out var rawEntry) && rawEntry.IsUnpairedPhoneBeacon)
                    {
                        ((ICollection<KeyValuePair<string, BluetoothDeviceModel>>)_devices)
                            .Remove(new KeyValuePair<string, BluetoothDeviceModel>(rawAddress, rawEntry));
                    }
                    if (phoneNameChanged && !string.IsNullOrWhiteSpace(resolution.AdvertisedName) &&
                        !string.IsNullOrWhiteSpace(name))
                    {
                        phoneNameNotifyAddress = address;
                        phoneNameNotify = name;
                    }
                }
                else if (resolution.Kind == PhoneBeaconResolutionKind.UnpairedV2)
                {
                    // 未配对 USP2 只作为扫描列表候选（原始随机地址），不参与绑定设备的在场/自动解锁匹配；
                    // 同一手机可能因广播地址变化出现新地址，按名称只保留最新候选，旧地址由短超时清理。
                    name = resolution.Name;
                    LogRejectedUsp2IfDue(args.BluetoothAddress, rawAddress, args.RawSignalStrengthInDBm,
                        nowUnixMs, resolution.Payload);
                    RemoveDuplicateUnpairedCandidates(rawAddress, name);
                }
                else if (resolution.Kind == PhoneBeaconResolutionKind.MatchedLegacy)
                {
                    address = resolution.Address;
                    name = resolution.Name;
                    if (resolution.UsedLegacy) WarnLegacyPhoneBeaconOnce();
                }

                Upsert(address, name, args.RawSignalStrengthInDBm, "BLE", null, observedAt,
                    signalTime: signalTime, isUnlockPhone: isUnlockPhone,
                    isUnpairedPhoneBeacon: isUnpaired, beaconPayload: resolution.Payload);
                if (phoneNameNotifyAddress != null)
                    PhoneNameChanged?.Invoke(phoneNameNotifyAddress, phoneNameNotify);
            }
        }

        /// <summary>
        /// 对未验证的 USP2（含已配对手机上过期的时间片）按原始地址限频记录 slot 偏移与 RSSI，
        /// 便于区分手机停播、时间片过期、未配对与 RSSI 过低；不输出密钥、KeyId 或名称。
        /// </summary>
        private void LogRejectedUsp2IfDue(ulong rawId, string rawAddress, short rssi, long nowUnixMs, byte[] payload)
        {
            if (payload == null || !_phoneAdvertisementHistory.TryGetValue(rawId, out var history)) return;
            if (!PhoneBeaconDiagnostics.ShouldLogRejected(history.RejectedLogAtMs, nowUnixMs)) return;
            var detail = PhoneBeaconDiagnostics.DescribeRejectedUsp2(payload, nowUnixMs, rssi);
            if (detail == null) return;
            history.RejectedLogAtMs = nowUnixMs;
            LogHelper.WriteLine($"未验证 USP2 广播: [{LogRedactor.MaskAddress(rawAddress)}] {detail}");
        }

        /// <summary>同名未配对候选只保留当前最新原始地址，避免 BLE 地址轮换导致列表累积重复设备。</summary>
        private void RemoveDuplicateUnpairedCandidates(string currentAddress, string currentName)
        {
            if (string.IsNullOrWhiteSpace(currentAddress) || string.IsNullOrWhiteSpace(currentName))
                return;
            foreach (var entry in _devices)
            {
                if (!PhoneCandidatePolicy.ShouldRemoveUnpairedCandidate(entry.Value, currentAddress, currentName))
                    continue;
                if (((ICollection<KeyValuePair<string, BluetoothDeviceModel>>)_devices).Remove(entry))
                    DeviceLost?.Invoke(this, entry.Key);
            }
        }

        /// <summary>
        /// 复制 CompanyId=0xFFFF 的 Manufacturer Data 后交给纯解析器决策：
        /// 已验证 USP2 命中；未绑定/验证失败但形状合法的 USP2 标记 UnpairedV2 供列表配对（不作在场证据）；
        /// 畸形 USP2 忽略；USPN 仅提供设备名；USP1 仅显式开启 legacy 开关时解析。
        /// 调用方持有 _scanLock。
        /// </summary>
        private PhoneBeaconResolution ResolveAdvertisement(BluetoothLEAdvertisement advertisement, ulong rawId, long nowUnixMs)
        {
            var items = new List<PhoneBeaconManufacturerData>();
            bool hasUsp2Syntax = false;
            bool hasNameSyntax = false;
            var source = advertisement?.ManufacturerData;
            if (source != null)
            {
                foreach (var item in source)
                {
                    if (item == null || item.CompanyId != UnlockPhoneBeacon.CompanyId || item.Data == null)
                        continue;
                    byte[] payload;
                    try
                    {
                        CryptographicBuffer.CopyToByteArray(item.Data, out payload);
                    }
                    catch
                    {
                        continue;
                    }
                    if (payload == null) continue;
                    items.Add(new PhoneBeaconManufacturerData(item.CompanyId, payload));
                    if (payload.Length >= 4 && payload[0] == 0x55 && payload[1] == 0x53 &&
                        payload[2] == 0x50 && payload[3] == 0x32)
                        hasUsp2Syntax = true;
                    else if (payload.Length >= 4 && payload[0] == 0x55 && payload[1] == 0x53 &&
                        payload[2] == 0x50 && payload[3] == 0x4E)
                        hasNameSyntax = true;
                }
            }

            _phoneAdvertisementHistory.TryGetValue(rawId, out var history);
            bool hasPhoneData = hasUsp2Syntax || hasNameSyntax;
            if (hasPhoneData && history == null)
            {
                history = new PhoneAdvertisementHistory();
                _phoneAdvertisementHistory[rawId] = history;
            }

            if (hasPhoneData && history != null)
            {
                foreach (var item in items)
                {
                    var data = item.Data;
                    if (data == null || item.CompanyId != UnlockPhoneBeacon.CompanyId) continue;
                    if (UnlockPhoneBeacon.TryParseDeviceName(data, out var parsedName))
                    {
                        history.Name = parsedName;
                        history.NameAtMs = nowUnixMs;
                    }
                    else if (data.Length == UnlockPhoneBeacon.PayloadLength &&
                             data[0] == 0x55 && data[1] == 0x53 && data[2] == 0x50 && data[3] == 0x32)
                    {
                        history.Payload = (byte[])data.Clone();
                        history.PayloadAtMs = nowUnixMs;
                    }
                }
            }

            // Android/USP2 主广播与 USPN scan response 在部分 WinRT 驱动上分两次事件上报，同原始地址短时缓存合并。
            if (history != null)
            {
                if (!hasUsp2Syntax &&
                    PhoneBeaconAdvertisementResolver.CanInjectCachedPayload(
                        history.Payload, history.PayloadAtMs, nowUnixMs, PhonePayloadCacheMs))
                {
                    items.Add(new PhoneBeaconManufacturerData(UnlockPhoneBeacon.CompanyId, (byte[])history.Payload.Clone()));
                }
                if (!hasNameSyntax && !string.IsNullOrEmpty(history.Name) &&
                    nowUnixMs >= history.NameAtMs && nowUnixMs - history.NameAtMs <= PhoneNameCacheMs)
                {
                    items.Add(new PhoneBeaconManufacturerData(UnlockPhoneBeacon.CompanyId,
                        UnlockPhoneBeacon.CreateDeviceNamePayload(history.Name)));
                }
            }

            if (_phoneAdvertisementHistory.Count > 128)
            {
                var stale = new List<ulong>();
                foreach (var pair in _phoneAdvertisementHistory)
                {
                    long last = Math.Max(pair.Value.PayloadAtMs, pair.Value.NameAtMs);
                    if (nowUnixMs >= last && nowUnixMs - last > 60000) stale.Add(pair.Key);
                }
                foreach (var key in stale) _phoneAdvertisementHistory.Remove(key);
            }

            return PhoneBeaconAdvertisementResolver.Resolve(
                items, nowUnixMs, _phoneBeaconVerifier, _allowLegacyPhoneBeacon);
        }

        private void OnWatcherAdded(DeviceInformation deviceInfo, string type)
        {
            var address = GetAddressFromDeviceInfo(deviceInfo);
            if (string.IsNullOrEmpty(address)) return;
            NoteWatcherActivity();

            if (deviceInfo.Properties.ContainsKey(IsConnectedProperty))
                SetWatcherConnection(address, type, GetIsConnected(deviceInfo.Properties));
            RecordWatcherMetadata(address, deviceInfo.Name, type, deviceInfo.Properties);
            RecordWatcherSignal(address, type, deviceInfo.Properties, classicRssiUpdated: false);
        }

        private void OnWatcherUpdated(DeviceInformation info, DeviceInformationUpdate update, string type)
        {
            bool addressUpdated = update.Properties.ContainsKey(DeviceAddressProperty);
            var previousAddress = addressUpdated ? GetAddressFromDeviceInfo(info) : null;
            info.Update(update);
            var address = GetAddressFromDeviceInfo(info);
            if (addressUpdated && !string.Equals(previousAddress, address, StringComparison.OrdinalIgnoreCase))
                SetWatcherConnection(previousAddress, type, false);
            if (string.IsNullOrEmpty(address)) return;
            NoteWatcherActivity();

            if (addressUpdated || update.Properties.ContainsKey(IsConnectedProperty))
                SetWatcherConnection(address, type, GetIsConnected(info.Properties));
            if (addressUpdated || update.Properties.ContainsKey(IsPairedProperty))
                RecordWatcherMetadata(address, info.Name, type, info.Properties);

            // Windows may send the observation time and RSSI in separate updates.
            if (update.Properties.ContainsKey(LastSeenProperty) || update.Properties.ContainsKey(SignalStrengthProperty))
                RecordWatcherSignal(address, type, info.Properties,
                    classicRssiUpdated: type == "Classic" && update.Properties.ContainsKey(SignalStrengthProperty));
        }

        private void RecordWatcherMetadata(string address, string name, string type, IReadOnlyDictionary<string, object> properties)
        {
            bool? paired = properties.TryGetValue(IsPairedProperty, out var value) && value is bool state
                ? (bool?)state : null;
            Upsert(address, name, -100, type, paired, fromWatcher: true);
        }

        private void RecordWatcherSignal(string address, string type, IReadOnlyDictionary<string, object> properties,
            bool classicRssiUpdated)
        {
            if (!TryGetRssi(properties, out var rssi) || !IsValidRssi(rssi)) return;

            var now = DateTime.UtcNow;
            if (properties.TryGetValue(LastSeenProperty, out var value) && value is DateTimeOffset lastSeen &&
                lastSeen != DateTimeOffset.MinValue)
            {
                // Added can replay a cached observation. Keep its original age.
                var observedAt = lastSeen.UtcDateTime;
                if (!classicRssiUpdated && _devices.TryGetValue(address, out var previous) &&
                    observedAt <= previous.LastSeen)
                    return;
                if (observedAt <= now)
                    Upsert(address, null, rssi, type, null, observedAt);
            }
            else if (classicRssiUpdated)
            {
                // Retain support for Classic drivers that only report RSSI updates.
                Upsert(address, null, rssi, type, null, now);
            }
        }

        private static double ElapsedSeconds(long timestamp) => timestamp == NoTimestamp
            ? double.PositiveInfinity : (Stopwatch.GetTimestamp() - (double)timestamp) / Stopwatch.Frequency;

        private static long? GetSignalTimestamp(DateTime observedUtc, DateTime nowUtc, long received)
        {
            if (observedUtc == DateTime.MinValue || observedUtc > nowUtc) return null;
            // Preserve the sample's original age at receipt, then use only the monotonic clock.
            var elapsedTicks = (nowUtc - observedUtc).TotalSeconds * Stopwatch.Frequency;
            return received - (long)Math.Min(elapsedTicks, long.MaxValue / 2.0);
        }

        private static bool IsValidRssi(short rssi) => rssi > -127 && rssi < 0;

        private bool IsPinned(string address)
        {
            return !string.IsNullOrEmpty(address) && _pinned.Contains(address);
        }

        private ConcurrentDictionary<string, byte> WatcherConnections(string type)
        {
            return type == "BLE" ? _leConnections : _classicConnections;
        }

        private void SetWatcherConnection(string address, string type, bool connected)
        {
            if (string.IsNullOrEmpty(address)) return;
            var connections = WatcherConnections(type);
            if (connected)
                connections[address] = 1;
            else
                connections.TryRemove(address, out _);
            RefreshConnectionState(address);
        }

        private void RefreshConnectionState(string address)
        {
            var connected = IsConnected(address);
            if (_devices.TryGetValue(address, out var device) && device.IsConnected != connected)
            {
                _devices.AddOrUpdate(address, device, (_, current) =>
                {
                    var copy = current.Copy();
                    copy.IsConnected = connected;
                    return copy;
                });
                LogHelper.WriteLine($"蓝牙连接变化: {LogRedactor.MaskAddress(address)} {(connected ? "已连接" : "已断开")}");
            }
        }

        private bool HasConnectedPinned()
        {
            foreach (var addr in _pinned)
            {
                if (IsConnectableAddress(addr) && IsConnected(addr))
                    return true;
            }
            return false;
        }

        private void KeepAliveTimer_Elapsed(object sender, System.Timers.ElapsedEventArgs e)
        {
            // Avoid overlapping timer callbacks when a driver is slow.
            if (!Monitor.TryEnter(_scanLock)) return;
            try
            {
                if (!IsScanning || _isDisposed) return;
                PollHeldConnections();
                bool enumerationStopped =
                    (EffectiveBluetoothType != 2 && WatcherStopped(_classicWatcher)) ||
                    (EffectiveBluetoothType != 1 && WatcherStopped(_leWatcher));
                if (enumerationStopped && ElapsedSeconds(_lastWatcherRestart) >= RecoveryIntervalSeconds)
                {
                    _lastWatcherRestart = Stopwatch.GetTimestamp();
                    LogHelper.WriteLine("恢复已停止的蓝牙设备枚举");
                    SyncWatchers();
                }
                if (EffectiveBluetoothType != 1 &&
                    (_advWatcher == null || _advWatcher.Status == BluetoothLEAdvertisementWatcherStatus.Aborted ||
                     _advWatcher.Status == BluetoothLEAdvertisementWatcherStatus.Stopped ||
                     ScanSilenceSeconds >= ScanSilenceThresholdSeconds))
                    RestartAdvertisementWatcher("stopped or no advertisements");
                if (_pinnedAttachGeneration != _scanGeneration &&
                    ElapsedSeconds(_lastPinnedAttach) >= RecoveryIntervalSeconds &&
                    _pinned.Any(address => IsConnectableAddress(address) &&
                        !_heldLe.ContainsKey(address) && !_heldClassic.ContainsKey(address)))
                    AttachPinnedDevices();
                if (_maintained.Count > 0 && ElapsedSeconds(_lastSessionRetry) >= 30)
                {
                    // 会话建立失败（设备暂时不可达等）时低频重试，不阻塞扫描。
                    _lastSessionRetry = Stopwatch.GetTimestamp();
                    foreach (var address in _maintained)
                    {
                        if (!_gattSessions.ContainsKey(address))
                            StartGattSession(address);
                    }
                }
            }
            catch (Exception ex) { LogHelper.WriteLine($"蓝牙扫描恢复失败: {LogRedactor.ForException(ex)}"); }
            finally { Monitor.Exit(_scanLock); }
        }

        private static bool WatcherStopped(DeviceWatcher watcher)
        {
            return watcher == null || watcher.Status == DeviceWatcherStatus.Aborted ||
                   watcher.Status == DeviceWatcherStatus.Stopped;
        }

        private void PollHeldConnections()
        {
            foreach (var address in _heldLe.Keys.Concat(_heldClassic.Keys))
                RefreshConnectionState(address);
        }

        private void AttachPinnedDevices()
        {
            if (!IsScanning || _isDisposed || _pinned.Count == 0 ||
                !_pinned.Any(IsConnectableAddress)) return;
            var generation = _scanGeneration;
            if (_pinnedAttachGeneration == generation)
            {
                _attachPinnedAgain = true;
                return;
            }

            _pinnedAttachGeneration = generation;
            _lastPinnedAttach = Stopwatch.GetTimestamp();
            Task.Run(async () =>
            {
                try
                {
                    await Task.WhenAll(AttachPairedLeAsync(generation), AttachPairedClassicAsync(generation))
                        .ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    LogHelper.WriteLine($"绑定设备连接监听失败: {LogRedactor.ForException(ex)}");
                }
                finally
                {
                    CompletePinnedAttach(generation);
                }
            });
        }

        private void CompletePinnedAttach(int generation)
        {
            lock (_scanLock)
            {
                if (_pinnedAttachGeneration != generation) return;
                _pinnedAttachGeneration = null;
                if (!_attachPinnedAgain) return;
                _attachPinnedAgain = false;
                AttachPinnedDevices();
            }
        }

        private async Task AttachPairedLeAsync(int generation)
        {
            var found = await DeviceInformation.FindAllAsync(
                BluetoothLEDevice.GetDeviceSelectorFromPairingState(true), new[] { DeviceAddressProperty })
                .AsTask().ConfigureAwait(false);
            foreach (var info in found)
            {
                if (generation != _scanGeneration) return;
                var address = GetAddressFromDeviceInfo(info);
                if (!IsPinned(address) || _heldLe.ContainsKey(address)) continue;

                var dev = await BluetoothLEDevice.FromIdAsync(info.Id).AsTask().ConfigureAwait(false);
                if (dev == null) continue;
                lock (_scanLock)
                {
                    if (!IsScanning || generation != _scanGeneration || !IsPinned(address) || !_heldLe.TryAdd(address, dev))
                    {
                        dev.Dispose();
                        continue;
                    }
                    try
                    {
                        dev.ConnectionStatusChanged += OnHeldLeConnectionChanged;
                        Upsert(address, info.Name, -100, "BLE", true);
                    }
                    catch
                    {
                        ReleaseHeldLe(address);
                        throw;
                    }
                    if (_maintained.Contains(address))
                        StartGattSession(address);
                }
            }
        }

        private async Task AttachPairedClassicAsync(int generation)
        {
            var found = await DeviceInformation.FindAllAsync(
                BluetoothDevice.GetDeviceSelectorFromPairingState(true), new[] { DeviceAddressProperty })
                .AsTask().ConfigureAwait(false);
            foreach (var info in found)
            {
                if (generation != _scanGeneration) return;
                var address = GetAddressFromDeviceInfo(info);
                if (!IsPinned(address) || _heldClassic.ContainsKey(address)) continue;

                var dev = await BluetoothDevice.FromIdAsync(info.Id).AsTask().ConfigureAwait(false);
                if (dev == null) continue;
                lock (_scanLock)
                {
                    if (!IsScanning || generation != _scanGeneration || !IsPinned(address) || !_heldClassic.TryAdd(address, dev))
                    {
                        dev.Dispose();
                        continue;
                    }
                    try
                    {
                        dev.ConnectionStatusChanged += OnHeldClassicConnectionChanged;
                        Upsert(address, info.Name, -100, "Classic", true);
                    }
                    catch
                    {
                        ReleaseHeldClassic(address);
                        throw;
                    }
                }
            }
        }

        private void OnHeldLeConnectionChanged(BluetoothLEDevice sender, object args)
        {
            lock (_scanLock)
            {
                if (!IsScanning || sender == null) return;
                try
                {
                    var address = BluetoothDiscover.FormatFromUlong(sender.BluetoothAddress);
                    if (!_heldLe.TryGetValue(address, out var current) || !ReferenceEquals(sender, current)) return;
                    RefreshConnectionState(address);
                }
                catch (Exception ex)
                {
                    LogHelper.WriteLine($"BLE 连接状态读取失败: {LogRedactor.ForException(ex)}");
                }
            }
        }

        private void OnHeldClassicConnectionChanged(BluetoothDevice sender, object args)
        {
            lock (_scanLock)
            {
                if (!IsScanning || sender == null) return;
                try
                {
                    var address = BluetoothDiscover.FormatFromUlong(sender.BluetoothAddress);
                    if (!_heldClassic.TryGetValue(address, out var current) || !ReferenceEquals(sender, current)) return;
                    RefreshConnectionState(address);
                }
                catch (Exception ex)
                {
                    LogHelper.WriteLine($"经典蓝牙连接状态读取失败: {LogRedactor.ForException(ex)}");
                }
            }
        }

        private void ReleaseUnpinnedHolds()
        {
            foreach (var key in _heldLe.Keys.ToArray())
            {
                if (!IsPinned(key))
                    ReleaseHeldLe(key);
            }
            foreach (var key in _heldClassic.Keys.ToArray())
            {
                if (!IsPinned(key))
                    ReleaseHeldClassic(key);
            }
        }

        private void ReleaseHeldDevices()
        {
            foreach (var key in _heldLe.Keys.ToArray())
                ReleaseHeldLe(key);
            foreach (var key in _heldClassic.Keys.ToArray())
                ReleaseHeldClassic(key);
            foreach (var key in _gattSessions.Keys.ToArray())
                ReleaseGattSession(key);
        }

        private void StartGattSession(string address)
        {
            if (!IsConnectableAddress(address) || _gattSessions.ContainsKey(address)) return;
            if (!_sessionPending.TryAdd(address, 0)) return;
            Task.Run(async () =>
            {
                try { await EnsureGattSessionAsync(address).ConfigureAwait(false); }
                catch (Exception ex) { LogHelper.WriteLine($"保持 GATT 连接失败 {LogRedactor.MaskAddress(address)}: {LogRedactor.ForException(ex)}"); }
                finally { _sessionPending.TryRemove(address, out _); }
            });
        }

        private async Task EnsureGattSessionAsync(string address)
        {
            if (!IsConnectableAddress(address)) return;
            if (!_maintained.Contains(address) || _gattSessions.ContainsKey(address)) return;
            if (!ApiInformation.IsTypePresent("Windows.Devices.Bluetooth.GenericAttributeProfile.GattSession"))
                return;
            if (!_heldLe.TryGetValue(address, out var device) || device == null) return;

            GattSession session = null;
            try
            {
                var deviceId = CreateDeviceId(device.DeviceId);
                if (deviceId == null) return;

                session = await GattSession.FromDeviceIdAsync(deviceId).AsTask().ConfigureAwait(false);
                if (session == null) return;

                // 先开启再入表：setter 抛异常时不会留下“存在但不可用”的条目。
                session.MaintainConnection = true;

                if (!_maintained.Contains(address) || !_gattSessions.TryAdd(address, session))
                {
                    session.MaintainConnection = false;
                    session.Dispose();
                    return;
                }

                // 入表后开关可能已被关闭，按最新意图回收。
                if (!_maintained.Contains(address))
                {
                    ReleaseGattSession(address);
                    return;
                }

                try { session.SessionStatusChanged += OnGattSessionStatusChanged; } catch { }
                LogHelper.WriteLine($"已保持 GATT 连接: {LogRedactor.MaskAddress(address)}");
            }
            catch (Exception ex)
            {
                if (session != null)
                {
                    try { session.MaintainConnection = false; } catch { }
                    try { session.Dispose(); } catch { }
                }
                LogHelper.WriteLine($"保持 GATT 连接失败 {LogRedactor.MaskAddress(address)}: {LogRedactor.ForException(ex)}");
            }
        }

        private void OnGattSessionStatusChanged(GattSession sender, GattSessionStatusChangedEventArgs args)
        {
            if (sender == null) return;
            string address = null;
            foreach (var entry in _gattSessions)
            {
                if (ReferenceEquals(entry.Value, sender)) { address = entry.Key; break; }
            }
            if (address == null) return;

            if (args.Status == GattSessionStatus.Active)
            {
                _sessionActive[address] = true;
                return;
            }

            // 只有“曾经连上又被系统关闭”（解绑、关闭蓝牙、适配器重置）才回收；
            // 设备暂时不在范围内时保持会话，让系统自己重连。
            if (_sessionActive.TryRemove(address, out var wasActive) && wasActive)
                ReleaseGattSession(address);
        }

        private void ReleaseGattSession(string address)
        {
            _sessionActive.TryRemove(address, out _);
            if (!_gattSessions.TryRemove(address, out var session) || session == null) return;
            try { session.SessionStatusChanged -= OnGattSessionStatusChanged; } catch { }
            // WinRT 断开是同步调用，放到后台避免在 UI 线程或扫描锁内卡顿。
            Task.Run(() =>
            {
                try { session.MaintainConnection = false; } catch { }
                try { session.Dispose(); } catch { }
            });
            LogHelper.WriteLine($"已释放 GATT 连接: {LogRedactor.MaskAddress(address)}");
        }

        // 仓库内 Windows.winmd 较旧，BluetoothDeviceId 上缺少 FromId；
        // 运行时系统投影有该方法，缺失时只禁用保持连接，不影响广播检测。
        private static readonly MethodInfo DeviceIdFromId = ResolveDeviceIdFromId();

        private static MethodInfo ResolveDeviceIdFromId()
        {
            try
            {
                var type = Type.GetType("Windows.Devices.Bluetooth.BluetoothDeviceId, Windows, ContentType=WindowsRuntime");
                return type?.GetMethod("FromId", BindingFlags.Public | BindingFlags.Static,
                    null, new[] { typeof(string) }, null);
            }
            catch
            {
                return null;
            }
        }

        private static BluetoothDeviceId CreateDeviceId(string id)
        {
            if (string.IsNullOrEmpty(id) || DeviceIdFromId == null) return null;
            try
            {
                return DeviceIdFromId.Invoke(null, new object[] { id }) as BluetoothDeviceId;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"BluetoothDeviceId.FromId 失败: {LogRedactor.ForException(ex)}");
                return null;
            }
        }

        private void ReleaseHeldLe(string address)
        {
            ReleaseGattSession(address);
            if (!_heldLe.TryRemove(address, out var dev) || dev == null) return;
            try { dev.ConnectionStatusChanged -= OnHeldLeConnectionChanged; } catch { }
            try { dev.Dispose(); } catch { }
            RefreshConnectionState(address);
        }

        private void ReleaseHeldClassic(string address)
        {
            if (!_heldClassic.TryRemove(address, out var dev) || dev == null) return;
            try { dev.ConnectionStatusChanged -= OnHeldClassicConnectionChanged; } catch { }
            try { dev.Dispose(); } catch { }
            RefreshConnectionState(address);
        }

        private static void UpdatePairing(BluetoothDeviceModel device, string type, bool? paired, bool fromWatcher)
        {
            // An asynchronous paired-device enumeration may return after a newer watcher update.
            if (!paired.HasValue) return;
            if (type == "Classic")
            {
                if (fromWatcher || !device.ClassicPairing.HasValue)
                    device.ClassicPairing = paired;
            }
            else if (fromWatcher || !device.BlePairing.HasValue)
            {
                device.BlePairing = paired;
            }
            device.IsPaired = device.ClassicPairing == true || device.BlePairing == true;
        }

        private void Upsert(string address, string name, short rssi, string type, bool? paired,
            DateTime observedAt = default, bool fromWatcher = false, long? signalTime = null,
            bool isUnlockPhone = false, bool isUnpairedPhoneBeacon = false, byte[] beaconPayload = null)
        {
            var isNew = !_devices.ContainsKey(address);
            var isConnected = IsConnected(address);
            var timestamp = Stopwatch.GetTimestamp();
            signalTime = signalTime ?? GetSignalTimestamp(observedAt, DateTime.UtcNow, timestamp);
            var discovered = new BluetoothDeviceModel
            {
                Name = name ?? "",
                Address = address,
                Rssi = rssi,
                Type = type,
                IsConnected = isConnected,
                IsUnlockPhone = isUnlockPhone,
                IsUnpairedPhoneBeacon = isUnpairedPhoneBeacon,
                BeaconPayload = beaconPayload == null ? null : (byte[])beaconPayload.Clone(),
                LastSeen = signalTime.HasValue ? observedAt : DateTime.MinValue,
                SignalTimestamp = signalTime,
                MetadataTimestamp = timestamp
            };
            UpdatePairing(discovered, type, paired, fromWatcher);
            var device = _devices.AddOrUpdate(address, discovered,
                (_, previous) =>
                {
                    var existing = previous.Copy();
                    if (!string.IsNullOrEmpty(name))
                        existing.Name = name;
                    UpdatePairing(existing, type, paired, fromWatcher);
                    if (isUnlockPhone)
                        existing.IsUnlockPhone = true;
                    if (isUnpairedPhoneBeacon)
                    {
                        existing.IsUnpairedPhoneBeacon = true;
                        existing.BeaconPayload = beaconPayload == null ? null : (byte[])beaconPayload.Clone();
                    }
                    if (signalTime.HasValue && observedAt != existing.LastSeen &&
                        (!existing.SignalTimestamp.HasValue || signalTime.Value > existing.SignalTimestamp.Value))
                    {
                        existing.Rssi = rssi;
                        existing.LastSeen = observedAt;
                        existing.SignalTimestamp = signalTime;
                        existing.Type = type;
                    }
                    else if (existing.LastSeen == DateTime.MinValue)
                        existing.Type = type;
                    existing.IsConnected = isConnected;
                    existing.MetadataTimestamp = timestamp;
                    return existing;
                });

            if (isNew)
            {
                DeviceDiscovered?.Invoke(this, device);
                string nameInfo = string.IsNullOrEmpty(device.Name) ? "无名称" : "名称长度=" + device.Name.Length;
                LogHelper.WriteLine($"发现设备: [{LogRedactor.MaskAddress(address)}] 类型={type} {nameInfo} {rssi}dBm {(device.IsPaired ? "(已配对)" : "")}");
            }
            else if (signalTime.HasValue && device.SignalTimestamp == signalTime)
            {
                DeviceUpdated?.Invoke(this, device);
            }
        }

        private void LoadPairedDevices(int generation, int type)
        {
            Task.Run(() =>
            {
                try
                {
                    if (type != 2)
                        LoadClassicPaired(generation);
                    if (type != 1)
                        LoadBlePaired(generation);
                }
                catch (Exception ex)
                {
                    LogHelper.WriteLine($"加载已配对设备失败: {LogRedactor.ForException(ex)}");
                }
            });
        }

        private void LoadClassicPaired(int generation)
        {
            try
            {
                using (var client = new BluetoothClient())
                {
                    foreach (var device in client.PairedDevices)
                    {
                        var address = BluetoothDiscover.FormatMacAddress(device.DeviceAddress.ToString());
                        if (string.IsNullOrEmpty(address)) continue;
                        RecordPairedDevice(generation, address, device.DeviceName, "Classic");
                    }
                }
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"加载经典已配对失败: {LogRedactor.ForException(ex)}");
            }
        }

        private void LoadBlePaired(int generation)
        {
            try
            {
                var selector = BluetoothLEDevice.GetDeviceSelectorFromPairingState(true);
                var found = DeviceInformation.FindAllAsync(selector).AsTask().GetAwaiter().GetResult();
                foreach (var info in found)
                {
                    var address = GetAddressFromDeviceInfo(info) ?? BluetoothDiscover.NormalizeAddress(info.Id);
                    if (string.IsNullOrEmpty(address)) continue;
                    RecordPairedDevice(generation, address, info.Name, "BLE");
                }
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"加载 BLE 已配对失败: {LogRedactor.ForException(ex)}");
            }
        }

        private void RecordPairedDevice(int generation, string address, string name, string type)
        {
            lock (_scanLock)
            {
                if (IsScanning && generation == _scanGeneration)
                    Upsert(address, name, -100, type, true);
            }
        }

        private void RetainPinnedAndPaired()
        {
            var keep = _devices
                .Where(kv => kv.Value.IsPaired || IsPinned(kv.Key))
                .ToList();

            _devices.Clear();
            foreach (var kv in keep)
                _devices[kv.Key] = kv.Value;
        }

        private void CleanupTimer_Elapsed(object sender, System.Timers.ElapsedEventArgs e)
        {
            if (!IsScanning) return;
            var now = DateTime.UtcNow;
            var cutoff = Stopwatch.GetTimestamp() - DeviceTimeoutSeconds * Stopwatch.Frequency;
            var timeoutDevices = _devices
                .Where(kv =>
                    !kv.Value.IsPaired &&
                    !kv.Value.IsConnected &&
                    !IsPinned(kv.Key) &&
                    (kv.Value.IsUnpairedPhoneBeacon
                        ? PhoneCandidatePolicy.IsStaleUnpairedCandidate(kv.Value, now)
                        : (kv.Value.SignalTimestamp ?? kv.Value.MetadataTimestamp) < cutoff))
                .ToList();

            foreach (var entry in timeoutDevices)
            {
                // Remove only the snapshot that expired. A packet may have replaced it.
                if (((ICollection<KeyValuePair<string, BluetoothDeviceModel>>)_devices).Remove(entry))
                {
                    DeviceLost?.Invoke(this, entry.Key);
                    LogHelper.WriteLine($"设备超时移除: [{LogRedactor.MaskAddress(entry.Key)}] 类型={entry.Value.Type}");
                }
            }
        }

        #endregion

        #region 辅助

        private void StopWatchers()
        {
            StopDeviceWatcher(ref _classicWatcher, "Classic");
            StopDeviceWatcher(ref _leWatcher, "BLE");
            StopAdvertisementWatcher();
        }

        private void StopAdvertisementWatcher()
        {
            var watcher = _advWatcher;
            _advWatcher = null;
            if (watcher == null) return;
            try
            {
                watcher.Received -= AdvWatcher_Received;
                if (watcher.Status == BluetoothLEAdvertisementWatcherStatus.Started) watcher.Stop();
            }
            catch { }
        }

        private void StopDeviceWatcher(ref DeviceWatcher watcher, string type)
        {
            var oldWatcher = watcher;
            watcher = null;
            ClearWatcherConnections(type);

            if (oldWatcher == null) return;
            try
            {
                if (oldWatcher.Status == DeviceWatcherStatus.Started ||
                    oldWatcher.Status == DeviceWatcherStatus.EnumerationCompleted)
                {
                    oldWatcher.Stop();
                }
            }
            catch { }
        }

        private void ClearWatcherConnections(string type)
        {
            var connections = WatcherConnections(type);
            foreach (var address in connections.Keys)
                SetWatcherConnection(address, type, false);
        }

        private static string TypeLabel(int type)
        {
            switch (type)
            {
                case 0: return "全部";
                case 2: return "BLE";
                default: return "经典蓝牙";
            }
        }

        private static string GetAddressFromDeviceInfo(DeviceInformation deviceInfo)
        {
            string raw = null;
            if (deviceInfo.Properties != null &&
                deviceInfo.Properties.TryGetValue(DeviceAddressProperty, out var addrObj))
            {
                raw = addrObj?.ToString();
            }

            var norm = BluetoothDiscover.NormalizeAddress(raw);
            if (!string.IsNullOrEmpty(norm)) return norm;
            return BluetoothDiscover.NormalizeAddress(deviceInfo.Id);
        }

        private static bool TryGetRssi(IReadOnlyDictionary<string, object> props, out short rssi)
        {
            rssi = 0;
            if (props == null) return false;
            if (!props.TryGetValue(SignalStrengthProperty, out var val) || val == null) return false;
            try
            {
                var n = Convert.ToInt32(val);
                rssi = (short)Math.Max(short.MinValue, Math.Min(short.MaxValue, n));
                return true;
            }
            catch
            {
                return false;
            }
        }

        private static bool GetIsConnected(IReadOnlyDictionary<string, object> props)
        {
            return GetBool(props, IsConnectedProperty);
        }

        private static bool GetBool(IReadOnlyDictionary<string, object> props, string key)
        {
            if (props == null) return false;
            if (!props.TryGetValue(key, out var val) || val == null) return false;
            try { return Convert.ToBoolean(val); }
            catch { return false; }
        }

        public void Dispose()
        {
            if (_isDisposed) return;
            _isDisposed = true;
            StopScan();
            _cleanupTimer?.Dispose();
            _keepAliveTimer?.Dispose();
            _devices.Clear();
        }

        #endregion
    }
}
