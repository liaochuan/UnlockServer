using System.Collections.Generic;
using UnlockServer.ViewModels;

namespace UnlockServer.Models
{
    /// <summary>
    /// 应用设置模型
    /// </summary>
    public class AppSettings : ViewModelBase
    {
        private string _serverIp = "127.0.0.1";
        private int _serverPort = 2084;
        private string _username = "";
        private string _tlsSpkiPinSha256 = "";
        private string _remoteProtocolMode = RemoteUnlockProtocol.LegacyModeSetting;
        private bool _allowRemoteFallback;
        private int _rssiThreshold = -70;
        private string _deviceAddress = "";
        private int _bluetoothType = 2; // 1=Classic, 2=BLE
        private bool _autoLock = true;
        private bool _autoUnlock = true;
        private bool _manualLock = true;
        private bool _manualUnlock = false;
        private bool _lockWhenSeen;
        private bool _autoStart = false;
        private int _lockDelay = 15;
        private int _unlockDelay = 3;
        private int _actionWarnSeconds = 10;
        private bool _lockOnlyWhenIdle = true;
        private int _idleLockSeconds = 30;
        private int _hysteresisDb = 8;
        private int _presenceTimeout = 8;
        private bool _requireAllDevices;
        private bool _useLocalUnlock = true;
        private bool _allowLegacyPhoneBeacon;
        private List<BoundDevice> _devices = new List<BoundDevice>();

        /// <summary>
        /// 服务器IP
        /// </summary>
        public string ServerIp
        {
            get => _serverIp;
            set => SetProperty(ref _serverIp, value);
        }

        /// <summary>
        /// 服务器端口
        /// </summary>
        public int ServerPort
        {
            get => _serverPort;
            set => SetProperty(ref _serverPort, value);
        }

        /// <summary>
        /// 用户名（仅内存使用，持久化在 SecretStore，不写入 INI/日志）
        /// </summary>
        public string Username
        {
            get => _username;
            set => SetProperty(ref _username, value);
        }

        /// <summary>
        /// 是否已保存远程/本机解锁密码（只保存布尔状态，密码明文不进入 AppSettings 持久化）
        /// </summary>
        public bool HasSavedPassword { get; set; }

        /// <summary>
        /// 远程服务器证书 SPKI SHA-256 固定值（可选，64 位十六进制；非秘密配置）
        /// </summary>
        public string TlsSpkiPinSha256
        {
            get => _tlsSpkiPinSha256;
            set => SetProperty(ref _tlsSpkiPinSha256, value ?? "");
        }

        /// <summary>
        /// 远程解锁协议模式："legacy"（默认，兼容未升级服务端）或 "v2"（必须校验响应 nonce/ts/ok）
        /// </summary>
        public string RemoteProtocolMode
        {
            get => _remoteProtocolMode;
            set => SetProperty(ref _remoteProtocolMode, RemoteUnlockProtocol.NormalizeModeSetting(value));
        }

        /// <summary>
        /// 本机解锁失败时是否自动回退远程解锁（默认关闭）
        /// </summary>
        public bool AllowRemoteFallback
        {
            get => _allowRemoteFallback;
            set => SetProperty(ref _allowRemoteFallback, value);
        }

        /// <summary>
        /// 信号阈值
        /// </summary>
        public int RssiThreshold
        {
            get => _rssiThreshold;
            set => SetProperty(ref _rssiThreshold, value);
        }

        /// <summary>
        /// 绑定的设备地址
        /// </summary>
        public string DeviceAddress
        {
            get => _deviceAddress;
            set => SetProperty(ref _deviceAddress, value);
        }

        /// <summary>
        /// 蓝牙类型 1=经典蓝牙 2=BLE
        /// </summary>
        public int BluetoothType
        {
            get => _bluetoothType;
            set => SetProperty(ref _bluetoothType, value);
        }

        /// <summary>
        /// 是否自动锁定
        /// </summary>
        public bool AutoLock
        {
            get => _autoLock;
            set => SetProperty(ref _autoLock, value);
        }

        /// <summary>
        /// 是否自动解锁
        /// </summary>
        public bool AutoUnlock
        {
            get => _autoUnlock;
            set => SetProperty(ref _autoUnlock, value);
        }

        /// <summary>
        /// 不干预手动锁定
        /// </summary>
        public bool ManualLock
        {
            get => _manualLock;
            set => SetProperty(ref _manualLock, value);
        }

        /// <summary>
        /// 不干预手动解锁
        /// </summary>
        public bool ManualUnlock
        {
            get => _manualUnlock;
            set => SetProperty(ref _manualUnlock, value);
        }

        /// <summary>
        /// 开启「不干预手动解锁」后，只要这次解锁期间看到过蓝牙，信号断开仍自动锁屏。
        /// </summary>
        public bool LockWhenSeen
        {
            get => _lockWhenSeen;
            set => SetProperty(ref _lockWhenSeen, value);
        }

        /// <summary>
        /// 开机自启
        /// </summary>
        public bool AutoStart
        {
            get => _autoStart;
            set => SetProperty(ref _autoStart, value);
        }

        /// <summary>
        /// 锁定延迟（秒）- 设备离开后多少秒锁定
        /// </summary>
        public int LockDelay
        {
            get => _lockDelay;
            set => SetProperty(ref _lockDelay, value);
        }

        /// <summary>
        /// 解锁延迟（秒）- 设备进入后多少秒解锁
        /// </summary>
        public int UnlockDelay
        {
            get => _unlockDelay;
            set => SetProperty(ref _unlockDelay, value);
        }

        /// <summary>
        /// 锁屏/解锁前的提示秒数。0 表示不提示，直接执行。
        /// </summary>
        public int ActionWarnSeconds
        {
            get => _actionWarnSeconds;
            set => SetProperty(ref _actionWarnSeconds, value < 0 ? 0 : value);
        }

        /// <summary>
        /// 仅在键盘鼠标空闲指定秒数后，才根据蓝牙离开锁屏。
        /// </summary>
        public bool LockOnlyWhenIdle
        {
            get => _lockOnlyWhenIdle;
            set => SetProperty(ref _lockOnlyWhenIdle, value);
        }

        public int IdleLockSeconds
        {
            get => _idleLockSeconds;
            set => SetProperty(ref _idleLockSeconds, value < 1 ? 1 : value);
        }

        /// <summary>
        /// 滞后区间（dB）。进入范围要比离开更近，减少临界抖动。
        /// </summary>
        public int HysteresisDb
        {
            get => _hysteresisDb;
            set => SetProperty(ref _hysteresisDb, value);
        }

        /// <summary>
        /// 信号新鲜窗口（秒）。超过该时间未见新广播就不再显示 RSSI、也不能据此解锁。
        /// 判“离开”用的是更长的在场窗口（BLE 30 秒 / 经典 20 秒），避免收不到广播就误锁。
        /// </summary>
        public int PresenceTimeout
        {
            get => _presenceTimeout;
            set => SetProperty(ref _presenceTimeout, value);
        }

        /// <summary>true=全部在附近才解锁；false=任一设备即可</summary>
        public bool RequireAllDevices
        {
            get => _requireAllDevices;
            set => SetProperty(ref _requireAllDevices, value);
        }

        public bool UseLocalUnlock
        {
            get => _useLocalUnlock;
            set => SetProperty(ref _useLocalUnlock, value);
        }

        /// <summary>
        /// 兼容开关：是否接受旧版未认证 USP1 固定地址广播。默认 false（不安全，仅高级配置 INI 可临时开启）。
        /// </summary>
        public bool AllowLegacyPhoneBeacon
        {
            get => _allowLegacyPhoneBeacon;
            set => SetProperty(ref _allowLegacyPhoneBeacon, value);
        }

        public List<BoundDevice> Devices
        {
            get => _devices;
            set => SetProperty(ref _devices, value ?? new List<BoundDevice>());
        }
    }
}

