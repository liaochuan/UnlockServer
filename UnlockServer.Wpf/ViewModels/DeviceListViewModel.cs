using System;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows;
using System.Windows.Input;
using System.Windows.Threading;
using UnlockServer.Models;
using UnlockServer.Services;
using UnlockServer.Views;
using UnlockServer;

namespace UnlockServer.ViewModels
{
    /// <summary>
    /// 设备列表视图模型
    /// </summary>
    public class DeviceListViewModel : ViewModelBase, IDisposable
    {
        #region 字段

        private readonly BluetoothService _bluetoothService;
        private readonly PhoneKeyStore _phoneKeyStore;
        private readonly Action<BoundDevice> _onPhonePaired;
        private readonly DispatcherTimer _refreshTimer;
        private readonly int _presenceTimeout;
        private bool _disposed;

        private ObservableCollection<BluetoothDeviceModel> _devices;
        private BluetoothDeviceModel _selectedDevice;
        private int _bluetoothType = 2;
        private bool _isScanning;
        private string _searchText = "";
        private string _selectedAddress;
        private string _manualAddress = "";
        private string _scanHint = "手机认证广播（解锁广播）设备会置顶显示，名称由手机端设置：点击列表中的解锁广播设备并输入手机显示的配对码完成配对；旧版 UnlockPhone-XXXX / 02:55:4C 广播默认禁用。手表/手环搜不到时：断开与手机的蓝牙，打开可被发现或心率广播，也可手动输入 MAC。";
        private string _pairingStatusText = "";

        // 排序防抖
        private DateTime _lastSortTime = DateTime.MinValue;
        private int _lastDeviceCount = 0;
        private const int SortIntervalSeconds = 10;

        #endregion

        #region 属性

        public ObservableCollection<BluetoothDeviceModel> Devices
        {
            get => _devices;
            set => SetProperty(ref _devices, value);
        }

        public BluetoothDeviceModel SelectedDevice
        {
            get => _selectedDevice;
            set
            {
                if (SetProperty(ref _selectedDevice, value))
                {
                    _selectedAddress = value?.Address;
                }
            }
        }

        public int BluetoothType
        {
            get => _bluetoothType;
            set
            {
                if (SetProperty(ref _bluetoothType, value))
                {
                    OnPropertyChanged(nameof(IsClassicBluetooth));
                    OnPropertyChanged(nameof(IsBLE));
                    OnPropertyChanged(nameof(IsAllBluetooth));
                    OnPropertyChanged(nameof(IsUnlockPhoneFilter));
                    FilterDevices();
                }
            }
        }

        public bool IsClassicBluetooth
        {
            get => _bluetoothType == 1;
            set
            {
                if (value) BluetoothType = 1;
            }
        }

        public bool IsBLE
        {
            get => _bluetoothType == 2;
            set
            {
                if (value) BluetoothType = 2;
            }
        }

        public bool IsAllBluetooth
        {
            get => _bluetoothType == 0;
            set
            {
                if (value) BluetoothType = 0;
            }
        }

        public bool IsUnlockPhoneFilter
        {
            get => _bluetoothType == 3;
            set
            {
                if (value) BluetoothType = 3;
            }
        }

        public string ManualAddress
        {
            get => _manualAddress;
            set => SetProperty(ref _manualAddress, value);
        }

        public string ScanHint
        {
            get => _scanHint;
            set => SetProperty(ref _scanHint, value);
        }

        public bool IsScanning
        {
            get => _isScanning;
            set
            {
                if (SetProperty(ref _isScanning, value))
                {
                    OnPropertyChanged(nameof(ShowScanningHint));
                }
            }
        }

        /// <summary>
        /// 是否显示扫描提示（扫描中且列表为空）
        /// </summary>
        public bool ShowScanningHint => _isScanning && (Devices == null || Devices.Count == 0);

        public string SearchText
        {
            get => _searchText;
            set
            {
                if (SetProperty(ref _searchText, value))
                {
                    FilterDevices();
                }
            }
        }

        public string SelectedAddress
        {
            get => _selectedAddress;
            set => SetProperty(ref _selectedAddress, value);
        }

        public string PairingStatusText
        {
            get => _pairingStatusText;
            set => SetProperty(ref _pairingStatusText, value);
        }

        /// <summary>最近一次成功配对的设备（不含密钥/配对码）。</summary>
        public BoundDevice LastPairedDevice { get; private set; }

        #endregion

        #region 命令

        public ICommand SelectCommand { get; }
        public ICommand RefreshCommand { get; }
        public ICommand UseManualAddressCommand { get; }

        #endregion

        #region 构造函数

        public DeviceListViewModel(int initialBluetoothType = 1, string initialAddress = "",
            int presenceTimeout = BluetoothDeviceModel.MinimumPresenceTimeoutSeconds,
            PhoneKeyStore phoneKeyStore = null, Action<BoundDevice> onPhonePaired = null)
        {
            _devices = new ObservableCollection<BluetoothDeviceModel>();
            _bluetoothType = initialBluetoothType;
            _selectedAddress = initialAddress;
            _presenceTimeout = presenceTimeout;
            _phoneKeyStore = phoneKeyStore ?? new PhoneKeyStore();
            _onPhonePaired = onPhonePaired;

            _bluetoothService = BluetoothService.Shared;
            // 初始化定时器
            _refreshTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromMilliseconds(500)
            };
            _refreshTimer.Tick += RefreshTimer_Tick;

            // 初始化命令
            SelectCommand = new RelayCommand(SelectDevice, CanSelectDevice);
            RefreshCommand = new RelayCommand(_ => RestartScanning());
            UseManualAddressCommand = new RelayCommand(UseManualAddress);
        }

        #endregion

        #region 公共方法

        /// <summary>
        /// 配对扫描列表中点击的未配对 USP2 解锁广播设备：用该设备最近一次广播载荷验证配对码，
        /// 通过后按手机设置的名称保存管理员加密密钥库并创建逻辑地址 phone:&lt;KeyId&gt; 的 BoundDevice；
        /// 不匹配/广播过期/保存或回调失败均 fail-closed，失败时回滚本次新增密钥。
        /// </summary>
        public bool TryPairPhoneBeacon(BluetoothDeviceModel device, string pairingCode, out string error, long? nowUnixMs = null)
        {
            error = "";
            if (device == null || !device.IsUnpairedPhoneBeacon ||
                device.BeaconPayload == null || device.BeaconPayload.Length != UnlockPhoneBeacon.PayloadLength)
            {
                error = "未收到该手机最新的解锁广播，请靠近手机后重试";
                PairingStatusText = error;
                return false;
            }

            byte[] key = null;
            try
            {
                if (!UnlockPhoneBeacon.TryParsePairingCode(pairingCode ?? "", out key))
                {
                    error = "配对码格式不正确：请输入手机显示的 32 位十六进制配对码（可含 - 或空格）";
                    PairingStatusText = error;
                    return false;
                }

                long now = nowUnixMs ?? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                if (!UnlockPhoneBeacon.TryVerify(key, device.BeaconPayload, now, out _))
                {
                    error = "配对码与该手机的解锁广播不匹配，或广播已过期；请确认手机显示的最新配对码并靠近后重试";
                    PairingStatusText = error;
                    return false;
                }

                string label = UnlockPhoneBeacon.NormalizeDeviceName(string.IsNullOrWhiteSpace(device.Name) ? null : device.Name);
                PairedPhone phone;
                if (!_phoneKeyStore.TryAddKey(label, key, out phone, out error))
                {
                    if (string.IsNullOrEmpty(error)) error = "配对失败";
                    PairingStatusText = error;
                    return false;
                }

                var paired = new BoundDevice
                {
                    Name = phone.Label,
                    Address = "phone:" + phone.KeyId,
                    BluetoothType = 2,
                    Enabled = true,
                    MaintainConnection = false
                };

                _bluetoothService.ReloadPhoneKeys();
                if (_bluetoothService.PhoneKeyLoadFailed)
                {
                    bool rolledBack = RollbackNewlyAddedKey(phone.KeyId);
                    error = ConfigNotice.BuildPhoneKeyLoadFailureNotice() +
                        (rolledBack ? " 本次配对密钥已回滚，请修复后重新配对。" : " 本次配对密钥回滚未确认，请管理员手工检查密钥库。");
                    PairingStatusText = error;
                    return false;
                }

                try
                {
                    _onPhonePaired?.Invoke(new BoundDevice
                    {
                        Name = paired.Name,
                        Address = paired.Address,
                        BluetoothType = paired.BluetoothType,
                        Enabled = paired.Enabled,
                        MaintainConnection = paired.MaintainConnection
                    });
                }
                catch (Exception ex)
                {
                    LogHelper.WriteLine("保存配对绑定设备失败: " + ex.GetType().Name);
                    bool rolledBack = RollbackNewlyAddedKey(phone.KeyId);
                    error = rolledBack
                        ? "保存配对设备失败，已回滚本次配对密钥；请以管理员身份检查配置权限后重试。"
                        : "保存配对设备失败且配对密钥回滚未确认；请管理员检查密钥库后重新配对。";
                    PairingStatusText = error;
                    return false;
                }

                LastPairedDevice = paired;
                PairingStatusText = "已配对并添加：" + paired.DisplayName;
                OnPropertyChanged(nameof(LastPairedDevice));
                return true;
            }
            finally
            {
                if (key != null) Array.Clear(key, 0, key.Length);
            }
        }

        /// <summary>只删除本次刚新增的 KeyId，随后重载验证器；回滚失败只记录异常类型。</summary>
        private bool RollbackNewlyAddedKey(string keyId)
        {
            bool removed = false;
            try
            {
                removed = !string.IsNullOrEmpty(keyId) && _phoneKeyStore.Remove(keyId);
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine("回滚手机配对密钥失败: " + ex.GetType().Name);
            }
            _bluetoothService.ReloadPhoneKeys();
            return removed;
        }

        public void StartScanning()
        {
            if (_disposed || IsScanning) return;
            try
            {
                _bluetoothService.AddScanUser(discovery: true);
                _refreshTimer.Start();
                IsScanning = true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"启动扫描失败: {LogRedactor.ForException(ex)}");
                MessageDialog.ShowError("启动蓝牙扫描失败！");
            }
        }

        public void StopScanning()
        {
            if (!IsScanning) return;
            try
            {
                _refreshTimer.Stop();
                IsScanning = false;
                _bluetoothService.RemoveScanUser(discovery: true);
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"停止扫描失败: {LogRedactor.ForException(ex)}");
            }
        }

        #endregion

        #region 命令实现

        private bool CanSelectDevice(object parameter)
        {
            // 未配对解锁广播必须经配对对话框验证配对码后添加，不能直接作为普通设备绑定。
            return SelectedDevice != null && !SelectedDevice.IsUnpairedPhoneBeacon;
        }

        private void SelectDevice(object parameter)
        {
            if (SelectedDevice == null)
            {
                MessageDialog.ShowWarning("请选择一个设备！");
                return;
            }
            if (SelectedDevice.IsUnpairedPhoneBeacon)
            {
                MessageDialog.ShowInfo("请直接点击该解锁广播设备并输入手机显示的配对码完成配对。");
                return;
            }

            ConfirmSelection(SelectedDevice);
        }

        private void ConfirmSelection(BluetoothDeviceModel device)
        {
            var type = device.Type == "BLE" ? 2 : 1;
            if (_bluetoothType == 1 || _bluetoothType == 2)
                type = _bluetoothType;

            OnDeviceSelected?.Invoke(this, new DeviceSelectedEventArgs
            {
                Address = $"{device.DisplayName}[{device.Address}]",
                BluetoothType = type
            });
        }

        private void UseManualAddress(object parameter)
        {
            if (!UnlockManager.IsValidBluetoothAddress(ManualAddress))
            {
                MessageDialog.ShowWarning("请输入有效的 MAC 地址，例如 AA:BB:CC:DD:EE:FF");
                return;
            }

            var device = _bluetoothService.AddManualDevice(ManualAddress, type: _bluetoothType);
            if (device == null)
            {
                if (_bluetoothType == 0)
                    MessageDialog.ShowWarning("无法识别该地址的蓝牙类型，请先选择「经典」或「BLE」再手动绑定。");
                else
                    MessageDialog.ShowError("无法添加该地址");
                return;
            }

            ConfirmSelection(device);
        }

        #endregion

        #region 事件处理

        private void RefreshTimer_Tick(object sender, EventArgs e)
        {
            RefreshDeviceList();
        }

        #endregion

        #region 私有方法

        private void RestartScanning()
        {
            Devices.Clear();
            if (_bluetoothService.IsScanning)
                _bluetoothService.RestartWatchers("device list refresh");
            else
                StartScanning();
        }

        private void RefreshDeviceList()
        {
            if (_disposed) return;
            var allDevices = _bluetoothService.GetDevices().Where(MatchesSearch).ToList();
            var addresses = new System.Collections.Generic.HashSet<string>(
                allDevices.Select(d => d.Address), StringComparer.OrdinalIgnoreCase);
            foreach (var old in Devices.Where(d => !addresses.Contains(d.Address)).ToList())
                Devices.Remove(old);

            foreach (var device in allDevices)
            {
                AddOrUpdateDevice(device);
            }

            // 排序防抖：只在设备数量变化或超过10秒后才重新排序
            var now = DateTime.Now;
            bool shouldSort = Devices.Count != _lastDeviceCount || 
                              (now - _lastSortTime).TotalSeconds >= SortIntervalSeconds;

            if (shouldSort)
            {
                // 排序：UnlockPhone 广播设备置顶，其次已配对设备，再按信号强度降序
                var sorted = Devices
                    .OrderByDescending(d => d.IsUnlockPhone)
                    .ThenByDescending(d => d.IsPaired)
                    .ThenByDescending(d => d.Rssi)
                    .ToList();
                for (int i = 0; i < sorted.Count; i++)
                {
                    var currentIndex = Devices.IndexOf(sorted[i]);
                    if (currentIndex != i)
                    {
                        Devices.Move(currentIndex, i);
                    }
                }

                _lastSortTime = now;
                _lastDeviceCount = Devices.Count;
            }

            // 恢复选中状态
            if (!string.IsNullOrEmpty(_selectedAddress) && SelectedDevice == null)
            {
                var device = Devices.FirstOrDefault(d => 
                    d.Address.Equals(_selectedAddress, StringComparison.OrdinalIgnoreCase));
                if (device != null)
                {
                    SelectedDevice = device;
                }
            }
        }

        private void AddOrUpdateDevice(BluetoothDeviceModel device)
        {
            var rssi = device.HasRecentSignal(DateTime.Now, _presenceTimeout) ? device.Rssi : (short)-100;
            bool isPairedPhone = device.IsUnlockPhone && !device.IsUnpairedPhoneBeacon &&
                BoundDevice.IsPhoneLogicalAddress(device.Address);
            var existing = Devices.FirstOrDefault(d => 
                d.Address.Equals(device.Address, StringComparison.OrdinalIgnoreCase));

            if (existing != null)
            {
                if (!string.IsNullOrEmpty(device.Name))
                    existing.Name = device.Name;
                existing.Rssi = rssi;
                existing.Type = device.Type;
                existing.LastSeen = device.LastSeen;
                existing.SignalTimestamp = device.SignalTimestamp;
                existing.IsConnected = device.IsConnected;
                existing.IsUnlockPhone = device.IsUnlockPhone;
                existing.IsUnpairedPhoneBeacon = device.IsUnpairedPhoneBeacon;
                if (device.BeaconPayload != null)
                    existing.BeaconPayload = (byte[])device.BeaconPayload.Clone();
                existing.IsPaired = device.IsPaired || isPairedPhone;
            }
            else
            {
                // 检查是否符合搜索条件
                if (MatchesSearch(device))
                {
                    // UI owns its models; scanner updates never raise WPF notifications.
                    var copy = device.Copy();
                    copy.Rssi = rssi;
                    copy.IsPaired = device.IsPaired || isPairedPhone;
                    Devices.Add(copy);
                    OnPropertyChanged(nameof(ShowScanningHint));
                }
            }
        }

        private void FilterDevices()
        {
            RefreshDeviceList();
            OnPropertyChanged(nameof(ShowScanningHint));
        }

        private bool MatchesSearch(BluetoothDeviceModel device)
        {
            if (_bluetoothType == 1 && device.Type != "Classic") return false;
            if (_bluetoothType == 2 && device.Type != "BLE") return false;
            if (_bluetoothType == 3 && !device.IsUnlockPhone) return false;
            if (string.IsNullOrWhiteSpace(_searchText))
                return true;

            var searchLower = _searchText.ToLower();
            // UnlockPhone 广播使用固定虚拟地址；允许用应用中文名“解锁广播”搜索。
            if (device.IsUnlockPhone && "解锁广播".IndexOf(searchLower, StringComparison.OrdinalIgnoreCase) >= 0)
                return true;
            return (device.Name?.ToLower().Contains(searchLower) ?? false) ||
                   (device.Address?.ToLower().Contains(searchLower) ?? false);
        }

        #endregion

        #region 事件

        public event EventHandler<DeviceSelectedEventArgs> OnDeviceSelected;

        #endregion

        #region IDisposable

        public void Dispose()
        {
            if (_disposed) return;
            StopScanning();
            _disposed = true;
            _refreshTimer.Tick -= RefreshTimer_Tick;
        }

        #endregion
    }

    /// <summary>
    /// 设备选择事件参数
    /// </summary>
    public class DeviceSelectedEventArgs : EventArgs
    {
        public string Address { get; set; }
        public int BluetoothType { get; set; }
    }
}

