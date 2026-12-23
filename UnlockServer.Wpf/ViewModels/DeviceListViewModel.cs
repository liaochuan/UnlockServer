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
        private string _scanHint = "手机认证广播请先在下方输入名称与配对码完成配对（配对后显示「解锁广播」）；手表/手环搜不到时：断开与手机的蓝牙，打开可被发现或心率广播，也可手动输入 MAC。旧版 UnlockPhone-XXXX / 02:55:4C 广播默认禁用。";
        private string _phonePairLabel = "";
        private string _phonePairCode = "";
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

        public string PhonePairLabel
        {
            get => _phonePairLabel;
            set => SetProperty(ref _phonePairLabel, value);
        }

        public string PhonePairCode
        {
            get => _phonePairCode;
            set => SetProperty(ref _phonePairCode, value);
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
        public ICommand PairPhoneBeaconCommand { get; }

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
            PairPhoneBeaconCommand = new RelayCommand(_ =>
            {
                string error;
                if (!TryPairPhoneBeacon(PhonePairLabel, PhonePairCode, out error))
                    PairingStatusText = error;
            });
        }

        #endregion

        #region 公共方法

        /// <summary>
        /// 配对手机 v2 认证广播：验证 32 位十六进制配对码、查重并保存到管理员加密密钥库，
        /// 创建逻辑地址 phone:&lt;KeyId&gt; 的 BoundDevice（BLE、启用、不保持连接），通知蓝牙服务重载。
        /// 密钥重载或设备持久化回调失败时回滚本次新增密钥（不删除既有重复密钥）；
        /// 错误信息不回显配对码或密钥，并引导管理员修复/重新配对。
        /// </summary>
        public bool TryPairPhoneBeacon(string label, string pairingCode, out string error)
        {
            error = "";
            string trimmedLabel = (label ?? "").Trim();
            if (trimmedLabel.Length == 0)
            {
                error = "请输入设备名称";
                PairingStatusText = error;
                return false;
            }

            PairedPhone phone;
            if (!_phoneKeyStore.TryAdd(trimmedLabel, pairingCode ?? "", out phone, out error))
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
            PhonePairCode = "";
            PairingStatusText = "已配对并添加：" + paired.DisplayName;
            OnPropertyChanged(nameof(LastPairedDevice));
            return true;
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
            return SelectedDevice != null;
        }

        private void SelectDevice(object parameter)
        {
            if (SelectedDevice == null)
            {
                MessageDialog.ShowWarning("请选择一个设备！");
                return;
            }

            // 通过事件通知选择完成
            var type = SelectedDevice.Type == "BLE" ? 2 : 1;
            if (_bluetoothType == 1 || _bluetoothType == 2)
                type = _bluetoothType;

            OnDeviceSelected?.Invoke(this, new DeviceSelectedEventArgs
            {
                Address = $"{SelectedDevice.DisplayName}[{SelectedDevice.Address}]",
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
                MessageDialog.ShowError("无法添加该地址");
                return;
            }

            AddOrUpdateDevice(device);
            SelectedDevice = Devices.FirstOrDefault(d =>
                d.Address.Equals(device.Address, StringComparison.OrdinalIgnoreCase));
            SelectDevice(null);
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
            var existing = Devices.FirstOrDefault(d => 
                d.Address.Equals(device.Address, StringComparison.OrdinalIgnoreCase));

            if (existing != null)
            {
                if (!string.IsNullOrEmpty(device.Name))
                    existing.Name = device.Name;
                existing.Rssi = rssi;
                existing.Type = device.Type;
                existing.LastSeen = device.LastSeen;
                existing.IsConnected = device.IsConnected;
                if (device.IsPaired)
                    existing.IsPaired = true;
            }
            else
            {
                // 检查是否符合搜索条件
                if (MatchesSearch(device))
                {
                    // UI owns its models; scanner updates never raise WPF notifications.
                    var copy = device.Copy();
                    copy.Rssi = rssi;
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

