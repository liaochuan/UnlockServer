using System;
using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using UnlockServer.Models;
using UnlockServer.ViewModels;

namespace UnlockServer.Views
{
    /// <summary>
    /// DeviceListWindow.xaml 的交互逻辑
    /// </summary>
    public partial class DeviceListWindow : Window
    {
        private readonly DeviceListViewModel _viewModel;
        private BluetoothDeviceModel _pairingDevice;

        public string SelectedAddress { get; private set; }
        public int SelectedBluetoothType { get; private set; }

        public DeviceListWindow(int bluetoothType = 1, string initialAddress = "",
            int presenceTimeout = BluetoothDeviceModel.MinimumPresenceTimeoutSeconds,
            Action<BoundDevice> onPhonePaired = null)
        {
            InitializeComponent();

            // 从地址中提取纯 MAC 地址
            var pureAddress = ExtractAddress(initialAddress);

            _viewModel = new DeviceListViewModel(bluetoothType, pureAddress, presenceTimeout,
                onPhonePaired: onPhonePaired);
            DataContext = _viewModel;

            _viewModel.OnDeviceSelected += ViewModel_OnDeviceSelected;

            Loaded += DeviceListWindow_Loaded;
        }

        private void DeviceListWindow_Loaded(object sender, RoutedEventArgs e)
        {
            _viewModel.StartScanning();
        }

        private void Window_Closing(object sender, CancelEventArgs e)
        {
            _viewModel.OnDeviceSelected -= ViewModel_OnDeviceSelected;
            _viewModel.Dispose();
        }

        private void ViewModel_OnDeviceSelected(object sender, DeviceSelectedEventArgs e)
        {
            SelectedAddress = e.Address;
            SelectedBluetoothType = e.BluetoothType;
            DialogResult = true;
            Close();
        }

        #region 无边框窗口控制

        private void TitleBar_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
        {
            if (e.ClickCount == 1)
            {
                DragMove();
            }
        }

        private void CloseButton_Click(object sender, RoutedEventArgs e)
        {
            DialogResult = false;
            Close();
        }

        #endregion

        private void CancelButton_Click(object sender, RoutedEventArgs e)
        {
            DialogResult = false;
            Close();
        }

        private void DeviceListBox_SelectionChanged(object sender, System.Windows.Controls.SelectionChangedEventArgs e)
        {
            if (_viewModel == null || PairingOverlay.Visibility == Visibility.Visible) return;
            var device = _viewModel.SelectedDevice;
            if (device == null || !device.IsUnpairedPhoneBeacon) return;

            // 点击列表中的未配对解锁广播设备：弹出配对码输入对话框，不直接作为普通设备绑定。
            _pairingDevice = device;
            PairingDeviceNameText.Text = "设备：" + device.DisplayName;
            PairingErrorText.Text = "";
            PairPhoneCodeBox.Clear();
            PairingOverlay.Visibility = Visibility.Visible;
            PairPhoneCodeBox.Focus();
        }

        private void CancelPairingButton_Click(object sender, RoutedEventArgs e)
        {
            ClosePairingDialog();
        }

        private void ConfirmPairingButton_Click(object sender, RoutedEventArgs e)
        {
            if (_pairingDevice == null) return;
            string code = PairPhoneCodeBox.Password;
            if (string.IsNullOrWhiteSpace(code))
            {
                PairingErrorText.Text = "请输入手机显示的配对码";
                return;
            }

            string error;
            if (_viewModel.TryPairPhoneBeacon(_pairingDevice, code, out error))
            {
                PairPhoneCodeBox.Clear();
                PairingOverlay.Visibility = Visibility.Collapsed;
                _pairingDevice = null;
                string message = string.IsNullOrEmpty(_viewModel.LastPairedDevice?.Name)
                    ? "配对成功，已添加手机设备"
                    : "配对成功，已添加：" + _viewModel.LastPairedDevice.Name;
                MessageDialog.ShowSuccess(message, owner: this);
                DialogResult = true;
                Close();
            }
            else
            {
                PairingErrorText.Text = error;
                PairPhoneCodeBox.Clear();
                MessageDialog.ShowError("配对失败：" + error, owner: this);
            }
        }

        private void ClosePairingDialog()
        {
            PairingOverlay.Visibility = Visibility.Collapsed;
            _pairingDevice = null;
            PairPhoneCodeBox.Clear();
            PairingErrorText.Text = "";
            _viewModel.SelectedDevice = null;
        }

        /// <summary>
        /// 从复合地址字符串中提取纯 MAC 地址
        /// </summary>
        private static string ExtractAddress(string input)
        {
            if (string.IsNullOrEmpty(input)) return "";

            // 尝试从 "Name[AA:BB:CC:DD:EE:FF]" 格式中提取
            var startIndex = input.LastIndexOf('[');
            var endIndex = input.LastIndexOf(']');
            if (startIndex >= 0 && endIndex > startIndex)
            {
                return input.Substring(startIndex + 1, endIndex - startIndex - 1);
            }

            return input;
        }
    }
}
