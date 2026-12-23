using System;
using System.Runtime.Serialization;
using UnlockServer.ViewModels;

namespace UnlockServer.Models
{
    [DataContract]
    public class BoundDevice : ViewModelBase
    {
        private string _name;
        private string _address;
        private int _bluetoothType = 2;
        private bool _enabled = true;
        private short _rssi = -100;
        private bool _isInRange;
        private string _statusText = "等待中";
        private bool _maintainConnection;

        [DataMember]
        public string Name
        {
            get => _name;
            set
            {
                if (SetProperty(ref _name, value))
                    OnPropertyChanged(nameof(DisplayName));
            }
        }

        [DataMember]
        public string Address
        {
            get => _address;
            set
            {
                if (SetProperty(ref _address, value))
                {
                    OnPropertyChanged(nameof(PhoneKeyId));
                    OnPropertyChanged(nameof(IsPhoneBeacon));
                    OnPropertyChanged(nameof(SupportsMaintainConnection));
                    OnPropertyChanged(nameof(NormalizedAddress));
                }
            }
        }

        /// <summary>phone:&lt;KeyId&gt; 逻辑地址中的 KeyId（非 phone: 地址返回空）；仅用于本地匹配，不用于广播。</summary>
        public string PhoneKeyId => GetPhoneKeyId(Address);

        public bool IsPhoneBeacon => IsPhoneLogicalAddress(Address);

        public bool SupportsMaintainConnection =>
            BluetoothType != 1 && !IsNonConnectablePhoneAddress(Address);

        [DataMember]
        public int BluetoothType
        {
            get => _bluetoothType;
            set
            {
                if (SetProperty(ref _bluetoothType, value))
                {
                    OnPropertyChanged(nameof(TypeLabel));
                    OnPropertyChanged(nameof(SupportsMaintainConnection));
                }
            }
        }

        [DataMember]
        public bool Enabled
        {
            get => _enabled;
            set => SetProperty(ref _enabled, value);
        }

        /// <summary>
        /// 保持 GATT 连接（仅 BLE）。开启后断开即视为离开，但会与手机 App 争用同一连接。
        /// </summary>
        [DataMember]
        public bool MaintainConnection
        {
            get => _maintainConnection;
            set => SetProperty(ref _maintainConnection, value);
        }

        public short Rssi
        {
            get => _rssi;
            set
            {
                if (SetProperty(ref _rssi, value))
                    OnPropertyChanged(nameof(RssiDisplay));
            }
        }

        public bool IsInRange
        {
            get => _isInRange;
            set => SetProperty(ref _isInRange, value);
        }

        public string StatusText
        {
            get => _statusText;
            set => SetProperty(ref _statusText, value);
        }

        public string DisplayName => string.IsNullOrWhiteSpace(Name) ? (Address ?? "未命名") : Name;

        public string TypeLabel => BluetoothType == 1 ? "经典" : "BLE";

        public string RssiDisplay => Rssi > -100 ? $"{Rssi} dBm" : "--";

        /// <summary>phone:&lt;KeyId&gt; 是逻辑地址，不做 MAC 大写/拼接规范化。</summary>
        public string NormalizedAddress => IsPhoneLogicalAddress(Address)
            ? Address
            : (BluetoothDiscover.NormalizeAddress(Address) ?? Address);

        public static bool IsPhoneLogicalAddress(string address)
        {
            return !string.IsNullOrWhiteSpace(address) &&
                   address.TrimStart().StartsWith("phone:", StringComparison.OrdinalIgnoreCase);
        }

        public static string GetPhoneKeyId(string address)
        {
            if (!IsPhoneLogicalAddress(address)) return null;
            string trimmed = address.TrimStart();
            return trimmed.Substring("phone:".Length).Trim();
        }

        /// <summary>旧版 USP1 固定虚拟地址前缀（02:55:4C），仅作稳定标识，不是真实可连接 MAC。</summary>
        public static bool IsLegacyVirtualPhoneAddress(string address)
        {
            if (string.IsNullOrWhiteSpace(address)) return false;
            string normalized = address.Trim().Replace('-', ':').ToUpperInvariant();
            return normalized.StartsWith("02:55:4C", StringComparison.Ordinal);
        }

        /// <summary>逻辑/虚拟手机地址不能用于 GATT 连接或保持连接。</summary>
        public static bool IsNonConnectablePhoneAddress(string address)
        {
            return IsPhoneLogicalAddress(address) || IsLegacyVirtualPhoneAddress(address);
        }
    }
}
