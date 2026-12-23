using System;

namespace UnlockServer.Services
{
    /// <summary>
    /// [Legacy v1，未认证，默认拒绝] 解析 UnlockPhone（Android）旧版 BLE 广播载荷：
    /// Manufacturer Specific Data，Company ID 0xFFFF，载荷 = ASCII "USP1" + 6 字节虚拟地址。
    /// 仅保留给显式开启 AllowLegacyPhoneBeacon 的临时兼容路径；默认在场判定必须使用
    /// v2 认证广播 <see cref="UnlockPhoneBeacon"/>，不得把 USP1 当作在场信号。
    /// 虚拟地址固定以 02:55:4C 开头（本地管理单播），只作为稳定逻辑标识，
    /// 不对应手机真实蓝牙 MAC，也不能用于建立连接。
    /// </summary>
    public static class UnlockPhoneAdvertisement
    {
        public const ushort CompanyId = 0xFFFF;
        public const int PayloadLength = 10;
        public const string VirtualAddressPrefix = "02:55:4C";

        private static readonly byte[] Magic = { 0x55, 0x53, 0x50, 0x31 };

        public static bool TryParse(ushort companyId, byte[] data, out string address, out string name)
        {
            address = null;
            name = null;

            if (companyId != CompanyId || data == null || data.Length != PayloadLength)
                return false;

            if (data[0] != Magic[0] || data[1] != Magic[1] || data[2] != Magic[2] || data[3] != Magic[3])
                return false;

            // 只接受 02:55:4C 前缀，避免把任意本地管理地址当作 UnlockPhone。
            if (data[4] != 0x02 || data[5] != 0x55 || data[6] != 0x4C)
                return false;

            address = string.Format(
                "{0:X2}:{1:X2}:{2:X2}:{3:X2}:{4:X2}:{5:X2}",
                data[4], data[5], data[6], data[7], data[8], data[9]);
            name = "UnlockPhone-" + address.Replace(":", string.Empty).Substring(8);
            return true;
        }
    }
}
