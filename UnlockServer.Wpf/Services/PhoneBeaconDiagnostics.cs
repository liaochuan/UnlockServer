using System.Globalization;

namespace UnlockServer.Services
{
    /// <summary>
    /// 未验证 USP2 广播的限频诊断：只输出 slot 偏移与 RSSI，不包含密钥、KeyId 或设备名。
    /// </summary>
    public static class PhoneBeaconDiagnostics
    {
        public const long RejectedLogIntervalMs = 10000;

        /// <summary>同一原始 BLE 地址两次拒绝日志至少间隔 10 秒；时间回退时允许重新记录。</summary>
        public static bool ShouldLogRejected(long? lastLoggedAtMs, long nowUnixMs)
        {
            if (!lastLoggedAtMs.HasValue) return true;
            if (nowUnixMs < lastLoggedAtMs.Value) return true;
            return nowUnixMs - lastLoggedAtMs.Value >= RejectedLogIntervalMs;
        }

        /// <summary>生成诊断文本，例如 <c>slot偏移=-2，RSSI=-62dBm</c>；畸形/非 USP2 载荷返回 null。</summary>
        public static string DescribeRejectedUsp2(byte[] payload, long nowUnixMs, short rssi)
        {
            int? delta = UnlockPhoneBeacon.SlotDelta(payload, nowUnixMs);
            if (!delta.HasValue) return null;
            return string.Format(CultureInfo.InvariantCulture, "slot偏移={0}，RSSI={1}dBm", delta.Value, rssi);
        }
    }
}
