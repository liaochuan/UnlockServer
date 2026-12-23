using System;
using UnlockServer.Models;

namespace UnlockServer.Services
{
    /// <summary>
    /// 未配对 USP2 扫描候选的展示/清理策略：BLE 广播地址可能因广播重启或手机重命名而变化，
    /// 候选按原始地址临时保存，但只允许短时出现；同名候选仅保留最新一条，避免列表累积重复设备或残留旧地址。
    /// </summary>
    public static class PhoneCandidatePolicy
    {
        public const long UnpairedPhoneCandidateTimeoutMs = 10000;

        public static bool IsFreshUnpairedCandidate(BluetoothDeviceModel device, DateTime now)
        {
            if (device == null || !device.IsUnpairedPhoneBeacon) return true;
            if (device.LastSeen == DateTime.MinValue) return false;
            return (now - device.LastSeen).TotalMilliseconds <= UnpairedPhoneCandidateTimeoutMs;
        }

        public static bool IsStaleUnpairedCandidate(BluetoothDeviceModel device, DateTime now)
        {
            if (device == null || !device.IsUnpairedPhoneBeacon) return false;
            if (device.LastSeen == DateTime.MinValue) return true;
            return (now - device.LastSeen).TotalMilliseconds > UnpairedPhoneCandidateTimeoutMs;
        }

        public static bool ShouldRemoveUnpairedCandidate(BluetoothDeviceModel candidate,
            string currentAddress, string currentName)
        {
            if (candidate == null || !candidate.IsUnpairedPhoneBeacon) return false;
            if (string.IsNullOrWhiteSpace(currentAddress) || string.IsNullOrWhiteSpace(currentName))
                return false;
            if (string.Equals(candidate.Address, currentAddress, StringComparison.OrdinalIgnoreCase))
                return false;
            return string.Equals(candidate.Name, currentName, StringComparison.Ordinal);
        }
    }
}
