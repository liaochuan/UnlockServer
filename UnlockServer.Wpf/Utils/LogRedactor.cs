using System;
using System.ComponentModel;
using System.Globalization;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace UnlockServer
{
    /// <summary>
    /// 日志脱敏纯函数：账号、蓝牙地址/手机逻辑地址、KeyId 与异常都只输出不可还原的安全摘要。
    /// </summary>
    public static class LogRedactor
    {
        public const string MaskedAccount = "u***";
        private const string PhonePrefix = "phone:";

        /// <summary>账号统一输出固定占位符，不透露域、用户名或长度。</summary>
        public static string MaskAccount(string account)
        {
            return string.IsNullOrWhiteSpace(account) ? "" : MaskedAccount;
        }

        /// <summary>
        /// 蓝牙地址保留首字节与末两字节；phone:&lt;KeyId&gt; 仅保留截断 KeyId；
        /// 其他不可识别地址格式只输出不可逆短哈希前缀，绝不输出完整原值。
        /// </summary>
        public static string MaskAddress(string address)
        {
            if (string.IsNullOrWhiteSpace(address)) return "";
            string trimmed = address.Trim();

            if (trimmed.StartsWith(PhonePrefix, StringComparison.OrdinalIgnoreCase))
                return PhonePrefix + MaskPhoneKeyId(trimmed.Substring(PhonePrefix.Length));

            string maskedMac = TryMaskMacAddress(trimmed);
            if (maskedMac != null) return maskedMac;

            using (var sha = SHA256.Create())
            {
                byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(trimmed.ToUpperInvariant()));
                return "addr#" + ToHexLower(hash, 4);
            }
        }

        /// <summary>手机逻辑地址 KeyId 仅保留前 4 位 + "..."；过短时全部隐藏。</summary>
        public static string MaskPhoneKeyId(string keyId)
        {
            if (string.IsNullOrWhiteSpace(keyId)) return "";
            string trimmed = keyId.Trim();
            if (trimmed.StartsWith(PhonePrefix, StringComparison.OrdinalIgnoreCase))
                trimmed = trimmed.Substring(PhonePrefix.Length);
            if (trimmed.Length <= 4) return "***";
            return trimmed.Substring(0, 4) + "...";
        }

        /// <summary>
        /// 只输出异常类型与安全错误码，绝不输出 message/堆栈/内部异常文本（可能含路径、账号或服务端内容）。
        /// </summary>
        public static string ForException(Exception ex)
        {
            if (ex == null) return "";
            string typeName = ex.GetType().Name;
            var socketError = ex as SocketException;
            if (socketError != null)
                return typeName + "(SocketError=" + socketError.SocketErrorCode + ")";
            var win32 = ex as Win32Exception;
            if (win32 != null)
                return typeName + "(Win32=" + win32.NativeErrorCode.ToString(CultureInfo.InvariantCulture) + ")";
            return typeName + "(0x" + ((uint)ex.HResult).ToString("X8", CultureInfo.InvariantCulture) + ")";
        }

        private static string TryMaskMacAddress(string value)
        {
            string hex = null;
            if (value.Length == 12)
            {
                if (IsHex(value)) hex = value;
            }
            else if (value.Length == 17)
            {
                char separator = value[2];
                if ((separator == ':' || separator == '-') &&
                    value[5] == separator && value[8] == separator &&
                    value[11] == separator && value[14] == separator)
                {
                    var builder = new StringBuilder(12);
                    for (int i = 0; i < value.Length; i++)
                    {
                        if (i == 2 || i == 5 || i == 8 || i == 11 || i == 14) continue;
                        if (!IsHexChar(value[i])) { builder.Length = 0; break; }
                        builder.Append(value[i]);
                    }
                    if (builder.Length == 12) hex = builder.ToString();
                }
            }
            if (hex == null) return null;

            return hex.Substring(0, 2).ToUpperInvariant() +
                ":**:**:" +
                hex.Substring(8, 2).ToUpperInvariant() + ":" +
                hex.Substring(10, 2).ToUpperInvariant();
        }

        private static bool IsHex(string value)
        {
            for (int i = 0; i < value.Length; i++)
                if (!IsHexChar(value[i])) return false;
            return true;
        }

        private static bool IsHexChar(char c)
        {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        }

        private static string ToHexLower(byte[] bytes, int count)
        {
            const string digits = "0123456789abcdef";
            var builder = new StringBuilder(count * 2);
            for (int i = 0; i < count && i < bytes.Length; i++)
            {
                builder.Append(digits[bytes[i] >> 4]);
                builder.Append(digits[bytes[i] & 0x0F]);
            }
            return builder.ToString();
        }
    }
}
