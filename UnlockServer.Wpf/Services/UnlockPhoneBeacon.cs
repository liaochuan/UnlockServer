using System;
using System.Security.Cryptography;
using System.Text;

namespace UnlockServer.Services
{
    /// <summary>
    /// UnlockPhone 认证广播协议 v2（USP2），与 Android 端 PhoneBeaconProtocol 对应。
    ///
    /// Manufacturer Specific Data（22 字节）：
    ///   [0..3]   "USP2" (55 53 50 32)
    ///   [4..7]   slot，无符号 32 位大端，slot = floor(unixMs / 5000) mod 2^32
    ///   [8..11]  rotatingId = HMAC-SHA256(key, "UnlockPhone-v2-id" || slotBE)[0..3]
    ///   [12..21] tag        = HMAC-SHA256(key, "UnlockPhone-v2-tag" || payload[0..11])[0..9]
    ///
    /// 配对码为 16 字节密钥的 32 位大写十六进制；验证允许当前时间片 [-1, +1]。
    /// </summary>
    public static class UnlockPhoneBeacon
    {
        public const ushort CompanyId = 0xFFFF;
        public const long SlotSeconds = 5;
        public const int PayloadLength = 22;
        public const int DeviceNameMaxBytes = 20;
        public const string DefaultDeviceName = "解锁广播";
        public static readonly byte[] Magic = { 0x55, 0x53, 0x50, 0x32 }; // "USP2"
        public static readonly byte[] NameMagic = { 0x55, 0x53, 0x50, 0x4E }; // "USPN"

        private const int KeySize = 16;
        private const long SlotMillis = SlotSeconds * 1000L;
        private const int RotatingIdLength = 4;
        private const int TagLength = 10;
        private const int HeaderLength = 12;
        private const string UpperHex = "0123456789ABCDEF";
        private const string LowerHex = "0123456789abcdef";

        // 内部校验使用私有副本，避免公开的 Magic 数组被调用方改写后影响协议。
        private static readonly byte[] MagicBytes = { 0x55, 0x53, 0x50, 0x32 };
        private static readonly byte[] NameMagicBytes = { 0x55, 0x53, 0x50, 0x4E };
        private static readonly byte[] IdDomain = Encoding.ASCII.GetBytes("UnlockPhone-v2-id");
        private static readonly byte[] TagDomain = Encoding.ASCII.GetBytes("UnlockPhone-v2-tag");
        private static readonly byte[] KeyIdDomain = Encoding.ASCII.GetBytes("UnlockPhone-v2-key");

        /// <summary>去除首尾空白；空值回退默认名称；超过 20 字节 UTF-8 按 Unicode 标量截断，不切坏编码。</summary>
        public static string NormalizeDeviceName(string raw)
        {
            string trimmed = (raw ?? "").Trim();
            if (trimmed.Length == 0) return DefaultDeviceName;
            if (Encoding.UTF8.GetByteCount(trimmed) <= DeviceNameMaxBytes) return trimmed;
            var builder = new StringBuilder();
            int used = 0;
            for (int i = 0; i < trimmed.Length; i++)
            {
                int length = char.IsHighSurrogate(trimmed[i]) && i + 1 < trimmed.Length &&
                             char.IsLowSurrogate(trimmed[i + 1]) ? 2 : 1;
                string piece = trimmed.Substring(i, length);
                int bytes = Encoding.UTF8.GetByteCount(piece);
                if (used + bytes > DeviceNameMaxBytes) break;
                builder.Append(piece);
                used += bytes;
                if (length == 2) i++;
            }
            string truncated = builder.ToString().Trim();
            return truncated.Length == 0 ? DefaultDeviceName : truncated;
        }

        /// <summary>scan response 的 USPN Manufacturer Data：magic + UTF-8 设备名（最多 20 字节）。</summary>
        public static byte[] CreateDeviceNamePayload(string raw)
        {
            byte[] nameBytes = Encoding.UTF8.GetBytes(NormalizeDeviceName(raw));
            var payload = new byte[NameMagicBytes.Length + nameBytes.Length];
            Buffer.BlockCopy(NameMagicBytes, 0, payload, 0, NameMagicBytes.Length);
            Buffer.BlockCopy(nameBytes, 0, payload, NameMagicBytes.Length, nameBytes.Length);
            return payload;
        }

        public static bool TryParseDeviceName(byte[] payload, out string deviceName)
        {
            deviceName = null;
            if (payload == null || payload.Length <= NameMagicBytes.Length ||
                payload.Length > NameMagicBytes.Length + DeviceNameMaxBytes)
                return false;
            for (int i = 0; i < NameMagicBytes.Length; i++)
                if (payload[i] != NameMagicBytes[i])
                    return false;
            int count = payload.Length - NameMagicBytes.Length;
            var bytes = new byte[count];
            Buffer.BlockCopy(payload, NameMagicBytes.Length, bytes, 0, count);
            string text;
            try
            {
                var strict = new UTF8Encoding(false, true);
                text = strict.GetString(bytes);
                if (!FixedTimeEquals(bytes, strict.GetBytes(text))) return false;
            }
            catch
            {
                return false;
            }
            string trimmed = text.Trim();
            if (trimmed.Length == 0) return false;
            deviceName = trimmed;
            return true;
        }

        public static long SlotAt(long unixMs)
        {
            // floor(unixMs / 5000) mod 2^32；负数也按向下取整。
            long slot = unixMs >= 0
                ? unixMs / SlotMillis
                : -((-(unixMs + 1)) / SlotMillis) - 1;
            return slot & 0xFFFFFFFFL;
        }

        public static byte[] ExpectedPayload(byte[] key, uint slot)
        {
            RequireKey(key);
            var slotBytes = new byte[4]
            {
                (byte)(slot >> 24),
                (byte)(slot >> 16),
                (byte)(slot >> 8),
                (byte)slot
            };

            var idInput = new byte[IdDomain.Length + slotBytes.Length];
            Buffer.BlockCopy(IdDomain, 0, idInput, 0, IdDomain.Length);
            Buffer.BlockCopy(slotBytes, 0, idInput, IdDomain.Length, slotBytes.Length);
            var idHash = Hmac(key, idInput);

            var payload = new byte[PayloadLength];
            Buffer.BlockCopy(MagicBytes, 0, payload, 0, MagicBytes.Length);
            Buffer.BlockCopy(slotBytes, 0, payload, 4, slotBytes.Length);
            Buffer.BlockCopy(idHash, 0, payload, 8, RotatingIdLength);

            var tagInput = new byte[TagDomain.Length + HeaderLength];
            Buffer.BlockCopy(TagDomain, 0, tagInput, 0, TagDomain.Length);
            Buffer.BlockCopy(payload, 0, tagInput, TagDomain.Length, HeaderLength);
            var tagHash = Hmac(key, tagInput);
            Buffer.BlockCopy(tagHash, 0, payload, 12, TagLength);
            return payload;
        }

        public static bool TryParse(byte[] payload, out uint slot, out byte[] rotatingId, out byte[] tag)
        {
            slot = 0;
            rotatingId = null;
            tag = null;

            if (payload == null || payload.Length != PayloadLength)
                return false;

            for (int i = 0; i < MagicBytes.Length; i++)
                if (payload[i] != MagicBytes[i])
                    return false;

            slot = ((uint)payload[4] << 24)
                | ((uint)payload[5] << 16)
                | ((uint)payload[6] << 8)
                | payload[7];
            rotatingId = new byte[RotatingIdLength];
            tag = new byte[TagLength];
            Buffer.BlockCopy(payload, 8, rotatingId, 0, RotatingIdLength);
            Buffer.BlockCopy(payload, 12, tag, 0, TagLength);
            return true;
        }

        /// <summary>
        /// 解析载荷内 slot 与当前时间的 slot 差值（parsedSlot - nowSlot，uint32 回绕安全）；
        /// 不校验 HMAC，仅用于缓存窗口过滤与诊断日志。畸形/非 USP2 载荷返回 null。
        /// </summary>
        public static int? SlotDelta(byte[] payload, long nowUnixMs)
        {
            if (!TryParse(payload, out uint parsedSlot, out _, out _)) return null;
            uint nowSlot = unchecked((uint)SlotAt(nowUnixMs));
            return unchecked((int)(parsedSlot - nowSlot));
        }

        /// <summary>载荷内 slot 是否处于当前可接受的时间片窗口 [-1, +1]（不校验 HMAC）。</summary>
        public static bool IsSlotWithinWindow(byte[] payload, long nowUnixMs)
        {
            int? delta = SlotDelta(payload, nowUnixMs);
            return delta.HasValue && delta.Value >= -1 && delta.Value <= 1;
        }

        public static bool TryVerify(byte[] key, byte[] payload, long nowUnixMs, out uint matchedSlot)
        {
            matchedSlot = 0;
            if (key == null || key.Length != KeySize)
                return false;

            uint parsedSlot;
            byte[] rotatingId;
            byte[] tag;
            if (!TryParse(payload, out parsedSlot, out rotatingId, out tag))
                return false;

            uint nowSlot = unchecked((uint)SlotAt(nowUnixMs));
            for (int delta = -1; delta <= 1; delta++)
            {
                uint candidate = unchecked((uint)((long)nowSlot + delta));
                byte[] expected = ExpectedPayload(key, candidate);
                if (FixedTimeEquals(expected, payload))
                {
                    matchedSlot = candidate;
                    return true;
                }
            }
            return false;
        }

        public static bool TryParsePairingCode(string text, out byte[] key)
        {
            key = null;
            if (text == null)
                return false;

            var hex = new char[KeySize * 2];
            int count = 0;
            foreach (char ch in text)
            {
                if (ch == '-' || char.IsWhiteSpace(ch))
                    continue;
                if (count >= hex.Length || !IsHexDigit(ch))
                    return false;
                hex[count++] = ch;
            }
            if (count != hex.Length)
                return false;

            var result = new byte[KeySize];
            for (int i = 0; i < result.Length; i++)
                result[i] = (byte)((HexValue(hex[i * 2]) << 4) | HexValue(hex[i * 2 + 1]));
            key = result;
            return true;
        }

        /// <summary>16 位小写 hex：lowercase_hex(SHA-256("UnlockPhone-v2-key" || key)[0..7])。</summary>
        public static string KeyId(byte[] key)
        {
            RequireKey(key);
            using (var sha = SHA256.Create())
            {
                var input = new byte[KeyIdDomain.Length + key.Length];
                Buffer.BlockCopy(KeyIdDomain, 0, input, 0, KeyIdDomain.Length);
                Buffer.BlockCopy(key, 0, input, KeyIdDomain.Length, key.Length);
                var hash = sha.ComputeHash(input);
                var chars = new char[16];
                for (int i = 0; i < 8; i++)
                {
                    chars[i * 2] = LowerHex[hash[i] >> 4];
                    chars[i * 2 + 1] = LowerHex[hash[i] & 0x0F];
                }
                return new string(chars);
            }
        }

        /// <summary>32 位大写 hex，不带分隔符；展示时由 UI 每 4 位加 "-"。</summary>
        public static string FormatPairingCode(byte[] key)
        {
            RequireKey(key);
            var chars = new char[KeySize * 2];
            for (int i = 0; i < key.Length; i++)
            {
                chars[i * 2] = UpperHex[key[i] >> 4];
                chars[i * 2 + 1] = UpperHex[key[i] & 0x0F];
            }
            return new string(chars);
        }

        private static void RequireKey(byte[] key)
        {
            if (key == null)
                throw new ArgumentNullException("key");
            if (key.Length != KeySize)
                throw new ArgumentException("Pairing key must be 16 bytes.", "key");
        }

        private static byte[] Hmac(byte[] key, byte[] data)
        {
            using (var hmac = new HMACSHA256(key))
            {
                return hmac.ComputeHash(data);
            }
        }

        private static bool FixedTimeEquals(byte[] left, byte[] right)
        {
            if (left == null || right == null || left.Length != right.Length)
                return false;
            int diff = 0;
            for (int i = 0; i < left.Length; i++)
                diff |= left[i] ^ right[i];
            return diff == 0;
        }

        private static bool IsHexDigit(char ch)
        {
            return HexValue(ch) >= 0;
        }

        private static int HexValue(char ch)
        {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            return -1;
        }
    }
}
