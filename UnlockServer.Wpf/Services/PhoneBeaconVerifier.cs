using System;
using System.Collections.Generic;

namespace UnlockServer.Services
{
    /// <summary>
    /// 按已配对密钥验证 UnlockPhone v2（USP2）时间片认证广播，返回逻辑地址 phone:&lt;KeyId&gt;、标签与命中时间片。
    /// 未知密钥、标记错误、时间片超出 [-1,+1] 或篡改载荷均返回 false；不降级解析 USP1。
    /// </summary>
    public sealed class PhoneBeaconVerifier
    {
        private volatile PairedPhone[] _phones = new PairedPhone[0];

        public PhoneBeaconVerifier(IEnumerable<PairedPhone> phones)
        {
            Replace(phones);
        }

        /// <summary>原子替换已绑定密钥表；校验密钥长度与 KeyId 一致性，非法/重复项直接跳过（fail closed）。</summary>
        public void Replace(IEnumerable<PairedPhone> phones)
        {
            if (phones == null)
            {
                _phones = new PairedPhone[0];
                return;
            }

            var result = new List<PairedPhone>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var phone in phones)
            {
                if (phone == null || phone.Key == null || phone.Key.Length != 16)
                    continue;
                string keyId;
                try
                {
                    keyId = UnlockPhoneBeacon.KeyId(phone.Key);
                }
                catch
                {
                    continue;
                }
                if (!string.IsNullOrEmpty(phone.KeyId) &&
                    !string.Equals(phone.KeyId, keyId, StringComparison.OrdinalIgnoreCase))
                    continue;
                if (!seen.Add(keyId)) continue;
                result.Add(new PairedPhone
                {
                    KeyId = keyId,
                    Label = phone.Label ?? "",
                    Key = (byte[])phone.Key.Clone()
                });
            }
            _phones = result.ToArray();
        }

        public bool TryMatch(byte[] manufacturerPayload, long nowUnixMs, out PairedPhone phone, out uint slot)
        {
            phone = null;
            slot = 0;
            if (!LooksLikeUsp2(manufacturerPayload)) return false;

            var snapshot = _phones;
            for (int i = 0; i < snapshot.Length; i++)
            {
                var candidate = snapshot[i];
                if (candidate == null || candidate.Key == null) continue;
                uint matchedSlot;
                if (UnlockPhoneBeacon.TryVerify(candidate.Key, manufacturerPayload, nowUnixMs, out matchedSlot))
                {
                    slot = matchedSlot;
                    phone = new PairedPhone
                    {
                        KeyId = candidate.KeyId,
                        Label = candidate.Label,
                        Key = (byte[])candidate.Key.Clone()
                    };
                    return true;
                }
            }
            slot = 0;
            return false;
        }

        public bool TryMatch(byte[] manufacturerPayload, long nowUnixMs,
            out string logicalAddress, out string displayName, out uint slot)
        {
            logicalAddress = null;
            displayName = null;
            PairedPhone phone;
            if (!TryMatch(manufacturerPayload, nowUnixMs, out phone, out slot))
            {
                slot = 0;
                return false;
            }
            logicalAddress = "phone:" + phone.KeyId;
            displayName = phone.Label ?? "";
            return true;
        }

        private static bool LooksLikeUsp2(byte[] payload)
        {
            if (payload == null || payload.Length != UnlockPhoneBeacon.PayloadLength) return false;
            return payload[0] == 0x55 && payload[1] == 0x53 && payload[2] == 0x50 && payload[3] == 0x32;
        }
    }

    /// <summary>厂商标识数据项（从 WinRT ManufacturerData 复制出的纯数据，供解析器/测试使用）。</summary>
    public sealed class PhoneBeaconManufacturerData
    {
        public ushort CompanyId { get; set; }
        public byte[] Data { get; set; }

        public PhoneBeaconManufacturerData()
        {
        }

        public PhoneBeaconManufacturerData(ushort companyId, byte[] data)
        {
            CompanyId = companyId;
            Data = data;
        }
    }

    public enum PhoneBeaconResolutionKind
    {
        /// <summary>不含 UnlockPhone 标记，按普通 BLE 设备处理。</summary>
        NotPhone,
        MatchedV2,
        MatchedLegacy,
        /// <summary>含未认证/验证失败的 UnlockPhone 标记：忽略整个广播，不落到旧协议或原始随机地址。</summary>
        Ignored
    }

    public sealed class PhoneBeaconResolution
    {
        public PhoneBeaconResolutionKind Kind { get; set; }
        public string Address { get; set; }
        public string Name { get; set; }
        public uint Slot { get; set; }
        public PairedPhone Phone { get; set; }
        public bool IsUnlockPhone { get; set; }
        public bool UsedLegacy { get; set; }
    }

    /// <summary>
    /// 广播 Manufacturer Data 解析决策（纯逻辑）：仅 CompanyId 0xFFFF 且以 USP2 开头的载荷进入已验证 v2；
    /// 未知密钥/篡改/过期 USP2 整体忽略且绝不降级到 USP1 或真实随机地址；同一广播出现任一合法 v2 即命中。
    /// USP1 仅在显式开启 AllowLegacyPhoneBeacon 时保留旧行为，否则忽略。
    /// </summary>
    public static class PhoneBeaconAdvertisementResolver
    {
        public static PhoneBeaconResolution Resolve(
            IEnumerable<PhoneBeaconManufacturerData> items,
            long nowUnixMs,
            PhoneBeaconVerifier verifier,
            bool allowLegacyPhoneBeacon)
        {
            var notPhone = new PhoneBeaconResolution { Kind = PhoneBeaconResolutionKind.NotPhone };
            if (items == null) return notPhone;

            bool sawUsp2 = false;
            bool sawLegacy = false;
            bool legacyMatched = false;
            string legacyAddress = null;
            string legacyName = null;

            foreach (var item in items)
            {
                if (item == null || item.CompanyId != UnlockPhoneBeacon.CompanyId || item.Data == null)
                    continue;
                var data = item.Data;
                if (data.Length >= 4 &&
                    data[0] == 0x55 && data[1] == 0x53 && data[2] == 0x50 && data[3] == 0x32)
                {
                    sawUsp2 = true;
                    PairedPhone phone;
                    uint slot;
                    if (verifier != null && verifier.TryMatch(data, nowUnixMs, out phone, out slot))
                    {
                        return new PhoneBeaconResolution
                        {
                            Kind = PhoneBeaconResolutionKind.MatchedV2,
                            Address = "phone:" + phone.KeyId,
                            Name = phone.Label ?? "",
                            Slot = slot,
                            Phone = phone,
                            IsUnlockPhone = true
                        };
                    }
                    continue;
                }

                if (data.Length >= 4 &&
                    data[0] == 0x55 && data[1] == 0x53 && data[2] == 0x50 && data[3] == 0x31)
                {
                    sawLegacy = true;
                    if (allowLegacyPhoneBeacon && !legacyMatched &&
                        UnlockPhoneAdvertisement.TryParse(item.CompanyId, data, out var address, out var name))
                    {
                        legacyMatched = true;
                        legacyAddress = address;
                        legacyName = name;
                    }
                }
            }

            // 任一 USP2 验证失败（且无其它合法 v2）时整体忽略，禁止降级到旧协议或真实随机地址。
            if (sawUsp2)
                return new PhoneBeaconResolution { Kind = PhoneBeaconResolutionKind.Ignored };

            if (legacyMatched)
            {
                return new PhoneBeaconResolution
                {
                    Kind = PhoneBeaconResolutionKind.MatchedLegacy,
                    Address = legacyAddress,
                    Name = legacyName,
                    IsUnlockPhone = true,
                    UsedLegacy = true
                };
            }

            if (sawLegacy)
                return new PhoneBeaconResolution { Kind = PhoneBeaconResolutionKind.Ignored };

            return notPhone;
        }
    }
}
