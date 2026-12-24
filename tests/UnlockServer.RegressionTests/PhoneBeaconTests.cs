using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Windows.Input;
using UnlockServer;
using UnlockServer.Models;
using UnlockServer.Services;
using UnlockServer.ViewModels;

static class PhoneBeaconTests
{
    const string KeyHex = "000102030405060708090A0B0C0D0E0F";
    const string KeyId = "918ef2367d1ea6d9";
    const string PairingCode = "0001-0203-0405-0607-0809-0a0b-0c0d-0e0f";
    const string Payload1000 = "55535032000003e85261261cac553d50a9771a91bdeb";
    const string Payload1001 = "55535032000003e9be9ba1233f24d244f1c734f6c718";
    const long SlotMs = 5000;

    static void Assert(bool ok, string message) { if (!ok) throw new Exception(message); }
    static void Test(string name, Action test) { test(); Console.WriteLine("PASS " + name); }

    static byte[] HexBytes(string hex) => Enumerable.Range(0, hex.Length / 2)
        .Select(i => Convert.ToByte(hex.Substring(i * 2, 2), 16)).ToArray();
    static string HexLower(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();

    static PairedPhone Phone(string label = "My Phone", string keyHex = KeyHex) =>
        new PairedPhone { KeyId = UnlockPhoneBeacon.KeyId(HexBytes(keyHex)), Label = label, Key = HexBytes(keyHex) };

    static string TempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "unlock-regression-phone-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    static void WithTempStore(Action<string, PhoneKeyStore, FakeDataProtector> test)
    {
        var dir = TempDir();
        var protector = new FakeDataProtector();
        PhoneKeyStore.DirectoryPrepareHook = path => Directory.CreateDirectory(path);
        PhoneKeyStore.CreateProtectedFileHook = (path, bytes) => File.WriteAllBytes(path, bytes);
        try
        {
            var store = new PhoneKeyStore(Path.Combine(dir, "phone-keys.dat"),
                Path.Combine(dir, "phone-keys.entropy"), protector);
            test(dir, store, protector);
        }
        finally
        {
            PhoneKeyStore.DirectoryPrepareHook = null;
            PhoneKeyStore.CreateProtectedFileHook = null;
            IpcSecurity.TestTrustDecision = null;
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    static void AssertThrows<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        catch (Exception ex) { throw new Exception(message + " (got " + ex.GetType().Name + ")"); }
        throw new Exception(message + " (no exception)");
    }

    static bool ContainsText(byte[] data, string text)
    {
        var utf8 = Encoding.UTF8.GetBytes(text);
        var utf16 = Encoding.Unicode.GetBytes(text);
        return ContainsBytes(data, utf8) || ContainsBytes(data, utf16);
    }

    static bool ContainsBytes(byte[] haystack, byte[] needle)
    {
        if (haystack == null || needle == null || needle.Length == 0) return false;
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
        {
            bool match = true;
            for (int j = 0; j < needle.Length; j++)
                if (haystack[i + j] != needle[j]) { match = false; break; }
            if (match) return true;
        }
        return false;
    }

    public static void RunAll()
    {
        Test("PhoneBeaconVerifier matches fixed v2 vector within allowed slots and rejects stale/tampered", () =>
        {
            var phone = Phone();
            var verifier = new PhoneBeaconVerifier(new[] { phone });
            var payload1000 = HexBytes(Payload1000);
            var payload1001 = HexBytes(Payload1001);
            const long now = 1000L * SlotMs + 1000L;

            Assert(verifier.TryMatch(payload1000, now, out var matched, out var slot),
                "fixed slot 1000 vector must match");
            Assert(matched != null && matched.KeyId == KeyId && matched.Label == "My Phone" && slot == 1000,
                "matched phone identity/slot mismatch");
            Assert(verifier.TryMatch(payload1000, now, out var logical, out var label, out slot) &&
                logical == "phone:" + KeyId && label == "My Phone" && slot == 1000,
                "logical address overload mismatch");
            Assert(verifier.TryMatch(payload1001, now, out matched, out slot) && slot == 1001,
                "slot 1001 vector must match within +0 slot tolerance");

            Assert(!verifier.TryMatch(payload1000, 999L * SlotMs - 1, out matched, out slot) &&
                matched == null && slot == 0, "slot -2 must be rejected");
            Assert(!verifier.TryMatch(payload1000, 1002L * SlotMs, out matched, out slot) &&
                matched == null && slot == 0, "slot +2 must be rejected");

            var wrongKey = HexBytes("000102030405060708090A0B0C0D0E10").Take(16).ToArray();
            wrongKey[0] ^= 1;
            var wrongVerifier = new PhoneBeaconVerifier(new[] { Phone("Wrong", HexLower(wrongKey)) });
            Assert(!wrongVerifier.TryMatch(payload1000, now, out matched, out slot),
                "wrong bound key must not verify");

            var tampered = (byte[])payload1000.Clone();
            tampered[12] ^= 0x80;
            Assert(!verifier.TryMatch(tampered, now, out matched, out slot), "tampered tag must be rejected");
            Assert(!verifier.TryMatch(HexBytes("5553503102554CABCDEF"), now, out matched, out slot),
                "legacy USP1 payload must not match v2 verifier");
            Assert(!verifier.TryMatch(null, now, out matched, out slot), "null payload must fail closed");

            verifier.Replace(new[] { Phone("Replaced") });
            Assert(verifier.TryMatch(payload1000, now, out matched, out _) && matched.Label == "Replaced",
                "Replace must refresh bound keys");
            verifier.Replace(null);
            Assert(!verifier.TryMatch(payload1000, now, out matched, out _), "Replace(null) must clear keys");
        });

        Test("USP2 slot window helpers reject stale slots and handle uint32 wraparound", () =>
        {
            var key = HexBytes(KeyHex);
            var payload1000 = HexBytes(Payload1000);
            const long nowSlot1000 = 1000L * SlotMs + 1000L;

            Assert(UnlockPhoneBeacon.SlotDelta(payload1000, nowSlot1000) == 0, "current slot delta must be 0");
            Assert(UnlockPhoneBeacon.SlotDelta(payload1000, 1001L * SlotMs + 1000L) == -1,
                "one-slot-old payload delta must be -1");
            Assert(UnlockPhoneBeacon.SlotDelta(payload1000, 998L * SlotMs + 1000L) == 2,
                "two-slot-old payload delta must be 2");
            Assert(UnlockPhoneBeacon.IsSlotWithinWindow(payload1000, nowSlot1000),
                "current slot must be within window");
            Assert(UnlockPhoneBeacon.IsSlotWithinWindow(payload1000, 1001L * SlotMs + 1000L),
                "previous slot must be within window");
            Assert(UnlockPhoneBeacon.IsSlotWithinWindow(payload1000, 999L * SlotMs + 1000L),
                "next slot must be within window");
            Assert(!UnlockPhoneBeacon.IsSlotWithinWindow(payload1000, 1002L * SlotMs),
                "slot +2 must be outside window");
            Assert(!UnlockPhoneBeacon.IsSlotWithinWindow(payload1000, 998L * SlotMs + 4999L),
                "slot -2 must be outside window");
            Assert(!UnlockPhoneBeacon.IsSlotWithinWindow(HexBytes("5553503102554CABCDEF"), nowSlot1000),
                "non-USP2 payload must not be within window");
            Assert(!UnlockPhoneBeacon.IsSlotWithinWindow(new byte[22], nowSlot1000),
                "all-zero payload must not be within window");
            Assert(UnlockPhoneBeacon.SlotDelta(null, nowSlot1000) == null &&
                UnlockPhoneBeacon.SlotDelta(new byte[22], nowSlot1000) == null,
                "malformed payloads must have no slot delta");

            var payloadMaxSlot = UnlockPhoneBeacon.ExpectedPayload(key, 0xFFFFFFFF);
            const long nowSlotZero = 1000L;
            Assert(UnlockPhoneBeacon.SlotDelta(payloadMaxSlot, nowSlotZero) == -1,
                "slot delta must wrap across 0xFFFFFFFF -> 0");
            Assert(UnlockPhoneBeacon.IsSlotWithinWindow(payloadMaxSlot, nowSlotZero),
                "previous slot across uint32 wrap must be accepted");

            var payloadZeroSlot = UnlockPhoneBeacon.ExpectedPayload(key, 0);
            const long nowMaxSlot = 0xFFFFFFFFL * SlotMs + 1000L;
            Assert(UnlockPhoneBeacon.SlotDelta(payloadZeroSlot, nowMaxSlot) == 1,
                "next slot across uint32 wrap must be +1");
            Assert(UnlockPhoneBeacon.IsSlotWithinWindow(payloadZeroSlot, nowMaxSlot),
                "next slot across uint32 wrap must be accepted");
        });

        Test("USP2 resolver never falls back to legacy or raw address on unknown/invalid key", () =>
        {
            var verifier = new PhoneBeaconVerifier(new[] { Phone() });
            const long now = 1000L * SlotMs + 1000L;
            var unknownKey = HexBytes("101112131415161718191A1B1C1D1E1F");
            var unknownPayload = UnlockPhoneBeacon.ExpectedPayload(unknownKey, 1000);
            var legacyPayload = new byte[] { 0x55, 0x53, 0x50, 0x31, 0x02, 0x55, 0x4C, 0xAB, 0xCD, 0xEF };

            var ok = PhoneBeaconAdvertisementResolver.Resolve(
                new[] { new PhoneBeaconManufacturerData(0xFFFF, HexBytes(Payload1000)) }, now, verifier, false);
            Assert(ok.Kind == PhoneBeaconResolutionKind.MatchedV2 && ok.Address == "phone:" + KeyId &&
                ok.Name == "My Phone" && ok.Phone != null && ok.Phone.KeyId == KeyId && ok.Slot == 1000,
                "valid USP2 must resolve to logical phone address and label");

            var failed = PhoneBeaconAdvertisementResolver.Resolve(
                new[] { new PhoneBeaconManufacturerData(0xFFFF, unknownPayload) }, now, verifier, true);
            Assert(failed.Kind == PhoneBeaconResolutionKind.UnpairedV2 && failed.Address == null &&
                failed.Name == UnlockPhoneBeacon.DefaultDeviceName && failed.Phone == null &&
                failed.IsUnlockPhone && failed.Payload != null && !failed.UsedLegacy,
                "unknown-key USP2 must be listed as unpaired candidate only, not verified/legacy");

            var failedWithLegacy = PhoneBeaconAdvertisementResolver.Resolve(new[]
            {
                new PhoneBeaconManufacturerData(0xFFFF, unknownPayload),
                new PhoneBeaconManufacturerData(0xFFFF, legacyPayload)
            }, now, verifier, true);
            Assert(failedWithLegacy.Kind == PhoneBeaconResolutionKind.UnpairedV2 &&
                failedWithLegacy.Address == null && !failedWithLegacy.UsedLegacy,
                "unpaired USP2 must not fall back to another legacy payload in same advertisement");

            var namedUnpaired = PhoneBeaconAdvertisementResolver.Resolve(new[]
            {
                new PhoneBeaconManufacturerData(0xFFFF, unknownPayload),
                new PhoneBeaconManufacturerData(0xFFFF, UnlockPhoneBeacon.CreateDeviceNamePayload("我的手机A"))
            }, now, verifier, false);
            Assert(namedUnpaired.Kind == PhoneBeaconResolutionKind.UnpairedV2 &&
                namedUnpaired.Name == "我的手机A" && namedUnpaired.Payload != null &&
                namedUnpaired.Address == null && namedUnpaired.Phone == null,
                "USPN scan response must provide phone-set name for unpaired list entry");

            var namedMatched = PhoneBeaconAdvertisementResolver.Resolve(new[]
            {
                new PhoneBeaconManufacturerData(0xFFFF, UnlockPhoneBeacon.CreateDeviceNamePayload("手机新名称")),
                new PhoneBeaconManufacturerData(0xFFFF, HexBytes(Payload1000))
            }, now, verifier, false);
            Assert(namedMatched.Kind == PhoneBeaconResolutionKind.MatchedV2 &&
                namedMatched.Address == "phone:" + KeyId && namedMatched.Name == "手机新名称",
                "USPN device name must override stored label for paired broadcast display");

            var validAfterFailed = PhoneBeaconAdvertisementResolver.Resolve(new[]
            {
                new PhoneBeaconManufacturerData(0xFFFF, unknownPayload),
                new PhoneBeaconManufacturerData(0xFFFF, HexBytes(Payload1000))
            }, now, verifier, false);
            Assert(validAfterFailed.Kind == PhoneBeaconResolutionKind.MatchedV2 &&
                validAfterFailed.Address == "phone:" + KeyId,
                "any valid USP2 in same advertisement must win");

            var legacyDisabled = PhoneBeaconAdvertisementResolver.Resolve(
                new[] { new PhoneBeaconManufacturerData(0xFFFF, legacyPayload) }, now, verifier, false);
            Assert(legacyDisabled.Kind == PhoneBeaconResolutionKind.Ignored && legacyDisabled.Address == null,
                "USP1 must be ignored by default");

            var legacyEnabled = PhoneBeaconAdvertisementResolver.Resolve(
                new[] { new PhoneBeaconManufacturerData(0xFFFF, legacyPayload) }, now, verifier, true);
            Assert(legacyEnabled.Kind == PhoneBeaconResolutionKind.MatchedLegacy &&
                legacyEnabled.Address == "02:55:4C:AB:CD:EF" && legacyEnabled.Name == "UnlockPhone-CDEF" &&
                legacyEnabled.UsedLegacy,
                "explicit legacy mode must preserve USP1 behavior");

            var wrongCompany = PhoneBeaconAdvertisementResolver.Resolve(
                new[] { new PhoneBeaconManufacturerData(0x1234, HexBytes(Payload1000)) }, now, verifier, false);
            Assert(wrongCompany.Kind == PhoneBeaconResolutionKind.NotPhone && wrongCompany.Address == null,
                "wrong CompanyId must not be treated as UnlockPhone");

            var unrelated = PhoneBeaconAdvertisementResolver.Resolve(
                new[] { new PhoneBeaconManufacturerData(0x004C, new byte[] { 1, 2, 3 }) }, now, verifier, false);
            Assert(unrelated.Kind == PhoneBeaconResolutionKind.NotPhone,
                "unrelated manufacturer data must remain a normal BLE device");
        });

        Test("unpaired phone candidates expire quickly and dedupe by current name", () =>
        {
            var now = new DateTime(2026, 12, 23, 12, 0, 0, DateTimeKind.Local);
            var candidate = new BluetoothDeviceModel
            {
                Address = "AA:BB:CC:DD:EE:01",
                Name = "我的手机",
                Type = "BLE",
                IsUnlockPhone = true,
                IsUnpairedPhoneBeacon = true,
                LastSeen = now.AddSeconds(-1)
            };
            Assert(PhoneCandidatePolicy.IsFreshUnpairedCandidate(candidate, now),
                "recent unpaired candidate must remain visible");
            candidate.LastSeen = now.AddMilliseconds(-PhoneCandidatePolicy.UnpairedPhoneCandidateTimeoutMs - 1);
            Assert(!PhoneCandidatePolicy.IsFreshUnpairedCandidate(candidate, now),
                "stale unpaired candidate must be hidden after short timeout");
            Assert(PhoneCandidatePolicy.IsStaleUnpairedCandidate(candidate, now),
                "stale unpaired candidate must be eligible for cleanup");
            candidate.LastSeen = DateTime.MinValue;
            Assert(!PhoneCandidatePolicy.IsFreshUnpairedCandidate(candidate, now) &&
                PhoneCandidatePolicy.IsStaleUnpairedCandidate(candidate, now),
                "unpaired candidate without timestamp must fail closed");

            candidate.LastSeen = now;
            var other = candidate.Copy();
            other.Address = "AA:BB:CC:DD:EE:02";
            Assert(PhoneCandidatePolicy.ShouldRemoveUnpairedCandidate(other,
                    currentAddress: "AA:BB:CC:DD:EE:03", currentName: "我的手机"),
                "different raw address with same current name must be removed to avoid duplicates");
            Assert(!PhoneCandidatePolicy.ShouldRemoveUnpairedCandidate(other,
                    currentAddress: "AA:BB:CC:DD:EE:02", currentName: "我的手机"),
                "current raw address must not be removed");
            Assert(!PhoneCandidatePolicy.ShouldRemoveUnpairedCandidate(other,
                    currentAddress: "AA:BB:CC:DD:EE:03", currentName: "新名称"),
                "different old name is handled by short expiry, not treated as same-name duplicate");
            other.IsUnpairedPhoneBeacon = false;
            Assert(!PhoneCandidatePolicy.ShouldRemoveUnpairedCandidate(other,
                    currentAddress: "AA:BB:CC:DD:EE:03", currentName: "我的手机"),
                "paired/ordinary devices must not be removed as unpaired duplicates");
        });

        Test("Phone beacon diagnostics throttles and describes rejected USP2 without secrets", () =>
        {
            const long now = 1002L * SlotMs + 1000L;
            var payload1000 = HexBytes(Payload1000);
            var stale = PhoneBeaconDiagnostics.DescribeRejectedUsp2(payload1000, now, -62);
            Assert(stale == "slot偏移=-2，RSSI=-62dBm",
                "stale USP2 description must contain slot delta and RSSI: " + stale);
            var current = PhoneBeaconDiagnostics.DescribeRejectedUsp2(payload1000, 1000L * SlotMs + 1000L, -55);
            Assert(current == "slot偏移=0，RSSI=-55dBm",
                "current-slot description mismatch: " + current);
            Assert(PhoneBeaconDiagnostics.DescribeRejectedUsp2(HexBytes("5553503102554CABCDEF"), now, -60) == null &&
                PhoneBeaconDiagnostics.DescribeRejectedUsp2(new byte[22], now, -60) == null &&
                PhoneBeaconDiagnostics.DescribeRejectedUsp2(null, now, -60) == null,
                "malformed payloads must not produce diagnostics");

            Assert(PhoneBeaconDiagnostics.ShouldLogRejected(null, 1000), "first rejection must be logged");
            Assert(!PhoneBeaconDiagnostics.ShouldLogRejected(1000, 10999), "rejection within 10s must be throttled");
            Assert(PhoneBeaconDiagnostics.ShouldLogRejected(1000, 11000), "rejection after 10s must be logged");
            Assert(PhoneBeaconDiagnostics.ShouldLogRejected(2000, 1000), "clock rollback must not suppress logging");
        });

        Test("cached USP2 payload is injected only while fresh and inside the slot window", () =>
        {
            var payload1000 = HexBytes(Payload1000);
            const long payloadAt = 1000L * SlotMs + 1000L;
            Assert(PhoneBeaconAdvertisementResolver.CanInjectCachedPayload(
                    payload1000, payloadAt, payloadAt, 10000),
                "fresh cached payload in current slot must be injectable");
            Assert(PhoneBeaconAdvertisementResolver.CanInjectCachedPayload(
                    payload1000, payloadAt, 1001L * SlotMs + 1000L, 10000),
                "fresh cached payload one slot ahead must be injectable");
            Assert(!PhoneBeaconAdvertisementResolver.CanInjectCachedPayload(
                    payload1000, payloadAt, 1002L * SlotMs, 10000),
                "cached payload outside [-1,+1] slot window must not be injected");
            Assert(!PhoneBeaconAdvertisementResolver.CanInjectCachedPayload(
                    payload1000, payloadAt, payloadAt - 1, 10000),
                "future cache timestamp must not be injected");
            Assert(!PhoneBeaconAdvertisementResolver.CanInjectCachedPayload(
                    null, payloadAt, payloadAt, 10000),
                "null cached payload must not be injected");

            var payload1001 = HexBytes(Payload1001);
            const long payload1001At = 1001L * SlotMs;
            Assert(!PhoneBeaconAdvertisementResolver.CanInjectCachedPayload(
                    payload1001, payload1001At, 1001L * SlotMs + 1000L + 10001, 10000),
                "cached payload older than cache window must not be injected");
        });

        Test("USPN-only scan response is ignored instead of becoming a raw BLE device", () =>
        {
            var verifier = new PhoneBeaconVerifier(new[] { Phone() });
            const long now = 1000L * SlotMs + 1000L;
            var resolution = PhoneBeaconAdvertisementResolver.Resolve(
                new[] { new PhoneBeaconManufacturerData(0xFFFF, UnlockPhoneBeacon.CreateDeviceNamePayload("我的手机")) },
                now, verifier, false);
            Assert(resolution.Kind == PhoneBeaconResolutionKind.Ignored && resolution.Address == null &&
                !resolution.IsUnlockPhone && resolution.Name == null,
                "USPN-only scan response must be ignored, not listed as a normal BLE device");
            var empty = PhoneBeaconAdvertisementResolver.Resolve(null, now, verifier, false);
            Assert(empty.Kind == PhoneBeaconResolutionKind.NotPhone && empty.Address == null,
                "null manufacturer data must remain NotPhone");

            var invalidUtf8 = new byte[] { 0x55, 0x53, 0x50, 0x4E, 0xFF, 0xFE };
            var oversized = new byte[4 + UnlockPhoneBeacon.DeviceNameMaxBytes + 1];
            new byte[] { 0x55, 0x53, 0x50, 0x4E }.CopyTo(oversized, 0);
            for (int i = 4; i < oversized.Length; i++) oversized[i] = (byte)'A';
            foreach (var malformedName in new[] { invalidUtf8, oversized })
            {
                var malformed = PhoneBeaconAdvertisementResolver.Resolve(
                    new[] { new PhoneBeaconManufacturerData(0xFFFF, malformedName) },
                    now, verifier, false);
                Assert(malformed.Kind == PhoneBeaconResolutionKind.Ignored && malformed.Address == null &&
                    !malformed.IsUnlockPhone && malformed.Name == null,
                    "malformed USPN-only scan response must be ignored, not listed as a normal BLE device");
            }
        });
    }
}

static class PhoneKeyStoreTests
{
    const string KeyHex = "000102030405060708090A0B0C0D0E0F";
    const string KeyId = "918ef2367d1ea6d9";
    const string PairingCode = "0001-0203-0405-0607-0809-0a0b-0c0d-0e0f";

    static void Assert(bool ok, string message) { if (!ok) throw new Exception(message); }
    static void Test(string name, Action test) { test(); Console.WriteLine("PASS " + name); }
    static byte[] HexBytes(string hex) => Enumerable.Range(0, hex.Length / 2)
        .Select(i => Convert.ToByte(hex.Substring(i * 2, 2), 16)).ToArray();
    static string HexLower(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    static string TempDir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "unlock-regression-phone-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }
    static void WithStore(Action<string, string, PhoneKeyStore, FakeDataProtector> test)
    {
        var dir = TempDir();
        var dataPath = Path.Combine(dir, "phone-keys.dat");
        var entropyPath = Path.Combine(dir, "phone-keys.entropy");
        var protector = new FakeDataProtector();
        PhoneKeyStore.DirectoryPrepareHook = path => Directory.CreateDirectory(path);
        PhoneKeyStore.CreateProtectedFileHook = (path, bytes) => File.WriteAllBytes(path, bytes);
        try
        {
            test(dir, dataPath, new PhoneKeyStore(dataPath, entropyPath, protector), protector);
        }
        finally
        {
            PhoneKeyStore.DirectoryPrepareHook = null;
            PhoneKeyStore.CreateProtectedFileHook = null;
            IpcSecurity.TestTrustDecision = null;
            try { Directory.Delete(dir, true); } catch { }
        }
    }
    static void AssertThrows<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        catch (Exception ex) { throw new Exception(message + " (got " + ex.GetType().Name + ")"); }
        throw new Exception(message + " (no exception)");
    }
    static bool ContainsText(byte[] data, string text)
    {
        var utf8 = Encoding.UTF8.GetBytes(text);
        var utf16 = Encoding.Unicode.GetBytes(text);
        return ContainsBytes(data, utf8) || ContainsBytes(data, utf16);
    }
    static bool ContainsBytes(byte[] haystack, byte[] needle)
    {
        if (haystack == null || needle == null || needle.Length == 0) return false;
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
        {
            bool match = true;
            for (int j = 0; j < needle.Length; j++)
                if (haystack[i + j] != needle[j]) { match = false; break; }
            if (match) return true;
        }
        return false;
    }

    public static void RunAll()
    {
        Test("PhoneKeyStore roundtrip hides key material and persists separate file", () => WithStore((dir, dataPath, store, protector) =>
        {
            Assert(store.LoadAll().Count == 0, "missing key store must load empty");
            string error;
            PairedPhone phone;
            Assert(store.TryAdd("My Phone", PairingCode, out phone, out error),
                "valid pairing code must add phone: " + error);
            Assert(phone != null && phone.KeyId == KeyId && phone.Label == "My Phone" &&
                phone.Key != null && HexLower(phone.Key) == KeyHex.ToLowerInvariant(), "stored phone mismatch");
            Assert(!string.IsNullOrEmpty(error) == false, "success should not return error");

            var bytes = File.ReadAllBytes(dataPath);
            Assert(!ContainsText(bytes, KeyHex) && !ContainsText(bytes, KeyHex.ToLowerInvariant()) &&
                !ContainsText(bytes, PairingCode) && !ContainsText(bytes, PairingCode.Replace("-", "")),
                "phone-keys.dat must not contain plaintext key/pairing code");
            Assert(File.Exists(Path.Combine(dir, "phone-keys.entropy")) &&
                new FileInfo(Path.Combine(dir, "phone-keys.entropy")).Length == 32,
                "separate entropy file must be 32 bytes");
            Assert(!Directory.GetFiles(dir, "*.tmp").Any() && !Directory.GetFiles(dir, "*.prev").Any(),
                "atomic save must not leave temp/prev files");

            var reopened = new PhoneKeyStore(dataPath, Path.Combine(dir, "phone-keys.entropy"), protector);
            var loaded = reopened.LoadAll();
            Assert(loaded.Count == 1 && loaded[0].KeyId == KeyId && loaded[0].Label == "My Phone" &&
                loaded[0].Key.SequenceEqual(HexBytes(KeyHex)), "reloaded phone mismatch");
            Assert(!File.Exists(Path.Combine(dir, "secrets.dat")), "phone key store must be separate from secrets.dat");
        }));

        Test("PhoneKeyStore rejects malformed code, duplicate KeyId and invalid keys without leaking input", () => WithStore((_, __, store, ___) =>
        {
            string error;
            PairedPhone phone;
            foreach (var bad in new[] { null, "", "1234", "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
                "000102030405060708090A0B0C0D0E0", "000102030405060708090A0B0C0D0E0F0" })
            {
                Assert(!store.TryAdd("Phone", bad, out phone, out error), "malformed code must be rejected: " + (bad ?? "<null>"));
                Assert(phone == null, "failed add must not return phone");
                Assert(error != null && error.Contains("32 位十六进制"), "malformed code error must explain required format");
                if (!string.IsNullOrEmpty(bad) && bad.Length >= 8)
                    Assert(!error.Contains(bad), "error must not echo full pairing code");
            }
            Assert(store.LoadAll().Count == 0, "failed adds must not create phones");

            Assert(store.TryAddKey("Phone", HexBytes(KeyHex), out phone, out error), "TryAddKey must add valid key: " + error);
            Assert(!store.TryAdd("Second", PairingCode.Replace("-", "").Replace("\"", ""), out var duplicate, out error),
                "duplicate KeyId must be rejected");
            Assert(duplicate == null && error != null && !error.Contains(PairingCode.Replace("-", "")),
                "duplicate error must not echo pairing code");
            Assert(store.LoadAll().Count == 1 && store.LoadAll()[0].Label == "Phone",
                "duplicate add must not overwrite existing key");

            Assert(!store.TryAddKey("Bad", null, out phone, out error), "null key must be rejected");
            Assert(!store.TryAddKey("Bad", new byte[15], out phone, out error), "short key must be rejected");
            Assert(!store.TryAddKey("Bad", new byte[17], out phone, out error), "long key must be rejected");

            AssertThrows<InvalidDataException>(() => store.SaveAll(new[]
            {
                new PairedPhone { KeyId = "0000000000000000", Label = "WrongId", Key = HexBytes(KeyHex) }
            }), "SaveAll must reject KeyId/key mismatch");
            AssertThrows<InvalidDataException>(() => store.SaveAll(new[]
            {
                new PairedPhone { KeyId = KeyId, Label = "Short", Key = new byte[8] }
            }), "SaveAll must reject invalid key length");
        }));

        Test("PhoneKeyStore SaveAll/Remove persist multiple phones and empty store", () => WithStore((_, __, store, ___) =>
        {
            var key1 = HexBytes(KeyHex);
            var key2 = HexBytes("101112131415161718191A1B1C1D1E1F");
            var phone1 = new PairedPhone { KeyId = UnlockPhoneBeacon.KeyId(key1), Label = "One", Key = key1 };
            var phone2 = new PairedPhone { KeyId = UnlockPhoneBeacon.KeyId(key2), Label = "Two", Key = key2 };
            store.SaveAll(new[] { phone1, phone2 });
            var loaded = store.LoadAll();
            Assert(loaded.Count == 2 && loaded.Any(p => p.KeyId == phone1.KeyId && p.Label == "One") &&
                loaded.Any(p => p.KeyId == phone2.KeyId && p.Label == "Two"), "multi-phone roundtrip mismatch");
            Assert(store.Remove(phone1.KeyId), "Remove existing key must return true");
            Assert(!store.Remove(phone1.KeyId), "Remove missing key must return false");
            loaded = store.LoadAll();
            Assert(loaded.Count == 1 && loaded[0].KeyId == phone2.KeyId, "Remove must delete only target key");
            Assert(store.Remove(phone2.KeyId.ToUpperInvariant()), "Remove must accept case-insensitive KeyId");
            Assert(store.LoadAll().Count == 0, "removing last key must persist empty store");
        }));

        Test("PhoneKeyStore rejects tampered JSON keyId/key mismatch after decryption", () => WithStore((dir, dataPath, store, protector) =>
        {
            string error;
            PairedPhone phone;
            Assert(store.TryAdd("My Phone", PairingCode.Replace("-", ""), out phone, out error), "seed add failed: " + error);
            var entropy = File.ReadAllBytes(Path.Combine(dir, "phone-keys.entropy"));
            var file = File.ReadAllBytes(dataPath);
            var magic = new byte[] { 0x55, 0x50, 0x4B, 0x45, 0x59, 0x31, 0x00 };
            Assert(file.Take(7).SequenceEqual(magic), "key store header magic mismatch");
            int oldLength = file[7] | (file[8] << 8) | (file[9] << 16) | (file[10] << 24);
            var cipher = file.Skip(11).Take(oldLength).ToArray();
            var plain = protector.Unprotect(cipher, entropy);
            var json = Encoding.UTF8.GetString(plain);
            Assert(json.Contains("\"keyId\":\"" + KeyId + "\""), "stored plaintext JSON must carry keyId: " + json);

            foreach (var tamperedJson in new[]
            {
                json.Replace("\"keyId\":\"" + KeyId + "\"", "\"keyId\":\"0000000000000000\""),
                json.Replace("\"keyId\":\"" + KeyId + "\"", "\"keyId\":\"" + KeyId.ToUpperInvariant() + "\""),
                json.Replace(KeyId, "zzzzzzzzzzzzzzzz"),
                "not-json"
            })
            {
                var newCipher = protector.Protect(Encoding.UTF8.GetBytes(tamperedJson), entropy);
                var rebuilt = new byte[11 + newCipher.Length];
                Buffer.BlockCopy(magic, 0, rebuilt, 0, magic.Length);
                rebuilt[7] = (byte)(newCipher.Length & 0xFF);
                rebuilt[8] = (byte)((newCipher.Length >> 8) & 0xFF);
                rebuilt[9] = (byte)((newCipher.Length >> 16) & 0xFF);
                rebuilt[10] = (byte)((newCipher.Length >> 24) & 0xFF);
                Buffer.BlockCopy(newCipher, 0, rebuilt, 11, newCipher.Length);
                File.WriteAllBytes(dataPath, rebuilt);
                AssertThrows<InvalidDataException>(() => store.LoadAll(),
                    "tampered decrypted JSON must fail closed: " + tamperedJson.Substring(0, Math.Min(40, tamperedJson.Length)));
                Assert(!store.TryAdd("Other", "101112131415161718191A1B1C1D1E1F", out phone, out error),
                    "TryAdd must refuse overwriting tampered key store");
            }
        }));

        Test("PhoneKeyStore fails closed on corrupt/untrusted files and keeps previous data on failure", () => WithStore((dir, dataPath, store, protector) =>
        {
            string error;
            PairedPhone phone;
            Assert(store.TryAdd("My Phone", PairingCode.Replace("-", ""), out phone, out error), "seed add failed: " + error);
            var validBytes = File.ReadAllBytes(dataPath);

            File.WriteAllBytes(dataPath, Encoding.ASCII.GetBytes("corrupt-key-store"));
            AssertThrows<InvalidDataException>(() => store.LoadAll(), "corrupt key store must throw");
            var corruptBytes = File.ReadAllBytes(dataPath);
            Assert(!store.TryAdd("Other", "101112131415161718191A1B1C1D1E1F", out phone, out error),
                "TryAdd must fail closed when existing store is corrupt");
            Assert(!string.IsNullOrEmpty(error) && !error.Contains(KeyHex), "error must be generic and not leak key");
            Assert(File.ReadAllBytes(dataPath).SequenceEqual(corruptBytes), "corrupt store must not be overwritten");
            File.WriteAllBytes(dataPath, validBytes);

            IpcSecurity.TestTrustDecision = path =>
                string.Equals(path, dataPath, StringComparison.OrdinalIgnoreCase) ? "untrusted owner" : null;
            AssertThrows<UnauthorizedAccessException>(() => store.LoadAll(), "untrusted key store must be rejected");
            AssertThrows<UnauthorizedAccessException>(() => store.SaveAll(new[] { PhoneWithKey() }),
                "untrusted key store must not be overwritten");
            IpcSecurity.TestTrustDecision = null;
            Assert(File.ReadAllBytes(dataPath).SequenceEqual(validBytes), "untrusted save must leave file untouched");

            protector.FailProtect = true;
            AssertThrows<System.Security.Cryptography.CryptographicException>(() => store.SaveAll(Array.Empty<PairedPhone>()),
                "protect failure must propagate");
            protector.FailProtect = false;
            Assert(store.LoadAll().Count == 1, "failed save must preserve previous keys");
            Assert(!Directory.GetFiles(dir, "*.tmp").Any() && !Directory.GetFiles(dir, "*.prev").Any(),
                "failed save must clean temp files");

            // Simulate interrupted replace leaving only .prev; LoadAll must recover it.
            var prevPath = dataPath + ".prev";
            File.Move(dataPath, prevPath);
            Assert(store.LoadAll().Count == 1, "LoadAll must recover complete .prev backup");
            Assert(File.Exists(dataPath) && !File.Exists(prevPath), "recovered .prev must be promoted");
            Assert(store.Remove(KeyId), "store must remain usable after recovery");
        }));

        static BluetoothDeviceModel PendingPhone(string name, long now, byte[] payload = null)
        {
            var key = payload ?? UnlockPhoneBeacon.ExpectedPayload(HexBytes(KeyHex), (uint)UnlockPhoneBeacon.SlotAt(now));
            return new BluetoothDeviceModel
            {
                Name = name,
                Address = "AA:BB:CC:DD:EE:FF",
                Type = "BLE",
                IsUnlockPhone = true,
                IsUnpairedPhoneBeacon = true,
                BeaconPayload = key
            };
        }

        Test("DeviceListViewModel pairs clicked unpaired broadcast using phone name and sanitizes errors", () => WithStore((dir, dataPath, store, protector) =>
        {
            const long now = 1000L * 5000L + 1000L;
            var received = new List<BoundDevice>();
            using var vm = new DeviceListViewModel(2, phoneKeyStore: store, onPhonePaired: received.Add);
            Assert(vm.ScanHint.Contains("配对") && vm.ScanHint.Contains("手机认证广播") &&
                vm.ScanHint.Contains("手机端设置") && vm.ScanHint.Contains("UnlockPhone-XXXX") &&
                vm.ScanHint.Contains("02:55:4C"), "scan hint must describe phone-set name and pairing flow");

            var device = PendingPhone("My Phone", now);
            string error = "unset";
            Assert(vm.TryPairPhoneBeacon(device, "not-a-code-123456789012345678901234", out error, now) == false &&
                error.Contains("32 位十六进制") && !error.Contains("not-a-code-123456789012345678901234"),
                "malformed pairing code must fail with sanitized message");
            Assert(store.LoadAll().Count == 0, "failed pairing must not save key");

            Assert(!vm.TryPairPhoneBeacon(device, "101112131415161718191A1B1C1D1E1F", out error, now) &&
                error.Contains("不匹配") && !error.Contains(KeyHex) && !error.Contains(PairingCode),
                "wrong pairing code must fail against clicked device payload without leaking secrets: " + error);
            Assert(store.LoadAll().Count == 0, "wrong pairing code must not save key");

            var staleDevice = PendingPhone("Stale Phone", now - 30000L);
            Assert(!vm.TryPairPhoneBeacon(staleDevice, PairingCode, out error, now) &&
                error.Contains("不匹配"), "expired device broadcast must not accept pairing code");
            Assert(store.LoadAll().Count == 0, "stale payload pairing must not save key");
            Assert(!vm.TryPairPhoneBeacon(null, PairingCode, out error, now) && error.Contains("最新"),
                "missing clicked device must fail closed");

            Assert(vm.TryPairPhoneBeacon(device, PairingCode, out error, now), "valid pairing must succeed: " + error);
            Assert(string.IsNullOrEmpty(error), "successful pairing must clear error");
            var loaded = store.LoadAll();
            Assert(loaded.Count == 1 && loaded[0].KeyId == KeyId && loaded[0].Label == "My Phone", "paired key not stored");
            Assert(vm.LastPairedDevice != null && vm.LastPairedDevice.Name == "My Phone" &&
                vm.LastPairedDevice.Address == "phone:" + KeyId && vm.LastPairedDevice.BluetoothType == 2 &&
                vm.LastPairedDevice.Enabled && !vm.LastPairedDevice.MaintainConnection,
                "paired BoundDevice fields mismatch");
            Assert(received.Count == 1 && received[0].Address == "phone:" + KeyId && received[0].Name == "My Phone",
                "paired callback must receive phone-set name and device");
            Assert(BluetoothService.Shared.ReloadPhoneKeysCalls > 0, "pairing must notify BluetoothService reload");
            Assert(!vm.PairingStatusText.Contains(KeyHex) && !vm.PairingStatusText.Contains(PairingCode),
                "status text must not display key or full pairing code");

            var duplicate = PendingPhone("Duplicate", now);
            Assert(!vm.TryPairPhoneBeacon(duplicate, PairingCode.Replace("-", ""), out error, now) &&
                !string.IsNullOrEmpty(error) && error.Contains("已存在") && !error.Contains(PairingCode.Replace("-", "")),
                "duplicate KeyId must be rejected without echoing code");
            Assert(vm.LastPairedDevice.Address == "phone:" + KeyId, "duplicate pairing must not trigger another add");
            Assert(UnlockPhoneBeacon.NormalizeDeviceName("   ") == UnlockPhoneBeacon.DefaultDeviceName,
                "blank phone name must fall back to default device name");
        }));

        Test("DeviceListViewModel rolls back newly added key when device save callback fails and allows same code retry", () => WithStore((dir, dataPath, store, protector) =>
        {
            const long now = 1000L * 5000L + 1000L;
            var device = PendingPhone("My Phone", now);
            int callbackAttempts = 0;
            var received = new List<BoundDevice>();
            Action<BoundDevice> callback = d =>
            {
                callbackAttempts++;
                if (callbackAttempts == 1) throw new IOException("synthetic device persistence failure");
                received.Add(d);
            };
            using var vm = new DeviceListViewModel(2, phoneKeyStore: store, onPhonePaired: callback);
            string error;
            Assert(!vm.TryPairPhoneBeacon(device, PairingCode, out error, now),
                "device save callback failure must fail pairing");
            Assert(!string.IsNullOrEmpty(error) && error.Contains("回滚") &&
                !error.Contains(PairingCode) && !error.Contains(KeyHex),
                "callback failure error must explain rollback without leaking secrets: " + error);
            Assert(error.Contains("管理员") || error.Contains("重试"),
                "callback failure error must guide administrator retry: " + error);
            Assert(store.LoadAll().Count == 0, "newly added key must be rolled back after callback failure");
            Assert(BluetoothService.Shared.ReloadPhoneKeysCalls >= 2,
                "rollback must reload Bluetooth keys so disabled key is not kept in memory");
            Assert(vm.LastPairedDevice == null, "failed pairing must not report a paired device");
            Assert(!vm.PairingStatusText.Contains(PairingCode) && !vm.PairingStatusText.Contains(KeyHex),
                "pairing status must not leak code/key");

            Assert(vm.TryPairPhoneBeacon(device, PairingCode, out error, now),
                "same pairing code must be retryable after rollback: " + error);
            Assert(store.LoadAll().Count == 1 && received.Count == 1 &&
                vm.LastPairedDevice != null && vm.LastPairedDevice.Address == "phone:" + KeyId,
                "retry after rollback must persist exactly one key/device");
        }));

        Test("DeviceListViewModel rolls back pairing when Bluetooth key reload fails closed", () => WithStore((dir, dataPath, store, protector) =>
        {
            const long now = 1000L * 5000L + 1000L;
            var device = PendingPhone("My Phone", now);
            var received = new List<BoundDevice>();
            using var vm = new DeviceListViewModel(2, phoneKeyStore: store, onPhonePaired: received.Add);
            BluetoothService.Shared.PhoneKeyLoadFailed = true;
            string error;
            Assert(!vm.TryPairPhoneBeacon(device, PairingCode, out error, now),
                "key reload failure must fail pairing");
            Assert(error.Contains("手机配对密钥库损坏或不可信") && error.Contains("手机认证解锁已禁用") &&
                error.Contains("管理员") && error.Contains("重新配对") &&
                !error.Contains(PairingCode) && !error.Contains(KeyHex),
                "reload failure must guide admin repair/re-pairing without secrets: " + error);
            Assert(store.LoadAll().Count == 0 && received.Count == 0,
                "reload failure must roll back key and not invoke device callback");
            BluetoothService.Shared.PhoneKeyLoadFailed = false;
            Assert(vm.TryPairPhoneBeacon(device, PairingCode, out error, now),
                "repair retry after reload failure must succeed: " + error);
            Assert(store.LoadAll().Count == 1 && received.Count == 1, "repaired retry must persist device");
        }));

        Test("PhoneKeyLoadNoticeState warns once per failure and resets after successful reload", () =>
        {
            var state = new PhoneKeyLoadNoticeState();
            Assert(!state.HasFailure && !state.HasPendingNotice && state.NoticeText == "",
                "fresh notice state must be clean");
            Assert(state.Update(true), "first load failure must trigger one-time notice");
            Assert(state.HasFailure && state.HasPendingNotice &&
                state.NoticeText.Contains("损坏或不可信") &&
                state.NoticeText.Contains("手机认证解锁已禁用") &&
                state.NoticeText.Contains("管理员") &&
                state.NoticeText.Contains("重新配对"),
                "failure notice must state fail-closed and recovery guidance: " + state.NoticeText);
            string first = state.ConsumeNotice();
            Assert(first == state.NoticeText && !state.HasPendingNotice && state.ConsumeNotice() == null,
                "notice must be consumed only once");
            Assert(!state.Update(true) && !state.HasPendingNotice && state.HasFailure,
                "same ongoing failure must not trigger repeated notices");
            Assert(!state.Update(false) && !state.HasFailure && !state.HasPendingNotice && state.NoticeText == "",
                "successful reload must reset failure and clear banner/notice");
            Assert(state.Update(true) && state.ConsumeNotice() != null,
                "a new failure after recovery must warn again");
        });

        Test("DeviceStore reports device persistence failure to callers", () =>
        {
            string dir = Path.Combine(Path.GetTempPath(),
                "unlock-regression-devicestore-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                var devices = new List<BoundDevice>
                {
                    new BoundDevice { Name = "My Phone", Address = "phone:" + KeyId, BluetoothType = 2, Enabled = true }
                };
                string path = Path.Combine(dir, "devices.json");
                string error;
                Assert(DeviceStore.TrySave(path, devices, out error) && string.IsNullOrEmpty(error),
                    "valid device save must succeed: " + error);
                var json = File.ReadAllText(path);
                Assert(json.Contains("phone:" + KeyId) && json.Contains("My Phone") &&
                    !json.Contains(KeyHex, StringComparison.OrdinalIgnoreCase),
                    "devices.json must contain logical address without key material: " + json);

                string blockedPath = Path.Combine(dir, "devices-as-directory");
                Directory.CreateDirectory(blockedPath);
                Assert(!DeviceStore.TrySave(blockedPath, devices, out error) && !string.IsNullOrEmpty(error),
                    "device persistence failure must propagate as false + error instead of being swallowed");
                Assert(Directory.GetFiles(dir, "*.tmp").Length == 0,
                    "failed device save must clean temporary file");
            }
            finally { Directory.Delete(dir, true); }
        });

        Test("BoundDevice JSON for logical phone hides key/code and preserves phone address", () =>
        {
            var device = new BoundDevice
            {
                Name = "My Phone",
                Address = "phone:" + KeyId,
                BluetoothType = 2,
                Enabled = true,
                MaintainConnection = false
            };
            Assert(device.NormalizedAddress == "phone:" + KeyId, "phone logical address must not be MAC-normalized/uppercased");
            var ser = new DataContractJsonSerializer(typeof(BoundDevice));
            using var stream = new MemoryStream();
            ser.WriteObject(stream, device);
            var json = Encoding.UTF8.GetString(stream.ToArray());
            Assert(json.Contains("phone:" + KeyId) && json.Contains("My Phone"), "JSON must keep address/name");
            Assert(!json.Contains(KeyHex, StringComparison.OrdinalIgnoreCase) &&
                !json.Contains(KeyHex.ToLowerInvariant()) && !json.Contains(PairingCode) &&
                !json.Contains("<Key>k__BackingField") && !json.Contains("\"Key\""),
                "device JSON must not contain key or pairing code: " + json);
        });
    }

    static PairedPhone PhoneWithKey()
    {
        var key = HexBytes(KeyHex);
        return new PairedPhone { KeyId = UnlockPhoneBeacon.KeyId(key), Label = "My Phone", Key = key };
    }
}
