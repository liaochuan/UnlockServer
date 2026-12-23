using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using UnlockServer;
using UnlockServer.Services;

sealed class FakeDataProtector : IDataProtector
{
    public bool FailProtect;

    private static byte[] Key(byte[] entropy)
    {
        var label = Encoding.UTF8.GetBytes("UnlockServer.RegressionTests.SecretStore.Protector");
        var input = new byte[(entropy?.Length ?? 0) + label.Length];
        if (entropy != null) Buffer.BlockCopy(entropy, 0, input, 0, entropy.Length);
        Buffer.BlockCopy(label, 0, input, entropy?.Length ?? 0, label.Length);
        using (var sha = SHA256.Create()) return sha.ComputeHash(input);
    }

    public byte[] Protect(byte[] plaintext, byte[] entropy)
    {
        if (FailProtect) throw new CryptographicException("synthetic protect failure");
        plaintext = plaintext ?? Array.Empty<byte>();
        using (var hmac = new HMACSHA256(Key(entropy)))
        {
            var output = new byte[32 + plaintext.Length];
            for (int offset = 0; offset < plaintext.Length; offset += 32)
            {
                var stream = hmac.ComputeHash(BitConverter.GetBytes(offset / 32));
                for (int i = 0; i < 32 && offset + i < plaintext.Length; i++)
                    output[32 + offset + i] = (byte)(plaintext[offset + i] ^ stream[i]);
            }
            var tag = hmac.ComputeHash(output, 32, plaintext.Length);
            Buffer.BlockCopy(tag, 0, output, 0, 32);
            return output;
        }
    }

    public byte[] Unprotect(byte[] ciphertext, byte[] entropy)
    {
        if (ciphertext == null || ciphertext.Length < 32)
            throw new CryptographicException("synthetic blob too short");
        using (var hmac = new HMACSHA256(Key(entropy)))
        {
            int cipherLength = ciphertext.Length - 32;
            var tag = hmac.ComputeHash(ciphertext, 32, cipherLength);
            for (int i = 0; i < 32; i++)
                if (tag[i] != ciphertext[i]) throw new CryptographicException("synthetic tag mismatch");
            var plain = new byte[cipherLength];
            for (int offset = 0; offset < cipherLength; offset += 32)
            {
                var stream = hmac.ComputeHash(BitConverter.GetBytes(offset / 32));
                for (int i = 0; i < 32 && offset + i < cipherLength; i++)
                    plain[offset + i] = (byte)(ciphertext[32 + offset + i] ^ stream[i]);
            }
            return plain;
        }
    }
}

static class SecretStoreTests
{
    const int MaxFileBytes = 64 * 1024;
    const string Username = "synthetic-remote-user";
    const string Password = "Synthetic-Remote-Pass-9137";
    const string Pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    static void Assert(bool ok, string message) { if (!ok) throw new Exception(message); }
    static void Test(string name, Action test) { test(); Console.WriteLine("PASS " + name); }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern int GetPrivateProfileString(string section, string key, string def,
        StringBuilder retVal, int size, string filePath);

    static string ReadIni(string path, string key)
    {
        var buffer = new StringBuilder(4096);
        GetPrivateProfileString("setting", key, "", buffer, buffer.Capacity, path);
        return buffer.ToString();
    }

    static string TempDir()
    {
        var dir = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
            "unlock-regression-ss-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    static void SetHooks()
    {
        SecretStore.DirectoryPrepareHook = path => Directory.CreateDirectory(path);
        SecretStore.CreateProtectedFileHook = (path, bytes) => File.WriteAllBytes(path, bytes);
    }

    static void ClearHooks()
    {
        SecretStore.DirectoryPrepareHook = null;
        SecretStore.CreateProtectedFileHook = null;
        IpcSecurity.TestTrustDecision = null;
    }

    static void WithStore(Action<string, FakeDataProtector> test)
    {
        var dir = TempDir();
        SetHooks();
        try
        {
            test(dir, new FakeDataProtector());
        }
        finally
        {
            ClearHooks();
            try { Directory.Delete(dir, true); } catch { }
        }
    }

    static SecretStore Store(string dir, FakeDataProtector protector) =>
        new SecretStore(System.IO.Path.Combine(dir, "secrets.dat"),
            System.IO.Path.Combine(dir, "secrets.entropy"), protector);

    static void AssertThrows<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        catch (Exception ex)
        {
            throw new Exception(message + " (got " + ex.GetType().Name + ")");
        }
        throw new Exception(message + " (no exception)");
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

    static void AssertNoPlaintext(byte[] data, string label, params string[] secrets)
    {
        foreach (var secret in secrets)
        {
            Assert(!ContainsBytes(data, Encoding.UTF8.GetBytes(secret)),
                label + " must not contain plaintext " + secret);
            Assert(!ContainsBytes(data, Encoding.Unicode.GetBytes(secret)),
                label + " must not contain UTF-16 plaintext " + secret);
        }
    }

    static RemoteSecrets SampleSecrets() => new RemoteSecrets
    {
        ServerUsername = Username,
        ServerPassword = Password,
        TlsSpkiPinSha256 = Pin
    };

    static void AssertNoTempFiles(string dir)
    {
        Assert(!Directory.GetFiles(dir, "*.tmp").Any(), "temp files must not remain");
        Assert(!Directory.GetFiles(dir, "*.prev").Any(), "backup files must not remain");
    }

    static string LegacyIni(string dir, byte[] legacyKey,
        string ipValue = "10.0.0.5", string portValue = "2084",
        string extra = "", bool includeBase = true,
        bool corruptUser = false, bool corruptBase = false)
    {
        var path = System.IO.Path.Combine(dir, "legacy.ini");
        var lines = new System.Collections.Generic.List<string>
        {
            "[setting]",
            "ip=" + ipValue,
            "pt=" + portValue,
            "protocolmode=v2",
            "remotefallback=1"
        };
        if (includeBase)
        {
            var baseValue = SecretStore.EncryptLegacyBaseForTests(legacyKey);
            if (corruptBase) baseValue = "not-base64!!!";
            lines.Add("base=" + baseValue);
        }
        lines.Add("us=" + (corruptUser ? "%%%invalid%%%" :
            SecretStore.EncryptLegacyForTests(Username, legacyKey)));
        lines.Add("pd=" + SecretStore.EncryptLegacyForTests(Password, legacyKey));
        lines.Add("tlsspki=" + SecretStore.EncryptLegacyForTests(Pin, legacyKey));
        if (!string.IsNullOrEmpty(extra)) lines.Add(extra);
        File.WriteAllLines(path, lines.ToArray(), new UTF8Encoding(false));
        return path;
    }

    static bool KeyRemoved(string ini, string key)
    {
        var text = File.ReadAllText(ini);
        return !text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None)
            .Any(line => line.TrimStart().StartsWith(key + "=", StringComparison.OrdinalIgnoreCase));
    }

    static void AssertKeyRemoved(string ini, string key)
    {
        Assert(KeyRemoved(ini, key), "legacy INI key must be removed: " + key);
    }

    public static void RunAll()
    {
        Test("SecretStore Save/Load roundtrip hides plaintext and leaves no temp files", () => WithStore((dir, protector) =>
        {
            var store = Store(dir, protector);
            store.Save(SampleSecrets());
            var loaded = store.Load();
            Assert(loaded.ServerUsername == Username && loaded.ServerPassword == Password &&
                loaded.TlsSpkiPinSha256 == Pin, "roundtrip mismatch");
            var entropyPath = System.IO.Path.Combine(dir, "secrets.entropy");
            Assert(File.Exists(entropyPath) && new FileInfo(entropyPath).Length == 32,
                "entropy must be 32 bytes");
            var bytes = File.ReadAllBytes(System.IO.Path.Combine(dir, "secrets.dat"));
            var magic = Encoding.ASCII.GetBytes("ULSEC1\0");
            Assert(bytes.Length > magic.Length + 4 && bytes.Take(magic.Length).SequenceEqual(magic),
                "secrets.dat must start with magic ULSEC1");
            AssertNoPlaintext(bytes, "secrets.dat", Username, Password);
            AssertNoTempFiles(dir);

            store.Save(new RemoteSecrets());
            var empty = store.Load();
            Assert(empty.ServerUsername == "" && empty.ServerPassword == "" && empty.TlsSpkiPinSha256 == "",
                "empty secrets must roundtrip");
        }));

        Test("SecretStore Load treats missing file as empty and rejects corrupt or oversized files", () => WithStore((dir, protector) =>
        {
            var store = Store(dir, protector);
            var empty = store.Load();
            Assert(empty != null && empty.ServerUsername == "" && empty.ServerPassword == "",
                "missing secrets must load as empty object");
            var secretsPath = System.IO.Path.Combine(dir, "secrets.dat");

            File.WriteAllBytes(secretsPath, new byte[] { 1, 2, 3, 4 });
            AssertThrows<InvalidDataException>(() => store.Load(), "short file must be rejected");

            File.WriteAllBytes(secretsPath, Encoding.ASCII.GetBytes("BADMAGIC\0" + new string('A', 16)));
            AssertThrows<InvalidDataException>(() => store.Load(), "wrong magic must be rejected");

            store.Save(SampleSecrets());
            var valid = File.ReadAllBytes(secretsPath);
            var truncated = valid.Take(valid.Length - 2).ToArray();
            File.WriteAllBytes(secretsPath, truncated);
            AssertThrows<InvalidDataException>(() => store.Load(), "truncated header/cipher must be rejected");

            var tampered = (byte[])valid.Clone();
            tampered[tampered.Length - 1] ^= 0x7F;
            File.WriteAllBytes(secretsPath, tampered);
            AssertThrows<InvalidDataException>(() => store.Load(), "tampered ciphertext must be rejected");

            File.WriteAllBytes(secretsPath, new byte[MaxFileBytes + 1]);
            AssertThrows<InvalidDataException>(() => store.Load(), "file over 64KB must be rejected");

            store.Save(SampleSecrets());
            var entropyPath = System.IO.Path.Combine(dir, "secrets.entropy");
            var entropy = File.ReadAllBytes(entropyPath);
            File.WriteAllBytes(entropyPath, entropy.Take(31).ToArray());
            AssertThrows<InvalidDataException>(() => store.Load(), "31-byte entropy must be rejected");
            File.Delete(entropyPath);
            AssertThrows<InvalidDataException>(() => store.Load(), "missing entropy must be rejected");
        }));

        Test("SecretStore rejects oversize Save and invalid/untrusted inputs", () => WithStore((dir, protector) =>
        {
            var store = Store(dir, protector);
            AssertThrows<ArgumentNullException>(() => store.Save(null), "null secrets must be rejected");

            var huge = new RemoteSecrets { ServerUsername = Username, ServerPassword = new string('x', MaxFileBytes + 1024) };
            AssertThrows<InvalidDataException>(() => store.Save(huge), "oversize secrets must be rejected");
            Assert(!File.Exists(System.IO.Path.Combine(dir, "secrets.dat")), "oversize save must not create secrets.dat");
            Assert(!File.Exists(System.IO.Path.Combine(dir, "secrets.entropy")), "oversize save must not create entropy");
            AssertNoTempFiles(dir);

            store.Save(SampleSecrets());
            var secretsPath = System.IO.Path.Combine(dir, "secrets.dat");
            var before = File.ReadAllBytes(secretsPath);
            IpcSecurity.TestTrustDecision = path =>
                string.Equals(path, secretsPath, StringComparison.OrdinalIgnoreCase) ? "untrusted" : null;
            AssertThrows<UnauthorizedAccessException>(() => store.Load(), "untrusted secrets file must be rejected");
            AssertThrows<UnauthorizedAccessException>(() => store.Save(SampleSecrets()), "untrusted target must not be overwritten");
            IpcSecurity.TestTrustDecision = null;
            Assert(File.ReadAllBytes(secretsPath).SequenceEqual(before), "untrusted save must leave file untouched");
        }));

        Test("SecretStore atomic save keeps previous data when protect fails", () => WithStore((dir, protector) =>
        {
            var store = Store(dir, protector);
            var original = new RemoteSecrets { ServerUsername = Username, ServerPassword = Password, TlsSpkiPinSha256 = Pin };
            store.Save(original);
            protector.FailProtect = true;
            AssertThrows<CryptographicException>(() => store.Save(new RemoteSecrets
            {
                ServerUsername = "other-user", ServerPassword = "other-pass", TlsSpkiPinSha256 = ""
            }), "protect failure must propagate");
            protector.FailProtect = false;
            var loaded = store.Load();
            Assert(loaded.ServerUsername == Username && loaded.ServerPassword == Password &&
                loaded.TlsSpkiPinSha256 == Pin, "previous secrets must survive failed replace");
            AssertNoTempFiles(dir);
        }));

        Test("SecretStore Load recovers interrupted .prev replacement with trust validation", () => WithStore((dir, protector) =>
        {
            var store = Store(dir, protector);
            store.Save(SampleSecrets());
            var secretsPath = System.IO.Path.Combine(dir, "secrets.dat");
            var previousPath = secretsPath + ".prev";

            // Simulate crash after File.Move(secrets.dat, secrets.dat.prev) before temp promotion.
            File.Move(secretsPath, previousPath);
            var recovered = store.Load();
            Assert(recovered.ServerUsername == Username && recovered.ServerPassword == Password &&
                recovered.TlsSpkiPinSha256 == Pin, "Load must recover complete .prev after interrupted replace");
            Assert(File.Exists(secretsPath) && !File.Exists(previousPath),
                "recovered .prev must be moved back to secrets.dat");

            File.Move(secretsPath, previousPath);
            IpcSecurity.TestTrustDecision = path =>
                string.Equals(path, previousPath, StringComparison.OrdinalIgnoreCase) ? "untrusted" : null;
            AssertThrows<UnauthorizedAccessException>(() => store.Load(),
                "untrusted .prev must be rejected during recovery");
            Assert(!File.Exists(secretsPath) && File.Exists(previousPath),
                "untrusted .prev must not be restored");
        }));

        Test("SecretStore migrates legacy AES INI and removes secret keys", () => WithStore((dir, protector) =>
        {
            var legacyKey = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
            var ini = LegacyIni(dir, legacyKey);
            var store = Store(dir, protector);
            string message;
            Assert(store.TryMigrateFromLegacyIni(ini, out message), "migration must succeed: " + message);
            Assert(!string.IsNullOrWhiteSpace(message), "migration must return a message");
            Assert(!message.Contains(Username) && !message.Contains(Password), "migration message must not leak secrets");

            var loaded = store.Load();
            Assert(loaded.ServerUsername == Username && loaded.ServerPassword == Password &&
                loaded.TlsSpkiPinSha256 == Pin, "migrated secrets mismatch");
            var iniText = File.ReadAllText(ini);
            AssertKeyRemoved(ini, "base");
            AssertKeyRemoved(ini, "us");
            AssertKeyRemoved(ini, "pd");
            AssertKeyRemoved(ini, "tlsspki");
            Assert(iniText.Contains("10.0.0.5") && iniText.Contains("2084") &&
                iniText.Contains("protocolmode=v2") && iniText.Contains("remotefallback=1"),
                "non-sensitive INI settings must be preserved");
            AssertNoPlaintext(File.ReadAllBytes(System.IO.Path.Combine(dir, "secrets.dat")),
                "secrets.dat", Username, Password);
            AssertNoPlaintext(Encoding.UTF8.GetBytes(iniText), "legacy INI", Username, Password);
            AssertNoTempFiles(dir);
        }));

        Test("SecretStore migration decrypts legacy non-sensitive safe strings", () => WithStore((dir, protector) =>
        {
            var legacyKey = Enumerable.Range(101, 32).Select(i => (byte)i).ToArray();
            var ini = LegacyIni(dir, legacyKey,
                ipValue: SecretStore.EncryptLegacyForTests("10.1.2.3", legacyKey),
                portValue: SecretStore.EncryptLegacyForTests("2099", legacyKey));
            // add legacy encrypted address key
            File.AppendAllText(ini, "address=" + SecretStore.EncryptLegacyForTests("Phone[AA:BB:CC:DD:EE:FF]", legacyKey) + Environment.NewLine);
            var store = Store(dir, protector);
            string message;
            Assert(store.TryMigrateFromLegacyIni(ini, out message), "migration must succeed: " + message);
            var text = File.ReadAllText(ini);
            Assert(text.Contains("ip=10.1.2.3") && text.Contains("pt=2099") &&
                text.Contains("address=Phone[AA:BB:CC:DD:EE:FF]"),
                "legacy encrypted non-sensitive keys must become plaintext");
            AssertKeyRemoved(ini, "base");
        }));

        Test("SecretStore migration scrubs stale legacy keys when store already has data", () => WithStore((dir, protector) =>
        {
            var legacyKey = Enumerable.Range(11, 32).Select(i => (byte)i).ToArray();
            var store = Store(dir, protector);
            var existing = new RemoteSecrets
            {
                ServerUsername = "existing-user", ServerPassword = "existing-pass", TlsSpkiPinSha256 = ""
            };
            store.Save(existing);
            var ini1 = LegacyIni(dir, legacyKey);
            string message;
            Assert(store.TryMigrateFromLegacyIni(ini1, out message),
                "existing store must idempotently scrub stale legacy keys: " + message);
            Assert(KeyRemoved(ini1, "base") && KeyRemoved(ini1, "us") &&
                KeyRemoved(ini1, "pd") && KeyRemoved(ini1, "tlsspki"),
                "stale legacy secret keys must be removed");
            Assert(File.ReadAllText(ini1).Contains("10.0.0.5") && File.ReadAllText(ini1).Contains("2084"),
                "non-sensitive INI settings must remain after scrub");
            var still = store.Load();
            Assert(still.ServerUsername == "existing-user" && still.ServerPassword == "existing-pass",
                "existing secrets must not be overwritten by scrub");
            Assert(!message.Contains(Username) && !message.Contains(Password), "scrub message must not leak secrets");

            // Partial cleanup state: us/pd/tlsspki already deleted, only base remains.
            var iniBaseOnly = System.IO.Path.Combine(dir, "base-only.ini");
            File.WriteAllLines(iniBaseOnly, new[]
            {
                "[setting]",
                "ip=10.0.0.5",
                "base=" + SecretStore.EncryptLegacyBaseForTests(legacyKey)
            }, new UTF8Encoding(false));
            Assert(store.TryMigrateFromLegacyIni(iniBaseOnly, out message),
                "base-only partial cleanup must be retryable: " + message);
            Assert(KeyRemoved(iniBaseOnly, "base"), "stale base-only key must be removed");

            // Partial cleanup state: base already gone, stale us/pd remain (undecryptable without base).
            var iniNoBase = System.IO.Path.Combine(dir, "no-base.ini");
            File.WriteAllLines(iniNoBase, new[]
            {
                "[setting]",
                "ip=10.0.0.5",
                "us=" + SecretStore.EncryptLegacyForTests(Username, legacyKey),
                "pd=" + SecretStore.EncryptLegacyForTests(Password, legacyKey)
            }, new UTF8Encoding(false));
            Assert(store.TryMigrateFromLegacyIni(iniNoBase, out message),
                "base-missing stale keys must be scrub-able when store has data: " + message);
            Assert(KeyRemoved(iniNoBase, "us") && KeyRemoved(iniNoBase, "pd"),
                "stale keys without base must be removed");
            Assert(store.Load().ServerUsername == "existing-user", "store must stay unchanged after stale scrub");
        }));

        Test("SecretStore migration keeps INI intact on conversion failure and retries after write failure", () => WithStore((dir, protector) =>
        {
            var legacyKey = Enumerable.Range(21, 32).Select(i => (byte)i).ToArray();
            var ini = LegacyIni(dir, legacyKey,
                ipValue: SecretStore.EncryptLegacyForTests("bad ip with spaces", legacyKey));
            var before = File.ReadAllBytes(ini);
            var store = Store(dir, protector);
            string message;
            Assert(!store.TryMigrateFromLegacyIni(ini, out message),
                "invalid legacy non-sensitive conversion must refuse migration");
            Assert(!string.IsNullOrWhiteSpace(message), "conversion failure must include a message");
            Assert(File.ReadAllBytes(ini).SequenceEqual(before), "conversion failure must leave INI intact");
            Assert(!File.Exists(System.IO.Path.Combine(dir, "secrets.dat")), "conversion failure must not create secrets.dat");
            AssertNoTempFiles(dir);

            // Non-ASCII hostname must be accepted and converted to plaintext.
            var dirNonAscii = TempDir();
            try
            {
                SetHooks();
                var storeNonAscii = Store(dirNonAscii, new FakeDataProtector());
                var iniNonAscii = LegacyIni(dirNonAscii, legacyKey,
                    ipValue: SecretStore.EncryptLegacyForTests("测试主机.local", legacyKey));
                Assert(storeNonAscii.TryMigrateFromLegacyIni(iniNonAscii, out message),
                    "non-ASCII hostname conversion must succeed: " + message);
                Assert(ReadIni(iniNonAscii, "ip") == "测试主机.local",
                    "non-ASCII hostname must be converted to plaintext");
                AssertKeyRemoved(iniNonAscii, "base");
            }
            finally
            {
                ClearHooks();
                try { Directory.Delete(dirNonAscii, true); } catch { }
            }

            // Simulate partial failure: INI is read-only so other writes succeed but conversion write fails.
            var dirRetry = TempDir();
            try
            {
                SetHooks();
                var storeRetry = Store(dirRetry, new FakeDataProtector());
                var iniRetry = LegacyIni(dirRetry, legacyKey,
                    ipValue: SecretStore.EncryptLegacyForTests("10.9.8.7", legacyKey));
                File.SetAttributes(iniRetry, FileAttributes.ReadOnly);
                bool first;
                try { first = storeRetry.TryMigrateFromLegacyIni(iniRetry, out message); }
                finally { File.SetAttributes(iniRetry, FileAttributes.Normal); }
                Assert(!first, "conversion write failure must return false");
                Assert(storeRetry.Load().ServerUsername == Username,
                    "store may be written before INI conversion is confirmed");
                Assert(!KeyRemoved(iniRetry, "base") && !KeyRemoved(iniRetry, "us"),
                    "conversion write failure must keep legacy secret keys intact");
                Assert(storeRetry.TryMigrateFromLegacyIni(iniRetry, out message),
                    "retry after conversion write failure must finish cleanup: " + message);
                Assert(File.ReadAllText(iniRetry).Contains("ip=10.9.8.7"), "retry must convert ip to plaintext");
                Assert(KeyRemoved(iniRetry, "base") && KeyRemoved(iniRetry, "us") &&
                    KeyRemoved(iniRetry, "pd") && KeyRemoved(iniRetry, "tlsspki"),
                    "retry must scrub all legacy keys");
                Assert(storeRetry.Load().ServerPassword == Password, "retry must not overwrite migrated store");
            }
            finally
            {
                ClearHooks();
                try { Directory.Delete(dirRetry, true); } catch { }
            }
        }));

        Test("SecretStore migration refuses bad ciphertext and protect failure", () => WithStore((dir, protector) =>
        {
            var legacyKey = Enumerable.Range(11, 32).Select(i => (byte)i).ToArray();
            string message;

            // Bad legacy ciphertext in fresh directory: INI untouched, no store created.
            var dir2 = TempDir();
            try
            {
                SetHooks();
                var store2 = Store(dir2, new FakeDataProtector());
                var ini2 = LegacyIni(dir2, legacyKey, corruptUser: true);
                var before2 = File.ReadAllBytes(ini2);
                Assert(!store2.TryMigrateFromLegacyIni(ini2, out message), "corrupt ciphertext must refuse migration");
                Assert(File.ReadAllBytes(ini2).SequenceEqual(before2), "decrypt failure must leave INI untouched");
                Assert(!File.Exists(System.IO.Path.Combine(dir2, "secrets.dat")), "failed migration must not create secrets.dat");
                Assert(!File.Exists(System.IO.Path.Combine(dir2, "secrets.entropy")), "failed migration must not create entropy");
                AssertNoTempFiles(dir2);

                var ini3 = LegacyIni(dir2, legacyKey, includeBase: false);
                var before3 = File.ReadAllBytes(ini3);
                Assert(!store2.TryMigrateFromLegacyIni(ini3, out message), "missing base must refuse migration");
                Assert(File.ReadAllBytes(ini3).SequenceEqual(before3), "missing base must leave INI untouched");

                var ini4 = LegacyIni(dir2, legacyKey, corruptBase: true);
                var before4 = File.ReadAllBytes(ini4);
                Assert(!store2.TryMigrateFromLegacyIni(ini4, out message), "corrupt base must refuse migration");
                Assert(File.ReadAllBytes(ini4).SequenceEqual(before4), "corrupt base must leave INI untouched");

                var protector2 = new FakeDataProtector { FailProtect = true };
                var store3 = Store(dir2, protector2);
                var ini5 = LegacyIni(dir2, legacyKey);
                var before5 = File.ReadAllBytes(ini5);
                Assert(!store3.TryMigrateFromLegacyIni(ini5, out message), "protect failure must refuse migration");
                Assert(File.ReadAllBytes(ini5).SequenceEqual(before5), "protect failure must leave INI untouched");
                Assert(!File.Exists(System.IO.Path.Combine(dir2, "secrets.dat")), "protect failure must not create secrets.dat");
                AssertNoTempFiles(dir2);
            }
            finally
            {
                ClearHooks();
                try { Directory.Delete(dir2, true); } catch { }
            }
        }));

        Test("ConfigNotice surfaces migration guidance and password save state", () =>
        {
            Assert(ConfigNotice.IsBenignMigrationMessage("未发现旧版配置机密"),
                "no legacy keys must be benign");
            Assert(ConfigNotice.IsBenignMigrationMessage("安全存储已有远程凭据，未迁移旧版配置"),
                "already configured store without legacy keys must be benign");
            string failureMessage = "旧版配置迁移失败，已保留原配置: UnauthorizedAccessException";
            Assert(!ConfigNotice.IsBenignMigrationMessage(failureMessage),
                "migration failure must not be treated as benign");
            string failure = ConfigNotice.BuildMigrationFailureNotice(failureMessage);
            Assert(failure.Contains("迁移未完成") && failure.Contains("管理员") &&
                failure.Contains("重试") && failure.Contains("UnauthorizedAccessException"),
                "failure notice must include guidance and safe detail");
            string success = ConfigNotice.BuildMigrationSuccessNotice("已迁移旧版远程凭据到安全存储");
            Assert(success.Contains("已迁移") && success.Contains("确认"),
                "success notice must ask admin to confirm");

            string pending = ConfigNotice.BuildPasswordStatusText(true, false, true);
            string pendingFailed = ConfigNotice.BuildPasswordStatusText(true, true, true);
            string saved = ConfigNotice.BuildPasswordStatusText(false, false, true);
            string none = ConfigNotice.BuildPasswordStatusText(false, false, false);
            Assert(pending.Contains("尚未保存") && pendingFailed.Contains("失败") &&
                pendingFailed.Contains("重试") && !pendingFailed.Contains("尚未保存") &&
                saved.Contains("已保存") && none.Contains("未保存"),
                "password status text must distinguish unsaved/failed/saved/none");
        });

        Test("PasswordInputState shows failure first and preserves pending until retry succeeds", () =>
        {
            // Real reachable ViewModel state transitions (pending input survives failure, retry/success clears it).
            var state = new PasswordInputState(false);
            Assert(state.StatusText.Contains("未保存"), "new state without saved password must show unsaved");
            Assert(state.SetPending("partial-pass"), "typing must create pending state");
            Assert(state.HasPending && !state.SaveFailed && state.StatusText.Contains("尚未保存"),
                "pending input before commit must show unsaved prompt");
            state.MarkSaveFailed();
            Assert(state.HasPending && state.PendingPassword == "partial-pass" && state.SaveFailed,
                "failed commit must keep pending input for retry");
            Assert(state.StatusText.Contains("失败") && state.StatusText.Contains("重试") &&
                !state.StatusText.Contains("尚未保存"),
                "pending + saveFailed must prioritize failure/retry text");
            state.MarkSaveFailed();
            Assert(state.SaveFailed && state.StatusText.Contains("失败"),
                "repeated failure must keep failure text");
            Assert(!state.SetPending("partial-pass"), "unchanged input must not clear failure");
            Assert(state.StatusText.Contains("失败"), "unchanged retry attempt must keep failure text");
            Assert(state.SetPending("full-pass"), "editing input must update pending password");
            Assert(state.HasPending && !state.SaveFailed && state.StatusText.Contains("尚未保存"),
                "editing after failure must return to pending unsaved state");
            state.MarkSaveFailed();
            Assert(state.StatusText.Contains("失败"), "failure after edit must show failure");
            state.MarkSaved();
            Assert(!state.HasPending && !state.SaveFailed && state.HasSavedPassword &&
                state.StatusText.Contains("已保存"),
                "successful retry must clear pending/failure and show saved state");
            Assert(state.SetPending("replacement"), "new password after saved state must become pending");
            Assert(state.HasPending && state.StatusText.Contains("尚未保存") &&
                !state.StatusText.Contains("失败"),
                "new pending input after saved state must show unsaved prompt");
            state.MarkSaveFailed();
            Assert(state.StatusText.Contains("失败"), "replacement save failure must show failure");
            Assert(state.SetPending(""), "clearing input after failure must reset pending state");
            Assert(!state.HasPending && !state.SaveFailed && state.StatusText.Contains("已保存"),
                "clearing failed pending input must fall back to previously saved state");
        });
    }
}
