using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
#if !REGRESSION_TESTS
using System.Security.AccessControl;
#endif

namespace UnlockServer.Services
{
    /// <summary>
    /// 已配对的 UnlockPhone 认证广播密钥。KeyId 仅本地使用，不写入广播；Key 只在加密密钥库中落盘。
    /// </summary>
    public sealed class PairedPhone
    {
        public string KeyId { get; set; }
        public string Label { get; set; }
        public byte[] Key { get; set; }
    }

    /// <summary>
    /// 手机认证广播密钥库：独立于远程机密 secrets.dat 的 %ProgramData%\UnlockServer\phone-keys.dat
    /// （DPAPI LocalMachine + 32 字节附加熵，仅管理员/SYSTEM 目录与文件 ACL，原子替换并保留 .prev 恢复）。
    /// 文件损坏、不可信属主或解密失败一律 fail closed，不返回空列表伪装成“尚未配对”。
    /// 不记录密钥/配对码内容，错误信息不回显输入。
    /// </summary>
    public sealed class PhoneKeyStore
    {
        private static readonly byte[] Magic = { 0x55, 0x50, 0x4B, 0x45, 0x59, 0x31, 0x00 }; // "UPKEY1\0"
        private const int Version = 1;
        private const int HeaderBytes = 7 + 4;
        private const int MaxKeyStoreFileBytes = 64 * 1024;
        private const int EntropyLength = 32;
        private const int MaxEntropyFileBytes = 64;
        private const int MaxPhones = 128;
        private const int KeyLength = 16;
        private const int KeyIdLength = 16;
        private const uint InvalidFileAttributes = 0xFFFFFFFF;

        private readonly IDataProtector _protector;

#if REGRESSION_TESTS
        internal static Action<string> DirectoryPrepareHook;
        internal static Action<string, byte[]> CreateProtectedFileHook;
#endif

        public string KeysPath { get; }
        public string EntropyPath { get; }

        public PhoneKeyStore(string keysPath = null, string entropyPath = null, IDataProtector protector = null)
        {
            string defaultDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "UnlockServer");
            string resolvedKeys = string.IsNullOrWhiteSpace(keysPath)
                ? Path.Combine(defaultDir, "phone-keys.dat")
                : Path.GetFullPath(keysPath);
            string keysDir = Path.GetDirectoryName(resolvedKeys);
            if (string.IsNullOrEmpty(keysDir))
                throw new ArgumentException("手机配对密钥库路径无效", nameof(keysPath));

            KeysPath = resolvedKeys;
            EntropyPath = string.IsNullOrWhiteSpace(entropyPath)
                ? Path.Combine(keysDir, "phone-keys.entropy")
                : Path.GetFullPath(entropyPath);
            _protector = protector;
        }

        /// <summary>
        /// 读取全部已配对手机；文件不存在返回空列表；损坏/不可信/解密失败抛出异常（fail closed）。
        /// </summary>
        public IReadOnlyList<PairedPhone> LoadAll()
        {
            string previousPath = KeysPath + ".prev";
            if (!PathEntryExists(KeysPath) && PathEntryExists(previousPath))
                RecoverInterruptedReplace(previousPath);
            if (!PathEntryExists(KeysPath)) return new List<PairedPhone>();

            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(KeysPath, out reason))
                throw new UnauthorizedAccessException("手机配对密钥库不可信: " + reason);

            byte[] fileBytes = null;
            byte[] cipher = null;
            byte[] entropy = null;
            byte[] plaintext = null;
            try
            {
                fileBytes = ReadSmallFile(KeysPath, MaxKeyStoreFileBytes, "手机配对密钥库");
                if (fileBytes.Length < HeaderBytes)
                    throw new InvalidDataException("手机配对密钥库格式无效");
                for (int i = 0; i < Magic.Length; i++)
                {
                    if (fileBytes[i] != Magic[i])
                        throw new InvalidDataException("手机配对密钥库标识无效");
                }

                int cipherLength = fileBytes[7] | (fileBytes[8] << 8) |
                    (fileBytes[9] << 16) | (fileBytes[10] << 24);
                if (cipherLength <= 0 || cipherLength != fileBytes.Length - HeaderBytes)
                    throw new InvalidDataException("手机配对密钥库长度字段无效");

                cipher = new byte[cipherLength];
                Buffer.BlockCopy(fileBytes, HeaderBytes, cipher, 0, cipherLength);
                entropy = ReadEntropy();

                try
                {
                    plaintext = ResolveProtector().Unprotect(cipher, entropy);
                }
                catch (Exception ex)
                {
                    if (plaintext != null)
                    {
                        Clear(plaintext);
                        plaintext = null;
                    }
                    throw new InvalidDataException("手机配对密钥库解密失败", ex);
                }

                if (plaintext == null || plaintext.Length == 0 || plaintext.Length > MaxKeyStoreFileBytes)
                    throw new InvalidDataException("手机配对密钥库内容无效");
                return DeserializePhones(plaintext);
            }
            finally
            {
                Clear(fileBytes);
                Clear(cipher);
                Clear(entropy);
                Clear(plaintext);
            }
        }

        /// <summary>解析配对码并保存密钥；错误信息不回显配对码或密钥。</summary>
        public bool TryAdd(string label, string pairingCode, out PairedPhone phone, out string error)
        {
            phone = null;
            error = "";
            byte[] key = null;
            try
            {
                if (!UnlockPhoneBeacon.TryParsePairingCode(pairingCode, out key))
                {
                    error = "配对码应为 32 位十六进制（可含 - 分隔）";
                    return false;
                }
                return TryAddKey(label, key, out phone, out error);
            }
            finally
            {
                Clear(key);
            }
        }

        /// <summary>内部/测试入口：校验 16 字节密钥，派生 KeyId，查重后原子保存。</summary>
        public bool TryAddKey(string label, byte[] key, out PairedPhone phone, out string error)
        {
            phone = null;
            error = "";
            try
            {
                if (key == null || key.Length != KeyLength)
                {
                    error = "配对码应为 32 位十六进制（可含 - 分隔）";
                    return false;
                }
                string normalizedLabel = (label ?? "").Trim();
                if (normalizedLabel.Length == 0)
                {
                    error = "请输入设备名称";
                    return false;
                }

                string keyId = UnlockPhoneBeacon.KeyId(key);
                List<PairedPhone> existing;
                try
                {
                    existing = new List<PairedPhone>(LoadAll());
                }
                catch (Exception ex)
                {
                    error = "读取手机配对密钥库失败，请管理员修复密钥库权限/完整性后重新配对: " + ex.GetType().Name;
                    return false;
                }

                for (int i = 0; i < existing.Count; i++)
                {
                    if (existing[i] != null &&
                        string.Equals(existing[i].KeyId, keyId, StringComparison.OrdinalIgnoreCase))
                    {
                        error = "该配对码已存在（KeyId 已配对）";
                        return false;
                    }
                }

                var entry = new PairedPhone
                {
                    KeyId = keyId,
                    Label = normalizedLabel,
                    Key = (byte[])key.Clone()
                };
                existing.Add(entry);
                try
                {
                    SaveAll(existing);
                }
                catch (Exception ex)
                {
                    error = "保存手机配对密钥失败，请管理员检查密钥库权限后重新配对: " + ex.GetType().Name;
                    return false;
                }
                phone = new PairedPhone
                {
                    KeyId = entry.KeyId,
                    Label = entry.Label,
                    Key = (byte[])entry.Key.Clone()
                };
                return true;
            }
            catch (Exception ex)
            {
                phone = null;
                error = "配对失败，请管理员检查密钥库后重新配对: " + ex.GetType().Name;
                return false;
            }
        }

        /// <summary>移除指定 KeyId 并原子保存；不存在返回 false；密钥库损坏/不可信抛出异常。</summary>
        public bool Remove(string keyId)
        {
            if (string.IsNullOrWhiteSpace(keyId)) return false;
            var existing = new List<PairedPhone>(LoadAll());
            int index = existing.FindIndex(p =>
                p != null && string.Equals(p.KeyId, keyId.Trim(), StringComparison.OrdinalIgnoreCase));
            if (index < 0) return false;
            existing.RemoveAt(index);
            SaveAll(existing);
            return true;
        }

        /// <summary>
        /// 校验并原子保存全部配对密钥；任一记录的密钥长度/hex/KeyId 与密钥不匹配时拒绝写入。
        /// </summary>
        public void SaveAll(IEnumerable<PairedPhone> phones)
        {
            var normalized = ValidateAndCopy(phones);
            byte[] plaintext = null;
            byte[] cipher = null;
            byte[] entropy = null;
            byte[] fileBytes = null;
            try
            {
                plaintext = SerializePhones(normalized);
                if (plaintext.Length == 0 || plaintext.Length > MaxKeyStoreFileBytes - HeaderBytes)
                    throw new InvalidDataException("手机配对密钥库超过大小限制");

                EnsureDataDirectory();
                entropy = EnsureEntropy();
                cipher = ResolveProtector().Protect(plaintext, entropy);
                if (cipher == null || cipher.Length <= 0 || cipher.Length > MaxKeyStoreFileBytes - HeaderBytes)
                    throw new InvalidDataException("手机配对密钥库密文超过 64KB 限制");

                fileBytes = new byte[HeaderBytes + cipher.Length];
                Buffer.BlockCopy(Magic, 0, fileBytes, 0, Magic.Length);
                fileBytes[7] = (byte)(cipher.Length & 0xFF);
                fileBytes[8] = (byte)((cipher.Length >> 8) & 0xFF);
                fileBytes[9] = (byte)((cipher.Length >> 16) & 0xFF);
                fileBytes[10] = (byte)((cipher.Length >> 24) & 0xFF);
                Buffer.BlockCopy(cipher, 0, fileBytes, HeaderBytes, cipher.Length);

                WriteAtomically(fileBytes);
            }
            finally
            {
                Clear(plaintext);
                Clear(cipher);
                Clear(entropy);
                Clear(fileBytes);
            }
        }

        private IDataProtector ResolveProtector()
        {
            if (_protector != null) return _protector;
#if REGRESSION_TESTS
            throw new InvalidOperationException("回归测试未注入 IDataProtector 替身");
#else
            return new DpapiDataProtector();
#endif
        }

        private void EnsureDataDirectory()
        {
            string keysDir = Path.GetDirectoryName(KeysPath);
            string entropyDir = Path.GetDirectoryName(EntropyPath);
            EnsureDirectory(keysDir);
            if (!string.Equals(keysDir, entropyDir, StringComparison.OrdinalIgnoreCase))
                EnsureDirectory(entropyDir);
        }

        private static void EnsureDirectory(string path)
        {
            if (string.IsNullOrEmpty(path))
                throw new InvalidOperationException("手机配对密钥库目录路径无效");
#if REGRESSION_TESTS
            if (DirectoryPrepareHook != null)
            {
                DirectoryPrepareHook(path);
                return;
            }
            Directory.CreateDirectory(path);
            return;
#else
            IpcSecurity.EnsureAdminOnlyDirectory(path);
#endif
        }

        private byte[] EnsureEntropy()
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                if (PathEntryExists(EntropyPath)) return ReadEntropy();

                var entropy = new byte[EntropyLength];
                using (var rng = RandomNumberGenerator.Create())
                    rng.GetBytes(entropy);
                try
                {
                    WriteProtectedNewFile(EntropyPath, entropy);
                }
                catch (IOException)
                {
                    if (attempt == 0 && PathEntryExists(EntropyPath))
                    {
                        Clear(entropy);
                        continue;
                    }
                    Clear(entropy);
                    throw;
                }
                catch
                {
                    Clear(entropy);
                    throw;
                }

                string reason;
                if (!IpcSecurity.IsTrustedAdminFile(EntropyPath, out reason))
                {
                    TryDeleteTrustedFile(EntropyPath);
                    Clear(entropy);
                    throw new UnauthorizedAccessException("手机配对密钥熵文件不可信: " + reason);
                }
                return entropy;
            }
            throw new IOException("无法创建手机配对密钥熵文件");
        }

        private byte[] ReadEntropy()
        {
            if (!PathEntryExists(EntropyPath))
                throw new InvalidDataException("手机配对密钥熵文件缺失");
            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(EntropyPath, out reason))
                throw new UnauthorizedAccessException("手机配对密钥熵文件不可信: " + reason);
            using (var stream = new FileStream(EntropyPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                long length = stream.Length;
                if (length <= 0 || length > MaxEntropyFileBytes)
                    throw new InvalidDataException("手机配对密钥熵文件长度无效");
                if (length != EntropyLength)
                    throw new InvalidDataException("手机配对密钥熵文件长度必须为 32 字节");
                var data = new byte[EntropyLength];
                int offset = 0;
                while (offset < data.Length)
                {
                    int read = stream.Read(data, offset, data.Length - offset);
                    if (read <= 0)
                    {
                        Clear(data);
                        throw new InvalidDataException("手机配对密钥熵文件读取不完整");
                    }
                    offset += read;
                }
                return data;
            }
        }

        private static byte[] ReadSmallFile(string path, int maxBytes, string label)
        {
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                long length = stream.Length;
                if (length <= 0 || length > maxBytes)
                    throw new InvalidDataException(label + "长度无效或超过 64KB 限制");
                var data = new byte[(int)length];
                int offset = 0;
                while (offset < data.Length)
                {
                    int read = stream.Read(data, offset, data.Length - offset);
                    if (read <= 0)
                    {
                        Clear(data);
                        throw new InvalidDataException(label + "读取不完整");
                    }
                    offset += read;
                }
                return data;
            }
        }

        private static void WriteProtectedNewFile(string path, byte[] data)
        {
#if REGRESSION_TESTS
            if (CreateProtectedFileHook != null)
            {
                CreateProtectedFileHook(path, data);
                return;
            }
            File.WriteAllBytes(path, data);
#else
            var security = new FileSecurity();
            security.SetSecurityDescriptorSddlForm(IpcSecurity.AdminFileSddl);
            using (var stream = new FileStream(path, FileMode.CreateNew, FileSystemRights.WriteData,
                FileShare.None, 4096, FileOptions.WriteThrough, security))
            {
                stream.Write(data, 0, data.Length);
                stream.Flush(true);
            }
            // A1 规则：先校验属主/DACL 可信，再收紧 DACL。
            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(path, out reason))
                throw new UnauthorizedAccessException("手机配对密钥文件创建后不可信: " + reason);
            IpcSecurity.RestrictFileToAdmins(path);
#endif
        }

        private void WriteAtomically(byte[] data)
        {
            string tempPath = KeysPath + ".tmp";
            string previousPath = KeysPath + ".prev";
            string reason;

            RecoverInterruptedReplace(previousPath);
            if (PathEntryExists(KeysPath) && !IpcSecurity.IsTrustedAdminFile(KeysPath, out reason))
                throw new UnauthorizedAccessException("拒绝覆盖不可信手机配对密钥库: " + reason);
            if (PathEntryExists(previousPath))
            {
                if (!IpcSecurity.IsTrustedAdminFile(previousPath, out reason))
                    throw new UnauthorizedAccessException("拒绝覆盖不可信手机配对密钥库备份: " + reason);
                File.Delete(previousPath);
            }
            if (PathEntryExists(tempPath))
            {
                if (!IpcSecurity.IsTrustedAdminFile(tempPath, out reason))
                    throw new UnauthorizedAccessException("拒绝覆盖不可信手机配对密钥临时文件: " + reason);
                File.Delete(tempPath);
            }

            try
            {
                WriteProtectedNewFile(tempPath, data);
                if (!IpcSecurity.IsTrustedAdminFile(tempPath, out reason))
                    throw new UnauthorizedAccessException("手机配对密钥临时文件不可信: " + reason);

                bool hadExisting = PathEntryExists(KeysPath);
                if (hadExisting)
                {
                    if (!IpcSecurity.IsTrustedAdminFile(KeysPath, out reason))
                        throw new UnauthorizedAccessException("拒绝替换不可信手机配对密钥库: " + reason);
                    File.Move(KeysPath, previousPath);
                }
                try
                {
                    File.Move(tempPath, KeysPath);
                }
                catch
                {
                    RestorePrevious(hadExisting, previousPath);
                    throw;
                }

                if (!IpcSecurity.IsTrustedAdminFile(KeysPath, out reason))
                {
                    TryDeleteTrustedFile(KeysPath);
                    RestorePrevious(hadExisting, previousPath);
                    throw new UnauthorizedAccessException("手机配对密钥库写入后校验失败: " + reason);
                }
                if (PathEntryExists(previousPath))
                    TryDeleteTrustedFile(previousPath);
            }
            catch
            {
                TryDeleteTrustedFile(tempPath);
                throw;
            }
        }

        private void RecoverInterruptedReplace(string previousPath)
        {
            if (PathEntryExists(KeysPath) || !PathEntryExists(previousPath)) return;
            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(previousPath, out reason))
                throw new UnauthorizedAccessException("拒绝恢复不可信手机配对密钥库备份: " + reason);
            File.Move(previousPath, KeysPath);
        }

        private void RestorePrevious(bool hadExisting, string previousPath)
        {
            if (!hadExisting || PathEntryExists(KeysPath) || !PathEntryExists(previousPath)) return;
            try { File.Move(previousPath, KeysPath); } catch { }
        }

        private static void TryDeleteTrustedFile(string path)
        {
            try
            {
                if (!PathEntryExists(path)) return;
                string reason;
                if (!IpcSecurity.IsTrustedAdminFile(path, out reason)) return;
                File.Delete(path);
            }
            catch
            {
            }
        }

        private static List<PairedPhone> ValidateAndCopy(IEnumerable<PairedPhone> phones)
        {
            if (phones == null) throw new ArgumentNullException(nameof(phones));
            var result = new List<PairedPhone>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var phone in phones)
            {
                if (phone == null) throw new InvalidDataException("手机配对密钥记录为空");
                if (phone.Key == null || phone.Key.Length != KeyLength)
                    throw new InvalidDataException("手机配对密钥长度无效");
                string derivedKeyId;
                try { derivedKeyId = UnlockPhoneBeacon.KeyId(phone.Key); }
                catch (Exception ex) { throw new InvalidDataException("手机配对密钥无效", ex); }
                if (string.IsNullOrEmpty(phone.KeyId) ||
                    !IsLowerHex16(phone.KeyId) ||
                    !string.Equals(phone.KeyId, derivedKeyId, StringComparison.Ordinal))
                    throw new InvalidDataException("手机配对 KeyId 与密钥不匹配");
                if (!seen.Add(derivedKeyId))
                    throw new InvalidDataException("手机配对 KeyId 重复");
                if (result.Count >= MaxPhones)
                    throw new InvalidDataException("手机配对数量超过上限");
                result.Add(new PairedPhone
                {
                    KeyId = derivedKeyId,
                    Label = phone.Label ?? "",
                    Key = (byte[])phone.Key.Clone()
                });
            }
            return result;
        }

        private static byte[] SerializePhones(List<PairedPhone> phones)
        {
            var file = new PhoneKeyFile
            {
                Version = Version,
                Phones = phones.Select(p => new PhoneKeyRecord
                {
                    KeyId = p.KeyId,
                    Label = p.Label ?? "",
                    Key = ToLowerHex(p.Key)
                }).ToList()
            };
            var serializer = new DataContractJsonSerializer(typeof(PhoneKeyFile));
            using (var stream = new MemoryStream())
            {
                serializer.WriteObject(stream, file);
                return stream.ToArray();
            }
        }

        private static List<PairedPhone> DeserializePhones(byte[] plaintext)
        {
            try
            {
                var serializer = new DataContractJsonSerializer(typeof(PhoneKeyFile));
                PhoneKeyFile file;
                using (var stream = new MemoryStream(plaintext, false))
                    file = serializer.ReadObject(stream) as PhoneKeyFile;
                if (file == null || file.Version != Version || file.Phones == null)
                    throw new InvalidDataException("手机配对密钥库版本或内容无效");
                if (file.Phones.Count > MaxPhones)
                    throw new InvalidDataException("手机配对密钥库记录数超过上限");

                var result = new List<PairedPhone>();
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var record in file.Phones)
                {
                    if (record == null || record.Label == null ||
                        !IsLowerHex16(record.KeyId) ||
                        !TryParseHex32(record.Key, out var key))
                        throw new InvalidDataException("手机配对密钥记录格式无效");
                    string derivedKeyId;
                    try { derivedKeyId = UnlockPhoneBeacon.KeyId(key); }
                    catch (Exception ex) { throw new InvalidDataException("手机配对密钥无效", ex); }
                    if (!string.Equals(record.KeyId, derivedKeyId, StringComparison.Ordinal))
                        throw new InvalidDataException("手机配对 KeyId 与密钥不匹配");
                    if (!seen.Add(derivedKeyId))
                        throw new InvalidDataException("手机配对 KeyId 重复");
                    result.Add(new PairedPhone
                    {
                        KeyId = derivedKeyId,
                        Label = record.Label,
                        Key = key
                    });
                }
                return result;
            }
            catch (InvalidDataException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new InvalidDataException("手机配对密钥库内容格式无效", ex);
            }
        }

        private static string ToLowerHex(byte[] data)
        {
            const string lower = "0123456789abcdef";
            var chars = new char[data.Length * 2];
            for (int i = 0; i < data.Length; i++)
            {
                chars[i * 2] = lower[data[i] >> 4];
                chars[i * 2 + 1] = lower[data[i] & 0x0F];
            }
            return new string(chars);
        }

        private static bool IsLowerHex16(string text)
        {
            if (text == null || text.Length != KeyIdLength) return false;
            foreach (char ch in text)
            {
                bool ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
                if (!ok) return false;
            }
            return true;
        }

        private static bool TryParseHex32(string text, out byte[] bytes)
        {
            bytes = null;
            if (text == null || text.Length != KeyLength * 2) return false;
            var result = new byte[KeyLength];
            for (int i = 0; i < result.Length; i++)
            {
                int hi = HexValue(text[i * 2]);
                int lo = HexValue(text[i * 2 + 1]);
                if (hi < 0 || lo < 0) return false;
                result[i] = (byte)((hi << 4) | lo);
            }
            bytes = result;
            return true;
        }

        private static int HexValue(char ch)
        {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            return -1;
        }

        private static bool PathEntryExists(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            return GetFileAttributesW(path) != InvalidFileAttributes;
        }

        private static void Clear(byte[] data)
        {
            if (data != null && data.Length > 0) Array.Clear(data, 0, data.Length);
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributesW(string lpFileName);

        [DataContract]
        private sealed class PhoneKeyFile
        {
            [DataMember(Name = "version", Order = 0)]
            public int Version { get; set; }

            [DataMember(Name = "phones", Order = 1)]
            public List<PhoneKeyRecord> Phones { get; set; }
        }

        [DataContract]
        private sealed class PhoneKeyRecord
        {
            [DataMember(Name = "keyId", Order = 0)]
            public string KeyId { get; set; }

            [DataMember(Name = "label", Order = 1)]
            public string Label { get; set; }

            [DataMember(Name = "key", Order = 2)]
            public string Key { get; set; }
        }
    }
}
