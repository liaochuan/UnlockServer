using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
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
    /// 可替换的数据保护器抽象；生产默认使用 DPAPI LocalMachine，测试可注入替身。
    /// </summary>
    public interface IDataProtector
    {
        byte[] Protect(byte[] plaintext, byte[] entropy);
        byte[] Unprotect(byte[] ciphertext, byte[] entropy);
    }

#if !REGRESSION_TESTS
    /// <summary>
    /// 使用 Windows DPAPI LocalMachine 保护本机服务机密。
    /// </summary>
    public sealed class DpapiDataProtector : IDataProtector
    {
        public byte[] Protect(byte[] plaintext, byte[] entropy)
        {
            return ProtectedData.Protect(plaintext ?? new byte[0], entropy, DataProtectionScope.LocalMachine);
        }

        public byte[] Unprotect(byte[] ciphertext, byte[] entropy)
        {
            if (ciphertext == null) throw new ArgumentNullException(nameof(ciphertext));
            return ProtectedData.Unprotect(ciphertext, entropy, DataProtectionScope.LocalMachine);
        }
    }
#endif

    /// <summary>
    /// 远程解锁相关机密（仅保存在内存与 DPAPI 保护的 secrets.dat 中，不写入 INI/日志）。
    /// </summary>
    [DataContract]
    public sealed class RemoteSecrets
    {
        [DataMember(Name = "serverUsername", Order = 0)]
        public string ServerUsername { get; set; } = "";

        [DataMember(Name = "serverPassword", Order = 1)]
        public string ServerPassword { get; set; } = "";

        [DataMember(Name = "tlsSpkiPinSha256", Order = 2)]
        public string TlsSpkiPinSha256 { get; set; } = "";
    }

    /// <summary>
    /// 机密文件存储：DPAPI(LocalMachine) + 管理员独占熵/密文文件 + 原子替换。
    /// 任何不可信、损坏或超限状态均 fail closed，不返回半份数据。
    /// </summary>
    public sealed class SecretStore
    {
        private static readonly byte[] Magic = { 0x55, 0x4C, 0x53, 0x45, 0x43, 0x31, 0x00 }; // "ULSEC1\0"
        private const int LengthPrefixBytes = 4;
        private const int HeaderBytes = 7 + LengthPrefixBytes;
        private const int MaxSecretsFileBytes = 64 * 1024;
        private const int EntropyLength = 32;
        private const int MaxEntropyFileBytes = 64;
        private const uint InvalidFileAttributes = 0xFFFFFFFF;
        private const string IniSection = "setting";

        // 仅用于解密旧版 AESUtil 生成的 setting.base；绝不用于加密新数据或生成新密钥。
        private static readonly byte[] LegacyBaseKey = new byte[32]
        {
            1, 2, 5, 4, 1, 2, 5, 9, 7, 1, 5, 1, 4, 1, 2, 1,
            4, 5, 1, 4, 7, 8, 5, 2, 1, 4, 5, 7, 8, 5, 1, 2
        };

        private readonly IDataProtector _protector;

#if REGRESSION_TESTS
        internal static Action<string> DirectoryPrepareHook;
        internal static Action<string, byte[]> CreateProtectedFileHook;
#endif

        public string SecretsPath { get; }
        public string EntropyPath { get; }

        public SecretStore(string secretsPath = null, string entropyPath = null, IDataProtector protector = null)
        {
            string defaultDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "UnlockServer");
            string resolvedSecrets = string.IsNullOrWhiteSpace(secretsPath)
                ? Path.Combine(defaultDir, "secrets.dat")
                : Path.GetFullPath(secretsPath);
            string secretsDir = Path.GetDirectoryName(resolvedSecrets);
            if (string.IsNullOrEmpty(secretsDir))
                throw new ArgumentException("机密文件路径无效", nameof(secretsPath));

            SecretsPath = resolvedSecrets;
            EntropyPath = string.IsNullOrWhiteSpace(entropyPath)
                ? Path.Combine(secretsDir, "secrets.entropy")
                : Path.GetFullPath(entropyPath);
            _protector = protector;
        }

        /// <summary>
        /// 读取机密；文件不存在返回空对象；格式损坏、解密失败或超限抛 InvalidDataException；
        /// 文件属主/DACL 不可信抛 UnauthorizedAccessException。
        /// </summary>
        public RemoteSecrets Load()
        {
            string previousPath = SecretsPath + ".prev";
            if (!PathEntryExists(SecretsPath) && PathEntryExists(previousPath))
                RecoverInterruptedReplace(previousPath);
            if (!PathEntryExists(SecretsPath)) return new RemoteSecrets();

            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(SecretsPath, out reason))
                throw new UnauthorizedAccessException("机密文件不可信: " + reason);

            byte[] fileBytes = null;
            byte[] cipher = null;
            byte[] entropy = null;
            byte[] plaintext = null;
            try
            {
                fileBytes = ReadSmallFile(SecretsPath, MaxSecretsFileBytes, "机密文件");
                if (fileBytes.Length < HeaderBytes)
                    throw new InvalidDataException("机密文件格式无效");
                for (int i = 0; i < Magic.Length; i++)
                {
                    if (fileBytes[i] != Magic[i])
                        throw new InvalidDataException("机密文件标识无效");
                }

                int cipherLength = fileBytes[7] | (fileBytes[8] << 8) |
                    (fileBytes[9] << 16) | (fileBytes[10] << 24);
                if (cipherLength <= 0 || cipherLength != fileBytes.Length - HeaderBytes)
                    throw new InvalidDataException("机密文件长度字段无效");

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
                    throw new InvalidDataException("机密文件解密失败", ex);
                }

                if (plaintext == null || plaintext.Length == 0 || plaintext.Length > MaxSecretsFileBytes)
                    throw new InvalidDataException("机密文件内容无效");
                return DeserializeSecrets(plaintext);
            }
            finally
            {
                Clear(fileBytes);
                Clear(cipher);
                Clear(entropy);
                Clear(plaintext);
            }
        }

        /// <summary>
        /// 原子保存机密：同目录临时文件 + 管理员 DACL + 替换校验；失败保留原文件并清理临时文件。
        /// </summary>
        public void Save(RemoteSecrets secrets)
        {
            if (secrets == null) throw new ArgumentNullException(nameof(secrets));

            var normalized = new RemoteSecrets
            {
                ServerUsername = secrets.ServerUsername ?? "",
                ServerPassword = secrets.ServerPassword ?? "",
                TlsSpkiPinSha256 = secrets.TlsSpkiPinSha256 ?? ""
            };

            byte[] plaintext = null;
            byte[] cipher = null;
            byte[] entropy = null;
            byte[] fileBytes = null;
            try
            {
                plaintext = SerializeSecrets(normalized);
                if (plaintext.Length == 0 || plaintext.Length > MaxSecretsFileBytes - HeaderBytes)
                    throw new InvalidDataException("机密数据超过大小限制");

                EnsureDataDirectory();
                entropy = EnsureEntropy();
                cipher = ResolveProtector().Protect(plaintext, entropy);
                if (cipher == null || cipher.Length <= 0 || cipher.Length > MaxSecretsFileBytes - HeaderBytes)
                    throw new InvalidDataException("机密文件超过 64KB 限制");

                fileBytes = new byte[HeaderBytes + cipher.Length];
                Buffer.BlockCopy(Magic, 0, fileBytes, 0, Magic.Length);
                fileBytes[7] = (byte)(cipher.Length & 0xFF);
                fileBytes[8] = (byte)((cipher.Length >> 8) & 0xFF);
                fileBytes[9] = (byte)((cipher.Length >> 16) & 0xFF);
                fileBytes[10] = (byte)((cipher.Length >> 24) & 0xFF);
                Buffer.BlockCopy(cipher, 0, fileBytes, HeaderBytes, cipher.Length);

                WriteSecretsAtomically(fileBytes);
            }
            finally
            {
                Clear(plaintext);
                Clear(cipher);
                Clear(entropy);
                Clear(fileBytes);
            }
        }

        /// <summary>
        /// 迁移旧版 INI 中 AES 加密的远程凭据/TLS pin：成功写入 SecretStore 后删除旧密文键；
        /// 已有安全存储数据时保留现有数据并幂等清理残留旧密文键；解密/转换/写入失败保留原 INI。
        /// 不写任何明文到机密存储或日志，message 不包含凭据内容。
        /// </summary>
        public bool TryMigrateFromLegacyIni(string iniPath, out string message)
        {
            message = "";
            try
            {
                if (string.IsNullOrWhiteSpace(iniPath))
                {
                    message = "旧版配置路径为空，未迁移";
                    return false;
                }

                string fullPath;
                try { fullPath = Path.GetFullPath(iniPath); }
                catch
                {
                    message = "旧版配置路径无效，未迁移";
                    return false;
                }
                if (!File.Exists(fullPath))
                {
                    message = "旧版配置文件不存在";
                    return false;
                }

                RemoteSecrets existing;
                try
                {
                    existing = Load();
                }
                catch (Exception ex)
                {
                    message = "安全存储已存在但无法读取，已保留旧版配置: " + ex.GetType().Name;
                    return false;
                }
                bool storeHasValues = !string.IsNullOrEmpty(existing.ServerUsername) ||
                    !string.IsNullOrEmpty(existing.ServerPassword) ||
                    !string.IsNullOrEmpty(existing.TlsSpkiPinSha256);

                string baseCipher = ReadIniValue(fullPath, IniSection, "base", "");
                string userCipher = ReadIniValue(fullPath, IniSection, "us", "");
                string passwordCipher = ReadIniValue(fullPath, IniSection, "pd", "");
                string pinCipher = ReadIniValue(fullPath, IniSection, "tlsspki", "");

                if (string.IsNullOrEmpty(baseCipher) && string.IsNullOrEmpty(userCipher) &&
                    string.IsNullOrEmpty(passwordCipher) && string.IsNullOrEmpty(pinCipher))
                {
                    message = storeHasValues
                        ? "安全存储已有远程凭据，未迁移旧版配置"
                        : "未发现旧版配置机密";
                    return false;
                }

                if (storeHasValues)
                {
                    // 上次迁移可能已写入 store 但未清理完 INI（或 store 已独立配置）：
                    // 保留现有 store 数据，验证旧密文可解密且非敏感转换安全后，幂等清理残留密钥。
                    if (string.IsNullOrEmpty(baseCipher))
                    {
                        string deleteFailure;
                        if (!TryDeleteLegacySecretKeys(fullPath, out deleteFailure))
                        {
                            message = deleteFailure;
                            return false;
                        }
                        message = "已清理旧版 INI 残留密文（保留现有安全存储数据）";
                        return true;
                    }

                    byte[] existingLegacyKey = null;
                    try
                    {
                        existingLegacyKey = DecodeLegacyKey(baseCipher);
                        if (!string.IsNullOrEmpty(userCipher)) LegacyDecrypt(userCipher, existingLegacyKey);
                        if (!string.IsNullOrEmpty(passwordCipher)) LegacyDecrypt(passwordCipher, existingLegacyKey);
                        if (!string.IsNullOrEmpty(pinCipher)) LegacyDecrypt(pinCipher, existingLegacyKey);

                        List<LegacyNonSensitiveConversion> existingConversions;
                        string conversionFailure;
                        if (!TryPrepareLegacyNonSensitiveConversions(fullPath, existingLegacyKey,
                            out existingConversions, out conversionFailure))
                        {
                            message = conversionFailure;
                            return false;
                        }
                        if (!ApplyLegacyNonSensitiveConversions(fullPath, existingConversions, out conversionFailure))
                        {
                            message = conversionFailure;
                            return false;
                        }
                        string deleteFailure;
                        if (!TryDeleteLegacySecretKeys(fullPath, out deleteFailure))
                        {
                            message = deleteFailure;
                            return false;
                        }
                        message = "已清理旧版 INI 残留密文（保留现有安全存储数据）";
                        return true;
                    }
                    catch (Exception ex)
                    {
                        message = "安全存储已有远程凭据，旧版密文无法验证，已保留原配置: " + ex.GetType().Name;
                        return false;
                    }
                    finally
                    {
                        Clear(existingLegacyKey);
                    }
                }

                if (string.IsNullOrEmpty(baseCipher))
                {
                    message = "旧版配置缺少密钥基准，已保留原配置";
                    return false;
                }

                byte[] legacyKey = null;
                bool storeSaved = false;
                try
                {
                    legacyKey = DecodeLegacyKey(baseCipher);
                    string username = string.IsNullOrEmpty(userCipher) ? "" : LegacyDecrypt(userCipher, legacyKey);
                    string password = string.IsNullOrEmpty(passwordCipher) ? "" : LegacyDecrypt(passwordCipher, legacyKey);
                    string pin = string.IsNullOrEmpty(pinCipher) ? "" : LegacyDecrypt(pinCipher, legacyKey);

                    // 先校验非敏感字段可安全转换（写盘前不修改 INI）；任何不确定情况保留原配置。
                    List<LegacyNonSensitiveConversion> conversions;
                    string conversionFailure;
                    if (!TryPrepareLegacyNonSensitiveConversions(fullPath, legacyKey,
                        out conversions, out conversionFailure))
                    {
                        message = conversionFailure;
                        return false;
                    }

                    Save(new RemoteSecrets
                    {
                        ServerUsername = username,
                        ServerPassword = password,
                        TlsSpkiPinSha256 = pin
                    });
                    storeSaved = true;

                    // 旧版曾用同一 AES 密钥加密非敏感字段；写入并回读验证成功后才允许删除 base。
                    if (!ApplyLegacyNonSensitiveConversions(fullPath, conversions, out conversionFailure))
                    {
                        message = conversionFailure + "（安全存储已写入，可重试清理）";
                        return false;
                    }

                    string deleteFailure;
                    if (!TryDeleteLegacySecretKeys(fullPath, out deleteFailure))
                    {
                        message = deleteFailure + "（安全存储已写入，可重试清理）";
                        return false;
                    }

                    message = "已迁移旧版远程凭据到安全存储";
                    return true;
                }
                catch (Exception ex)
                {
                    message = storeSaved
                        ? "已写入安全存储但清理旧版密文失败: " + ex.GetType().Name
                        : "旧版配置迁移失败，已保留原配置: " + ex.GetType().Name;
                    return false;
                }
                finally
                {
                    Clear(legacyKey);
                }
            }
            catch (Exception ex)
            {
                message = "旧版配置迁移失败，已保留原配置: " + ex.GetType().Name;
                return false;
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
            string secretsDir = Path.GetDirectoryName(SecretsPath);
            string entropyDir = Path.GetDirectoryName(EntropyPath);
            EnsureDirectory(secretsDir);
            if (!string.Equals(secretsDir, entropyDir, StringComparison.OrdinalIgnoreCase))
                EnsureDirectory(entropyDir);
        }

        private static void EnsureDirectory(string path)
        {
            if (string.IsNullOrEmpty(path))
                throw new InvalidOperationException("机密目录路径无效");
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
                    throw new UnauthorizedAccessException("机密熵文件不可信: " + reason);
                }
                return entropy;
            }
            throw new IOException("无法创建机密熵文件");
        }

        private byte[] ReadEntropy()
        {
            if (!PathEntryExists(EntropyPath))
                throw new InvalidDataException("机密熵文件缺失");
            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(EntropyPath, out reason))
                throw new UnauthorizedAccessException("机密熵文件不可信: " + reason);
            using (var stream = new FileStream(EntropyPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                long length = stream.Length;
                if (length <= 0 || length > MaxEntropyFileBytes)
                    throw new InvalidDataException("机密熵文件长度无效");
                if (length != EntropyLength)
                    throw new InvalidDataException("机密熵文件长度必须为 32 字节");
                var data = new byte[EntropyLength];
                int offset = 0;
                while (offset < data.Length)
                {
                    int read = stream.Read(data, offset, data.Length - offset);
                    if (read <= 0)
                    {
                        Clear(data);
                        throw new InvalidDataException("机密熵文件读取不完整");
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
#endif
        }

        private void WriteSecretsAtomically(byte[] data)
        {
            string tempPath = SecretsPath + ".tmp";
            string previousPath = SecretsPath + ".prev";
            string reason;

            RecoverInterruptedReplace(previousPath);
            if (PathEntryExists(SecretsPath) && !IpcSecurity.IsTrustedAdminFile(SecretsPath, out reason))
                throw new UnauthorizedAccessException("拒绝覆盖不可信机密文件: " + reason);
            if (PathEntryExists(previousPath))
            {
                if (!IpcSecurity.IsTrustedAdminFile(previousPath, out reason))
                    throw new UnauthorizedAccessException("拒绝覆盖不可信机密备份: " + reason);
                File.Delete(previousPath);
            }
            if (PathEntryExists(tempPath))
            {
                if (!IpcSecurity.IsTrustedAdminFile(tempPath, out reason))
                    throw new UnauthorizedAccessException("拒绝覆盖不可信临时机密文件: " + reason);
                File.Delete(tempPath);
            }

            try
            {
                WriteProtectedNewFile(tempPath, data);
                if (!IpcSecurity.IsTrustedAdminFile(tempPath, out reason))
                    throw new UnauthorizedAccessException("临时机密文件不可信: " + reason);

                bool hadExisting = PathEntryExists(SecretsPath);
                if (hadExisting)
                {
                    if (!IpcSecurity.IsTrustedAdminFile(SecretsPath, out reason))
                        throw new UnauthorizedAccessException("拒绝替换不可信机密文件: " + reason);
                    File.Move(SecretsPath, previousPath);
                }
                try
                {
                    File.Move(tempPath, SecretsPath);
                }
                catch
                {
                    RestorePrevious(hadExisting, previousPath);
                    throw;
                }

                if (!IpcSecurity.IsTrustedAdminFile(SecretsPath, out reason))
                {
                    TryDeleteTrustedFile(SecretsPath);
                    RestorePrevious(hadExisting, previousPath);
                    throw new UnauthorizedAccessException("机密文件写入后校验失败: " + reason);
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
            if (PathEntryExists(SecretsPath) || !PathEntryExists(previousPath)) return;
            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(previousPath, out reason))
                throw new UnauthorizedAccessException("拒绝恢复不可信机密备份: " + reason);
            File.Move(previousPath, SecretsPath);
        }

        private void RestorePrevious(bool hadExisting, string previousPath)
        {
            if (!hadExisting || PathEntryExists(SecretsPath) || !PathEntryExists(previousPath)) return;
            try { File.Move(previousPath, SecretsPath); } catch { }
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

        private static byte[] SerializeSecrets(RemoteSecrets secrets)
        {
            var serializer = new DataContractJsonSerializer(typeof(RemoteSecrets));
            using (var stream = new MemoryStream())
            {
                serializer.WriteObject(stream, secrets);
                return stream.ToArray();
            }
        }

        private static RemoteSecrets DeserializeSecrets(byte[] plaintext)
        {
            try
            {
                var serializer = new DataContractJsonSerializer(typeof(RemoteSecrets));
                using (var stream = new MemoryStream(plaintext, false))
                {
                    var parsed = serializer.ReadObject(stream) as RemoteSecrets;
                    if (parsed == null) throw new InvalidDataException("机密内容为空");
                    return new RemoteSecrets
                    {
                        ServerUsername = parsed.ServerUsername ?? "",
                        ServerPassword = parsed.ServerPassword ?? "",
                        TlsSpkiPinSha256 = parsed.TlsSpkiPinSha256 ?? ""
                    };
                }
            }
            catch (InvalidDataException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new InvalidDataException("机密内容格式无效", ex);
            }
        }

        private static byte[] DecodeLegacyKey(string baseCipher)
        {
            string encoded = LegacyDecrypt(baseCipher, LegacyBaseKey);
            byte[] key = Convert.FromBase64String(encoded);
            if (key.Length != 32)
            {
                Clear(key);
                throw new CryptographicException("旧版密钥长度无效");
            }
            return key;
        }

        private static string LegacyDecrypt(string base64, byte[] key)
        {
            if (string.IsNullOrEmpty(base64)) return "";
            byte[] cipher = null;
            byte[] plain = null;
            try
            {
                cipher = Convert.FromBase64String(base64);
                using (var aes = Aes.Create())
                {
                    aes.Key = key;
                    aes.Mode = CipherMode.ECB;
                    aes.Padding = PaddingMode.PKCS7;
                    using (var decryptor = aes.CreateDecryptor())
                        plain = decryptor.TransformFinalBlock(cipher, 0, cipher.Length);
                }
                return new UTF8Encoding(false, true).GetString(plain);
            }
            finally
            {
                Clear(cipher);
                Clear(plain);
            }
        }

        private sealed class LegacyNonSensitiveConversion
        {
            public string Key;
            public string PlainValue;
        }

        private static bool TryPrepareLegacyNonSensitiveConversions(string iniPath, byte[] legacyKey,
            out List<LegacyNonSensitiveConversion> conversions, out string failureMessage)
        {
            conversions = new List<LegacyNonSensitiveConversion>();
            failureMessage = "";
            var specs = new[]
            {
                new KeyValuePair<string, Func<string, bool>>("ip", IsValidLegacyIp),
                new KeyValuePair<string, Func<string, bool>>("pt", IsValidLegacyPort),
                new KeyValuePair<string, Func<string, bool>>("address", IsValidLegacyAddress)
            };

            foreach (var spec in specs)
            {
                string current = ReadIniValue(iniPath, IniSection, spec.Key, "");
                if (string.IsNullOrWhiteSpace(current)) continue;
                if (!LooksLikeLegacyCiphertext(current)) continue;

                string plain;
                try
                {
                    plain = LegacyDecrypt(current, legacyKey);
                }
                catch
                {
                    // 长得像 Base64 但解密失败：若本身是合法明文（如长主机名）则视为明文；否则保守失败。
                    if (spec.Value(current)) continue;
                    failureMessage = "旧版非敏感配置解密失败，已保留原配置";
                    return false;
                }
                if (string.IsNullOrEmpty(plain) || !spec.Value(plain))
                {
                    failureMessage = "旧版非敏感配置校验失败，已保留原配置";
                    return false;
                }
                conversions.Add(new LegacyNonSensitiveConversion
                {
                    Key = spec.Key,
                    PlainValue = plain
                });
            }
            return true;
        }

        private static bool ApplyLegacyNonSensitiveConversions(string iniPath,
            List<LegacyNonSensitiveConversion> conversions, out string failureMessage)
        {
            failureMessage = "";
            if (conversions == null) return true;
            foreach (var conversion in conversions)
            {
                try
                {
                    long result = WritePrivateProfileString(IniSection, conversion.Key,
                        conversion.PlainValue, iniPath);
                    if (result == 0 ||
                        !string.Equals(ReadIniValue(iniPath, IniSection, conversion.Key, ""),
                            conversion.PlainValue, StringComparison.Ordinal))
                    {
                        failureMessage = "旧版非敏感配置写入校验失败，已保留旧版密文键";
                        return false;
                    }
                }
                catch
                {
                    failureMessage = "旧版非敏感配置写入异常，已保留旧版密文键";
                    return false;
                }
            }
            return true;
        }

        private static bool TryDeleteLegacySecretKeys(string iniPath, out string failureMessage)
        {
            failureMessage = "";
            // 最后删除 base：任何中途失败都会保留 base，下次启动可验证并幂等重试。
            string[] keys = { "us", "pd", "tlsspki", "base" };
            foreach (string key in keys)
            {
                try
                {
                    if (string.IsNullOrEmpty(ReadIniValue(iniPath, IniSection, key, ""))) continue;
                    DeleteIniKey(iniPath, IniSection, key);
                }
                catch
                {
                    failureMessage = "旧版 INI 密文键清理失败，已保留原配置";
                    return false;
                }
            }
            return true;
        }

        private static bool LooksLikeLegacyCiphertext(string value)
        {
            if (string.IsNullOrEmpty(value) || value.Length < 24 || value.Length % 4 != 0) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                bool base64 = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=';
                if (!base64) return false;
            }
            return true;
        }

        private static bool IsValidLegacyIp(string value)
        {
            if (string.IsNullOrEmpty(value) || value.Length > 253) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (char.IsControl(c) || char.IsWhiteSpace(c)) return false;
            }
            return true;
        }

        private static bool IsValidLegacyPort(string value)
        {
            int port;
            return int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out port) &&
                port > 0 && port <= 65535;
        }

        private static bool IsValidLegacyAddress(string value)
        {
            if (string.IsNullOrEmpty(value) || value.Length > 512) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (char.IsControl(c)) return false;
            }
            return true;
        }

        private static string ReadIniValue(string iniPath, string section, string key, string defaultValue)
        {
            var buffer = new StringBuilder(32768);
            GetPrivateProfileString(section, key, defaultValue, buffer, buffer.Capacity, iniPath);
            return buffer.ToString();
        }

        private static void DeleteIniKey(string iniPath, string section, string key)
        {
            long result = WritePrivateProfileString(section, key, null, iniPath);
            if (result == 0) throw new IOException("删除旧版 INI 键失败");
            if (!string.IsNullOrEmpty(ReadIniValue(iniPath, section, key, "")))
                throw new IOException("旧版 INI 键清理后仍存在");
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

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern long GetPrivateProfileString(string section, string key, string def,
            StringBuilder retVal, int size, string filePath);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern long WritePrivateProfileString(string section, string key, string val, string filePath);

#if REGRESSION_TESTS
        // 仅回归测试构造旧版 AES 合成夹具使用；生产构建不包含任何 AES 加密路径。
        internal static string EncryptLegacyBaseForTests(byte[] key)
        {
            if (key == null || key.Length != 32)
                throw new ArgumentException("测试旧版密钥必须为 32 字节", nameof(key));
            return EncryptLegacyForTests(Convert.ToBase64String(key), LegacyBaseKey);
        }

        internal static string EncryptLegacyForTests(string plaintext, byte[] key)
        {
            using (var aes = Aes.Create())
            {
                aes.Key = key;
                aes.Mode = CipherMode.ECB;
                aes.Padding = PaddingMode.PKCS7;
                using (var encryptor = aes.CreateEncryptor())
                {
                    byte[] input = Encoding.UTF8.GetBytes(plaintext ?? "");
                    byte[] output = encryptor.TransformFinalBlock(input, 0, input.Length);
                    return Convert.ToBase64String(output);
                }
            }
        }
#endif
    }
}
