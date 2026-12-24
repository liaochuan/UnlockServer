using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace UnlockServer
{
    public static partial class LocalUnlock
    {
        private const int CredentialEntropyLength = 32;
        private const int MaxCredentialEntropyFileBytes = 64;
        private const int MaxCredentialFileBytes = 64 * 1024;
        private const uint InvalidFileAttributes = 0xFFFFFFFF;

        private static string _dataDirOverride;

        internal static string DataDir
        {
            get
            {
                return string.IsNullOrEmpty(_dataDirOverride)
                    ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "UnlockServer")
                    : _dataDirOverride;
            }
            set { _dataDirOverride = value; }
        }

        public static string CredPath => Path.Combine(DataDir, "local.cred");
        public static string EntropyPath => Path.Combine(DataDir, "cred.entropy");

        /// <summary>
        /// Provider 源文件信任判定核心：必须位于 BaseDirectory 的直接子文件且文件名匹配、
        /// 位于受信任安装根、非重解析点/目录，并通过 IsTrustedAdminFile（属主 SYSTEM/Administrators、无普通用户写权限）。
        /// 测试可传入自定义 baseDirectory/name；生产入口见 LocalUnlock.IsTrustedProviderSource。
        /// </summary>
        internal static bool IsTrustedProviderSourceCore(string providerPath, string baseDirectory, string providerDllName)
        {
            if (!IpcSecurity.IsDirectChildFile(providerPath, baseDirectory, providerDllName)) return false;
            try
            {
                if (!IpcSecurity.IsUnderTrustedInstallRoot(providerPath)) return false;
                FileAttributes attributes = File.GetAttributes(providerPath);
                if ((attributes & FileAttributes.ReparsePoint) != 0) return false;
                if ((attributes & FileAttributes.Directory) != 0) return false;
                string reason;
                return IpcSecurity.IsTrustedAdminFile(providerPath, out reason);
            }
            catch
            {
                return false;
            }
        }

        internal static string ComputeFileSha256Hex(string path)
        {
            using (var sha = SHA256.Create())
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
            }
        }

        /// <summary>按文件内容 SHA-256 判断 Provider 是否需要更新，不再依赖可伪造的修改时间戳。</summary>
        internal static bool FileSha256Matches(string leftPath, string rightPath)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(leftPath) || string.IsNullOrWhiteSpace(rightPath)) return false;
                if (!File.Exists(leftPath) || !File.Exists(rightPath)) return false;
                return string.Equals(ComputeFileSha256Hex(leftPath), ComputeFileSha256Hex(rightPath),
                    StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

#if REGRESSION_TESTS
        internal static Action<string> DirectoryPrepareHook;
        internal static Func<byte[], byte[], byte[]> ProtectHook;
        internal static Func<byte[], byte[], byte[]> UnprotectHook;
        internal static Action<string, byte[]> CreateProtectedFileHook;
        internal static Func<string, string> IdentitySidLookupHook;
        internal static Func<string, string> IdentityNameLookupHook;
#endif

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributesW(string lpFileName);

        private static bool PathEntryExists(string path)
        {
            if (string.IsNullOrEmpty(path)) return false;
            return GetFileAttributesW(path) != InvalidFileAttributes;
        }

        private static void EnsureDataDirectory()
        {
#if REGRESSION_TESTS
            if (DirectoryPrepareHook != null)
            {
                DirectoryPrepareHook(DataDir);
                return;
            }
#endif
            IpcSecurity.EnsureAdminOnlyDirectory(DataDir);
        }

        public static bool HasSavedCredential()
        {
            string reason;
            return IpcSecurity.IsTrustedAdminFile(CredPath, out reason);
        }

        internal static bool TryResolveCredentialIdentity(string usernameOverride,
            string currentDomain, string currentUser, string currentSid,
            Func<string, string> resolveSid, Func<string, string> resolveName,
            out string domain, out string username, out string sid)
        {
            domain = ".";
            username = "";
            sid = "";
            string input = (usernameOverride ?? "").Trim();
            if (input.Length == 0)
            {
                domain = string.IsNullOrWhiteSpace(currentDomain) ? "." : currentDomain;
                username = currentUser ?? "";
                sid = currentSid ?? "";
                return !string.IsNullOrWhiteSpace(username) && !string.IsNullOrWhiteSpace(sid);
            }

            string explicitDomain = null;
            string explicitUser = null;
            string lookupAccount = input;
            int slash = input.IndexOf('\\');
            if (slash > 0)
            {
                explicitDomain = input.Substring(0, slash).Trim();
                explicitUser = input.Substring(slash + 1).Trim();
                if (explicitUser.Length == 0) return false;
                lookupAccount = string.Equals(explicitDomain, ".", StringComparison.Ordinal)
                    ? explicitUser
                    : explicitDomain + "\\" + explicitUser;
            }

            string resolvedSid = resolveSid != null ? resolveSid(lookupAccount) : null;
            if (string.IsNullOrWhiteSpace(resolvedSid) && explicitDomain == null &&
                !string.IsNullOrWhiteSpace(currentDomain) && currentDomain != ".")
            {
                resolvedSid = resolveSid != null ? resolveSid(currentDomain + "\\" + input) : null;
            }
            if (string.IsNullOrWhiteSpace(resolvedSid)) return false;
            sid = resolvedSid;

            if (explicitUser != null)
            {
                domain = string.IsNullOrWhiteSpace(explicitDomain) ? "." : explicitDomain;
                username = explicitUser;
                return true;
            }

            string canonical = resolveName != null ? resolveName(resolvedSid) : null;
            int canonicalSlash = canonical != null ? canonical.IndexOf('\\') : -1;
            if (canonicalSlash > 0)
            {
                domain = canonical.Substring(0, canonicalSlash);
                username = canonical.Substring(canonicalSlash + 1);
            }
            else
            {
                domain = !string.IsNullOrWhiteSpace(currentDomain) ? currentDomain : ".";
                username = input;
            }
            if (string.IsNullOrWhiteSpace(domain)) domain = ".";
            if (string.IsNullOrWhiteSpace(username)) username = input;
            return true;
        }

        internal static void ResolveConfiguredIdentity(string usernameOverride,
            out string domain, out string username, out string sid)
        {
            string currentDomain = ".";
            string currentUser = "";
            string currentSid = "";
            try
            {
                using (var identity = WindowsIdentity.GetCurrent())
                {
                    currentSid = identity != null && identity.User != null ? identity.User.Value : "";
                    string name = identity != null ? identity.Name ?? "" : "";
                    int slash = name.IndexOf('\\');
                    if (slash > 0)
                    {
                        currentDomain = name.Substring(0, slash);
                        currentUser = name.Substring(slash + 1);
                    }
                    else
                    {
                        currentUser = name;
                        currentDomain = Environment.UserDomainName;
                    }
                }
            }
            catch
            {
            }
            if (string.IsNullOrWhiteSpace(currentUser)) currentUser = Environment.UserName;
            if (string.IsNullOrWhiteSpace(currentDomain)) currentDomain = ".";

            Func<string, string> resolveSid = LookupAccountSid;
            Func<string, string> resolveName = LookupSidName;
#if REGRESSION_TESTS
            if (IdentitySidLookupHook != null) resolveSid = IdentitySidLookupHook;
            if (IdentityNameLookupHook != null) resolveName = IdentityNameLookupHook;
#endif
            if (!TryResolveCredentialIdentity(usernameOverride, currentDomain, currentUser, currentSid,
                    resolveSid, resolveName, out domain, out username, out sid))
                throw new UnauthorizedAccessException("无法解析目标 Windows 账户身份，拒绝保存凭据");
        }

        private static string LookupAccountSid(string accountName)
        {
            try
            {
                var sid = new NTAccount(accountName).Translate(typeof(SecurityIdentifier)) as SecurityIdentifier;
                return sid != null ? sid.Value : null;
            }
            catch
            {
                return null;
            }
        }

        private static string LookupSidName(string sidText)
        {
            try
            {
                var sid = new SecurityIdentifier(sidText);
                var account = sid.Translate(typeof(NTAccount)) as NTAccount;
                return account != null ? account.Value : null;
            }
            catch
            {
                return null;
            }
        }

        public static bool HasSavedCredentialFor(string username)
        {
            if (string.IsNullOrWhiteSpace(username)) return HasSavedCredential();
            if (!HasSavedCredential()) return false;
            byte[] entropy = null;
            byte[] blob = null;
            byte[] payload = null;
            try
            {
                ResolveConfiguredIdentity(username, out _, out _, out var expectedSid);
                if (string.IsNullOrEmpty(expectedSid)) return false;
                entropy = ReadCredentialEntropyFile(EntropyPath);
                blob = ReadTrustedSmallFile(CredPath, MaxCredentialFileBytes);
                if (!TryUnprotectCredential(blob, entropy, out payload) || payload == null) return false;
                string text;
                try { text = new UTF8Encoding(false, true).GetString(payload); }
                catch { return false; }
                int p1 = text.IndexOf('\n');
                if (p1 < 0) return false;
                int p2 = text.IndexOf('\n', p1 + 1);
                if (p2 < 0) return false;
                int p3 = text.IndexOf('\n', p2 + 1);
                if (p3 < 0) return false;
                return string.Equals(text.Substring(p3 + 1), expectedSid, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
            finally
            {
                if (entropy != null) Array.Clear(entropy, 0, entropy.Length);
                if (blob != null) Array.Clear(blob, 0, blob.Length);
                if (payload != null) Array.Clear(payload, 0, payload.Length);
            }
        }

        public static bool SaveCredential(string username, string password)
        {
            byte[] payloadBytes = null;
            byte[] entropy = null;
            try
            {
                EnsureDataDirectory();
                entropy = EnsureCredentialEntropy();
                ResolveConfiguredIdentity(username, out var domain, out var user, out var sid);
                var payload = domain + "\n" + user + "\n" + (password ?? "") + "\n" + sid;
                payloadBytes = Encoding.UTF8.GetBytes(payload);
                var protectedBytes = ProtectCredential(payloadBytes, entropy);
                try
                {
                    WriteCredentialAtomicallyInternal(protectedBytes);
                }
                finally
                {
                    if (protectedBytes != null) Array.Clear(protectedBytes, 0, protectedBytes.Length);
                }
                LogHelper.WriteLine("已保存本机解锁凭据（会话 SID 已记录，不打印账户名）");
                return true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"保存本机解锁凭据失败: {LogRedactor.ForException(ex)}");
                return false;
            }
            finally
            {
                if (payloadBytes != null) Array.Clear(payloadBytes, 0, payloadBytes.Length);
                if (entropy != null) Array.Clear(entropy, 0, entropy.Length);
            }
        }

        public static byte[] EnsureCredentialEntropy()
        {
            EnsureDataDirectory();
            var path = EntropyPath;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                if (PathEntryExists(path))
                    return ReadCredentialEntropyFile(path);

                var entropy = new byte[CredentialEntropyLength];
                using (var rng = RandomNumberGenerator.Create())
                    rng.GetBytes(entropy);
                try
                {
                    WriteProtectedNewFile(path, entropy);
                }
                catch (IOException)
                {
                    if (attempt == 0 && PathEntryExists(path)) continue;
                    Array.Clear(entropy, 0, entropy.Length);
                    throw;
                }
                catch
                {
                    Array.Clear(entropy, 0, entropy.Length);
                    throw;
                }

                string reason;
                if (!IpcSecurity.IsTrustedAdminFile(path, out reason))
                {
                    TryDeleteCreatedFile(path);
                    Array.Clear(entropy, 0, entropy.Length);
                    throw new UnauthorizedAccessException("凭据熵文件不可信，请联系管理员处理: " + reason);
                }
                return entropy;
            }
            throw new IOException("无法创建凭据熵文件");
        }

        private static byte[] ReadCredentialEntropyFile(string path)
        {
            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(path, out reason))
                throw new UnauthorizedAccessException("凭据熵文件不可信，请联系管理员处理: " + reason);
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (stream.Length <= 0 || stream.Length > MaxCredentialEntropyFileBytes)
                    throw new InvalidDataException("凭据熵文件长度无效，请联系管理员重新启用本机解锁");
                var data = new byte[(int)stream.Length];
                ReadExactly(stream, data);
                if (data.Length != CredentialEntropyLength)
                {
                    Array.Clear(data, 0, data.Length);
                    throw new InvalidDataException("凭据熵文件长度必须为 32 字节，请联系管理员重新启用本机解锁");
                }
                return data;
            }
        }

        private static byte[] ReadTrustedSmallFile(string path, int maxBytes)
        {
            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(path, out reason))
                throw new UnauthorizedAccessException("凭据文件不可信: " + reason);
            using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (stream.Length <= 0 || stream.Length > maxBytes)
                    throw new InvalidDataException("凭据文件长度无效");
                var data = new byte[(int)stream.Length];
                ReadExactly(stream, data);
                return data;
            }
        }

        private static void ReadExactly(Stream stream, byte[] buffer)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int read = stream.Read(buffer, offset, buffer.Length - offset);
                if (read <= 0) throw new EndOfStreamException("读取凭据文件失败");
                offset += read;
            }
        }

        private static void WriteProtectedNewFile(string path, byte[] data)
        {
#if REGRESSION_TESTS
            if (CreateProtectedFileHook == null)
                throw new InvalidOperationException("回归测试未注入受保护文件写入替身");
            CreateProtectedFileHook(path, data);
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

        private static void WriteCredentialAtomicallyInternal(byte[] protectedBytes)
        {
            string tempPath = CredPath + ".tmp";
            string previousPath = CredPath + ".prev";
            string reason;

            // 上次替换在备份旧文件后中断时，先恢复旧凭据，避免 local.cred 缺失。
            RecoverInterruptedCredentialReplace();
            if (PathEntryExists(CredPath) && !IpcSecurity.IsTrustedAdminFile(CredPath, out reason))
                throw new UnauthorizedAccessException("拒绝覆盖不可信凭据文件，已保留现场: " + reason);
            if (PathEntryExists(previousPath))
            {
                if (!IpcSecurity.IsTrustedAdminFile(previousPath, out reason))
                    throw new UnauthorizedAccessException("拒绝覆盖不可信凭据备份，已保留现场: " + reason);
                File.Delete(previousPath);
            }
            if (PathEntryExists(tempPath))
            {
                if (!IpcSecurity.IsTrustedAdminFile(tempPath, out reason))
                    throw new UnauthorizedAccessException("拒绝覆盖不可信临时凭据文件，已保留现场: " + reason);
                File.Delete(tempPath);
            }

            WriteProtectedNewFile(tempPath, protectedBytes);
            try
            {
                bool hadExisting = PathEntryExists(CredPath);
                if (hadExisting)
                {
                    // 写临时文件期间再次校验目标，避免替换窗口内被替换为重解析点。
                    if (!IpcSecurity.IsTrustedAdminFile(CredPath, out reason))
                        throw new UnauthorizedAccessException("拒绝替换不可信凭据文件，已保留现场: " + reason);
                    File.Move(CredPath, previousPath);
                }
                try
                {
                    File.Move(tempPath, CredPath);
                }
                catch
                {
                    RestorePreviousCredential(hadExisting, previousPath);
                    throw;
                }

                if (!IpcSecurity.IsTrustedAdminFile(CredPath, out reason))
                {
                    TryDeleteCreatedFile(CredPath);
                    RestorePreviousCredential(hadExisting, previousPath);
                    throw new UnauthorizedAccessException("凭据文件写入后校验失败: " + reason);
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

        private static void RecoverInterruptedCredentialReplace()
        {
            string previousPath = CredPath + ".prev";
            if (PathEntryExists(CredPath) || !PathEntryExists(previousPath)) return;
            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(previousPath, out reason))
                throw new UnauthorizedAccessException("拒绝恢复不可信凭据备份，已保留现场: " + reason);
            File.Move(previousPath, CredPath);
            LogHelper.WriteLine("已恢复上次中断替换前的本机解锁凭据");
        }

        private static void RestorePreviousCredential(bool hadExisting, string previousPath)
        {
            if (!hadExisting || PathEntryExists(CredPath) || !PathEntryExists(previousPath)) return;
            try
            {
                File.Move(previousPath, CredPath);
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine("恢复旧本机解锁凭据失败，需要重新填写 Windows 密码: " + LogRedactor.ForException(ex));
            }
        }

        private static byte[] ProtectCredential(byte[] payload, byte[] entropy)
        {
#if REGRESSION_TESTS
            if (ProtectHook == null)
                throw new InvalidOperationException("回归测试未注入 DPAPI 保护替身");
            return ProtectHook(payload, entropy);
#else
            return ProtectedData.Protect(payload, entropy, DataProtectionScope.LocalMachine);
#endif
        }

        private static bool TryUnprotectCredential(byte[] data, byte[] entropy, out byte[] payload)
        {
            payload = null;
            try
            {
#if REGRESSION_TESTS
                if (UnprotectHook == null) return false;
                payload = UnprotectHook(data, entropy);
#else
                payload = ProtectedData.Unprotect(data, entropy, DataProtectionScope.LocalMachine);
#endif
                return payload != null;
            }
            catch (Exception)
            {
                if (payload != null)
                {
                    Array.Clear(payload, 0, payload.Length);
                    payload = null;
                }
                return false;
            }
        }

        internal static bool TryDecryptLegacyCredential(byte[] protectedBytes, out byte[] payload)
        {
            payload = null;
            if (protectedBytes == null || protectedBytes.Length == 0) return false;
            if (!TryUnprotectCredential(protectedBytes, null, out payload)) return false;
            if (payload == null || payload.Length == 0 || !LooksLikeCredentialPayload(payload))
            {
                if (payload != null)
                {
                    Array.Clear(payload, 0, payload.Length);
                    payload = null;
                }
                return false;
            }
            return true;
        }

        private static bool LooksLikeCredentialPayload(byte[] payload)
        {
            try
            {
                var text = new UTF8Encoding(false, true).GetString(payload);
                var parts = text.Split('\n');
                return parts.Length >= 4 && parts[1].Length > 0 && parts[2].Length > 0;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// 旧版无熵 DPAPI 凭据迁移到附加熵格式；任何一步失败都只记录需要重新填写 Windows 密码，
        /// 不覆盖旧文件之外的凭据。
        /// </summary>
        public static void MigrateLegacyCredentialIfNeeded()
        {
            byte[] legacyBlob = null;
            byte[] legacyPayload = null;
            byte[] entropy = null;
            byte[] migratedBlob = null;
            bool entropyCreated = false;
            bool credentialReplaced = false;
            string backupPath = CredPath + ".legacy.bak";
            try
            {
                if (!PathEntryExists(CredPath) && PathEntryExists(CredPath + ".prev"))
                {
                    EnsureDataDirectory();
                    RecoverInterruptedCredentialReplace();
                }
                if (!PathEntryExists(CredPath)) return;

                EnsureDataDirectory();
                string reason;
                if (!IpcSecurity.IsTrustedAdminFile(CredPath, out reason))
                {
                    LogHelper.WriteLine("无法迁移本机解锁凭据，需要重新填写 Windows 密码: " + reason);
                    return;
                }

                legacyBlob = ReadTrustedSmallFile(CredPath, MaxCredentialFileBytes);
                bool entropyExists = PathEntryExists(EntropyPath);
                if (!TryDecryptLegacyCredential(legacyBlob, out legacyPayload))
                {
                    // 已有熵且凭据不是旧格式时视为已迁移，保持原样；无熵却不可解才提示重填。
                    if (!entropyExists)
                        LogHelper.WriteLine("本机解锁凭据无法迁移，需要重新填写 Windows 密码");
                    return;
                }

                if (entropyExists)
                {
                    entropy = ReadCredentialEntropyFile(EntropyPath);
                }
                else
                {
                    entropy = EnsureCredentialEntropy();
                    entropyCreated = true;
                }
                migratedBlob = ProtectCredential(legacyPayload, entropy);

                if (PathEntryExists(backupPath))
                {
                    if (!IpcSecurity.IsTrustedAdminFile(backupPath, out reason))
                        throw new UnauthorizedAccessException("拒绝覆盖不可信迁移备份: " + reason);
                    File.Delete(backupPath);
                }
                WriteProtectedNewFile(backupPath, legacyBlob);
                WriteCredentialAtomicallyInternal(migratedBlob);
                credentialReplaced = true;

                var verifyBlob = ReadTrustedSmallFile(CredPath, MaxCredentialFileBytes);
                byte[] verifyPayload = null;
                bool verified = false;
                try
                {
                    verified = TryUnprotectCredential(verifyBlob, entropy, out verifyPayload) &&
                        verifyPayload != null && BytesEqual(verifyPayload, legacyPayload);
                }
                finally
                {
                    if (verifyPayload != null) Array.Clear(verifyPayload, 0, verifyPayload.Length);
                    if (verifyBlob != null) Array.Clear(verifyBlob, 0, verifyBlob.Length);
                }
                if (!verified) throw new CryptographicException("迁移后的凭据校验失败");

                TryDeleteTrustedFile(backupPath);
                LogHelper.WriteLine("已迁移本机解锁凭据到附加熵格式");
            }
            catch (Exception ex)
            {
                if (entropyCreated) RollbackLegacyMigration(credentialReplaced, legacyBlob, backupPath);
                LogHelper.WriteLine("迁移本机解锁凭据失败，需要重新填写 Windows 密码: " + LogRedactor.ForException(ex));
            }
            finally
            {
                if (legacyBlob != null) Array.Clear(legacyBlob, 0, legacyBlob.Length);
                if (legacyPayload != null) Array.Clear(legacyPayload, 0, legacyPayload.Length);
                if (entropy != null) Array.Clear(entropy, 0, entropy.Length);
                if (migratedBlob != null) Array.Clear(migratedBlob, 0, migratedBlob.Length);
            }
        }

        private static void RollbackLegacyMigration(bool credentialReplaced, byte[] legacyBlob,
            string backupPath)
        {
            bool restored = false;
            try
            {
                if (credentialReplaced && legacyBlob != null)
                {
                    WriteCredentialAtomicallyInternal(legacyBlob);
                    restored = true;
                    TryDeleteTrustedFile(backupPath);
                }
                else
                {
                    var current = ReadTrustedSmallFile(CredPath, MaxCredentialFileBytes);
                    try
                    {
                        restored = BytesEqual(current, legacyBlob);
                    }
                    finally
                    {
                        if (current != null) Array.Clear(current, 0, current.Length);
                    }
                }
                if (restored)
                {
                    TryDeleteTrustedFile(backupPath);
                    TryDeleteTrustedFile(EntropyPath);
                    if (!PathEntryExists(EntropyPath))
                        LogHelper.WriteLine("已回滚新建的凭据熵文件");
                }
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine("回滚迁移凭据失败: " + LogRedactor.ForException(ex));
            }
        }

        private static bool BytesEqual(byte[] left, byte[] right)
        {
            if (left == null || right == null || left.Length != right.Length) return false;
            int diff = 0;
            for (int i = 0; i < left.Length; i++) diff |= left[i] ^ right[i];
            return diff == 0;
        }

        private static void TryDeleteCreatedFile(string path)
        {
            try
            {
                if (File.Exists(path)) File.Delete(path);
            }
            catch
            {
            }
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
            catch (Exception ex)
            {
                LogHelper.WriteLine($"删除凭据临时文件失败: {LogRedactor.ForException(ex)}");
            }
        }
    }
}
