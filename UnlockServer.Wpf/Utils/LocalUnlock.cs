using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using UnlockServer.Services;

namespace UnlockServer
{
    /// <summary>
    /// 本机解锁：把 Windows 账号交给已注册的凭据提供程序，锁屏界面自动提交。
    /// </summary>
    public static partial class LocalUnlock
    {
        public const string ProviderGuid = "{A31E8C27-9B14-4F6D-8E52-1C7A9D04E6B3}";
        public const string EventName = "Global\\UnlockServer.UnlockPulse";
        public const string InstallArg = "--install-local-unlock";
        public const string UninstallArg = "--uninstall-local-unlock";
        private const string PulseEventSddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
        private const string ProviderRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\";
        private const string ProviderComKey = @"CLSID\" + ProviderGuid;
        private const string StageSuffix = ".tmp";

        private static EventWaitHandle _pulse;

        public static string RequestPath => Channel(WanClient.CurrentSessionId).PathFor("req");
        public static string WarnPath => Channel(WanClient.CurrentSessionId).PathFor("warn");
        public static string CancelPath => Channel(WanClient.CurrentSessionId).PathFor("cancel");
        public static string NowPath => Channel(WanClient.CurrentSessionId).PathFor("now");
        public static string HintPath => Channel(WanClient.CurrentSessionId).PathFor("hint");
        private static SessionUnlockChannel Channel(uint sessionId) => new SessionUnlockChannel(DataDir, sessionId);

        /// <summary>
        /// 锁屏会话的「设备在场」短时标记；provider 按 Enter 时据此直接提交。
        /// 只写当前会话：跨会话（如 RDP 后台进程）不能替别的锁屏授权。
        /// </summary>
        public static string PresencePath
        {
            get
            {
                var session = WanClient.CurrentSessionId;
                return session == uint.MaxValue ? null : Channel(session).PathFor("presence");
            }
        }

        private static long _lastPresenceTick = long.MinValue;
        private static bool _presenceLogged;

        /// <summary>
        /// 锁屏且设备就在旁边时写一个 8 秒有效的标记（每 2 秒续期）。
        /// 只用于「按 Enter 解锁」这条人工路径，自动解锁仍走 unlock.req。
        /// </summary>
        public static void UpdatePresence(bool authorized, bool present)
        {
            if (!authorized || !present)
            {
                ClearPresence();
                return;
            }

            // TickCount 是 int，统一转 long 后用 PresenceThrottle 判断，避免首次调用溢出。
            var now = (long)Environment.TickCount;
            if (!PresenceThrottle.Due(now, _lastPresenceTick)) return;

            try
            {
                var path = PresencePath;
                if (string.IsNullOrEmpty(path)) return;
                IpcSecurity.EnsureAdminOnlyDirectory(DataDir);
                WriteTrustedAtomic(path, DateTime.UtcNow.AddSeconds(8).Ticks.ToString(CultureInfo.InvariantCulture));
                _lastPresenceTick = now;
                if (!_presenceLogged)
                {
                    _presenceLogged = true;
                    LogHelper.WriteLine("已写入锁屏在场标记，可按 Enter 解锁");
                }
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"写入在场标记失败: {LogRedactor.ForException(ex)}");
            }
        }

        public static void ClearPresence()
        {
            _lastPresenceTick = long.MinValue;
            _presenceLogged = false;
            try
            {
                var path = PresencePath;
                if (string.IsNullOrEmpty(path)) return;
                var temp = path + ".tmp";
                TryDeleteTrustedIpcFile(temp);
                TryDeleteTrustedIpcFile(path);
            }
            catch { }
        }

        private static void WriteAdminOnlyAsciiFile(string path, string text, FileMode mode)
        {
            var security = new FileSecurity();
            security.SetSecurityDescriptorSddlForm(IpcSecurity.AdminFileSddl);
            using (var stream = new FileStream(path, mode, FileSystemRights.WriteData,
                FileShare.None, 4096, FileOptions.WriteThrough, security))
            using (var writer = new StreamWriter(stream, Encoding.ASCII))
            {
                writer.Write(text ?? "");
                writer.Flush();
                stream.Flush(true);
            }
        }

        private static bool TryDeleteTrustedIpcFile(string path)
        {
            try
            {
                if (string.IsNullOrEmpty(path) || !PathEntryExists(path)) return false;
                string reason;
                if (!IpcSecurity.IsTrustedAdminFile(path, out reason))
                {
                    LogHelper.WriteLine($"拒绝删除不可信 IPC 文件 {path}: {reason}");
                    return false;
                }
                File.Delete(path);
                return true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"删除 IPC 文件失败 {path}: {LogRedactor.ForException(ex)}");
                return false;
            }
        }

        private static void TryDeleteCreatedIpcFile(string path)
        {
            try
            {
                if (!PathEntryExists(path)) return;
                var attrs = File.GetAttributes(path);
                if ((attrs & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0) return;
                File.Delete(path);
            }
            catch { }
        }

        /// <summary>创建/覆盖仅管理员可访问的 IPC 文本；已有不可信文件时拒绝覆盖并保留现场。</summary>
        private static void WriteTrustedAsciiFile(string path, string text)
        {
            IpcSecurity.EnsureAdminOnlyDirectory(DataDir);
            string reason;
            if (PathEntryExists(path))
            {
                if (!IpcSecurity.IsTrustedAdminFile(path, out reason))
                    throw new UnauthorizedAccessException("拒绝覆盖不可信 IPC 文件: " + reason);
                File.Delete(path);
            }
            try
            {
                WriteAdminOnlyAsciiFile(path, text, FileMode.CreateNew);
                if (!IpcSecurity.IsTrustedAdminFile(path, out reason))
                    throw new UnauthorizedAccessException("IPC 文件写入后校验失败: " + reason);
            }
            catch
            {
                TryDeleteCreatedIpcFile(path);
                throw;
            }
        }

        /// <summary>provider 可能随时读到该文件，先写临时文件再原子替换，避免读到半截。</summary>
        private static void WriteTrustedAtomic(string path, string text)
        {
            IpcSecurity.EnsureAdminOnlyDirectory(DataDir);
            var temp = path + ".tmp";
            string reason;
            if (PathEntryExists(temp))
            {
                if (!IpcSecurity.IsTrustedAdminFile(temp, out reason))
                    throw new UnauthorizedAccessException("拒绝覆盖不可信临时 IPC 文件: " + reason);
                File.Delete(temp);
            }
            WriteAdminOnlyAsciiFile(temp, text, FileMode.CreateNew);
            try
            {
                if (PathEntryExists(path))
                {
                    if (!IpcSecurity.IsTrustedAdminFile(path, out reason))
                        throw new UnauthorizedAccessException("拒绝替换不可信 IPC 文件: " + reason);
                    try { File.Replace(temp, path, null); }
                    catch (IOException)
                    {
                        if (!IpcSecurity.IsTrustedAdminFile(path, out reason))
                            throw new UnauthorizedAccessException("拒绝替换不可信 IPC 文件: " + reason);
                        File.Delete(path);
                        File.Move(temp, path);
                    }
                }
                else
                {
                    File.Move(temp, path);
                }
                if (!IpcSecurity.IsTrustedAdminFile(path, out reason))
                    throw new UnauthorizedAccessException("IPC 文件写入后校验失败: " + reason);
            }
            catch
            {
                TryDeleteCreatedIpcFile(temp);
                TryDeleteCreatedIpcFile(path);
                throw;
            }
        }
        public static string ProviderDllName = "UnlockServer.Provider.dll";

        public static bool IsAdministrator()
        {
            try
            {
                var id = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                return false;
            }
        }

        public static bool IsProviderRegistered()
        {
            try
            {
                string canonicalPath = GetSecureDllPath();
                string installDir = Path.GetDirectoryName(canonicalPath);
                string registeredPath;
                bool credentialProviderKeyExists = TryReadProviderRegistration(out registeredPath);
                return ProviderRegistrationPolicy.IsValid(
                    credentialProviderKeyExists,
                    registeredPath,
                    installDir,
                    ProviderDllName,
                    path => IsTrustedProviderSourceCore(path, installDir, ProviderDllName));
            }
            catch
            {
                return false;
            }
        }

        private static bool TryReadProviderRegistration(out string inprocServerPath)
        {
            inprocServerPath = null;
            try
            {
                using (var lm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                {
                    using (var cp = lm.OpenSubKey(
                        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\" + ProviderGuid))
                    {
                        if (cp == null) return false;
                    }

                    using (var inproc = lm.OpenSubKey(
                        @"SOFTWARE\Classes\CLSID\" + ProviderGuid + @"\InprocServer32"))
                    {
                        if (inproc == null) return false;
                        inprocServerPath = inproc.GetValue(null) as string;
                        return !string.IsNullOrWhiteSpace(inprocServerPath);
                    }
                }
            }
            catch
            {
                inprocServerPath = null;
                return false;
            }
        }

        internal static bool HasLocalUnlockArtifacts()
        {
            var installed = GetSecureDllPath();
            if (HasSavedCredential() || File.Exists(installed)) return true;
            try
            {
                return FindFileStages(CredPath).Any() || FindFileStages(installed).Any() ||
                    RegistryKeyExists(RegistryHive.LocalMachine, ProviderRegistryPath + ProviderGuid) ||
                    RegistryKeyExists(RegistryHive.LocalMachine, ProviderRegistryPath + ProviderGuid.Trim('{', '}')) ||
                    RegistryKeyExists(RegistryHive.ClassesRoot, ProviderComKey);
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"检查本机解锁卸载状态失败: {ex.Message}");
                return true;
            }
        }

        private static bool RegistryKeyExists(RegistryHive hive, string path)
        {
            using (var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64))
            using (var key = root.OpenSubKey(path))
                return key != null;
        }

        public static bool CanUnlock()
        {
            return IsProviderRegistered() && HasSavedCredential();
        }

        public static string StatusText()
        {
            if (CanUnlock())
                return "本机解锁已启用";
            if (IsProviderRegistered() && !HasSavedCredential())
                return "组件已安装，请填写 Windows 密码";
            if (HasLocalUnlockArtifacts())
                return "本机解锁仍有残留，请重试卸载";
            return "尚未安装本机解锁组件";
        }

        public static string StatusText(string username)
        {
            if (IsProviderRegistered() && HasSavedCredential() &&
                !string.IsNullOrWhiteSpace(username) && !HasSavedCredentialFor(username))
                return "本机解锁凭据与当前账户不匹配，请重新填写 Windows 密码";
            return StatusText();
        }

        public static void ResolveIdentity(string usernameOverride, out string domain, out string username, out string sid)
        {
            ResolveConfiguredIdentity(usernameOverride, out domain, out username, out sid);
        }

        private static bool IsAdminOnlyPulseEventSecurity(EventWaitHandleSecurity security)
        {
            if (security == null || !security.AreAccessRulesProtected) return false;
            bool systemFull = false;
            bool adminsFull = false;
            foreach (EventWaitHandleAccessRule rule in security.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow) return false;
                var sid = rule.IdentityReference as SecurityIdentifier;
                if (sid == null) return false;
                bool isSystem = sid.IsWellKnown(WellKnownSidType.LocalSystemSid);
                bool isAdmins = sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
                if (!isSystem && !isAdmins) return false;
                if ((rule.EventWaitHandleRights & EventWaitHandleRights.FullControl) != EventWaitHandleRights.FullControl)
                    return false;
                if (isSystem) systemFull = true;
                if (isAdmins) adminsFull = true;
            }
            return systemFull && adminsFull;
        }

        private static void WriteCredentialAtomically(string path, byte[] protectedBytes)
        {
            var stage = CreateStagePath(path);
            bool ownsStage = false;
            try
            {
                using (var file = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    ownsStage = true;
                    file.Write(protectedBytes, 0, protectedBytes.Length);
                    file.Flush(true);
                }

                if (File.Exists(path))
                    File.Replace(stage, path, null);
                else
                    File.Move(stage, path);
                ownsStage = false;
            }
            finally
            {
                if (ownsStage)
                    TryDeleteFile(stage);
            }
        }

        private static string CreateStagePath(string path) => path + "." + Guid.NewGuid().ToString("N") + StageSuffix;

        private static IEnumerable<string> FindFileStages(string destination)
        {
            var prefix = Path.GetFileName(destination) + ".";
            try
            {
                return Directory.GetFiles(Path.GetDirectoryName(destination), prefix + "*" + StageSuffix)
                    .Where(path =>
                    {
                        var name = Path.GetFileNameWithoutExtension(path);
                        return string.Equals(Path.GetExtension(path), StageSuffix, StringComparison.OrdinalIgnoreCase) &&
                            name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) &&
                            Guid.TryParseExact(name.Substring(prefix.Length), "N", out _);
                    });
            }
            catch (DirectoryNotFoundException) { return Array.Empty<string>(); }
        }

        private static bool TryRemovePublishedFiles(string path)
        {
            var removed = TryDeleteFile(path);
            foreach (var stage in FindFileStages(path))
                removed &= TryDeleteFile(stage);
            return removed;
        }

        public static EventWaitHandle EnsurePulseEvent()
        {
            if (_pulse != null) return _pulse;
            try
            {
                var security = new EventWaitHandleSecurity();
                security.SetSecurityDescriptorSddlForm(PulseEventSddl);
                bool created;
                EventWaitHandle handle = new EventWaitHandle(false, EventResetMode.AutoReset,
                    EventName, out created, security);
                if (created)
                {
                    if (!IsAdminOnlyPulseEventSecurity(handle.GetAccessControl()))
                    {
                        handle.Dispose();
                        throw new UnauthorizedAccessException("新建解锁事件 DACL 不是管理员独占");
                    }
                }
                else
                {
                    handle.Dispose();
                    using (var existing = EventWaitHandle.OpenExisting(EventName,
                        EventWaitHandleRights.ChangePermissions | EventWaitHandleRights.ReadPermissions |
                        EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize))
                    {
                        existing.SetAccessControl(security);
                        if (!IsAdminOnlyPulseEventSecurity(existing.GetAccessControl()))
                            throw new UnauthorizedAccessException("收紧已有解锁事件 DACL 失败");
                    }
                    handle = EventWaitHandle.OpenExisting(EventName,
                        EventWaitHandleRights.Modify | EventWaitHandleRights.Synchronize);
                }
                _pulse = handle;
                LogHelper.WriteLine(created ? "已创建解锁事件" : "已打开并收紧解锁事件");
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"创建解锁事件失败: {LogRedactor.ForException(ex)}");
                _pulse = null;
            }
            return _pulse;
        }

        private static void Pulse()
        {
            try { EnsurePulseEvent()?.Set(); }
            catch { }
        }

        [DllImport("kernel32.dll")]
        private static extern ulong GetTickCount64();

        public static void WriteUnlockWarn(int seconds)
        {
            try
            {
                var duration = Math.Max(1, seconds);
                var started = GetTickCount64();
                var expiry = DateTime.UtcNow.AddSeconds(duration).Ticks;
                var deadline = started + (ulong)duration * 1000;
                // 首字段是旧版 Provider 理解的到期 ticks；后两字段使用单调时钟统一倒计时。
                WriteTrustedAsciiFile(WarnPath, string.Format(CultureInfo.InvariantCulture,
                    "{0}|{1}|{2}", expiry, started, deadline));
                TryDeleteTrustedIpcFile(CancelPath);
                Channel(WanClient.CurrentSessionId).ClearFinishedClickHint();
                Pulse();
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"写入解锁提示失败: {LogRedactor.ForException(ex)}");
            }
        }

        public static void ClearUnlockWarn()
        {
            if (TryDeleteTrustedIpcFile(WarnPath))
                Pulse();
        }

        public static bool ConsumeUnlockCancel()
        {
            try
            {
                if (!PathEntryExists(CancelPath)) return false;
                if (!TryDeleteTrustedIpcFile(CancelPath)) return false;
                TryDeleteTrustedIpcFile(WarnPath);
                Pulse();
                return true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"读取解锁取消标记失败: {LogRedactor.ForException(ex)}");
                return false;
            }
        }

        public static bool ConsumeUnlockNow(out uint sessionId, out Guid clickId)
        {
            // 只接收当前物理控制台上的点击；远程会话不能借本机蓝牙发起登录。
            sessionId = WanClient.WTSGetActiveConsoleSessionId();
            clickId = Guid.Empty;
            return sessionId != uint.MaxValue && Channel(sessionId).ConsumeClick(out clickId);
        }

        public static void WriteUnlockHint(string code, uint sessionId, Guid clickId)
        {
            try
            {
                var value = code ?? "";
                if (value != "" && value != "away" && value != "fail" && value != "waiting" && value != "timeout")
                {
                    LogHelper.WriteLine("拒绝写入非法解锁提示码");
                    return;
                }
                if (Channel(sessionId).WriteClickHint(clickId, value))
                    Pulse();
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"写入解锁提示失败: {LogRedactor.ForException(ex)}");
            }
        }

        public static void ClearUnlockHint()
        {
            if (Channel(WanClient.CurrentSessionId).ClearFinishedClickHint())
                Pulse();
        }

        public static bool RequestUnlock(uint? targetSessionId = null, CancellationToken cancellation = default)
        {
            var sessionId = targetSessionId ?? WanClient.CurrentSessionId;
            try
            {
                if (cancellation.IsCancellationRequested || !CanUnlock() || sessionId == uint.MaxValue) return false;
                if (targetSessionId.HasValue && sessionId != WanClient.WTSGetActiveConsoleSessionId())
                    return false;

                LogHelper.WriteLine($"请求本机解锁：进程会话 {WanClient.CurrentSessionId}，目标会话 {sessionId}");
                var ok = Channel(sessionId).Request(Pulse, cancellation: cancellation);
                if (cancellation.IsCancellationRequested) return false;
                LogHelper.WriteLine(ok ? $"会话 {sessionId} 已确认解锁" :
                    $"会话 {sessionId} 未确认解锁：认证失败或等待超时；请确认主程序与锁屏组件均已更新并重新加载");
                return ok;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"请求会话 {sessionId} 解锁失败: {LogRedactor.ForException(ex)}");
                return false;
            }
        }

        public static bool RelaunchElevatedToInstall()
        {
            if (IsAdministrator())
                return RunElevatedInstall() == 0 && IsProviderRegistered();

            try
            {
                var exe = Process.GetCurrentProcess().MainModule.FileName;
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = InstallArg,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                var p = Process.Start(psi);
                if (p == null) return false;
                p.WaitForExit(60000);
                return p.ExitCode == 0 && IsProviderRegistered();
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"提权安装本机解锁失败: {LogRedactor.ForException(ex)}");
                return false;
            }
        }

        public static void EnsureInstalled()
        {
            try
            {
                // 从桌面/下载/临时等普通用户可写目录运行时，绝不自动安装或更新 Provider。
                if (!IpcSecurity.IsUnderTrustedInstallRoot(AppDomain.CurrentDomain.BaseDirectory))
                {
                    LogHelper.WriteLine("从可写目录运行，跳过自动安装/更新 Provider");
                    return;
                }

                EnsurePulseEvent();
                if (!IsAdministrator()) return;
                MigrateLegacyCredentialIfNeeded();

                var dll = FindProviderDll();
                if (string.IsNullOrEmpty(dll) || !File.Exists(dll)) return;
                if (!IsTrustedProviderSource(dll))
                {
                    LogHelper.WriteLine("Provider 源文件不可信（需位于受信任安装目录、非重解析点且管理员独占），跳过自动安装/更新: " + dll);
                    return;
                }

                var dest = GetSecureDllPath();
                bool registrationValid = IsProviderRegistered();
                bool contentMatches = FileSha256Matches(dll, dest);
                if (!registrationValid || !contentMatches)
                    RunElevatedInstall();
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"检查本机解锁组件失败: {LogRedactor.ForException(ex)}");
            }
        }

        internal static bool IsProviderUpdateAvailable()
        {
            var packaged = FindProviderDll();
            return File.Exists(packaged) && IsTrustedProviderSource(packaged) &&
                ShouldUpdateProvider(packaged, GetSecureDllPath());
        }

        private static bool ShouldUpdateProvider(string packaged, string installed)
        {
            if (!File.Exists(packaged)) return false;
            if (!File.Exists(installed)) return true;
            using (var sha = SHA256.Create())
            using (var source = File.OpenRead(packaged))
            using (var target = File.OpenRead(installed))
            {
                return source.Length != target.Length ||
                    !sha.ComputeHash(source).SequenceEqual(sha.ComputeHash(target));
            }
        }

        public static bool RelaunchElevatedToUninstall()
        {
            if (IsAdministrator())
                return RunElevatedUninstall() == 0 && !HasLocalUnlockArtifacts();

            try
            {
                var exe = Process.GetCurrentProcess().MainModule.FileName;
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = UninstallArg,
                    UseShellExecute = true,
                    Verb = "runas"
                };
                using (var p = Process.Start(psi))
                    return p != null && p.WaitForExit(60000) && p.ExitCode == 0 && !HasLocalUnlockArtifacts();
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"提权卸载本机解锁失败: {LogRedactor.ForException(ex)}");
                return false;
            }
        }

        public static int RunElevatedUninstall()
        {
            try
            {
                var removed = UnregisterProvider();
                removed &= RemoveLegacyProviderKey();
                removed &= TryRemovePublishedFiles(CredPath);
                removed &= DeleteFileForUninstall(EntropyPath);
                removed &= DeleteFileForUninstall(CredPath + ".tmp");
                removed &= DeleteFileForUninstall(CredPath + ".prev");
                removed &= DeleteFileForUninstall(CredPath + ".legacy.bak");
                removed &= DeleteFileForUninstall(RequestPath);
                removed &= DeleteFileForUninstall(WarnPath);
                removed &= DeleteFileForUninstall(CancelPath);
                removed &= DeleteFileForUninstall(NowPath);
                removed &= DeleteFileForUninstall(HintPath);
                bool dataDirSafe = false;
                try
                {
                    if (Directory.Exists(DataDir) &&
                        (File.GetAttributes(DataDir) & FileAttributes.ReparsePoint) == 0)
                        dataDirSafe = true;
                }
                catch { }
                if (dataDirSafe)
                {
                    foreach (var file in Directory.GetFiles(DataDir, "unlock.*"))
                    {
                        var parts = Path.GetFileName(file).Split('.');
                        var kind = parts[parts.Length - 1];
                        bool claimedClick = kind.StartsWith("now-", StringComparison.Ordinal) &&
                            Guid.TryParseExact(kind.Substring(4), "N", out _);
                        uint session;
                        if ((parts.Length == 2 || (parts.Length == 3 && uint.TryParse(parts[1], out session))) &&
                            (claimedClick || kind == "req" || kind == "req-lock" || kind == "result" ||
                                kind == "now" || kind == "warn" || kind == "cancel" || kind == "hint" || kind == "presence"))
                            removed &= DeleteFileForUninstall(file);
                    }
                }
                removed &= DeleteFileForUninstall(Path.Combine(DataDir, "provider.log"));

                var dest = GetSecureDllPath();
                removed &= TryRemovePublishedFiles(dest);
                try
                {
                    var dir = Path.GetDirectoryName(dest);
                    if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir) &&
                        (File.GetAttributes(dir) & FileAttributes.ReparsePoint) == 0 &&
                        Directory.GetFileSystemEntries(dir).Length == 0)
                    {
                        Directory.Delete(dir);
                    }
                }
                catch { }

                if (removed && !HasLocalUnlockArtifacts())
                {
                    LogHelper.WriteLine("本机解锁组件已卸载");
                    return 0;
                }

                LogHelper.WriteLine("本机解锁卸载未完成，仍需清理组件或已保存的密码。");
                return 1;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"卸载本机解锁失败: {LogRedactor.ForException(ex)}");
                return 1;
            }
        }

        private static bool TryDeleteFile(string path)
        {
            string reason;
            if (IpcSecurity.TryDeleteFileNoFollow(path, out reason)) return true;
            LogHelper.WriteLine($"删除失败 {path}: {reason}");
            return false;
        }

        private static bool UnregisterProvider()
        {
            var providerRemoved = TryDeleteRegistryTree(RegistryHive.LocalMachine, ProviderRegistryPath + ProviderGuid);
            var comRemoved = TryDeleteRegistryTree(RegistryHive.ClassesRoot, ProviderComKey);
            return providerRemoved && comRemoved;
        }

        public static int RunElevatedInstall()
        {
            bool hadProviderKey = false, hadComKey = false, registrationAttempted = false;
            try
            {
                var dll = FindProviderDll();
                if (string.IsNullOrEmpty(dll) || !File.Exists(dll))
                {
                    LogHelper.WriteLine("未找到 UnlockServer.Provider.dll，请先编译凭据提供程序。");
                    return 2;
                }
                if (!IsTrustedProviderSource(dll))
                {
                    LogHelper.WriteLine("拒绝从不可信来源安装凭据提供程序: " + dll);
                    throw new UnauthorizedAccessException("凭据提供程序源文件不在受信任安装目录、是重解析点或非管理员独占");
                }

                var signatureState = VerifyAuthenticodeSignature(dll);
                if (signatureState == AuthenticodeState.Invalid)
                {
                    LogHelper.WriteLine("凭据提供程序 Authenticode 签名无效，拒绝安装: " + dll);
                    throw new UnauthorizedAccessException("凭据提供程序 Authenticode 签名无效");
                }
                if (signatureState == AuthenticodeState.Valid)
                    LogHelper.WriteLine("凭据提供程序 Authenticode 签名有效");
                else
                    LogHelper.WriteLine("凭据提供程序未签名或无法校验 Authenticode；以目录 ACL + SHA-256 哈希基线继续（不视为已签名）");

                HardenDataDirectory(DataDir);
                string credReason;
                if (PathEntryExists(CredPath) && !IpcSecurity.IsTrustedAdminFile(CredPath, out credReason))
                {
                    LogHelper.WriteLine("拒绝不可信本机解锁凭据文件: " + credReason);
                    throw new UnauthorizedAccessException("本机解锁凭据文件不可信: " + credReason);
                }

                var dest = GetSecureDllPath();
                var installDir = Path.GetDirectoryName(dest);
                if (!IpcSecurity.IsUnderTrustedInstallRoot(installDir))
                {
                    LogHelper.WriteLine("凭据提供程序安装目录不受信任: " + installDir);
                    throw new UnauthorizedAccessException("凭据提供程序安装目录不在受信任安装目录");
                }
                if (!Directory.Exists(installDir))
                {
                    if (PathEntryExists(installDir))
                        throw new UnauthorizedAccessException("凭据提供程序安装路径不是目录: " + installDir);
                    Directory.CreateDirectory(installDir);
                }
                // 复制前再次验证目标目录 ACL/重解析点；任何不可信目录直接拒绝。
                HardenInstallDirectory(installDir);

                var sourceHash = ComputeFileSha256Hex(dll);
                if (PathEntryExists(dest))
                {
                    var destAttributes = File.GetAttributes(dest);
                    if ((destAttributes & FileAttributes.ReparsePoint) != 0)
                        throw new UnauthorizedAccessException("拒绝覆盖重解析点 Provider 文件: " + dest);
                    if ((destAttributes & FileAttributes.Directory) != 0)
                        throw new UnauthorizedAccessException("Provider 目标路径不是文件: " + dest);
                    string destReason;
                    if (!IpcSecurity.IsTrustedAdminFile(dest, out destReason))
                    {
                        LogHelper.WriteLine("拒绝覆盖不可信目标 Provider 文件: " + destReason);
                        throw new UnauthorizedAccessException("目标 Provider 文件不可信: " + destReason);
                    }
                }

                hadProviderKey = RegistryKeyExists(RegistryHive.LocalMachine, ProviderRegistryPath + ProviderGuid);
                hadComKey = RegistryKeyExists(RegistryHive.ClassesRoot, ProviderComKey);
                EnsurePulseEvent();

                bool sameFile = string.Equals(Path.GetFullPath(dll), Path.GetFullPath(dest),
                    StringComparison.OrdinalIgnoreCase);
                registrationAttempted = true;
                if (!sameFile)
                {
                    PublishProviderDll(dll, dest, stage =>
                    {
                        ProtectDllAcl(stage);
                        if (!string.Equals(sourceHash, ComputeFileSha256Hex(stage), StringComparison.OrdinalIgnoreCase))
                            throw new IOException("暂存的 Provider 文件 SHA-256 与源文件不一致");
                    }, () => RegisterProvider(dest));
                }
                else
                {
                    RegisterProvider(dest);
                }
                ProtectDllAcl(dest);
                if (!string.Equals(sourceHash, ComputeFileSha256Hex(dest), StringComparison.OrdinalIgnoreCase))
                    throw new IOException("复制后的 Provider 文件 SHA-256 与源文件不一致");
                string verifyReason;
                if (!IpcSecurity.IsTrustedAdminFile(dest, out verifyReason))
                    throw new UnauthorizedAccessException("Provider 目标文件收紧后校验失败: " + verifyReason);

                RemoveLegacyProviderKey();
                if (!IsProviderRegistered())
                    throw new UnauthorizedAccessException("Provider 注册后校验失败：InprocServer32 路径与受信安装路径不一致");
                EnsurePulseEvent();
                SaveConfiguredCredentialAfterElevation();
                LogHelper.WriteLine("本机解锁组件已注册: " + dest);
                return 0;
            }
            catch (Exception ex)
            {
                if (registrationAttempted)
                {
                    if (!hadProviderKey)
                        TryDeleteRegistryTree(RegistryHive.LocalMachine, ProviderRegistryPath + ProviderGuid);
                    if (!hadComKey)
                        TryDeleteRegistryTree(RegistryHive.ClassesRoot, ProviderComKey);
                }
                LogHelper.WriteLine($"安装本机解锁失败: {LogRedactor.ForException(ex)}");
                return 1;
            }
        }

        private static void PublishProviderDll(string packaged, string installed, Action<string> secureStage,
            Action register)
        {
            var stage = CreateStagePath(installed);
            try
            {
                File.Copy(packaged, stage, false);
                secureStage(stage);
                // Keep the installed file available until permissions and registration are ready.
                register();
                if (File.Exists(installed))
                    File.Replace(stage, installed, null);
                else
                    File.Move(stage, installed);
            }
            finally
            {
                TryDeleteFile(stage);
            }
        }

        /// <summary>
        /// 提权安装进程无法拿到主界面内存中的密码，改从已保存的配置中读取并重存凭据，
        /// 避免“组件已安装但凭据未保存”；失败只记录不打印任何账户/密码内容。
        /// </summary>
        private static void SaveConfiguredCredentialAfterElevation()
        {
            try
            {
                var settings = ConfigService.Instance.LoadSettings();
                if (!settings.UseLocalUnlock) return;
                RemoteSecrets secrets;
                if (!ConfigService.Instance.TryLoadRemoteSecrets(out secrets)) return;
                if (string.IsNullOrEmpty(secrets.ServerUsername) || string.IsNullOrEmpty(secrets.ServerPassword)) return;
                if (!SaveCredential(secrets.ServerUsername, secrets.ServerPassword))
                    LogHelper.WriteLine("本机解锁组件已安装，但凭据未能保存，请以管理员身份重新填写 Windows 密码");
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine("安装后保存本机解锁凭据失败: " + ex.GetType().Name);
            }
        }

        /// <summary>
        /// Provider 源文件信任判定：必须位于程序 BaseDirectory 的直接子文件、位于受信任安装根、
        /// 非重解析点，且通过 IpcSecurity.IsTrustedAdminFile（管理员属主、无普通用户写权限）。
        /// </summary>
        internal static bool IsTrustedProviderSource(string providerPath)
        {
            return IsTrustedProviderSourceCore(providerPath, AppDomain.CurrentDomain.BaseDirectory, ProviderDllName);
        }

        private static string FindProviderDll()
        {
            // 只使用程序自身目录中的 Provider；不再回退到源码树 bin 目录（Release 不编译任何开发回退）。
            return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, ProviderDllName);
        }

        private static bool DeleteFileForUninstall(string path)
        {
            string reason;
            if (IpcSecurity.TryDeleteFileNoFollow(path, out reason)) return true;
            LogHelper.WriteLine($"卸载时未能移除文件 {path}: {reason}");
            return false;
        }

        private static bool IsCredentialDataFile(string path)
        {
            return UnlockMaintenancePolicy.IsCredentialDataFile(path);
        }

        /// <summary>
        /// 管理员启动时的数据目录维护：仅在目录已存在时收紧容器 ACL 并迁移/清理旧版文件；
        /// 可重复执行；非管理员或目录不存在时跳过且不创建目录。凭据/熵文件失败按 fail-closed 记录。
        /// </summary>
        public static void HardenDataDirectoryOnStartup()
        {
            try
            {
                if (!UnlockMaintenancePolicy.ShouldHardenExistingDataDirectory(IsAdministrator(), Directory.Exists(DataDir)))
                    return;
                HardenDataDirectory(DataDir);
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine("启动时收紧/迁移本机解锁数据目录失败: " + LogRedactor.ForException(ex));
            }
        }

        /// <summary>
        /// 旧版升级迁移：目录收紧为管理员独占；已有文件若属主可信（SYSTEM/Administrators）且非重解析，
        /// 设置受保护管理员独占 DACL 并复验（旧版宽松 DACL 不再被接受）；其余不可信文件不授予信任，
        /// 改为不跟随重解析点的安全删除。凭据文件删除失败时 fail-closed（先完成其他文件清理再抛出），
        /// 非凭据旧文件失败仅记录不阻断安装。
        /// </summary>
        private static void HardenDataDirectory(string path)
        {
            IpcSecurity.EnsureAdminOnlyDirectory(path);

            UnauthorizedAccessException credentialFailure = null;
            foreach (var file in Directory.GetFiles(path))
            {
                try
                {
                    MigrateLegacyDataFile(file);
                }
                catch (UnauthorizedAccessException ex)
                {
                    if (credentialFailure == null) credentialFailure = ex;
                    else LogHelper.WriteLine("处理旧版凭据文件失败: " + LogRedactor.ForException(ex));
                }
            }
            if (credentialFailure != null) throw credentialFailure;
        }

        private static void MigrateLegacyDataFile(string path)
        {
            bool removed;
            string reason;
            bool migrated = IpcSecurity.TryHardenOrRemoveLegacyFile(path, out removed, out reason);
            switch (UnlockMaintenancePolicy.ClassifyLegacyFileResult(path, migrated, removed))
            {
                case LegacyDataFileOutcome.TightenedTrustedFile:
                    LogHelper.WriteLine("已收紧旧版文件为管理员独占: " + path);
                    return;
                case LegacyDataFileOutcome.RemovedUntrustedFile:
                    if (IsCredentialDataFile(path))
                        LogHelper.WriteLine("已移除不可信本机解锁凭据文件，需要重新填写 Windows 密码: " + path + " (" + reason + ")");
                    else
                        LogHelper.WriteLine("已移除不可信旧版 IPC/日志文件: " + path + " (" + reason + ")");
                    return;
                default:
                    LogHelper.WriteLine($"处理旧版文件失败 {path}: {reason}");
                    if (IsCredentialDataFile(path))
                        throw new UnauthorizedAccessException(
                            "无法安全收紧或移除本机解锁凭据文件，请管理员清理后重新填写 Windows 密码: " + reason);
                    // 非凭据旧文件处理失败只记录，不阻断升级；Provider/Channel 运行时仍 fail-closed 拒绝不可信文件。
                    return;
            }
        }

        private static string GetSecureDllPath()
        {
            return Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "UnlockServer",
                ProviderDllName);
        }

        private static void ProtectDllAcl(string filePath)
        {
            if (!IpcSecurity.IsUnderTrustedInstallRoot(filePath))
            {
                LogHelper.WriteLine("凭据提供程序不在受信任安装目录: " + filePath);
                throw new UnauthorizedAccessException("凭据提供程序不在受信任安装目录，拒绝设置权限");
            }
            HardenInstallDirectory(Path.GetDirectoryName(filePath));
            string reason;
            if (!IpcSecurity.IsTrustedAdminFile(filePath, out reason))
            {
                LogHelper.WriteLine($"拒绝设置不可信凭据提供程序文件权限 {filePath}: {reason}");
                throw new UnauthorizedAccessException("凭据提供程序文件不可信: " + reason);
            }
            IpcSecurity.RestrictFileToAdmins(filePath);
            if (!IpcSecurity.IsTrustedAdminFile(filePath, out reason))
            {
                LogHelper.WriteLine($"凭据提供程序文件权限收紧后校验失败 {filePath}: {reason}");
                throw new UnauthorizedAccessException("凭据提供程序文件权限收紧后校验失败: " + reason);
            }
        }

        /// <summary>
        /// 安装目录保留 Users 只读执行（LogonUI 加载 Provider 所需），SYSTEM/Administrators 完全控制，
        /// 拒绝重解析点与非受信任安装位置。
        /// </summary>
        private static void HardenInstallDirectory(string directory)
        {
            if (string.IsNullOrEmpty(directory) || !IpcSecurity.IsUnderTrustedInstallRoot(directory))
                throw new UnauthorizedAccessException("凭据提供程序安装目录不在受信任安装目录");

            var info = new DirectoryInfo(directory);
            if (!info.Exists) throw new DirectoryNotFoundException("凭据提供程序安装目录不存在");
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException("拒绝重解析点安装目录: " + directory);

            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            info.SetAccessControl(security);

            if (!IpcSecurity.IsUnderTrustedInstallRoot(directory))
                throw new UnauthorizedAccessException("安装目录权限收紧后校验失败: " + directory);
            if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new UnauthorizedAccessException("安装目录是重解析点: " + directory);

            var applied = info.GetAccessControl();
            if (!applied.AreAccessRulesProtected)
                throw new UnauthorizedAccessException("安装目录 DACL 未受保护");

            const FileSystemRights dangerous = FileSystemRights.Write | FileSystemRights.Modify |
                FileSystemRights.FullControl | FileSystemRights.Delete |
                FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions |
                FileSystemRights.TakeOwnership | FileSystemRights.AppendData |
                FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories |
                FileSystemRights.WriteAttributes | FileSystemRights.WriteExtendedAttributes;
            bool usersReadExecute = false;
            bool systemFull = false;
            bool adminsFull = false;
            foreach (FileSystemAccessRule rule in applied.GetAccessRules(true, true, typeof(System.Security.Principal.SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                var sid = rule.IdentityReference as System.Security.Principal.SecurityIdentifier;
                if (sid == null) throw new UnauthorizedAccessException("安装目录 DACL 含未知 SID");
                if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid))
                {
                    if ((rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl)
                        systemFull = true;
                    continue;
                }
                if (sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                {
                    if ((rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl)
                        adminsFull = true;
                    continue;
                }
                if (sid.IsWellKnown(WellKnownSidType.BuiltinUsersSid))
                {
                    if ((rule.FileSystemRights & dangerous) != 0)
                        throw new UnauthorizedAccessException("安装目录 Users 含写权限");
                    if ((rule.FileSystemRights & FileSystemRights.ReadAndExecute) == FileSystemRights.ReadAndExecute)
                        usersReadExecute = true;
                    continue;
                }
                throw new UnauthorizedAccessException("安装目录 DACL 含非预期 SID: " + sid.Value);
            }
            if (!systemFull || !adminsFull || !usersReadExecute)
                throw new UnauthorizedAccessException("安装目录 DACL 缺少预期权限");
        }

        private static bool RemoveLegacyProviderKey()
            => TryDeleteRegistryTree(RegistryHive.LocalMachine, ProviderRegistryPath + ProviderGuid.Trim('{', '}'));

        private static bool TryDeleteRegistryTree(RegistryHive hive, string path)
        {
            try
            {
                using (var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64))
                    root.DeleteSubKeyTree(path, false);
                return true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"删除注册项失败 {path}: {ex.Message}");
                return false;
            }
        }

        private static void RegisterProvider(string dllPath)
        {
            using (var classes = RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot, RegistryView.Registry64))
            using (var clsid = classes.CreateSubKey(ProviderComKey))
            {
                clsid.SetValue(null, "UnlockServer Credential Provider");
                using (var inproc = clsid.CreateSubKey("InprocServer32"))
                {
                    inproc.SetValue(null, dllPath);
                    inproc.SetValue("ThreadingModel", "Apartment");
                }
            }

            using (var lm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var cp = lm.CreateSubKey(ProviderRegistryPath + ProviderGuid))
            {
                cp.SetValue(null, "UnlockServer");
            }
        }

        private enum AuthenticodeState
        {
            UnsignedOrUnavailable,
            Valid,
            Invalid
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WinTrustFileInfo
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WinTrustData
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData;
            public IntPtr pSIPClientData;
            public uint dwUIChoice;
            public uint fdwRevocationChecks;
            public uint dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData;
            public IntPtr pwszURLReference;
            public uint dwProvFlags;
            public uint dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WinTrustData pWVTData);

        /// <summary>
        /// 优先使用 WinVerifyTrust 校验 Provider 的 Authenticode 签名：
        /// 签名有效返回 Valid；未签名/无签名提供者返回 UnsignedOrUnavailable（当前未签名发布以目录 ACL + 哈希基线继续，不冒充已签名）；
        /// 已签名但校验失败返回 Invalid，由安装流程拒绝。
        /// </summary>
        private static AuthenticodeState VerifyAuthenticodeSignature(string path)
        {
            IntPtr fileInfoPtr = IntPtr.Zero;
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            WinTrustData data = new WinTrustData();
            bool stateOpened = false;
            try
            {
                var fileInfo = new WinTrustFileInfo
                {
                    cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustFileInfo)),
                    pcwszFilePath = path,
                    hFile = IntPtr.Zero,
                    pgKnownSubject = IntPtr.Zero
                };
                fileInfoPtr = Marshal.AllocCoTaskMem(Marshal.SizeOf(typeof(WinTrustFileInfo)));
                Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);

                data.cbStruct = (uint)Marshal.SizeOf(typeof(WinTrustData));
                data.dwUIChoice = 2; // WTD_UI_NONE
                data.fdwRevocationChecks = 0; // WTD_REVOKE_NONE
                data.dwUnionChoice = 1; // WTD_CHOICE_FILE
                data.pFile = fileInfoPtr;
                data.dwStateAction = 1; // WTD_STATEACTION_VERIFY
                data.dwProvFlags = 0x00001000; // WTD_CACHE_ONLY_URL_RETRIEVAL
                stateOpened = true;
                int result = WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                data.dwStateAction = 2; // WTD_STATEACTION_CLOSE
                WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                stateOpened = false;

                if (result == 0) return AuthenticodeState.Valid;
                uint hr = unchecked((uint)result);
                // TRUST_E_NOSIGNATURE / TRUST_E_SUBJECT_FORM_NOT_TRUSTED / TRUST_E_PROVIDER_UNKNOWN
                if (hr == 0x800B0100u || hr == 0x800B0004u || hr == 0x800B0001u)
                    return AuthenticodeState.UnsignedOrUnavailable;
                return AuthenticodeState.Invalid;
            }
            catch
            {
                return AuthenticodeState.UnsignedOrUnavailable;
            }
            finally
            {
                if (stateOpened)
                {
                    try
                    {
                        data.dwStateAction = 2;
                        WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                    }
                    catch { }
                }
                if (fileInfoPtr != IntPtr.Zero)
                    Marshal.FreeCoTaskMem(fileInfoPtr);
            }
        }
    }
}
