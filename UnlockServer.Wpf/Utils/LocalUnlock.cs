using System;
using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using Microsoft.Win32;

namespace UnlockServer
{
    /// <summary>
    /// 本机解锁：把 Windows 账号交给已注册的凭据提供程序，锁屏界面自动提交。
    /// </summary>
    public static class LocalUnlock
    {
        public const string ProviderGuid = "{A31E8C27-9B14-4F6D-8E52-1C7A9D04E6B3}";
        public const string EventName = "Global\\UnlockServer.UnlockPulse";
        public const string InstallArg = "--install-local-unlock";
        public const string UninstallArg = "--uninstall-local-unlock";

        private static readonly string DataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "UnlockServer");

        private static EventWaitHandle _pulse;

        public static string CredPath => Path.Combine(DataDir, "local.cred");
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
                Directory.CreateDirectory(DataDir);
                WriteAtomic(path, DateTime.UtcNow.AddSeconds(8).Ticks.ToString());
                _lastPresenceTick = now;
                if (!_presenceLogged)
                {
                    _presenceLogged = true;
                    LogHelper.WriteLine("已写入锁屏在场标记，可按 Enter 解锁");
                }
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"写入在场标记失败: {ex.Message}");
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
                if (File.Exists(temp)) File.Delete(temp);
                if (File.Exists(path)) File.Delete(path);
            }
            catch { }
        }

        /// <summary>provider 可能随时读到该文件，先写临时文件再原子替换，避免读到半截。</summary>
        private static void WriteAtomic(string path, string text)
        {
            var temp = path + ".tmp";
            File.WriteAllText(temp, text, Encoding.ASCII);
            if (File.Exists(path))
            {
                try { File.Replace(temp, path, null); }
                catch (IOException) { File.WriteAllText(path, text, Encoding.ASCII); File.Delete(temp); }
            }
            else
            {
                File.Move(temp, path);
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
                using (var lm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                using (var key = lm.OpenSubKey(
                    @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\" + ProviderGuid))
                {
                    return key != null;
                }
            }
            catch
            {
                return false;
            }
        }

        public static bool HasSavedCredential()
        {
            return File.Exists(CredPath);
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
            return "尚未安装本机解锁组件";
        }

        public static void ResolveIdentity(string usernameOverride, out string domain, out string username, out string sid)
        {
            domain = ".";
            username = usernameOverride ?? "";
            sid = "";
            try
            {
                var id = WindowsIdentity.GetCurrent();
                sid = id.User?.Value ?? "";
                var name = id.Name ?? "";

                if (!string.IsNullOrWhiteSpace(usernameOverride) && usernameOverride.IndexOf('\\') > 0)
                {
                    var i = usernameOverride.IndexOf('\\');
                    domain = usernameOverride.Substring(0, i);
                    username = usernameOverride.Substring(i + 1);
                    return;
                }

                var slash = name.IndexOf('\\');
                if (slash > 0)
                {
                    domain = name.Substring(0, slash);
                    if (string.IsNullOrWhiteSpace(username))
                        username = name.Substring(slash + 1);
                }
                else if (string.IsNullOrWhiteSpace(username))
                {
                    username = Environment.UserName;
                }

                if (string.IsNullOrEmpty(domain))
                    domain = ".";
            }
            catch
            {
                if (string.IsNullOrEmpty(username))
                    username = Environment.UserName;
            }
        }

        public static bool SaveCredential(string username, string password)
        {
            try
            {
                Directory.CreateDirectory(DataDir);
                ResolveIdentity(username, out var domain, out var user, out var sid);
                var payload = domain + "\n" + user + "\n" + (password ?? "") + "\n" + sid;
                var bytes = Encoding.UTF8.GetBytes(payload);
                var protectedBytes = ProtectedData.Protect(bytes, null, DataProtectionScope.LocalMachine);
                File.WriteAllBytes(CredPath, protectedBytes);
                LogHelper.WriteLine($"已保存本机解锁凭据: {domain}\\{user}");
                return true;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"保存本机解锁凭据失败: {ex.Message}");
                return false;
            }
        }

        public static EventWaitHandle EnsurePulseEvent()
        {
            if (_pulse != null) return _pulse;
            try
            {
                var sec = new EventWaitHandleSecurity();
                sec.AddAccessRule(new EventWaitHandleAccessRule(
                    new SecurityIdentifier(WellKnownSidType.WorldSid, null),
                    EventWaitHandleRights.FullControl,
                    AccessControlType.Allow));
                bool created;
                _pulse = new EventWaitHandle(false, EventResetMode.AutoReset, EventName, out created, sec);
                LogHelper.WriteLine(created ? "已创建解锁事件" : "已打开解锁事件");
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"创建解锁事件失败: {ex.Message}");
            }
            return _pulse;
        }

        private static void Pulse()
        {
            try { EnsurePulseEvent()?.Set(); }
            catch { }
        }

        public static void WriteUnlockWarn(int seconds)
        {
            try
            {
                Directory.CreateDirectory(DataDir);
                var expiry = DateTime.UtcNow.AddSeconds(seconds > 0 ? seconds : 1).Ticks;
                File.WriteAllText(WarnPath, expiry.ToString(), Encoding.ASCII);
                TryDeleteFile(CancelPath);
                TryDeleteFile(HintPath);
                Pulse();
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"写入解锁提示失败: {ex.Message}");
            }
        }

        public static void ClearUnlockWarn()
        {
            TryDeleteFile(WarnPath);
            Pulse();
        }

        public static bool ConsumeUnlockCancel()
        {
            if (!File.Exists(CancelPath))
                return false;
            TryDeleteFile(CancelPath);
            TryDeleteFile(WarnPath);
            Pulse();
            return true;
        }

        public static bool ConsumeUnlockNow(out uint sessionId)
        {
            // 只接收当前物理控制台上的点击；远程会话不能借本机蓝牙发起登录。
            sessionId = WanClient.WTSGetActiveConsoleSessionId();
            return sessionId != uint.MaxValue && Channel(sessionId).ConsumeClick(DateTime.UtcNow);
        }

        public static void WriteUnlockHint(string code, uint? sessionId = null)
        {
            try
            {
                Directory.CreateDirectory(DataDir);
                File.WriteAllText(Channel(sessionId ?? WanClient.CurrentSessionId).PathFor("hint"), code ?? "", Encoding.ASCII);
                Pulse();
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"写入解锁提示失败: {ex.Message}");
            }
        }

        public static void ClearUnlockHint()
        {
            if (!File.Exists(HintPath))
                return;
            TryDeleteFile(HintPath);
            Pulse();
        }

        public static bool RequestUnlock(uint? targetSessionId = null)
        {
            var sessionId = targetSessionId ?? WanClient.CurrentSessionId;
            try
            {
                if (!CanUnlock() || sessionId == uint.MaxValue) return false;
                if (targetSessionId.HasValue && sessionId != WanClient.WTSGetActiveConsoleSessionId())
                    return false;

                LogHelper.WriteLine($"请求本机解锁：进程会话 {WanClient.CurrentSessionId}，目标会话 {sessionId}");
                var ok = Channel(sessionId).Request(Pulse);
                LogHelper.WriteLine(ok ? $"会话 {sessionId} 已确认解锁" :
                    $"会话 {sessionId} 未确认解锁：认证失败或等待超时；请确认主程序与锁屏组件均已更新并重新加载");
                return ok;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"请求会话 {sessionId} 解锁失败: {ex.Message}");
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
                LogHelper.WriteLine($"提权安装本机解锁失败: {ex.Message}");
                return false;
            }
        }

        public static void EnsureInstalled()
        {
            try
            {
                EnsurePulseEvent();
                if (!IsAdministrator()) return;
                if (!IsProviderRegistered()) return;

                var dll = FindProviderDll();
                if (string.IsNullOrEmpty(dll) || !File.Exists(dll)) return;

                var dest = GetSecureDllPath();
                var needCopy = !File.Exists(dest) || File.GetLastWriteTimeUtc(dll) > File.GetLastWriteTimeUtc(dest);
                if (needCopy)
                    RunElevatedInstall();
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"检查本机解锁组件失败: {ex.Message}");
            }
        }

        public static bool RelaunchElevatedToUninstall()
        {
            if (IsAdministrator())
                return RunElevatedUninstall() == 0 && !IsProviderRegistered();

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
                var p = Process.Start(psi);
                if (p == null) return false;
                p.WaitForExit(60000);
                return p.ExitCode == 0 && !IsProviderRegistered();
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"提权卸载本机解锁失败: {ex.Message}");
                return false;
            }
        }

        public static int RunElevatedUninstall()
        {
            try
            {
                UnregisterProvider();
                RemoveLegacyProviderKey();
                TryDeleteFile(CredPath);
                TryDeleteFile(RequestPath);
                TryDeleteFile(WarnPath);
                TryDeleteFile(CancelPath);
                TryDeleteFile(NowPath);
                TryDeleteFile(HintPath);
                if (Directory.Exists(DataDir))
                {
                    foreach (var file in Directory.GetFiles(DataDir, "unlock.*"))
                    {
                        var parts = Path.GetFileName(file).Split('.');
                        var kind = parts[parts.Length - 1];
                        uint session;
                        if ((parts.Length == 2 || (parts.Length == 3 && uint.TryParse(parts[1], out session))) &&
                            (kind == "req" || kind == "result" || kind == "now" || kind == "warn" || kind == "cancel" || kind == "hint" || kind == "presence"))
                            TryDeleteFile(file);
                    }
                }
                TryDeleteFile(Path.Combine(DataDir, "provider.log"));

                var dest = GetSecureDllPath();
                TryDeleteFile(dest);
                try
                {
                    var dir = Path.GetDirectoryName(dest);
                    if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir) &&
                        Directory.GetFileSystemEntries(dir).Length == 0)
                    {
                        Directory.Delete(dir);
                    }
                }
                catch { }

                LogHelper.WriteLine("本机解锁组件已卸载");
                return 0;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"卸载本机解锁失败: {ex.Message}");
                return 1;
            }
        }

        private static void TryDeleteFile(string path)
        {
            try
            {
                if (File.Exists(path))
                    File.Delete(path);
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"删除失败 {path}: {ex.Message}");
            }
        }

        private static void UnregisterProvider()
        {
            try
            {
                using (var classes = RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot, RegistryView.Registry64))
                    classes.DeleteSubKeyTree(@"CLSID\" + ProviderGuid, false);
            }
            catch { }

            try
            {
                using (var lm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    lm.DeleteSubKeyTree(
                        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\" + ProviderGuid,
                        false);
            }
            catch { }
        }

        public static int RunElevatedInstall()
        {
            try
            {
                var dll = FindProviderDll();
                if (string.IsNullOrEmpty(dll) || !File.Exists(dll))
                {
                    LogHelper.WriteLine("未找到 UnlockServer.Provider.dll，请先编译凭据提供程序。");
                    return 2;
                }

                Directory.CreateDirectory(DataDir);
                HardenDataDirectory(DataDir);

                var dest = GetSecureDllPath();
                Directory.CreateDirectory(Path.GetDirectoryName(dest));
                File.Copy(dll, dest, true);
                ProtectDllAcl(dest);

                RegisterProvider(dest);
                RemoveLegacyProviderKey();
                EnsurePulseEvent();
                LogHelper.WriteLine("本机解锁组件已注册: " + dest);
                return 0;
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"安装本机解锁失败: {ex.Message}");
                return 1;
            }
        }

        private static string FindProviderDll()
        {
            var dir = AppDomain.CurrentDomain.BaseDirectory;
            var candidates = new[]
            {
                Path.Combine(dir, ProviderDllName),
                Path.Combine(dir, "x64", ProviderDllName),
                Path.Combine(dir, "..", "..", "..", "UnlockServer.Provider", "bin", "Debug", ProviderDllName),
                Path.Combine(dir, "..", "..", "..", "UnlockServer.Provider", "bin", "Release", ProviderDllName)
            };
            foreach (var path in candidates)
            {
                var full = Path.GetFullPath(path);
                if (File.Exists(full)) return full;
            }
            return candidates[0];
        }

        // Users 只能在本目录创建文件：不能删除或改写他人文件，
        // 新文件按创建者默认 DACL（属主 + SYSTEM + Administrators）落盘。
        private const FileSystemRights CreateOnlyRights =
            FileSystemRights.CreateFiles | FileSystemRights.CreateDirectories |
            FileSystemRights.Traverse | FileSystemRights.ReadAttributes | FileSystemRights.Synchronize;

        private static readonly SecurityIdentifier SystemSid =
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        private static readonly SecurityIdentifier AdminsSid =
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        private static readonly SecurityIdentifier UsersSid =
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

        /// <summary>
        /// 收紧 IPC 目录：原来 Users 有 Modify（可删除/改名/改写他人文件），
        /// 同机其他用户可借此伪造 unlock.req 或替换结果文件。
        /// </summary>
        private static void HardenDataDirectory(string path)
        {
            var dir = new DirectoryInfo(path);
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(SystemSid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(AdminsSid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(UsersSid, CreateOnlyRights,
                InheritanceFlags.None, PropagationFlags.None, AccessControlType.Allow));
            dir.SetAccessControl(security);

            foreach (var file in Directory.GetFiles(path))
            {
                try { ProtectIpcFile(file); }
                catch (Exception ex) { LogHelper.WriteLine($"收紧文件权限失败 {file}: {ex.Message}"); }
            }
        }

        /// <summary>已有文件改为「属主 + SYSTEM + Administrators」；provider.log 额外给 Users 读，便于诊断。</summary>
        private static void ProtectIpcFile(string path)
        {
            var info = new FileInfo(path);
            var owner = info.GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            var security = new FileSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(SystemSid,
                FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(AdminsSid,
                FileSystemRights.FullControl, AccessControlType.Allow));
            if (owner != null && !owner.Equals(SystemSid) && !owner.Equals(AdminsSid))
                security.AddAccessRule(new FileSystemAccessRule(owner,
                    FileSystemRights.FullControl, AccessControlType.Allow));
            if (string.Equals(Path.GetFileName(path), "provider.log", StringComparison.OrdinalIgnoreCase))
                security.AddAccessRule(new FileSystemAccessRule(UsersSid,
                    FileSystemRights.Read, AccessControlType.Allow));
            info.SetAccessControl(security);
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
            var file = new FileInfo(filePath);
            var acl = file.GetAccessControl();
            acl.SetAccessRuleProtection(true, false);
            acl.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                FileSystemRights.FullControl, AccessControlType.Allow));
            acl.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                FileSystemRights.FullControl, AccessControlType.Allow));
            acl.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            file.SetAccessControl(acl);

            var dir = file.Directory;
            if (dir != null)
            {
                var dirAcl = dir.GetAccessControl();
                dirAcl.SetAccessRuleProtection(true, false);
                dirAcl.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                dirAcl.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                dirAcl.AddAccessRule(new FileSystemAccessRule(
                    new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                    FileSystemRights.ReadAndExecute,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
                dir.SetAccessControl(dirAcl);
            }
        }

        private static void RemoveLegacyProviderKey()
        {
            try
            {
                var bare = ProviderGuid.Trim('{', '}');
                using (var lm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
                    lm.DeleteSubKeyTree(
                        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\" + bare, false);
            }
            catch { }
        }

        private static void RegisterProvider(string dllPath)
        {
            using (var classes = RegistryKey.OpenBaseKey(RegistryHive.ClassesRoot, RegistryView.Registry64))
            using (var clsid = classes.CreateSubKey(@"CLSID\" + ProviderGuid))
            {
                clsid.SetValue(null, "UnlockServer Credential Provider");
                using (var inproc = clsid.CreateSubKey("InprocServer32"))
                {
                    inproc.SetValue(null, dllPath);
                    inproc.SetValue("ThreadingModel", "Apartment");
                }
            }

            using (var lm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64))
            using (var cp = lm.CreateSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\" + ProviderGuid))
            {
                cp.SetValue(null, "UnlockServer");
            }
        }
    }
}
