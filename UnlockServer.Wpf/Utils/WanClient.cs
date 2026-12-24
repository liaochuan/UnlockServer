using System;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Threading;
using UnlockServer.Services;

namespace UnlockServer
{
    /// <summary>
    /// 远程解锁客户端
    /// </summary>
    internal class WanClient
    {
        private static string ip = "127.0.0.1";
        private static int port = -1;
        private static bool hasCredentials = false;
        private static string tlsSpkiPinSha256 = "";
        private static RemoteProtocolMode remoteProtocolMode = RemoteProtocolMode.Legacy;

        #region Win32 API

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool LockWorkStation();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr OpenInputDesktop(uint dwFlags, bool fInherit, uint dwDesiredAccess);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool CloseDesktop(IntPtr hDesktop);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool GetUserObjectInformation(IntPtr hObj, int nIndex, char[] pvInfo, int nLength, out int lpnLengthNeeded);

        [DllImport("Wtsapi32.dll", CharSet = CharSet.Unicode)]
        public static extern bool WTSQuerySessionInformationW(IntPtr hServer, uint SessionId, WTS_INFO_CLASS WTSInfoClass, ref IntPtr ppBuffer, ref uint pBytesReturned);

        [DllImport("Wtsapi32.dll", CharSet = CharSet.Unicode)]
        public static extern void WTSFreeMemory(IntPtr pMemory);

        [DllImport("Kernel32.dll", CharSet = CharSet.Unicode)]
        public static extern uint WTSGetActiveConsoleSessionId();

        #endregion

        #region 枚举和结构体

        public enum WTS_INFO_CLASS
        {
            WTSInitialProgram,
            WTSApplicationName,
            WTSWorkingDirectory,
            WTSOEMId,
            WTSSessionId,
            WTSUserName,
            WTSWinStationName,
            WTSDomainName,
            WTSConnectState,
            WTSClientBuildNumber,
            WTSClientName,
            WTSClientDirectory,
            WTSClientProductId,
            WTSClientHardwareId,
            WTSClientAddress,
            WTSClientDisplay,
            WTSClientProtocolType,
            WTSIdleTime,
            WTSLogonTime,
            WTSIncomingBytes,
            WTSOutgoingBytes,
            WTSIncomingFrames,
            WTSOutgoingFrames,
            WTSClientInfo,
            WTSSessionInfo,
            WTSSessionInfoEx,
            WTSConfigInfo,
            WTSValidationInfo,
            WTSSessionAddressV4,
            WTSIsRemoteSession
        }

        public enum WTS_CONNECTSTATE_CLASS
        {
            WTSActive,
            WTSConnected,
            WTSConnectQuery,
            WTSShadow,
            WTSDisconnected,
            WTSIdle,
            WTSListen,
            WTSReset,
            WTSDown,
            WTSInit,
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct WTSINFOEXW
        {
            public int Level;
            public WTSINFOEX_LEVEL_W Data;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct WTSINFOEX_LEVEL_W
        {
            public WTSINFOEX_LEVEL1_W WTSInfoExLevel1;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct WTSINFOEX_LEVEL1_W
        {
            public int SessionId;
            public WTS_CONNECTSTATE_CLASS SessionState;
            public int SessionFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 33)]
            public string WinStationName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 21)]
            public string UserName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 18)]
            public string DomainName;
            public LARGE_INTEGER LogonTime;
            public LARGE_INTEGER ConnectTime;
            public LARGE_INTEGER DisconnectTime;
            public LARGE_INTEGER LastInputTime;
            public LARGE_INTEGER CurrentTime;
            public uint IncomingBytes;
            public uint OutgoingBytes;
            public uint IncomingFrames;
            public uint OutgoingFrames;
            public uint IncomingCompressedBytes;
            public uint OutgoingCompressedBytes;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct LARGE_INTEGER
        {
            [FieldOffset(0)]
            uint LowPart;
            [FieldOffset(4)]
            int HighPart;
            [FieldOffset(0)]
            long QuadPart;
        }

        #endregion

        /// <summary>
        /// 检查配置是否有效
        /// </summary>
        public static bool isConfigVal()
        {
            return !string.IsNullOrEmpty(ip) && port > 0 && hasCredentials;
        }

        internal static bool IsRemoteUnlockConfigured(string host, int port, string username, string password) =>
            port > 0 && !string.IsNullOrEmpty(host) &&
            !string.IsNullOrEmpty(username) && !string.IsNullOrEmpty(password);

        /// <summary>
        /// 仅探测解锁服务端口并完成 TLS 证书校验，不发送凭据。
        /// </summary>
        public static bool TestServer(out string message)
        {
            try
            {
                reloadConfig();
                if (string.IsNullOrEmpty(ip) || port <= 0)
                {
                    message = "请先填写服务器地址和端口";
                    return false;
                }

                string error;
                if (!SslTcpClient.TestTls(ip, port, tlsSpkiPinSha256, out error))
                {
                    message = "TLS 校验失败: " + (string.IsNullOrEmpty(error) ? "无法建立安全连接" : error);
                    return false;
                }

                message = string.IsNullOrEmpty(tlsSpkiPinSha256)
                    ? "TLS 校验通过"
                    : "TLS 校验通过（已使用证书固定）";
                return true;
            }
            catch (Exception)
            {
                message = "连接失败";
                return false;
            }
        }

        /// <summary>
        /// 重新加载配置：非敏感项读 INI，远程凭据与 TLS pin 读 SecretStore；
        /// 密码仅在内存中短暂读取，不保存到静态字段或日志。
        /// </summary>
        public static void reloadConfig()
        {
            try
            {
                ip = OperateIniFile.ReadIniString("setting", "ip", ip);
                if (!int.TryParse(OperateIniFile.ReadIniString("setting", "pt", "2084"), out int loadedPort))
                    loadedPort = 0;
                port = loadedPort;

                var secrets = new SecretStore().Load();
                hasCredentials = !string.IsNullOrEmpty(secrets.ServerUsername) &&
                    !string.IsNullOrEmpty(secrets.ServerPassword);
                tlsSpkiPinSha256 = (secrets.TlsSpkiPinSha256 ?? "").Trim();
                remoteProtocolMode = RemoteUnlockProtocol.ParseMode(
                    OperateIniFile.ReadIniString("setting", "protocolmode", RemoteUnlockProtocol.LegacyModeSetting));
            }
            catch (Exception ex)
            {
                hasCredentials = false;
                port = 0;
                tlsSpkiPinSha256 = "";
                remoteProtocolMode = RemoteProtocolMode.Legacy;
                LogHelper.WriteLine($"重新加载配置失败: {ex.GetType().Name}");
            }
        }

        /// <summary>
        /// 尝试远程解锁。返回值表示是否已配置并发起尝试，ok 为解锁结果，error 为通用失败原因。
        /// </summary>
        public static bool TryUnlockRemote(out bool ok, out string error, CancellationToken cancellation = default)
        {
            ok = false;
            error = null;
            if (cancellation.IsCancellationRequested)
            {
                error = "远程解锁已取消";
                return false;
            }
            if (!isConfigVal())
            {
                error = "远程解锁未配置";
                return false;
            }
            try
            {
                if (string.IsNullOrEmpty(ip) || port <= 0 || !hasCredentials)
                {
                    error = "远程解锁未配置";
                    return false;
                }
                var secrets = new SecretStore().Load();
                string loadedUsername = secrets.ServerUsername ?? "";
                string loadedPassword = secrets.ServerPassword ?? "";
                if (string.IsNullOrEmpty(loadedUsername) || string.IsNullOrEmpty(loadedPassword))
                {
                    error = "远程解锁配置不完整";
                    return false;
                }
                ok = UnlockPc(ip, port, loadedUsername, loadedPassword, cancellation);
                loadedPassword = null;
                if (cancellation.IsCancellationRequested)
                {
                    ok = false;
                    error = "远程解锁已取消";
                    return false;
                }
                if (!ok) error = "远程解锁失败";
                return true;
            }
            catch (Exception)
            {
                error = "远程解锁失败: 读取配置异常";
                LogHelper.WriteLine("解锁电脑失败: 读取配置异常");
                return false;
            }
        }

        /// <summary>
        /// 解锁电脑
        /// </summary>
        public static bool UnlockPc(CancellationToken cancellation = default)
        {
            TryUnlockRemote(out var ok, out _, cancellation);
            return ok;
        }

        /// <summary>
        /// 解锁电脑（带参数）。
        /// RemoteProtocolMode 为 legacy（默认）时兼容旧服务端，保留本地会话判定；
        /// 为 v2 时必须校验响应 nonce/ts/ok，且不参考本地会话状态，失败不降级。
        /// </summary>
        public static bool UnlockPc(string ip, int port, string username, string pwd, CancellationToken cancellation = default)
        {
            return RemoteUnlockProtocol.ExecuteUnlock(remoteProtocolMode, ip, port, username, pwd,
                tlsSpkiPinSha256, IsSessionLocked, out _, cancellation);
        }

        /// <summary>
        /// 锁定电脑
        /// </summary>
        public static bool LockPc()
        {
#if DEBUG
            LogHelper.WriteLine("调用锁定设备功能");
#endif
            if (LockWorkStation()) return true;
            LogHelper.WriteLine($"Windows 未接受锁屏请求，错误码: {Marshal.GetLastWin32Error()}");
            return false;
        }

        /// <summary>
        /// 检查会话是否已锁定
        /// </summary>
        public static uint CurrentSessionId => (uint)Process.GetCurrentProcess().SessionId;

        public static bool IsSessionLocked() => QueryCurrentSessionLocked() ?? false;

        internal static bool? QueryCurrentSessionLocked() => QuerySessionLocked(CurrentSessionId);

        internal static bool? QuerySessionLocked(uint sessionId)
        {
            if (sessionId == uint.MaxValue) return null;
            // 输入桌面属于当前进程，绝不能拿远程桌面的 Default 推断另一会话已解锁。
            if (sessionId == CurrentSessionId)
            {
                try
                {
                    if (TryGetInputDesktopName(out var name))
                    {
                        if (name.Equals("Winlogon", StringComparison.OrdinalIgnoreCase) ||
                            name.Equals("Disconnect", StringComparison.OrdinalIgnoreCase)) return true;
                        if (name.Equals("Default", StringComparison.OrdinalIgnoreCase)) return false;
                    }
                }
                catch { }
            }

            IntPtr infoBuffer = IntPtr.Zero;
            uint bytes = 0;
            try
            {
                if (!WTSQuerySessionInformationW(IntPtr.Zero, sessionId, WTS_INFO_CLASS.WTSSessionInfoEx,
                    ref infoBuffer, ref bytes) || infoBuffer == IntPtr.Zero || bytes < Marshal.SizeOf(typeof(WTSINFOEXW)))
                    return null;
                var info = Marshal.PtrToStructure<WTSINFOEXW>(infoBuffer);
                if (info.Level != 1) return null;
                var flags = info.Data.WTSInfoExLevel1.SessionFlags;
                if (flags == 0) return true;
                if (flags == 1) return false;
            }
            catch (Exception ex) { LogHelper.WriteLine($"检查会话 {sessionId} 锁定状态失败: {LogRedactor.ForException(ex)}"); }
            finally { if (infoBuffer != IntPtr.Zero) WTSFreeMemory(infoBuffer); }
            return null;
        }

        private static bool TryGetInputDesktopName(out string name)
        {
            name = null;
            const uint DESKTOP_READOBJECTS = 0x0001;
            const int UOI_NAME = 2;
            var h = OpenInputDesktop(0, false, DESKTOP_READOBJECTS);
            if (h == IntPtr.Zero) return false;
            try
            {
                var buffer = new char[256];
                if (!GetUserObjectInformation(h, UOI_NAME, buffer, buffer.Length * 2, out _))
                    return false;
                name = new string(buffer).TrimEnd('\0');
                return !string.IsNullOrEmpty(name);
            }
            finally
            {
                CloseDesktop(h);
            }
        }
    }
}

