using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using UnlockServer.Models;

// This project deliberately replaces OS/UI side effects, not the production
// UnlockManager / DeviceListViewModel logic under test.
namespace Microsoft.Win32
{
    public enum SessionSwitchReason
    {
        SessionLogon,
        SessionUnlock,
        SessionLock,
        ConsoleConnect,
        ConsoleDisconnect,
        RemoteConnect,
        RemoteDisconnect,
        SessionLogoff
    }
    public class SessionSwitchEventArgs : EventArgs
    {
        public SessionSwitchReason Reason { get; private set; }
        public SessionSwitchEventArgs(SessionSwitchReason reason) { Reason = reason; }
    }
    public static class SystemEvents
    {
        public static event EventHandler<SessionSwitchEventArgs> SessionSwitch;
        public static void Raise(SessionSwitchReason reason)
        {
            var handler = SessionSwitch;
            if (handler != null) handler(null, new SessionSwitchEventArgs(reason));
        }
    }
}
namespace System.Windows
{
    public class Application
    {
        public static Application Current { get; } = new Application();
        public Threading.Dispatcher Dispatcher { get; } = new Threading.Dispatcher();
    }
}
namespace System.Windows.Threading
{
    public class Dispatcher
    {
        private readonly Queue<Action> queue = new Queue<Action>();
        public object BeginInvoke(Action action)
        {
            lock (queue) queue.Enqueue(action);
            return null;
        }
        public bool HasAccess { get; set; } = true;
        public bool CheckAccess() => HasAccess;
        public void Drain()
        {
            while (true)
            {
                Action action;
                lock (queue) { if (queue.Count == 0) return; action = queue.Dequeue(); }
                action();
            }
        }
    }
    public class DispatcherTimer
    {
        public TimeSpan Interval { get; set; }
        public event EventHandler Tick;
        public void Start() { }
        public void Stop() { }
    }
}
namespace System.Windows.Input
{
    public static class CommandManager
    {
        public static event EventHandler RequerySuggested;
        public static void InvalidateRequerySuggested() { }
    }
}
namespace InTheHand.Net.Bluetooth
{
    public class BluetoothRadio { public static BluetoothRadio Default { get; } = new BluetoothRadio(); }
}
namespace UnlockServer
{
#if REGRESSION_TESTS
    // Test-only IsTrustedAdminFile stand-in for the regression project.
    // Production builds use the real implementation in IpcSecurity.cs. This
    // double trusts only files under the regression test temp directories
    // (Path.GetTempPath()/unlock-regression-*), never arbitrary files owned by
    // the current non-admin user.
    public static partial class IpcSecurity
    {
        // 测试可标记某些路径为“当前普通用户属主/不可信”，用于验证调用方真正检查了信任结果。
        // 返回 null 表示仍按回归临时目录规则判断，返回原因表示拒绝。
        internal static Func<string, string> TestTrustDecision;

        public static bool IsTrustedAdminFile(string path, out string reason)
        {
            reason = "";
            try
            {
                if (string.IsNullOrWhiteSpace(path)) { reason = "路径为空"; return false; }
                var full = Path.GetFullPath(path);
                var tempRoot = Path.GetFullPath(Path.GetTempPath()).TrimEnd(
                    Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
                if (!full.StartsWith(tempRoot + "unlock-regression-", StringComparison.OrdinalIgnoreCase))
                {
                    reason = "测试替身只信任回归测试临时目录";
                    return false;
                }
                var decision = TestTrustDecision;
                if (decision != null)
                {
                    var overrideReason = decision(full);
                    if (overrideReason != null) { reason = overrideReason; return false; }
                }
                if (!File.Exists(full)) { reason = "文件不存在"; return false; }
                var attrs = File.GetAttributes(full);
                if ((attrs & FileAttributes.ReparsePoint) != 0) { reason = "重解析点"; return false; }
                if ((attrs & FileAttributes.Directory) != 0) { reason = "是目录而不是文件"; return false; }
                return true;
            }
            catch (Exception ex)
            {
                reason = ex.GetType().Name;
                return false;
            }
        }
    }
#endif
    public static class BluetoothDiscover
    {
        // Mirrors production MAC normalization (uppercase) so tests catch logical phone addresses
        // accidentally being normalized instead of preserved verbatim.
        public static string NormalizeAddress(string address) => address?.Trim().ToUpperInvariant();
    }
    public static class LogHelper
    {
        public static readonly List<string> Lines = new List<string>();
        public static void WriteLine(string message) { lock (Lines) Lines.Add(message ?? ""); }
    }
    public static class WanClient
    {
        public static int Locks, Unlocks, LockThread;
        public static Func<CancellationToken, bool> RemoteUnlock;
        public static bool? SessionLocked;
        public static Func<bool> LockRequest;
        public static uint CurrentSessionId = 7;
        public static bool IsConfigValid = true;
        public static bool UnlockResult = true;
        public static string UnlockError;
        public static bool IsSessionLocked() => QueryCurrentSessionLocked() ?? false;
        internal static bool? QueryCurrentSessionLocked() => SessionLocked;
        public static bool LockPc()
        {
            Locks++;
            LockThread = Environment.CurrentManagedThreadId;
            return LockRequest?.Invoke() ?? true;
        }
        public static bool TryUnlockRemote(out bool ok, out string error, CancellationToken cancellation = default)
        {
            Unlocks++;
            ok = RemoteUnlock != null ? RemoteUnlock(cancellation) : UnlockResult;
            error = ok ? null : (UnlockError ?? "synthetic remote unlock failure");
            return true;
        }
        public static bool UnlockPc(CancellationToken cancellation = default)
        {
            Unlocks++;
            return RemoteUnlock?.Invoke(cancellation) ?? UnlockResult;
        }
        public static bool isConfigVal() => IsConfigValid;
    }
    public static partial class LocalUnlock
    {
        // Only used by the linked credential logic; tests never resolve a real account.
        public static void ResolveIdentity(string usernameOverride, out string domain, out string username, out string sid)
        {
            domain = ".";
            username = string.IsNullOrWhiteSpace(usernameOverride) ? "synthetic-user" : usernameOverride;
            sid = "";
        }
        public static bool ClickUnlock, Available, UnlockResult = true;
        public static uint ClickSession = 7;
        public static Guid ClickId;
        public static Guid? HintClickId;
        public static uint? RequestedSession, HintSession;
        public static string Hint;
        public static int Requests;
        public static Func<uint?, CancellationToken, bool> LocalRequest;
        public static bool CanUnlock() => Available;
        public static bool RequestUnlock(uint? targetSession = null, CancellationToken cancellation = default)
        {
            Requests++;
            RequestedSession = targetSession;
            return LocalRequest?.Invoke(targetSession, cancellation) ?? UnlockResult;
        }
        public static bool ConsumeUnlockNow(out uint sessionId, out Guid clickId)
        {
            sessionId = ClickSession;
            clickId = ClickId;
            var result = ClickUnlock; ClickUnlock = false; return result;
        }
        public static bool ConsumeUnlockCancel() => false;
        public static bool PresenceLocked, PresencePresent;
        public static void ClearUnlockHint() { }
        public static void UpdatePresence(bool authorized, bool present)
        {
            PresenceLocked = authorized;
            PresencePresent = authorized && present;
        }
        public static void ClearPresence()
        {
            PresenceLocked = false;
            PresencePresent = false;
        }
        public static void WriteUnlockHint(string hint, uint? sessionId = null) { Hint = hint; HintSession = sessionId; }
        public static void WriteUnlockHint(string hint, uint sessionId, Guid clickId)
        {
            Hint = hint;
            HintSession = sessionId;
            HintClickId = clickId;
        }
        public static void ClearUnlockWarn() { }
        public static void WriteUnlockWarn(int seconds) { }
    }
}
namespace UnlockServer.Views
{
    public static class MessageDialog
    {
        public static void ShowError(string text) => throw new Exception(text);
        public static void ShowWarning(string text) => throw new Exception(text);
        public static void ShowInfo(string text) => throw new Exception(text);
        public static void ShowSuccess(string text) => throw new Exception(text);
    }
    public class ActionToast
    {
        public static readonly ActionToast Empty = new ActionToast();
        public Action Cancel, Timeout;
        public bool Dismissed;
        public void Dismiss() { Dismissed = true; }
    }
    public static class ToastService
    {
        public static ActionToast Last;
        public static void Show(string text) { }
        public static ActionToast ShowAction(string title, string hint, int seconds, Action cancel, Action timeout)
        {
            return Last = new ActionToast { Cancel = cancel, Timeout = timeout };
        }
    }
}
namespace UnlockServer.Services
{
    public class BluetoothService
    {
        public static BluetoothService Shared { get; } = new BluetoothService();
        public readonly List<BluetoothDeviceModel> Devices = new List<BluetoothDeviceModel>();
        public readonly HashSet<string> Maintained = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public int Users, BluetoothType, ScanSilenceSeconds;
        public bool Stall, IsRefreshing, Connected;
        public int ReloadPhoneKeysCalls;
        public bool AllowLegacyPhoneBeacon;
        public bool PhoneKeyLoadFailed { get; set; }
        public bool IsScanning => Users > 0;
        public void AddScanUser(bool discovery = false) { Users++; }
        public void RemoveScanUser(bool discovery = false) { Users--; }
        public void PinAddresses(IEnumerable<string> addresses) { }
        public void SetMaintainedAddresses(IEnumerable<string> addresses)
        {
            Maintained.Clear();
            if (addresses != null)
                foreach (var address in addresses)
                {
                    if (IsLogicalOrVirtual(address)) continue;
                    Maintained.Add(address);
                }
        }
        private static bool IsLogicalOrVirtual(string address)
        {
            if (string.IsNullOrEmpty(address)) return false;
            if (address.StartsWith("phone:", StringComparison.OrdinalIgnoreCase)) return true;
            return address.StartsWith("02:55:4C", StringComparison.OrdinalIgnoreCase) ||
                address.StartsWith("02:55:4c", StringComparison.OrdinalIgnoreCase);
        }
        public void ReloadPhoneKeys() { ReloadPhoneKeysCalls++; }
        public bool IsAddressConnected(string address) => Connected;
        public bool LooksLikeScanStall() => Stall && !Connected;
        public List<BluetoothDeviceModel> GetDevices() => new List<BluetoothDeviceModel>(Devices);
        public void RestartWatchers(string reason) { }
        public void NotifySessionLocked() { }
        public void NotifySessionUnlocked() { }
        public BluetoothDeviceModel AddManualDevice(string address, string name = "", int? type = null)
        {
            var device = new BluetoothDeviceModel { Address = address, Name = name, Type = type == 1 ? "Classic" : "BLE" };
            Devices.Add(device);
            return device;
        }
    }
}
