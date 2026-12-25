using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using UnlockServer;
using UnlockServer.Models;
using UnlockServer.Services;
using UnlockServer.ViewModels;
using UnlockServer.Views;
using System.Windows;
using Microsoft.Win32;

class Program
{
    const string Address = "AA:BB:CC:DD:EE:FF";
    static readonly BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;
    static void Set(object obj, string name, object value) => obj.GetType().GetField(name, Private).SetValue(obj, value);
    static object Get(object obj, string name) => obj.GetType().GetField(name, Private).GetValue(obj);
    static void Call(object obj, string name) => obj.GetType().GetMethod(name, Private).Invoke(obj, null);
    static void Assert(bool ok, string message) { if (!ok) throw new Exception(message); }
    static void Tick(UnlockManager manager) => Call(manager, "Tick");
    static long SecondsAgo(int seconds) => Stopwatch.GetTimestamp() - seconds * Stopwatch.Frequency;
    static void FinishUnlock(UnlockManager manager) =>
        Assert(((Task)Get(manager, "_unlockWorker")).Wait(3000), "unlock worker did not finish");
    static void Expire(UnlockManager manager) =>
        Set(manager, "_pendingUntil", Stopwatch.GetTimestamp() - Stopwatch.Frequency);
    static bool InvokeDoUnlock(UnlockManager manager, uint? targetSession = null) =>
        (bool)typeof(UnlockManager).GetMethod("DoUnlock", Private)
            .Invoke(manager, new object[] { targetSession });
    static void SetAllowRemoteFallback(UnlockManager manager, bool enabled)
    {
        var field = typeof(UnlockManager).GetField("allowRemoteFallback",
            BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        Assert(field != null, "UnlockManager must expose allowRemoteFallback");
        field.SetValue(manager, enabled);
    }
    static void Reset()
    {
        Application.Current.Dispatcher.Drain();
        BluetoothService.Shared.Devices.Clear();
        BluetoothService.Shared.Stall = false;
        BluetoothService.Shared.Users = 0;
        BluetoothService.Shared.BluetoothType = 2;
        BluetoothService.Shared.Connected = false;
        BluetoothService.Shared.Maintained.Clear();
        WanClient.Locks = WanClient.Unlocks = 0;
        WanClient.SessionLocked = false;
        WanClient.IsConfigValid = true;
        WanClient.UnlockResult = true;
        WanClient.UnlockError = null;
        WanClient.RemoteUnlock = null;
        WanClient.LockRequest = null;
        ToastService.Last = null;
        LocalUnlock.ClickUnlock = LocalUnlock.Available = false;
        LocalUnlock.UnlockResult = true;
        LocalUnlock.Requests = 0;
        LocalUnlock.Hint = null;
        LocalUnlock.ClickId = Guid.Empty;
        LocalUnlock.HintClickId = null;
        LocalUnlock.LocalRequest = null;
        LocalUnlock.PresenceLocked = LocalUnlock.PresencePresent = false;
        LocalUnlock.RequestedSession = LocalUnlock.HintSession = null;
        IpcSecurity.TestTrustDecision = null;
        SessionUnlockChannel.DirectoryPrepareHook = null;
        PhoneKeyStore.DirectoryPrepareHook = null;
        PhoneKeyStore.CreateProtectedFileHook = null;
        BluetoothService.Shared.ReloadPhoneKeysCalls = 0;
        BluetoothService.Shared.AllowLegacyPhoneBeacon = false;
        BluetoothService.Shared.PhoneKeyLoadFailed = false;
    }
    static UnlockManager Manager(Func<long> clock = null)
    {
        var manager = clock == null
            ? new UnlockManager { isautolock = true, lockOnlyWhenIdle = false, actionWarnSeconds = 10,
                sessionSwitchClass = new SessionSwitchClass(), manuallock = false }
            : new UnlockManager(clock) { isautolock = true, lockOnlyWhenIdle = false, actionWarnSeconds = 10,
                sessionSwitchClass = new SessionSwitchClass(), manuallock = false };
        manager.SetBoundDevices(new[] { new BoundDevice { Address = Address } });
        Set(manager, "_bluetooth", BluetoothService.Shared);
        Set(manager, "_deviceLeftTime", (long?)SecondsAgo(240));
        return manager;
    }
    static void Nearby()
    {
        BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = Address, Name = "Watch",
            Type = "BLE", Rssi = -50, LastSeen = DateTime.Now });
    }
    static void Test(string name, Action test)
    {
        Reset(); test(); Console.WriteLine("PASS " + name);
    }
    static void WithChannels(Action<SessionUnlockChannel, SessionUnlockChannel> test)
    {
        var dir = Path.Combine(Path.GetTempPath(), "unlock-regression-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        SessionUnlockChannel.DirectoryPrepareHook = path => Directory.CreateDirectory(path);
        try { test(new SessionUnlockChannel(dir, 7), new SessionUnlockChannel(dir, 3)); }
        finally
        {
            SessionUnlockChannel.DirectoryPrepareHook = null;
            IpcSecurity.TestTrustDecision = null;
            Directory.Delete(dir, true);
        }
    }
    static string ProtocolText(DateTime utcNow, string nonce) =>
        utcNow.Ticks.ToString(CultureInfo.InvariantCulture) + "|" + nonce;
    static string TempDir(string prefix = "unlock-regression-")
    {
        var dir = Path.Combine(Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }
    static byte[] SyntheticKey(byte[] entropy)
    {
        var label = Encoding.UTF8.GetBytes("UnlockServer.RegressionTests.SyntheticDpapi");
        var input = new byte[(entropy?.Length ?? 0) + label.Length];
        if (entropy != null) Buffer.BlockCopy(entropy, 0, input, 0, entropy.Length);
        Buffer.BlockCopy(label, 0, input, entropy?.Length ?? 0, label.Length);
        using var sha = SHA256.Create();
        return sha.ComputeHash(input);
    }
    static byte[] SyntheticProtect(byte[] data, byte[] entropy)
    {
        data = data ?? Array.Empty<byte>();
        using var hmac = new HMACSHA256(SyntheticKey(entropy));
        var output = new byte[32 + data.Length];
        for (int offset = 0; offset < data.Length; offset += 32)
        {
            var stream = hmac.ComputeHash(BitConverter.GetBytes(offset / 32));
            for (int i = 0; i < 32 && offset + i < data.Length; i++)
                output[32 + offset + i] = (byte)(data[offset + i] ^ stream[i]);
        }
        var tag = hmac.ComputeHash(output, 32, data.Length);
        Buffer.BlockCopy(tag, 0, output, 0, 32);
        return output;
    }
    static byte[] SyntheticUnprotect(byte[] data, byte[] entropy)
    {
        if (data == null || data.Length < 32) throw new CryptographicException("synthetic blob too short");
        using var hmac = new HMACSHA256(SyntheticKey(entropy));
        int cipherLength = data.Length - 32;
        var tag = hmac.ComputeHash(data, 32, cipherLength);
        for (int i = 0; i < 32; i++)
            if (tag[i] != data[i]) throw new CryptographicException("synthetic entropy mismatch");
        var plain = new byte[cipherLength];
        for (int offset = 0; offset < cipherLength; offset += 32)
        {
            var stream = hmac.ComputeHash(BitConverter.GetBytes(offset / 32));
            for (int i = 0; i < 32 && offset + i < cipherLength; i++)
                plain[offset + i] = (byte)(data[32 + offset + i] ^ stream[i]);
        }
        return plain;
    }
    static void UseSyntheticCredentialHooks(bool allowDirectory = true, bool allowFileWrites = true)
    {
        LocalUnlock.DirectoryPrepareHook = allowDirectory ? (Action<string>)(_ => { }) : null;
        LocalUnlock.ProtectHook = SyntheticProtect;
        LocalUnlock.UnprotectHook = SyntheticUnprotect;
        LocalUnlock.CreateProtectedFileHook = allowFileWrites
            ? (Action<string, byte[]>)((path, bytes) => File.WriteAllBytes(path, bytes))
            : null;
    }
    static void ResetCredentialHooks()
    {
        LocalUnlock.DirectoryPrepareHook = null;
        LocalUnlock.ProtectHook = null;
        LocalUnlock.UnprotectHook = null;
        LocalUnlock.CreateProtectedFileHook = null;
        LocalUnlock.IdentitySidLookupHook = null;
        LocalUnlock.IdentityNameLookupHook = null;
        LocalUnlock.DataDir = null;
    }

    static byte[] HexBytes(string hex) => Enumerable.Range(0, hex.Length / 2)
        .Select(i => Convert.ToByte(hex.Substring(i * 2, 2), 16)).ToArray();
    static string HexLower(byte[] bytes) => BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();

    static void Main()
    {
        Test("initial locked session is treated as manual lock", () =>
        {
            WanClient.SessionLocked = true;
            var manager = Manager();
            Assert(manager.sessionSwitchClass.IsLocked, "constructor must reflect actual locked session");
            Assert(!manager.sessionSwitchClass.isLockBySoft, "unknown prior lock must default to manual");
            manager.isautounlock = true; manager.manuallock = true; manager.actionWarnSeconds = 0;
            Nearby();
            Set(manager, "_deviceEnteredTime", (long?)SecondsAgo(60));
            Set(manager, "lastUnLockTime", SecondsAgo(60));
            Tick(manager);
            Assert(WanClient.Unlocks == 0 && LocalUnlock.Requests == 0 &&
                Get(manager, "_pending").ToString() == "None",
                "initial locked session must not auto-unlock");
        });
        Test("manual lock within first 90s is not auto-unlocked", () =>
        {
            var manager = Manager();
            manager.isautounlock = true; manager.manuallock = true; manager.actionWarnSeconds = 0;
            SystemEvents.Raise(SessionSwitchReason.SessionLock);
            Assert(manager.sessionSwitchClass.IsLocked && !manager.sessionSwitchClass.isLockBySoft,
                "manual lock within startup window must not be treated as software lock");
            Nearby();
            Set(manager, "_deviceEnteredTime", (long?)SecondsAgo(60));
            Set(manager, "lastUnLockTime", SecondsAgo(60));
            Tick(manager);
            Assert(WanClient.Unlocks == 0 && LocalUnlock.Requests == 0 &&
                Get(manager, "_pending").ToString() == "None",
                "manual lock within first 90s must not auto-unlock");
        });
        Test("software lock marker accepted only within 5s", () =>
        {
            var session = new SessionSwitchClass();
            Assert(!session.isLockBySoft, "new session must default to manual lock");
            session.MarkSoftwareLockIssued();
            session.ProcessSessionLock(DateTime.UtcNow.AddSeconds(4), true);
            Assert(session.isLockBySoft && session.IsLocked, "fresh software marker within 5s must be accepted");

            var manualFlag = new SessionSwitchClass();
            manualFlag.MarkSoftwareLockIssued();
            manualFlag.ProcessSessionLock(DateTime.UtcNow, false);
            Assert(!manualFlag.isLockBySoft && manualFlag.IsLocked, "manual event flag must reject software marker");

            var evented = new SessionSwitchClass();
            evented.MarkSoftwareLockIssued();
            SystemEvents.Raise(SessionSwitchReason.SessionLock);
            Assert(evented.isLockBySoft, "SessionLock event must consume a fresh software marker");
        });
        Test("expired/stale software lock marker is rejected", () =>
        {
            var expired = new SessionSwitchClass();
            expired.MarkSoftwareLockIssued();
            expired.ProcessSessionLock(DateTime.UtcNow.AddSeconds(6), true);
            Assert(!expired.isLockBySoft && expired.IsLocked, "marker older than 5s must be rejected");
            expired.ProcessSessionLock(DateTime.UtcNow, true);
            Assert(!expired.isLockBySoft, "expired marker must be consumed");

            var stale = new SessionSwitchClass();
            stale.MarkSoftwareLockIssued();
            stale.ProcessSessionLock(DateTime.UtcNow, true);
            Assert(stale.isLockBySoft, "fresh marker must be accepted once");
            stale.ProcessSessionUnlock(DateTime.UtcNow, false);
            stale.ProcessSessionLock(DateTime.UtcNow, true);
            Assert(!stale.isLockBySoft, "consumed marker must not be reused");

            var cleared = new SessionSwitchClass();
            cleared.MarkSoftwareLockIssued();
            SystemEvents.Raise(SessionSwitchReason.ConsoleDisconnect);
            cleared.ProcessSessionLock(DateTime.UtcNow, true);
            Assert(!cleared.isLockBySoft, "connection change must clear pending marker");

            var logoff = new SessionSwitchClass();
            logoff.MarkSoftwareLockIssued();
            SystemEvents.Raise(SessionSwitchReason.SessionLogoff);
            logoff.ProcessSessionLock(DateTime.UtcNow, true);
            Assert(!logoff.isLockBySoft, "logoff must clear pending marker");

            var future = new SessionSwitchClass();
            future.MarkSoftwareLockIssued();
            future.ProcessSessionLock(DateTime.UtcNow.AddSeconds(-10), true);
            Assert(!future.isLockBySoft, "timestamp before issue must be rejected");
        });
        Test("fresh software unlock marker is accepted within 5s", () =>
        {
            var session = new SessionSwitchClass();
            session.MarkSoftwareUnlockIssued();
            session.ProcessSessionUnlock(DateTime.UtcNow.AddSeconds(4), true);
            Assert(session.isUnlockBySoft && !session.IsLocked,
                "fresh software unlock marker within 5s must be accepted");
            session.ProcessSessionUnlock(DateTime.UtcNow, true);
            Assert(!session.isUnlockBySoft, "software unlock marker must be consumed once");

            var evented = new SessionSwitchClass();
            evented.MarkSoftwareUnlockIssued();
            SystemEvents.Raise(SessionSwitchReason.SessionUnlock);
            Assert(evented.isUnlockBySoft && !evented.IsLocked,
                "SessionUnlock event must consume a fresh software unlock marker");
        });
        Test("expired/stale software unlock marker fails closed as manual unlock", () =>
        {
            var expired = new SessionSwitchClass();
            expired.MarkSoftwareUnlockIssued();
            expired.ProcessSessionUnlock(DateTime.UtcNow.AddSeconds(6), true);
            Assert(!expired.isUnlockBySoft, "unlock marker older than 5s must be rejected as manual");
            expired.ProcessSessionUnlock(DateTime.UtcNow, true);
            Assert(!expired.isUnlockBySoft, "expired unlock marker must be consumed");

            var future = new SessionSwitchClass();
            future.MarkSoftwareUnlockIssued();
            future.ProcessSessionUnlock(DateTime.UtcNow.AddSeconds(-10), true);
            Assert(!future.isUnlockBySoft, "unlock timestamp before issue must be rejected as manual");

            var expiredEvent = new SessionSwitchClass();
            expiredEvent.MarkSoftwareUnlockIssued();
            Set(expiredEvent, "_softwareUnlockIssuedAtUtc", DateTime.UtcNow.AddSeconds(-6));
            SystemEvents.Raise(SessionSwitchReason.SessionUnlock);
            Assert(!expiredEvent.isUnlockBySoft, "SessionUnlock event must reject expired unlock marker");

            var manager = Manager();
            manager.manualunlock = true; manager.actionWarnSeconds = 0;
            manager.sessionSwitchClass.MarkSoftwareUnlockIssued();
            manager.sessionSwitchClass.ProcessSessionUnlock(DateTime.UtcNow.AddSeconds(6), true);
            Assert(!manager.sessionSwitchClass.isUnlockBySoft, "expired unlock marker must not mark software unlock");
            manager.sessionSwitchClass.ProcessSessionUnlock(DateTime.UtcNow, true);
            Assert(!manager.sessionSwitchClass.isUnlockBySoft, "expired unlock marker must be consumed");
            manager.sessionSwitchClass.ProcessSessionUnlock(DateTime.UtcNow, false);
            Nearby(); Tick(manager);
            BluetoothService.Shared.Devices.Clear();
            Set(manager, "_deviceLeftTime", (long?)SecondsAgo(60));
            Tick(manager);
            Assert(WanClient.Locks == 0 && Get(manager, "_pending").ToString() == "None",
                "expired unlock marker must not bypass manual unlock suppression");
            Set(manager, "_lastSoftwareLockTime", SecondsAgo(0));
            Call(manager, "HandleUserUnlockAfterSoftwareLock");
            Assert((long)Get(manager, "_suppressLockUntil") > Stopwatch.GetTimestamp(),
                "expired unlock marker must not skip pause-auto-lock after manual unlock");
        });
        Test("software lock marker is issued before automatic lock", () =>
        {
            var manager = Manager(); Tick(manager); Expire(manager); Tick(manager);
            Assert(WanClient.Locks == 1, "expected automatic lock");
            SystemEvents.Raise(SessionSwitchReason.SessionLock);
            Assert(manager.sessionSwitchClass.isLockBySoft, "automatic lock must be classified as software lock");
        });
        Test("automatic unlock is classified as software unlock", () =>
        {
            var manager = Manager();
            manager.isautounlock = true; manager.manuallock = true; manager.actionWarnSeconds = 0;
            manager.sessionSwitchClass.MarkSoftwareLockIssued();
            SystemEvents.Raise(SessionSwitchReason.SessionLock);
            Assert(manager.sessionSwitchClass.isLockBySoft, "software lock must be recognized for auto unlock");
            Nearby();
            Set(manager, "_deviceEnteredTime", (long?)SecondsAgo(60));
            Set(manager, "lastUnLockTime", SecondsAgo(60));
            Tick(manager);
            FinishUnlock(manager);
            Assert(WanClient.Unlocks == 1, "fresh device must auto-unlock a software lock");
            SystemEvents.Raise(SessionSwitchReason.SessionUnlock);
            Assert(manager.sessionSwitchClass.isUnlockBySoft && !manager.sessionSwitchClass.IsLocked,
                "automatic unlock must be classified as software unlock");
        });
        Test("manual unlock keeps automatic lock suppressed while software unlock does not", () =>
        {
            var manual = Manager();
            manual.manualunlock = true; manual.actionWarnSeconds = 0;
            manual.sessionSwitchClass.ProcessSessionUnlock(DateTime.UtcNow, false);
            Nearby(); Tick(manual);
            BluetoothService.Shared.Devices.Clear();
            Set(manual, "_deviceLeftTime", (long?)SecondsAgo(60));
            Tick(manual);
            Assert(WanClient.Locks == 0 && Get(manual, "_pending").ToString() == "None",
                "manual unlock must suppress automatic locking");

            Reset();
            var software = Manager();
            software.manualunlock = true; software.actionWarnSeconds = 0;
            software.sessionSwitchClass.MarkSoftwareUnlockIssued();
            software.sessionSwitchClass.ProcessSessionUnlock(DateTime.UtcNow, true);
            Nearby(); Tick(software);
            BluetoothService.Shared.Devices.Clear();
            Set(software, "_deviceLeftTime", (long?)SecondsAgo(60));
            Tick(software);
            Assert(WanClient.Locks == 1, "software unlock must not suppress automatic locking");
        });
        Test("click unlock records software unlock and clears pending lock marker", () =>
        {
            var manager = Manager();
            manager.sessionSwitchClass.MarkSoftwareLockIssued();
            WanClient.SessionLocked = true;
            Nearby();
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true;
            Tick(manager);
            FinishUnlock(manager);
            Assert(LocalUnlock.Requests == 1, "console click must request local unlock");
            SystemEvents.Raise(SessionSwitchReason.SessionUnlock);
            Assert(manager.sessionSwitchClass.isUnlockBySoft,
                "click unlock event must be classified as software unlock");

            var cleared = new SessionSwitchClass();
            cleared.MarkSoftwareLockIssued();
            cleared.MarkSoftwareUnlockIssued();
            cleared.ProcessSessionLock(DateTime.UtcNow, true);
            Assert(!cleared.isLockBySoft, "software unlock issue must clear pending lock marker");
        });
        Test("manual unlock grace expires with no Bluetooth return", () =>
        {
            var manager = Manager();
            Set(manager, "_lastSoftwareLockTime", SecondsAgo(0));
            Call(manager, "HandleUserUnlockAfterSoftwareLock");
            Tick(manager);
            Assert(Get(manager, "_pending").ToString() == "None", "must suppress lock during grace");
            Set(manager, "_suppressLockUntil", SecondsAgo(1));
            Tick(manager); Application.Current.Dispatcher.Drain();
            Assert(ToastService.Last != null, "must show countdown after grace");
            Expire(manager);
            ToastService.Last.Timeout();
            Assert(WanClient.Locks == 0, "UI timeout must not execute OS actions");
            var uiThread = Environment.CurrentManagedThreadId;
            Task.Run(() => Tick(manager)).GetAwaiter().GetResult();
            Assert(WanClient.Locks == 1 && WanClient.LockThread != uiThread, "monitor must lock exactly once off UI thread");
            Application.Current.Dispatcher.Drain();
            Assert(ToastService.Last.Dismissed, "countdown must be dismissed after execution");
        });
        Test("device returns at deadline cancels locking", () =>
        {
            var manager = Manager(); Tick(manager); Expire(manager); Nearby(); Tick(manager);
            Assert(WanClient.Locks == 0 && Get(manager, "_pending").ToString() == "None", "revalidate presence before locking");
        });
        Test("cancel countdown needs no manager lock on UI", () =>
        {
            var manager = Manager(); Tick(manager); Application.Current.Dispatcher.Drain();
            var gate = Get(manager, "lockLock");
            using (var held = new ManualResetEventSlim())
            using (var release = new ManualResetEventSlim())
            {
                var worker = Task.Run(() => { lock (gate) { held.Set(); release.Wait(); } });
                held.Wait();
                var cancel = Task.Run(() => ToastService.Last.Cancel());
                bool completed = cancel.Wait(1000);
                release.Set(); worker.Wait(); cancel.Wait();
                Assert(completed, "cancel callback blocked on monitor lock");
            }
            Expire(manager); Tick(manager);
            Assert(WanClient.Locks == 0, "cancel must win over expired countdown");
        });
        Test("stale countdown cannot cancel a newer countdown", () =>
        {
            var manager = Manager(); Tick(manager); Application.Current.Dispatcher.Drain();
            var old = ToastService.Last; Nearby(); Tick(manager);
            BluetoothService.Shared.Devices.Clear();
            Set(manager, "_deviceLeftTime", (long?)SecondsAgo(60));
            Tick(manager); Application.Current.Dispatcher.Drain(); old.Cancel(); Expire(manager); Tick(manager);
            Assert(WanClient.Locks == 1, "old cancellation affected new request");
        });
        Test("silence grace ends and departure can lock", () =>
        {
            var manager = Manager(); BluetoothService.Shared.Stall = true; Tick(manager);
            Assert(Get(manager, "_pending").ToString() == "None", "must hold during bounded recovery");
            BluetoothService.Shared.Stall = false; Tick(manager); Expire(manager); Tick(manager);
            Assert(WanClient.Locks == 1, "silence must not suppress lock forever");
        });
        Test("locked session cannot unlock from stale RSSI", () =>
        {
            var manager = Manager(); manager.isautounlock = true;
            SystemEvents.Raise(SessionSwitchReason.SessionLock);
            Nearby(); Tick(manager);
            BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddMinutes(-1);
            Set(manager, "_deviceEnteredTime", (long?)SecondsAgo(60));
            BluetoothService.Shared.Stall = true; LocalUnlock.ClickUnlock = true; Tick(manager);
            Assert(WanClient.Unlocks == 0, "stale RSSI authorized click unlock");
        });
        Test("rapid stop/start cannot resurrect delayed monitor", () =>
        {
            var manager = Manager(); manager.Start(); manager.Stop(); manager.Start(); manager.Stop();
            Thread.Sleep(2100);
            Assert(BluetoothService.Shared.Users == 0 && WanClient.Locks == 0, "stopped monitor resurrected");
        });
        Test("device dialog owns one scan reference and isolated models", () =>
        {
            BluetoothService.Shared.Users = 1; Nearby();
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "11:22:33:44:55:66", Name = "Headset", Type = "Classic", Rssi = -65 });
            var vm = new DeviceListViewModel(0); vm.StartScanning(); vm.StartScanning();
            Call(vm, "RefreshDeviceList");
            Assert(BluetoothService.Shared.Users == 2 && vm.Devices.Count == 2, "unbalanced acquire or missing list");
            Assert(!ReferenceEquals(vm.Devices[0], BluetoothService.Shared.Devices[0]), "UI shares scanner model");
            vm.BluetoothType = 1;
            Assert(vm.Devices.Count == 1 && vm.Devices[0].Type == "Classic", "classic filter failed");
            vm.BluetoothType = 2; vm.SearchText = "watch";
            Assert(vm.Devices.Count == 1 && vm.Devices[0].Type == "BLE", "BLE/name filters failed");
            Assert(BluetoothService.Shared.BluetoothType == 2, "dialog overwrote monitor scan type");
            BluetoothService.Shared.Devices[0].Rssi = -75;
            Assert(vm.Devices[0].Rssi == -50, "scanner directly mutated UI");
            Call(vm, "RefreshDeviceList"); Assert(vm.Devices[0].Rssi == -75, "snapshot not refreshed");
            vm.StopScanning(); vm.Dispose(); vm.Dispose();
            Assert(BluetoothService.Shared.Users == 1, "closing dialog stopped main monitor");
        });
        Test("device dialog uses the configured signal timeout", () =>
        {
            Nearby();
            var device = BluetoothService.Shared.Devices[0];
            device.LastSeen = DateTime.Now.AddSeconds(-12);
            using var vm = new DeviceListViewModel(2, presenceTimeout: 20);
            Call(vm, "RefreshDeviceList");
            Assert(vm.Devices.Single().RssiDisplay == "-50 dBm", "configured timeout ignored");
            device.LastSeen = DateTime.Now.AddSeconds(-25);
            Call(vm, "RefreshDeviceList");
            Assert(vm.Devices.Single().RssiDisplay == "—" && device.Rssi == -50,
                "dialog displayed an expired signal or modified the scanner cache");
        });
        Test("monitor and console click agree during BLE scan recovery", () =>
        {
            var manager = Manager();
            bool summaryNearby = false;
            bool deviceNearby = false;
            string summary = null;
            manager.UpdategRssi = (text, nearby) => { summary = text; summaryNearby = nearby; };
            manager.UpdateDevicePresence = (_, _, nearby, _) => deviceNearby = nearby;
            Nearby();
            BluetoothService.Shared.Stall = true;
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true;
            Tick(manager);
            FinishUnlock(manager);
            Assert(summaryNearby && deviceNearby && summary.Contains("在附近") && LocalUnlock.Requests == 1,
                "scan recovery masked a fresh observation");

            BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddMinutes(-1);
            LocalUnlock.ClickUnlock = true;
            Tick(manager);
            Assert(!summaryNearby && !deviceNearby && LocalUnlock.Requests == 1 && LocalUnlock.Hint == "away",
                "scan recovery displayed or authorized an expired observation");
        });
        Test("RDP remains unlocked but console click targets the local lock screen", () =>
        {
            var manager = Manager(); Nearby();
            SystemEvents.Raise(SessionSwitchReason.SessionUnlock);
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true;
            Tick(manager);
            FinishUnlock(manager);
            Assert(LocalUnlock.Requests == 1 && LocalUnlock.RequestedSession == LocalUnlock.ClickSession,
                "remote unlocked state swallowed console click or wrong target");
            Assert(WanClient.Unlocks == 0, "console request used session-unaware remote service");
        });
        Test("console click still requires fresh Bluetooth", () =>
        {
            var manager = Manager(); Nearby();
            BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddMinutes(-1);
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true; Tick(manager);
            Assert(LocalUnlock.Requests == 0 && WanClient.Unlocks == 0 && LocalUnlock.Hint == "away" &&
                LocalUnlock.HintSession == LocalUnlock.ClickSession, "stale Bluetooth authorized console unlock");
        });
        Test("local failure does not auto-fallback remote by default", () =>
        {
            var manager = Manager();
            LocalUnlock.Available = true;
            LocalUnlock.UnlockResult = false;
            WanClient.IsConfigValid = true;
            bool ok = InvokeDoUnlock(manager);
            Assert(!ok && LocalUnlock.Requests == 1 && WanClient.Unlocks == 0,
                "local failure must not auto-fallback remote when fallback is disabled");
        });
        Test("explicit fallback setting allows remote after local failure", () =>
        {
            var manager = Manager();
            SetAllowRemoteFallback(manager, true);
            LocalUnlock.Available = true;
            LocalUnlock.UnlockResult = false;
            WanClient.IsConfigValid = true;
            bool ok = InvokeDoUnlock(manager);
            Assert(ok && LocalUnlock.Requests == 1 && WanClient.Unlocks == 1,
                "explicit fallback must try remote after local failure");
        });
        Test("explicit fallback returns false when remote unlock fails", () =>
        {
            var manager = Manager();
            SetAllowRemoteFallback(manager, true);
            LocalUnlock.Available = true;
            LocalUnlock.UnlockResult = false;
            WanClient.IsConfigValid = true;
            WanClient.UnlockResult = false;
            bool ok = InvokeDoUnlock(manager);
            Assert(!ok && LocalUnlock.Requests == 1 && WanClient.Unlocks == 1,
                "remote failure after local failure must return false");
        });
        Test("local success does not call remote even with fallback enabled", () =>
        {
            var manager = Manager();
            SetAllowRemoteFallback(manager, true);
            LocalUnlock.Available = true;
            LocalUnlock.UnlockResult = true;
            WanClient.IsConfigValid = true;
            bool ok = InvokeDoUnlock(manager);
            Assert(ok && LocalUnlock.Requests == 1 && WanClient.Unlocks == 0,
                "successful local unlock must not also call remote");
        });
        Test("fallback setting does not call unconfigured remote", () =>
        {
            var manager = Manager();
            SetAllowRemoteFallback(manager, true);
            LocalUnlock.Available = true;
            LocalUnlock.UnlockResult = false;
            WanClient.IsConfigValid = false;
            bool ok = InvokeDoUnlock(manager);
            Assert(!ok && LocalUnlock.Requests == 1 && WanClient.Unlocks == 0,
                "fallback must not call remote when remote is not configured");
        });
        Test("remote remains available when local unlock is disabled", () =>
        {
            var manager = Manager();
            manager.useLocalUnlock = false;
            WanClient.IsConfigValid = true;
            bool ok = InvokeDoUnlock(manager);
            Assert(ok && LocalUnlock.Requests == 0 && WanClient.Unlocks == 1,
                "remote must remain available when local unlock is disabled");
        });
        Test("remote remains available when local unlock is not installed", () =>
        {
            var manager = Manager();
            manager.useLocalUnlock = true;
            LocalUnlock.Available = false;
            WanClient.IsConfigValid = true;
            bool ok = InvokeDoUnlock(manager);
            Assert(ok && LocalUnlock.Requests == 0 && WanClient.Unlocks == 1,
                "remote must remain available when local unlock is not installed");
        });
        Test("no local and no remote unlock fails without remote call", () =>
        {
            var manager = Manager();
            manager.useLocalUnlock = false;
            WanClient.IsConfigValid = false;
            bool ok = InvokeDoUnlock(manager);
            Assert(!ok && WanClient.Unlocks == 0,
                "unconfigured remote must not be called when local unlock is disabled");
        });
        Test("console click never falls back remote even with fallback enabled", () =>
        {
            var manager = Manager(); Nearby();
            SetAllowRemoteFallback(manager, true);
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true;
            LocalUnlock.UnlockResult = false;
            WanClient.IsConfigValid = true;
            Tick(manager);
            FinishUnlock(manager);
            Assert(LocalUnlock.Requests == 1 && WanClient.Unlocks == 0 &&
                LocalUnlock.Hint == "fail" && LocalUnlock.HintSession == LocalUnlock.ClickSession,
                "console click must never fall back to remote even with fallback enabled");
        });
        Test("console target fails closed when local unlock unavailable even with fallback enabled", () =>
        {
            var manager = Manager();
            SetAllowRemoteFallback(manager, true);
            manager.useLocalUnlock = false;
            WanClient.IsConfigValid = true;
            bool ok = InvokeDoUnlock(manager, 7);
            Assert(!ok && LocalUnlock.Requests == 0 && WanClient.Unlocks == 0,
                "session-targeted unlock must never use session-unaware remote");
        });
        Test("console failure is returned to its session without remote fallback", () =>
        {
            var manager = Manager(); Nearby();
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true; LocalUnlock.UnlockResult = false;
            Tick(manager);
            FinishUnlock(manager);
            Assert(LocalUnlock.Hint == "fail" && LocalUnlock.HintSession == LocalUnlock.ClickSession && WanClient.Unlocks == 0,
                "failed console request was hidden or sent to remote service");
            Tick(manager);
            Assert(LocalUnlock.Hint == "fail", "fresh RSSI erased failure feedback");
        });
        Test("manual console click bypasses automatic retry cooldown", () =>
        {
            var manager = Manager(); Nearby(); SystemEvents.Raise(SessionSwitchReason.SessionLock);
            Set(manager, "isunlockfail", true);
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true; Tick(manager);
            FinishUnlock(manager);
            Assert(LocalUnlock.Requests == 1, "automatic retry cooldown swallowed user click");
        });
        Test("no bound device returns feedback rather than waiting forever", () =>
        {
            var manager = Manager(); manager.SetBoundDevices(Array.Empty<BoundDevice>());
            LocalUnlock.ClickUnlock = true; Tick(manager);
            Assert(LocalUnlock.Hint == "away" && LocalUnlock.Requests == 0, "empty configuration swallowed click");
        });
        Test("session protocol isolates requests and consumes only fresh clicks", () =>
        {
            WithChannels((console, remote) =>
            {
                var now = DateTime.UtcNow;
                var nonce = SessionUnlockChannel.NewNonce();
                File.WriteAllText(remote.PathFor("now"), ProtocolText(now, nonce));
                Assert(!console.ConsumeClick(out _, now) && File.Exists(remote.PathFor("now")), "stole remote session click");
                File.WriteAllText(console.PathFor("now"), ProtocolText(now, nonce));
                Assert(console.ConsumeClick(out _, now) && !console.ConsumeClick(out _, now), "click not consumed once");
                var taggedClick = Guid.NewGuid();
                File.WriteAllText(console.PathFor("now"), ProtocolText(now, nonce) + "|" + taggedClick.ToString("B"));
                Assert(console.ConsumeClick(out var parsedClick, now) && parsedClick == taggedClick,
                    "nonce click with clickId must preserve click identifier");
                var ticksNow = now.Ticks.ToString(CultureInfo.InvariantCulture);
                foreach (var value in new[]
                {
                    "garbage", "-1", long.MaxValue.ToString(CultureInfo.InvariantCulture),
                    ProtocolText(now.AddSeconds(-21), nonce), ProtocolText(now.AddSeconds(-20), nonce),
                    ProtocolText(now.AddSeconds(1), nonce), ticksNow, ticksNow + "|",
                    ticksNow + "|" + new string('a', 31), ticksNow + "|" + new string('a', 33),
                    ticksNow + "|" + nonce.ToUpperInvariant(), ticksNow + "|" + new string('g', 32),
                    ticksNow + "|" + nonce + "|extra", ticksNow + "|" + nonce + " "
                })
                {
                    File.WriteAllText(console.PathFor("now"), value);
                    Assert(!console.ConsumeClick(out _, now), "accepted expired/future/invalid click");
                }
            });
        });
        Test("session channel nonce and request parser enforce strict protocol", () =>
        {
            var first = SessionUnlockChannel.NewNonce();
            var second = SessionUnlockChannel.NewNonce();
            Assert(first.Length == 32 && first.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')),
                "nonce must be 32 lowercase hex");
            Assert(second.Length == 32 && first != second, "nonce must be random per request");
            var ticksNow = DateTime.UtcNow.Ticks;
            var ticksText = ticksNow.ToString(CultureInfo.InvariantCulture);
            Assert(SessionUnlockChannel.ParseRequest(ticksText + "|" + first, out var ticks, out var nonce) &&
                ticks == ticksNow && nonce == first, "valid ticks|nonce request must parse");
            foreach (var raw in new[]
            {
                null, "", ticksText, "|" + first, ticksText + "|", ticksText + "|" + first.Substring(1),
                ticksText + "|" + first + "a", ticksText + "|" + first.ToUpperInvariant(),
                ticksText + "|" + new string('g', 32), ticksText + "|" + first + "|extra",
                "0|" + first, "-1|" + first, "abc|" + first, " " + ticksText + "|" + first,
                ticksText + "|" + first + " ", ticksText + "|" + first + "\n"
            })
                Assert(!SessionUnlockChannel.ParseRequest(raw, out _, out _), "invalid request format accepted");
        });
        Test("request writes fresh nonce and rejects untrusted files", () =>
        {
            WithChannels((console, remote) =>
            {
                string requestText = null;
                bool ok = console.Request(() => { }, _ =>
                {
                    requestText = File.ReadAllText(console.PathFor("req"));
                    Assert(SessionUnlockChannel.ParseRequest(requestText, out var ticks, out var nonce),
                        "request must use ticks|nonce format");
                    var nowTicks = DateTime.UtcNow.Ticks;
                    Assert(ticks > 0 && ticks <= nowTicks && nowTicks - ticks < TimeSpan.FromSeconds(20).Ticks,
                        "request timestamp outside 20s window");
                    File.WriteAllText(console.PathFor("result"), nonce + "|ok");
                }, 1);
                Assert(ok && requestText != null, "trusted request with matching nonce result must succeed");

                var resultPath = console.PathFor("result");
                File.Delete(resultPath);
                IpcSecurity.TestTrustDecision = path =>
                    string.Equals(path, Path.GetFullPath(resultPath), StringComparison.OrdinalIgnoreCase)
                        ? "模拟当前用户属主" : null;
                try
                {
                    bool accepted = console.Request(() => { }, _ =>
                    {
                        SessionUnlockChannel.ParseRequest(File.ReadAllText(console.PathFor("req")),
                            out var ignoredTicks, out var nonce);
                        File.WriteAllText(resultPath, nonce + "|ok");
                    }, 2);
                    Assert(!accepted && !File.Exists(console.PathFor("req")), "untrusted result confirmed request");
                }
                finally { IpcSecurity.TestTrustDecision = null; }

                var now = DateTime.UtcNow;
                var clickNonce = SessionUnlockChannel.NewNonce();
                var nowPath = console.PathFor("now");
                File.WriteAllText(nowPath, ProtocolText(now, clickNonce));
                IpcSecurity.TestTrustDecision = path =>
                    string.Equals(path, Path.GetFullPath(nowPath), StringComparison.OrdinalIgnoreCase)
                        ? "模拟当前用户属主" : null;
                try
                {
                    Assert(!console.ConsumeClick(out _, now) && File.Exists(nowPath),
                        "untrusted click must be rejected without deletion");
                }
                finally { IpcSecurity.TestTrustDecision = null; }

                var reqPath = console.PathFor("req");
                var existing = ProtocolText(now, clickNonce);
                File.WriteAllText(reqPath, existing);
                IpcSecurity.TestTrustDecision = path =>
                    string.Equals(path, Path.GetFullPath(reqPath), StringComparison.OrdinalIgnoreCase)
                        ? "模拟当前用户属主" : null;
                try
                {
                    Assert(!console.Request(() => { }, _ => { }, 1) && File.ReadAllText(reqPath) == existing,
                        "untrusted existing request must not be overwritten");
                }
                finally { IpcSecurity.TestTrustDecision = null; }
            });

            var untrustedDir = TempDir("unlock-outside-");
            try
            {
                var channel = new SessionUnlockChannel(untrustedDir, 7);
                var now = DateTime.UtcNow;
                var nonce = SessionUnlockChannel.NewNonce();
                var nowPath = channel.PathFor("now");
                File.WriteAllText(nowPath, ProtocolText(now, nonce));
                Assert(!channel.ConsumeClick(out _, now) && File.Exists(nowPath),
                    "current-user click outside trusted directory must be rejected");
                var reqPath = channel.PathFor("req");
                var existing = ProtocolText(now, nonce);
                File.WriteAllText(reqPath, existing);
                SessionUnlockChannel.DirectoryPrepareHook = _ => { };
                try
                {
                    Assert(!channel.Request(() => { }, _ => { }, 1) && File.ReadAllText(reqPath) == existing,
                        "current-user request file must be rejected and preserved");
                }
                finally { SessionUnlockChannel.DirectoryPrepareHook = null; }
            }
            finally { Directory.Delete(untrustedDir, true); }
        });
        Test("request waits for target authentication result, not remote unlocked state", () =>
        {
            WithChannels((console, remote) =>
            {
                int poll = 0;
                bool ok = console.Request(() => { }, _ =>
                {
                    poll++;
                    var raw = File.ReadAllText(console.PathFor("req"));
                    Assert(SessionUnlockChannel.ParseRequest(raw, out var ignoredTicks, out var nonce), "request must carry nonce");
                    if (poll == 1) File.WriteAllText(remote.PathFor("result"), nonce + "|ok");
                    if (poll == 2) File.WriteAllText(console.PathFor("result"), new string('0', 32) + "|ok");
                    if (poll == 3) File.WriteAllText(console.PathFor("result"), nonce + "|submitted");
                    if (poll == 4) File.WriteAllText(console.PathFor("result"), nonce + "|ok");
                }, 5);
                Assert(ok && poll == 4 && !File.Exists(console.PathFor("req")), "accepted unrelated or submitted-only result");
            });
        });
        Test("concurrent requests cannot overwrite the same session token", () =>
        {
            WithChannels((console, remote) =>
            {
                bool ok = console.Request(() => { }, _ =>
                {
                    var raw = File.ReadAllText(console.PathFor("req"));
                    Assert(SessionUnlockChannel.ParseRequest(raw, out var ignoredTicks, out var nonce), "request must carry nonce");
                    bool competing = Task.Run(() => console.Request(() => { }, __ => { }, 1)).GetAwaiter().GetResult();
                    Assert(!competing && File.ReadAllText(console.PathFor("req")) == raw,
                        "concurrent request replaced in-flight token");
                    File.WriteAllText(console.PathFor("result"), nonce + "|ok");
                }, 1);
                Assert(ok, "original request lost its response");
            });
        });
        Test("missing response, request deletion and authentication failure are not success", () =>
        {
            WithChannels((console, remote) =>
            {
                Assert(!console.Request(() => { }, _ => File.Delete(console.PathFor("req")), 2), "deletion incorrectly confirmed authentication");
                Assert(!console.Request(() => { }, _ => { }, 2) && !File.Exists(console.PathFor("req")), "timeout left live request");
                Assert(!console.Request(() => { }, _ =>
                {
                    var raw = File.ReadAllText(console.PathFor("req"));
                    SessionUnlockChannel.ParseRequest(raw, out var ignoredTicks, out var nonce);
                    File.WriteAllText(console.PathFor("result"), nonce + "|fail");
                }, 2), "authentication failure reported success");
            });
        });
        Test("timeout withdraws only its own request content", () =>
        {
            WithChannels((console, remote) =>
            {
                var replacement = ProtocolText(DateTime.UtcNow, new string('b', 32));
                bool ok = console.Request(() => { }, _ =>
                {
                    var raw = File.ReadAllText(console.PathFor("req"));
                    Assert(SessionUnlockChannel.ParseRequest(raw, out var ignoredTicks, out var ignoredNonce), "request must carry nonce");
                    File.WriteAllText(console.PathFor("req"), replacement);
                }, 2);
                Assert(!ok && File.ReadAllText(console.PathFor("req")) == replacement,
                    "timeout deleted a request it did not write");
            });
        });
        Test("cancelled request withdrawal retries a temporary read lock", () =>
        {
            WithChannels((console, _) =>
            {
                var request = console.PathFor("req");
                using (var cancellation = new CancellationTokenSource())
                {
                    FileStream reader = null;
                    Task release = Task.CompletedTask;
                    try
                    {
                        bool ok = console.Request(() =>
                        {
                            reader = new FileStream(request, FileMode.Open, FileAccess.Read, FileShare.Read);
                            cancellation.Cancel();
                            release = Task.Run(async () =>
                            {
                                await Task.Delay(25).ConfigureAwait(false);
                                reader.Dispose();
                                reader = null;
                            });
                        }, cancellation: cancellation.Token);
                        Assert(!ok && !File.Exists(request), "cancellation left a live request behind a read lock");
                    }
                    finally
                    {
                        if (reader != null) reader.Dispose();
                        release.GetAwaiter().GetResult();
                    }
                }
            });
        });
        Test("presence window is longer than the fresh-signal window", () =>
        {
            var now = DateTime.Now;
            var ble = new BluetoothDeviceModel { Address = Address, Type = "BLE", LastSeen = now.AddSeconds(-20) };
            var classic = new BluetoothDeviceModel { Address = Address, Type = "Classic", LastSeen = now.AddSeconds(-20) };
            var nullType = new BluetoothDeviceModel { Address = Address, Type = null, LastSeen = now.AddSeconds(-20) };
            Assert(ble.HasRecentPresence(now, 8), "BLE presence window did not extend 20s silence");
            Assert(!ble.HasRecentSignal(now, 8), "fresh-signal window must stay at the configured timeout");
            Assert(classic.HasRecentPresence(now, 8), "Classic presence window did not extend 20s silence");
            Assert(!ble.HasRecentPresence(now.AddSeconds(11), 8), "BLE presence window must be bounded at 30s");
            Assert(nullType.HasRecentPresence(now, 8), "null type must fall back to BLE");
            Assert(new BluetoothDeviceModel { Type = "", LastSeen = now.AddSeconds(-25) }.HasRecentPresence(now, 8),
                "empty type must fall back to BLE");
            Assert(!new BluetoothDeviceModel { Type = "Classic", LastSeen = now.AddSeconds(-21) }.HasRecentPresence(now, 8),
                "Classic presence window must end after 20s");
            Assert(!new BluetoothDeviceModel { Type = "BLE" }.HasRecentPresence(now, 8), "never-seen device is not present");
            Assert(ble.PresenceSilenceSeconds == 30 && classic.PresenceSilenceSeconds == 20, "per-type windows wrong");
            Assert(new BluetoothDeviceModel { Type = "BLE", LastSeen = now.AddSeconds(-50) }.HasRecentPresence(now, 60),
                "configured timeout must extend the presence window");
        });
        Test("silent but present device does not start the lock countdown", () =>
        {
            var manager = Manager();
            Nearby();
            BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddSeconds(-20);
            Tick(manager);
            Assert(Get(manager, "_pending").ToString() == "None" && Get(manager, "_deviceLeftTime") == null,
                "20s BLE silence started locking");
            Expire(manager); Tick(manager);
            Assert(WanClient.Locks == 0, "20s BLE silence locked the session");
        });
        Test("presence window still ends for a device that really left", () =>
        {
            var manager = Manager();
            Nearby();
            BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddSeconds(-45);
            Tick(manager);
            Assert(Get(manager, "_deviceLeftTime") != null, "45s silence must count as away");
            Expire(manager); Tick(manager);
            Assert(WanClient.Locks == 1, "45s silence did not lock");
        });
        Test("device card reports presence while RSSI is stale", () =>
        {
            var manager = Manager();
            bool? cardNearby = null;
            bool? summaryNearby = null;
            manager.UpdateDevicePresence = (_, _, nearby, _) => cardNearby = nearby;
            manager.UpdategRssi = (_, nearby) => summaryNearby = nearby;
            Nearby();
            BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddSeconds(-20);
            Tick(manager);
            Assert(cardNearby == true && summaryNearby == true, "presence was reported as absent");
        });
        Test("connected device stays present without any fresh advertisement", () =>
        {
            var manager = Manager();
            bool? cardNearby = null;
            manager.UpdateDevicePresence = (_, _, nearby, _) => cardNearby = nearby;
            Nearby();
            BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddMinutes(-1);
            BluetoothService.Shared.Connected = true;
            Tick(manager);
            Assert(cardNearby == true && Get(manager, "_deviceLeftTime") == null, "connected device reported absent");
        });
        Test("weak last reading cannot be revived by the presence window", () =>
        {
            var manager = Manager();
            Nearby();
            BluetoothService.Shared.Devices[0].Rssi = -85;
            Tick(manager);
            Assert(Get(manager, "_inRangeByAddress") is System.Collections.Generic.Dictionary<string, bool> map &&
                map.TryGetValue(Address, out var weak) && !weak, "weak reading must count as away");
            Set(manager, "_deviceLeftTime", (long?)SecondsAgo(240));
            BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddSeconds(-20);
            Tick(manager);
            Assert(Get(manager, "_pending").ToString() == "Lock", "presence window revived a weak last reading");
        });
        Test("click unlock during presence-only window is refused as away", () =>
        {
            var manager = Manager();
            Nearby();
            BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddSeconds(-20);
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true;
            Tick(manager);
            Assert(LocalUnlock.Requests == 0 && LocalUnlock.Hint == "away",
                "presence-only window authorized an unlock without fresh signal");
        });
        Test("maintained addresses follow enabled devices only", () =>
        {
            var manager = Manager();
            manager.SetBoundDevices(new[]
            {
                new BoundDevice { Address = Address, Enabled = true, MaintainConnection = true },
                new BoundDevice { Address = "11:22:33:44:55:66", Enabled = false, MaintainConnection = true },
                new BoundDevice { Address = "AA:AA:AA:AA:AA:AA", Enabled = true, MaintainConnection = false },
                new BoundDevice { Address = "CC:CC:CC:CC:CC:CC", Enabled = true, MaintainConnection = true, BluetoothType = 1 }
            });
            Assert(BluetoothService.Shared.Maintained.SetEquals(new[] { Address }),
                "maintained set must contain exactly the enabled+opted-in device");
        });
        Test("logical phone and legacy virtual addresses never enter maintained GATT set", () =>
        {
            var manager = Manager();
            const string phoneKeyId = "918ef2367d1ea6d9";
            manager.SetBoundDevices(new[]
            {
                new BoundDevice { Address = "phone:" + phoneKeyId, Enabled = true, MaintainConnection = true, BluetoothType = 2 },
                new BoundDevice { Address = "02:55:4C:AB:CD:EF", Enabled = true, MaintainConnection = true, BluetoothType = 2 },
                new BoundDevice { Address = "AA:BB:CC:DD:EE:FF", Enabled = true, MaintainConnection = true, BluetoothType = 2 }
            });
            Assert(BluetoothService.Shared.Maintained.SetEquals(new[] { "AA:BB:CC:DD:EE:FF" }),
                "only real MAC addresses may be maintained for GATT");
            var bound = (System.Collections.Generic.List<BoundDevice>)typeof(UnlockManager)
                .GetField("_bound", Private).GetValue(manager);
            Assert(bound.Any(d => d.Address == "phone:" + phoneKeyId),
                "phone logical address must not be MAC-normalized or uppercased");
        });
        Test("maintain connection persists and defaults to off", () =>
        {
            var path = Path.Combine(Path.GetTempPath(), "unlock-device-" + Guid.NewGuid().ToString("N") + ".json");
            try
            {
                var ser = new System.Runtime.Serialization.Json.DataContractJsonSerializer(typeof(List<BoundDevice>));
                using (var fs = File.Create(path))
                    ser.WriteObject(fs, new List<BoundDevice> { new BoundDevice { Address = Address, MaintainConnection = true } });
                using (var fs = File.OpenRead(path))
                {
                    var loaded = (List<BoundDevice>)ser.ReadObject(fs);
                    Assert(loaded[0].MaintainConnection, "MaintainConnection did not persist");
                }
                File.WriteAllText(path, "[{\"Address\":\"AA:BB:CC:DD:EE:FF\",\"Enabled\":true}]");
                using (var fs = File.OpenRead(path))
                {
                    var loaded = (List<BoundDevice>)ser.ReadObject(fs);
                    Assert(!loaded[0].MaintainConnection, "missing field must default to false");
                }
            }
            finally { File.Delete(path); }
        });
        Test("presence only publishes when local unlock is enabled", () =>
        {
            var manager = Manager();
            SystemEvents.Raise(SessionSwitchReason.SessionLock);
            Nearby();
            Tick(manager);
            Assert(!LocalUnlock.PresencePresent, "presence must not publish without saved credentials");

            LocalUnlock.Available = true;
            Tick(manager);
            Assert(LocalUnlock.PresenceLocked && LocalUnlock.PresencePresent, "presence marker not published");

            manager.useLocalUnlock = false;
            Tick(manager);
            Assert(!LocalUnlock.PresencePresent, "presence must follow the local unlock switch");

            manager.useLocalUnlock = true;
            Tick(manager);
            SystemEvents.Raise(SessionSwitchReason.SessionUnlock);
            Tick(manager);
            Assert(!LocalUnlock.PresencePresent, "presence marker must clear when unlocked");
        });
        Test("presence renewal is throttled but never stalls on the first call", () =>
        {
            Assert(PresenceThrottle.Due(12345, long.MinValue), "first call must renew");
            Assert(!PresenceThrottle.Due(1000, 0), "renewal inside 2s must be skipped");
            Assert(PresenceThrottle.Due(2000, 0), "renewal after 2s must pass");
            Assert(PresenceThrottle.Due(5, int.MaxValue - 10), "tick count wrap must not stall renewal");
        });
        Test("UnlockPhone advertisement maps the stable virtual address and name", () =>
        {
            var payload = new byte[] { 0x55, 0x53, 0x50, 0x31, 0x02, 0x55, 0x4C, 0xAB, 0xCD, 0xEF };
            Assert(UnlockPhoneAdvertisement.TryParse(0xFFFF, payload, out var address, out var name), "valid UnlockPhone payload must parse");
            Assert(address == "02:55:4C:AB:CD:EF", "virtual address mismatch: " + address);
            Assert(name == "UnlockPhone-CDEF", "display name mismatch: " + name);
            var second = new byte[] { 0x55, 0x53, 0x50, 0x31, 0x02, 0x55, 0x4C, 0x12, 0x34, 0x0A };
            Assert(UnlockPhoneAdvertisement.TryParse(0xFFFF, second, out var address2, out var name2), "second valid payload must parse");
            Assert(address2 == "02:55:4C:12:34:0A" && name2 == "UnlockPhone-340A", "name must use last four hex digits without colon");
        });
        Test("UnlockPhone parser rejects malformed or unrelated manufacturer data", () =>
        {
            var valid = new byte[] { 0x55, 0x53, 0x50, 0x31, 0x02, 0x55, 0x4C, 0xAB, 0xCD, 0xEF };
            Assert(!UnlockPhoneAdvertisement.TryParse(0x1234, valid, out _, out _), "wrong company id must be rejected");
            Assert(!UnlockPhoneAdvertisement.TryParse(0xFFFF, null, out _, out _), "null data must be rejected");
            Assert(!UnlockPhoneAdvertisement.TryParse(0xFFFF, new byte[] { 0x55, 0x53 }, out _, out _), "two-byte keepalive payload must be ignored");
            Assert(!UnlockPhoneAdvertisement.TryParse(0xFFFF, valid.Take(9).ToArray(), out _, out _), "truncated payload must be rejected");
            Assert(!UnlockPhoneAdvertisement.TryParse(0xFFFF, valid.Concat(new byte[] { 0 }).ToArray(), out _, out _), "oversized payload must be rejected");
            Assert(!UnlockPhoneAdvertisement.TryParse(0xFFFF, new byte[0], out _, out _), "empty payload must be rejected");
            var badMagic = (byte[])valid.Clone(); badMagic[3] = 0x32;
            Assert(!UnlockPhoneAdvertisement.TryParse(0xFFFF, badMagic, out _, out _), "wrong version magic must be rejected");
            var badPrefix = (byte[])valid.Clone(); badPrefix[4] = 0x03;
            Assert(!UnlockPhoneAdvertisement.TryParse(0xFFFF, badPrefix, out _, out _), "non-UnlockPhone virtual prefix must be rejected");
            var badPrefix2 = (byte[])valid.Clone(); badPrefix2[6] = 0x00;
            Assert(!UnlockPhoneAdvertisement.TryParse(0xFFFF, badPrefix2, out _, out _), "partially wrong prefix must be rejected");
            Assert(!UnlockPhoneAdvertisement.TryParse(0x004C, valid, out _, out _), "other company ids must be rejected");
            Assert(UnlockPhoneAdvertisement.TryParse(0xFFFF, valid, out var address, out var name), "valid payload should parse");
            Assert(!UnlockPhoneAdvertisement.TryParse(0xFFFF, valid.Take(9).ToArray(), out address, out name), "truncated payload must fail");
            Assert(address == null && name == null, "failed parse must clear outputs");
        });
        Test("device dialog lists UnlockPhone broadcasts before paired and stronger devices", () =>
        {
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "AA:BB:CC:DD:EE:FF", Name = "PairedBand", Type = "BLE", Rssi = -40, IsPaired = true, LastSeen = DateTime.Now });
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "11:22:33:44:55:66", Name = "StrongDevice", Type = "BLE", Rssi = -45, LastSeen = DateTime.Now });
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "02:55:4C:12:34:56", Name = "UnlockPhone-3456", Type = "BLE", Rssi = -87, IsUnlockPhone = true, LastSeen = DateTime.Now });
            using var vm = new DeviceListViewModel(0);
            Call(vm, "RefreshDeviceList");
            Assert(vm.Devices.Count == 3, "expected all three devices in the list");
            Assert(vm.Devices[0].Address == "02:55:4C:12:34:56", "UnlockPhone broadcast must be listed first");
            Assert(vm.Devices[1].Address == "AA:BB:CC:DD:EE:FF" && vm.Devices[2].Address == "11:22:33:44:55:66",
                "other devices must keep paired-then-RSSI order");
        });
        Test("device dialog only prioritizes devices explicitly marked as UnlockPhone", () =>
        {
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "02:55:4C:99:88:77", Name = "ManualLookalike", Type = "BLE", Rssi = -30, LastSeen = DateTime.Now });
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "02:55:4C:12:34:56", Name = "UnlockPhone-3456", Type = "BLE", Rssi = -90, IsUnlockPhone = true, LastSeen = DateTime.Now });
            using var vm = new DeviceListViewModel(0);
            Call(vm, "RefreshDeviceList");
            Assert(vm.Devices.Count == 2 && vm.Devices[0].Name == "UnlockPhone-3456" && vm.Devices[1].Name == "ManualLookalike",
                "only explicitly marked UnlockPhone devices may be prioritized");
        });
        Test("device dialog finds UnlockPhone by suffix, virtual address and Chinese alias", () =>
        {
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "02:55:4C:12:34:56", Name = "UnlockPhone-3456", Type = "BLE", Rssi = -87, IsUnlockPhone = true, LastSeen = DateTime.Now });
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "AA:BB:CC:DD:EE:FF", Name = "Watch", Type = "BLE", Rssi = -50, LastSeen = DateTime.Now });
            using var vm = new DeviceListViewModel(0);
            Call(vm, "RefreshDeviceList");
            vm.SearchText = "3456";
            Assert(vm.Devices.Count == 1 && vm.Devices[0].Address == "02:55:4C:12:34:56", "suffix search must find UnlockPhone");
            vm.SearchText = "02:55:4c:12";
            Assert(vm.Devices.Count == 1 && vm.Devices[0].Name == "UnlockPhone-3456", "virtual address search must find UnlockPhone");
            vm.SearchText = "解锁广播";
            Assert(vm.Devices.Count == 1 && vm.Devices[0].Address == "02:55:4C:12:34:56", "Chinese alias must find UnlockPhone");
            vm.SearchText = "UnlockPhone";
            Assert(vm.Devices.Count == 1 && vm.Devices[0].Name == "UnlockPhone-3456", "English name search must find UnlockPhone");
            vm.SearchText = "Watch";
            Assert(vm.Devices.Count == 1 && vm.Devices[0].Name == "Watch", "normal device name search must still work");
            vm.SearchText = "解锁广播";
            Assert(vm.Devices.Count == 1, "Chinese alias must not match ordinary devices");
        });
        Test("device dialog hint explains how to find UnlockPhone broadcasts", () =>
        {
            using var vm = new DeviceListViewModel(0);
            Assert(vm.ScanHint.Contains("配对") && vm.ScanHint.Contains("手机认证广播"),
                "scan hint must describe pairing as the primary UnlockPhone flow");
            Assert(vm.ScanHint.Contains("UnlockPhone-XXXX") && vm.ScanHint.Contains("02:55:4C") &&
                vm.ScanHint.Contains("默认禁用"),
                "scan hint must mark legacy UnlockPhone-XXXX / 02:55:4C broadcasts as disabled by default");
        });
        Test("legacy USP1 broadcast is rejected by default and not marked as UnlockPhone", () =>
        {
            const long now = 1000L * 5000 + 1000;
            var legacy = new byte[] { 0x55, 0x53, 0x50, 0x31, 0x02, 0x55, 0x4C, 0xAB, 0xCD, 0xEF };
            var verifier = new PhoneBeaconVerifier(Array.Empty<PairedPhone>());
            var settings = new AppSettings();
            Assert(!settings.AllowLegacyPhoneBeacon, "AllowLegacyPhoneBeacon must default to false");
            var resolution = PhoneBeaconAdvertisementResolver.Resolve(
                new[] { new PhoneBeaconManufacturerData(0xFFFF, legacy) }, now, verifier, settings.AllowLegacyPhoneBeacon);
            Assert(resolution.Kind == PhoneBeaconResolutionKind.Ignored && resolution.Address == null &&
                resolution.Name == null && !resolution.IsUnlockPhone && !resolution.UsedLegacy &&
                resolution.Phone == null,
                "USP1 broadcast must be ignored and never create an UnlockPhone device by default");
        });
        Test("paired USP2 broadcast resolves normally to user label and logical address", () =>
        {
            const long now = 1000L * 5000 + 1000;
            var key = HexBytes("000102030405060708090a0b0c0d0e0f");
            var phone = new PairedPhone { KeyId = UnlockPhoneBeacon.KeyId(key), Label = "我的手机", Key = key };
            var verifier = new PhoneBeaconVerifier(new[] { phone });
            var payload = HexBytes("55535032000003e85261261cac553d50a9771a91bdeb");
            var resolution = PhoneBeaconAdvertisementResolver.Resolve(
                new[] { new PhoneBeaconManufacturerData(0xFFFF, payload) }, now, verifier, false);
            Assert(resolution.Kind == PhoneBeaconResolutionKind.MatchedV2 &&
                resolution.Address == "phone:918ef2367d1ea6d9" && resolution.Name == "我的手机" &&
                resolution.IsUnlockPhone && !resolution.UsedLegacy && resolution.Slot == 1000 &&
                resolution.Phone != null && resolution.Phone.KeyId == "918ef2367d1ea6d9",
                "valid USP2 payload with a paired key must resolve to phone:<KeyId> and label");
        });
        Test("USPN name is bounded and unpaired USP2 is shown for pairing without being verified", () =>
        {
            var payload = UnlockPhoneBeacon.CreateDeviceNamePayload("我的手机");
            Assert(UnlockPhoneBeacon.TryParseDeviceName(payload, out var name) && name == "我的手机",
                "USPN device name must roundtrip UTF-8");
            Assert(UnlockPhoneBeacon.NormalizeDeviceName("   ") == UnlockPhoneBeacon.DefaultDeviceName,
                "blank name must fallback to default");
            var longName = UnlockPhoneBeacon.NormalizeDeviceName("中文设备名称超过二十字节长度测试");
            Assert(System.Text.Encoding.UTF8.GetByteCount(longName) <= UnlockPhoneBeacon.DeviceNameMaxBytes && longName.Length > 0,
                "long name must be truncated to 20 UTF-8 bytes on codepoint boundary");
            Assert(!UnlockPhoneBeacon.TryParseDeviceName(null, out _) &&
                !UnlockPhoneBeacon.TryParseDeviceName(new byte[] { 0x55, 0x53, 0x50, 0x4E }, out _),
                "empty/invalid USPN must be rejected");
            const long now = 1000L * 5000 + 1000;
            var unknown = UnlockPhoneBeacon.ExpectedPayload(HexBytes("101112131415161718191A1B1C1D1E1F"), 1000);
            var resolution = PhoneBeaconAdvertisementResolver.Resolve(new[]
            {
                new PhoneBeaconManufacturerData(0xFFFF, UnlockPhoneBeacon.CreateDeviceNamePayload("手机甲")),
                new PhoneBeaconManufacturerData(0xFFFF, unknown)
            }, now, new PhoneBeaconVerifier(Array.Empty<PairedPhone>()), true);
            Assert(resolution.Kind == PhoneBeaconResolutionKind.UnpairedV2 &&
                resolution.Name == "手机甲" && resolution.Payload != null &&
                resolution.Address == null && resolution.Phone == null && resolution.IsUnlockPhone &&
                !resolution.UsedLegacy,
                "unpaired USP2 must resolve to listing candidate with USPN name and no logical address/presence");
        });
        Test("device dialog filter 解锁广播 lists unpaired and paired UnlockPhone devices", () =>
        {
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "AA:BB:CC:DD:EE:FF", Name = "Watch", Type = "BLE", Rssi = -40, LastSeen = DateTime.Now });
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "11:22:33:44:55:66", Name = "手机甲", Type = "BLE", Rssi = -70, IsUnlockPhone = true,
                IsUnpairedPhoneBeacon = true, BeaconPayload = new byte[22], LastSeen = DateTime.Now });
            BluetoothService.Shared.Devices.Add(new BluetoothDeviceModel { Address = "phone:918ef2367d1ea6d9", Name = "手机乙", Type = "BLE", Rssi = -60, IsUnlockPhone = true, LastSeen = DateTime.Now });
            using var vm = new DeviceListViewModel(0);
            Call(vm, "RefreshDeviceList");
            Assert(vm.Devices.Count == 3 && vm.Devices[0].IsUnlockPhone && vm.Devices[1].IsUnlockPhone,
                "UnlockPhone broadcasts must be pinned first including unpaired candidates");
            var pairedPhone = vm.Devices.Single(d => d.Address == "phone:918ef2367d1ea6d9");
            var unpairedPhone = vm.Devices.Single(d => d.IsUnpairedPhoneBeacon);
            var watchDevice = vm.Devices.Single(d => d.Address == "AA:BB:CC:DD:EE:FF");
            Assert(pairedPhone.IsPaired && pairedPhone.IsUnlockPhone && !pairedPhone.IsUnpairedPhoneBeacon,
                "paired unlock phone must be marked as paired for the device list badge");
            Assert(!unpairedPhone.IsPaired && !watchDevice.IsPaired,
                "unpaired phone candidate and ordinary unpaired devices must not be marked as paired");
            vm.IsUnlockPhoneFilter = true;
            Assert(vm.BluetoothType == 3 && vm.Devices.Count == 2 && vm.Devices.All(d => d.IsUnlockPhone),
                "解锁广播 filter must show only UnlockPhone broadcasts");
            vm.SelectedDevice = vm.Devices.First(d => d.IsUnpairedPhoneBeacon);
            Assert(!vm.SelectCommand.CanExecute(null),
                "unpaired broadcast must not be selected as a normal bound device without pairing dialog");
            vm.SelectedDevice = vm.Devices.First(d => !d.IsUnpairedPhoneBeacon);
            Assert(vm.SelectCommand.CanExecute(null), "paired unlock broadcast remains selectable");
        });
        Test("ordinary or malformed BLE devices are not misreported as UnlockPhone", () =>
        {
            const long now = 1000L * 5000 + 1000;
            var verifier = new PhoneBeaconVerifier(Array.Empty<PairedPhone>());
            foreach (var (companyId, data, label) in new[]
            {
                ((ushort)0x004C, new byte[] { 1, 2, 3 }, "unrelated manufacturer data"),
                ((ushort)0xFFFF, new byte[] { 0x55, 0x53 }, "truncated keepalive"),
                ((ushort)0xFFFF, new byte[] { 0x55, 0x53, 0x50, 0x31, 0x02, 0x55, 0x4C, 0xAB, 0xCD }, "truncated USP1"),
                ((ushort)0xFFFF, new byte[] { 0x55, 0x53, 0x50, 0x31, 0x03, 0x55, 0x4C, 0xAB, 0xCD, 0xEF }, "bad USP1 prefix"),
                ((ushort)0x1234, HexBytes("55535032000003e85261261cac553d50a9771a91bdeb"), "USP2 bytes under wrong company id")
            })
            {
                var resolution = PhoneBeaconAdvertisementResolver.Resolve(
                    new[] { new PhoneBeaconManufacturerData(companyId, data) }, now, verifier, false);
                Assert(resolution.Kind != PhoneBeaconResolutionKind.MatchedV2 &&
                    resolution.Kind != PhoneBeaconResolutionKind.MatchedLegacy &&
                    !resolution.IsUnlockPhone && resolution.Address == null && resolution.Phone == null,
                    "ordinary device must not be reported as UnlockPhone: " + label);
            }
            var malformedLegacy = PhoneBeaconAdvertisementResolver.Resolve(
                new[] { new PhoneBeaconManufacturerData(0xFFFF, new byte[] { 0x55, 0x53, 0x50, 0x31, 0x03, 0x55, 0x4C, 0xAB, 0xCD, 0xEF }) },
                now, verifier, true);
            Assert(malformedLegacy.Kind == PhoneBeaconResolutionKind.Ignored && !malformedLegacy.IsUnlockPhone,
                "malformed USP1 must stay ignored even when legacy opt-in is enabled");
            var lookalike = new BluetoothDeviceModel
            {
                Address = "02:55:4C:12:34:56", Name = "UnlockPhone-3456", Type = "BLE", Rssi = -60
            };
            Assert(!lookalike.IsUnlockPhone,
                "ordinary BLE devices must not be marked UnlockPhone from name or address prefix alone");
        });
        Test("IpcSecurity trusts only admin install roots", () =>
        {
            // 目录/路径判定（不创建系统目录，用临时路径）
            Assert(!IpcSecurity.IsUnderTrustedInstallRoot(Path.Combine(Path.GetTempPath(), "evil", "UnlockServer.exe")),
                "temp directory must not be a trusted install root");
            Assert(IpcSecurity.IsUnderTrustedInstallRoot(@"C:\Program Files\UnlockServer\UnlockServer.exe"),
                "Program Files install path must be trusted");
            Assert(IpcSecurity.IsUnderTrustedInstallRoot(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "UnlockServer.exe")),
                "Windows install path must be trusted");
            Assert(!IpcSecurity.IsUnderTrustedInstallRoot(@"C:\Program Files\UnlockServer\..\..\Users\evil\UnlockServer.exe"),
                "path traversal out of Program Files must be rejected");
            Assert(!IpcSecurity.IsUnderTrustedInstallRoot(@"C:\Program Files Evil\UnlockServer.exe"),
                "path prefix without separator boundary must be rejected");
            Assert(!IpcSecurity.IsUnderTrustedInstallRoot("UnlockServer.exe"),
                "relative path must not be a trusted install root");
            Assert(!IpcSecurity.IsUnderTrustedInstallRoot(@"\\localhost\c$\Program Files\UnlockServer\UnlockServer.exe"),
                "UNC path must not be a trusted install root");
            Assert(!IpcSecurity.IsUnderTrustedInstallRoot(null),
                "null path must not be a trusted install root");
        });
        Test("IpcSecurity enforces admin-only file ACLs and scopes test double to temp", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "unlock-regression-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                var file = Path.Combine(dir, "unlock.7.now");
                File.WriteAllText(file, "synthetic");
                var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                var permissive = new FileSecurity();
                permissive.SetAccessRuleProtection(true, false);
                permissive.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
                permissive.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
                permissive.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.Write, AccessControlType.Allow));
                new FileInfo(file).SetAccessControl(permissive);

                Assert(IpcSecurity.IsTrustedAdminFileCore(file, out var coreReason) == false && !string.IsNullOrEmpty(coreReason),
                    "real IpcSecurity must reject a non-admin write ACE even inside the regression temp directory");
                Assert(!IpcSecurity.IsTrustedAdminFileCore(Path.Combine(dir, "missing"), out _),
                    "real IpcSecurity must reject missing files");
                Assert(!IpcSecurity.IsTrustedAdminFileCore(dir, out _),
                    "real IpcSecurity must reject directories");

                Assert(IpcSecurity.IsTrustedAdminFile(file, out _),
                    "regression test double must trust files inside the regression temp directory");
                var outside = Path.Combine(Path.GetTempPath(), "unlock-outside-" + Guid.NewGuid().ToString("N"));
                File.WriteAllText(outside, "synthetic");
                try
                {
                    Assert(!IpcSecurity.IsTrustedAdminFile(outside, out _),
                        "regression test double must not trust files outside the regression temp directory");
                }
                finally { File.Delete(outside); }

                IpcSecurity.RestrictFileToAdmins(file);
                var restricted = new FileInfo(file).GetAccessControl();
                Assert(restricted.AreAccessRulesProtected, "RestrictFileToAdmins must set a protected DACL");
                foreach (FileSystemAccessRule rule in restricted.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                {
                    if (rule.AccessControlType != AccessControlType.Allow) continue;
                    var sid = rule.IdentityReference as SecurityIdentifier;
                    Assert(sid != null && (sid.Equals(systemSid) || sid.Equals(adminsSid)),
                        "RestrictFileToAdmins left a non-admin allow ACE");
                    Assert((rule.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl,
                        "RestrictFileToAdmins must keep SYSTEM/Administrators full control");
                }
                Assert(IpcSecurity.IsTrustedAdminFileCore(file, out _) == false,
                    "RestrictFileToAdmins must not make a current-user-owned file trusted");

                bool dirRejected = false;
                try { IpcSecurity.RestrictFileToAdmins(dir); }
                catch (UnauthorizedAccessException) { dirRejected = true; }
                Assert(dirRejected, "RestrictFileToAdmins must reject a directory");
            }
            finally { Directory.Delete(dir, true); }
        });
        Test("IpcSecurity rejects reparse points and unsafe path segments", () =>
        {
            var baseDir = Path.Combine(Path.GetTempPath(), "unlock-regression-" + Guid.NewGuid().ToString("N"));
            var target = Path.Combine(baseDir, "target");
            var link = Path.Combine(baseDir, "link");
            Directory.CreateDirectory(target);
            try
            {
                var psi = new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + link + "\" \"" + target + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var process = Process.Start(psi))
                {
                    if (process != null) process.WaitForExit(5000);
                }
                Assert(Directory.Exists(link), "test setup must create a directory junction");
                bool rejected = false;
                try { IpcSecurity.EnsureAdminOnlyDirectory(link); }
                catch (UnauthorizedAccessException) { rejected = true; }
                Assert(rejected, "EnsureAdminOnlyDirectory must reject a reparse-point directory");
                Assert(!IpcSecurity.IsTrustedAdminFileCore(link, out _),
                    "IsTrustedAdminFile must reject a reparse-point path");
                Assert(!IpcSecurity.IsUnderTrustedInstallRoot(@"C:\Program Files\UnlockServer\.. \UnlockServer.exe"),
                    "path segments with trailing spaces must be rejected");
            }
            finally
            {
                if (Directory.Exists(link)) Directory.Delete(link, false);
                if (Directory.Exists(baseDir)) Directory.Delete(baseDir, true);
            }
        });
        Test("Provider source paths require direct child under trusted install root", () =>
        {
            var baseDir = Path.Combine(Path.GetTempPath(), "unlock-regression-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(baseDir);
            try
            {
                var provider = Path.Combine(baseDir, "UnlockServer.Provider.dll");
                File.WriteAllText(provider, "synthetic-provider");
                Assert(IpcSecurity.IsDirectChildFile(provider, baseDir, "UnlockServer.Provider.dll"),
                    "direct child provider path must pass the pure path check");
                Assert(IpcSecurity.IsDirectChildFile(provider, baseDir + "\\", "UnlockServer.Provider.dll"),
                    "base directory trailing separator must normalize");
                Assert(IpcSecurity.IsDirectChildFile(@"C:\Program Files\UnlockServer\UnlockServer.Provider.dll",
                    @"C:\Program Files\UnlockServer", "UnlockServer.Provider.dll"),
                    "installed provider path must pass the pure path check");
                Assert(!IpcSecurity.IsDirectChildFile(Path.Combine(baseDir, "x64", "UnlockServer.Provider.dll"), baseDir, "UnlockServer.Provider.dll"),
                    "provider path in a subdirectory must be rejected");
                Assert(!IpcSecurity.IsDirectChildFile(Path.Combine(baseDir, "..", "evil", "UnlockServer.Provider.dll"), baseDir, "UnlockServer.Provider.dll"),
                    "provider path traversal must be rejected");
                Assert(!IpcSecurity.IsDirectChildFile(provider, baseDir, "Other.dll"),
                    "provider file name mismatch must be rejected");
                Assert(!IpcSecurity.IsDirectChildFile(provider + ":stream", baseDir, "UnlockServer.Provider.dll"),
                    "provider alternate data stream must be rejected");
                Assert(!IpcSecurity.IsDirectChildFile(null, baseDir, "UnlockServer.Provider.dll"),
                    "null provider path must be rejected");
                Assert(!IpcSecurity.IsDirectChildFile(provider, Path.GetTempPath(), "UnlockServer.Provider.dll"),
                    "wrong base directory must be rejected");

                Assert(!LocalUnlock.IsTrustedProviderSourceCore(provider, baseDir, "UnlockServer.Provider.dll"),
                    "writable temp directory must never be accepted as provider source");
                Assert(!LocalUnlock.IsTrustedProviderSourceCore(Path.Combine(baseDir, "Other.dll"), baseDir, "UnlockServer.Provider.dll"),
                    "non-provider file name must never be accepted as provider source");
            }
            finally { Directory.Delete(baseDir, true); }
        });
        Test("Provider update compares SHA-256 instead of timestamps", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "unlock-regression-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(dir);
            try
            {
                var source = Path.Combine(dir, "source.dll");
                var target = Path.Combine(dir, "target.dll");
                File.WriteAllText(source, "synthetic-same-content");
                File.WriteAllText(target, "synthetic-same-content");
                File.SetLastWriteTimeUtc(source, new DateTime(2020, 1, 1, 0, 0, 0, DateTimeKind.Utc));
                File.SetLastWriteTimeUtc(target, new DateTime(2030, 1, 1, 0, 0, 0, DateTimeKind.Utc));
                Assert(LocalUnlock.FileSha256Matches(source, target),
                    "identical content must not trigger an update even when the target timestamp is newer");
                File.WriteAllText(source, "synthetic-new-content");
                Assert(!LocalUnlock.FileSha256Matches(source, target),
                    "different SHA-256 content must trigger an update");
                Assert(!LocalUnlock.FileSha256Matches(source, Path.Combine(dir, "missing.dll")),
                    "missing target must trigger an update");
            }
            finally { Directory.Delete(dir, true); }
        });
        Test("Provider registration requires canonical InprocServer32 path and trusted target", () =>
        {
            const string installDir = @"C:\Program Files\UnlockServer";
            const string canonical = @"C:\Program Files\UnlockServer\UnlockServer.Provider.dll";
            const string dllName = "UnlockServer.Provider.dll";
            Func<string, bool> trusted = path =>
                string.Equals(path, canonical, StringComparison.OrdinalIgnoreCase);

            Assert(ProviderRegistrationPolicy.IsValid(true, canonical, installDir, dllName, trusted),
                "canonical registration with trusted file must be valid");
            Assert(ProviderRegistrationPolicy.IsValid(true,
                    @"c:\program files\unlockserver\unlockserver.provider.dll", installDir, dllName, trusted),
                "canonical path comparison must be case-insensitive");
            Assert(!ProviderRegistrationPolicy.IsValid(false, canonical, installDir, dllName, trusted),
                "missing LM Credential Providers key must invalidate registration");
            Assert(!ProviderRegistrationPolicy.IsValid(true, null, installDir, dllName, trusted),
                "missing InprocServer32 value must invalidate registration");
            Assert(!ProviderRegistrationPolicy.IsValid(true, "", installDir, dllName, trusted),
                "empty InprocServer32 value must invalidate registration");
            Assert(!ProviderRegistrationPolicy.IsValid(true,
                    @"D:\UnlockServer-2.4.1.0-L\UnlockServer.Provider.dll", installDir, dllName, trusted),
                "old portable registration path must be rejected and repaired");
            Assert(!ProviderRegistrationPolicy.IsValid(true,
                    @"C:\Program Files\Other\UnlockServer.Provider.dll", installDir, dllName, trusted),
                "provider path outside this install directory must be rejected");
            Assert(!ProviderRegistrationPolicy.IsValid(true,
                    @"C:\Program Files\UnlockServer\..\Other\UnlockServer.Provider.dll", installDir, dllName, trusted),
                "path traversal out of install directory must be rejected");
            Assert(!ProviderRegistrationPolicy.IsValid(true, canonical + ":stream", installDir, dllName, trusted),
                "alternate data stream path must be rejected");
            Assert(!ProviderRegistrationPolicy.IsValid(true, dllName, installDir, dllName, trusted),
                "relative InprocServer32 path must be rejected");
            Assert(!ProviderRegistrationPolicy.IsValid(true, canonical, "relative-install-dir", dllName, trusted),
                "relative install directory must be rejected");
            Assert(!ProviderRegistrationPolicy.IsValid(true, canonical, installDir, "Other.dll", trusted),
                "provider file name mismatch must be rejected");
            Assert(!ProviderRegistrationPolicy.IsValid(true, canonical, installDir, dllName, path => false),
                "untrusted/missing/reparse target file must invalidate registration");
            Assert(!ProviderRegistrationPolicy.IsValid(true, canonical, installDir, dllName,
                    path => { throw new IOException("synthetic trust check failure"); }),
                "trust check exception must fail closed");
        });
        Test("Legacy data migration policy is idempotent and fails closed only for credentials", () =>
        {
            Assert(UnlockMaintenancePolicy.ShouldHardenExistingDataDirectory(true, true),
                "admin startup with existing data directory must harden/migrate");
            Assert(!UnlockMaintenancePolicy.ShouldHardenExistingDataDirectory(false, true),
                "non-admin startup must skip data directory hardening");
            Assert(!UnlockMaintenancePolicy.ShouldHardenExistingDataDirectory(true, false),
                "missing data directory must not be created during startup migration");

            foreach (var name in new[] { "local.cred", "cred.entropy", "LOCAL.CRED.tmp", "local.cred.prev", "local.cred.legacy.bak" })
                Assert(UnlockMaintenancePolicy.IsCredentialDataFile(name),
                    "credential/entropy file must fail closed: " + name);
            foreach (var name in new[] { "unlock.7.now", "unlock.7.cancel", "unlock.7.hint", "provider.log", "secrets.dat" })
                Assert(!UnlockMaintenancePolicy.IsCredentialDataFile(name),
                    "non-credential file must not be classified as credential: " + name);

            Assert(UnlockMaintenancePolicy.ClassifyLegacyFileResult("local.cred", true, false) ==
                    LegacyDataFileOutcome.TightenedTrustedFile,
                "trusted-owner credential must be tightened without deletion");
            Assert(UnlockMaintenancePolicy.ClassifyLegacyFileResult("unlock.7.now", true, true) ==
                    LegacyDataFileOutcome.RemovedUntrustedFile,
                "untrusted legacy IPC file must be safely removed");
            Assert(UnlockMaintenancePolicy.ClassifyLegacyFileResult("cred.entropy", false, false) ==
                    LegacyDataFileOutcome.FailedCredentialFile,
                "credential migration failure must fail closed and prompt re-entry");
            Assert(UnlockMaintenancePolicy.ClassifyLegacyFileResult("unlock.7.hint", false, false) ==
                    LegacyDataFileOutcome.FailedNonCredentialFile,
                "non-credential migration failure must not block other cleanup");
        });
        Test("IpcSecurity legacy migration removes untrusted files and reparse links safely", () =>
        {
            var baseDir = Path.Combine(Path.GetTempPath(), "unlock-regression-" + Guid.NewGuid().ToString("N"));
            var target = Path.Combine(baseDir, "target");
            var link = Path.Combine(baseDir, "unlock.7.now");
            var regular = Path.Combine(baseDir, "unlock.7.warn");
            var subdir = Path.Combine(baseDir, "sub");
            Directory.CreateDirectory(target);
            try
            {
                var sentinel = Path.Combine(target, "sentinel.txt");
                File.WriteAllText(sentinel, "synthetic");
                File.WriteAllText(regular, "synthetic");
                Directory.CreateDirectory(subdir);

                string reason;
                bool removed;
                Assert(!IpcSecurity.TryTightenLegacyTrustedOwnerFile(regular, out reason) && reason.Contains("属主"),
                    "current-user-owned legacy file must not be treated as trusted owner");
                Assert(!IpcSecurity.IsTrustedAdminFileCore(regular, out _),
                    "legacy current-user file remains untrusted");
                Assert(IpcSecurity.TryHardenOrRemoveLegacyFile(regular, out removed, out reason) &&
                    removed && !File.Exists(regular),
                    "untrusted legacy IPC file must be safely removed during migration");

                var psi = new ProcessStartInfo("cmd.exe", "/c mklink /J \"" + link + "\" \"" + target + "\"")
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using (var process = Process.Start(psi))
                {
                    if (process != null) process.WaitForExit(5000);
                }
                Assert(Directory.Exists(link), "test setup must create a legacy reparse link");
                Assert(!IpcSecurity.TryTightenLegacyTrustedOwnerFile(link, out reason) && reason.Contains("重解析"),
                    "reparse link must not be tightened");
                Assert(!IpcSecurity.IsTrustedAdminFileCore(link, out _),
                    "reparse link must not be trusted");
                Assert(IpcSecurity.TryHardenOrRemoveLegacyFile(link, out removed, out reason) &&
                    removed && !Directory.Exists(link) && File.Exists(sentinel),
                    "legacy reparse link must be removed without touching its target");

                Assert(!IpcSecurity.TryHardenOrRemoveLegacyFile(subdir, out removed, out reason) &&
                    !removed && Directory.Exists(subdir),
                    "ordinary directory must not be removed as a legacy file");
                Assert(IpcSecurity.TryDeleteFileNoFollow(Path.Combine(baseDir, "missing"), out reason),
                    "deleting missing entry no-follow reports success idempotently");
            }
            finally
            {
                if (Directory.Exists(link)) Directory.Delete(link, false);
                if (Directory.Exists(baseDir)) Directory.Delete(baseDir, true);
            }
        });
        Test("EnsureAdminOnlyDirectory rejects untrusted existing directories and fails closed on create", () =>
        {
            var existing = Path.Combine(Path.GetTempPath(), "unlock-regression-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(existing);
            var created = Path.Combine(Path.GetTempPath(), "unlock-regression-" + Guid.NewGuid().ToString("N"));
            try
            {
                var owner = new DirectoryInfo(existing).GetAccessControl()
                    .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                var ownerTrusted = owner != null && (owner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                    owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid));
                if (!ownerTrusted)
                {
                    bool rejected = false;
                    try { IpcSecurity.EnsureAdminOnlyDirectory(existing); }
                    catch (UnauthorizedAccessException) { rejected = true; }
                    Assert(rejected, "current-user-owned directory must be rejected without being trusted");
                }

                bool creationRejected = false;
                try { IpcSecurity.EnsureAdminOnlyDirectory(created); }
                catch (UnauthorizedAccessException) { creationRejected = true; }
                if (creationRejected)
                {
                    Assert(!Directory.Exists(created), "failed admin directory creation must remove the half-created directory");
                }
                else
                {
                    // Only elevated administrators/SYSTEM can assign the Administrators owner.
                    var createdOwner = new DirectoryInfo(created).GetAccessControl()
                        .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                    Assert(createdOwner != null && (createdOwner.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                        createdOwner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)),
                        "created admin directory must have a trusted owner");
                    var acl = new DirectoryInfo(created).GetAccessControl();
                    Assert(acl.AreAccessRulesProtected, "created admin directory must have a protected DACL");
                    foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                    {
                        if (rule.AccessControlType != AccessControlType.Allow) continue;
                        var sid = rule.IdentityReference as SecurityIdentifier;
                        Assert(sid != null && (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) ||
                            sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)),
                            "created admin directory must not allow non-admin SIDs");
                    }
                }
            }
            finally
            {
                if (Directory.Exists(existing)) Directory.Delete(existing, true);
                if (Directory.Exists(created)) Directory.Delete(created, true);
            }
        });
        Test("credential identity resolver uses configured target account instead of elevated identity", () =>
        {
            const string aliceSid = "S-1-5-21-10-20-30-1001";
            const string adminSid = "S-1-5-21-10-20-30-500";
            var sids = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "CONTOSO\\Alice", aliceSid },
                { "Alice", aliceSid }
            };
            Func<string, string> resolveSid = name => sids.TryGetValue(name, out var value) ? value : null;
            Func<string, string> resolveName = sid => sid == aliceSid ? "CONTOSO\\Alice" : null;

            Assert(LocalUnlock.TryResolveCredentialIdentity("CONTOSO\\Alice", "CONTOSO", "Administrator", adminSid,
                resolveSid, resolveName, out var domain, out var user, out var sid) &&
                domain == "CONTOSO" && user == "Alice" && sid == aliceSid,
                "explicit configured account must resolve to target SID, not elevated process SID");
            Assert(LocalUnlock.TryResolveCredentialIdentity("Alice", "CONTOSO", "Administrator", adminSid,
                resolveSid, resolveName, out domain, out user, out sid) &&
                domain == "CONTOSO" && user == "Alice" && sid == aliceSid,
                "bare configured account must resolve to target SID and canonical domain");
            Assert(!LocalUnlock.TryResolveCredentialIdentity("CONTOSO\\Unknown", "CONTOSO", "Administrator", adminSid,
                resolveSid, resolveName, out _, out _, out _),
                "unresolved configured account must fail closed instead of using current identity");
            Assert(LocalUnlock.TryResolveCredentialIdentity("", "CONTOSO", "Alice", aliceSid,
                resolveSid, resolveName, out domain, out user, out sid) &&
                domain == "CONTOSO" && user == "Alice" && sid == aliceSid,
                "empty override keeps current identity fallback");
        });
        Test("SaveCredential stores configured target SID and validates credential identity", () =>
        {
            var dir = TempDir();
            try
            {
                ResetCredentialHooks();
                LocalUnlock.DataDir = dir;
                UseSyntheticCredentialHooks(allowDirectory: true, allowFileWrites: true);
                const string aliceSid = "S-1-5-21-10-20-30-1001";
                const string bobSid = "S-1-5-21-10-20-30-1002";
                LocalUnlock.IdentitySidLookupHook = name =>
                    string.Equals(name, "CONTOSO\\Alice", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(name, "Alice", StringComparison.OrdinalIgnoreCase) ? aliceSid :
                    string.Equals(name, "CONTOSO\\Bob", StringComparison.OrdinalIgnoreCase) ? bobSid : null;
                LocalUnlock.IdentityNameLookupHook = sid =>
                    sid == aliceSid ? "CONTOSO\\Alice" : sid == bobSid ? "CONTOSO\\Bob" : null;

                Assert(LocalUnlock.SaveCredential("CONTOSO\\Alice", "Synthetic-Password-One"),
                    "SaveCredential must resolve configured target account and save");
                var entropy = File.ReadAllBytes(LocalUnlock.EntropyPath);
                var plain = Encoding.UTF8.GetString(SyntheticUnprotect(
                    File.ReadAllBytes(LocalUnlock.CredPath), entropy));
                Assert(plain.EndsWith("\n" + aliceSid, StringComparison.Ordinal),
                    "stored credential SID must be target account SID, not elevated process SID");
                Assert(LocalUnlock.HasSavedCredentialFor("CONTOSO\\Alice"),
                    "credential identity validation must accept matching target SID");
                Assert(!LocalUnlock.HasSavedCredentialFor("CONTOSO\\Bob"),
                    "credential identity validation must reject mismatched account SID");

                var before = File.ReadAllBytes(LocalUnlock.CredPath);
                Assert(!LocalUnlock.SaveCredential("CONTOSO\\Unknown", "Synthetic-Password-Two"),
                    "unresolved configured account must fail closed");
                Assert(File.ReadAllBytes(LocalUnlock.CredPath).SequenceEqual(before),
                    "failed identity resolution must not overwrite existing credential");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(dir, true);
            }
        });
        Test("LocalUnlock rejects pre-seeded credential directory without writing credential", () =>
        {
            var dir = TempDir();
            try
            {
                var info = new DirectoryInfo(dir);
                var acl = info.GetAccessControl();
                var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                acl.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.Modify,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
                    AccessControlType.Allow));
                info.SetAccessControl(acl);

                ResetCredentialHooks();
                LocalUnlock.DataDir = dir;
                UseSyntheticCredentialHooks(allowDirectory: false);
                Assert(!LocalUnlock.SaveCredential("synthetic-user", "Synthetic-Password-Only"),
                    "SaveCredential must reject a pre-seeded user-owned permissive directory");
                Assert(!File.Exists(LocalUnlock.CredPath), "rejected directory must not get local.cred");
                Assert(!File.Exists(LocalUnlock.EntropyPath), "rejected directory must not get cred.entropy");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(dir, true);
            }
        });
        Test("HasSavedCredential requires a trusted credential file", () =>
        {
            var trustedDir = TempDir();
            var untrustedDir = TempDir("unlock-outside-");
            try
            {
                File.WriteAllBytes(Path.Combine(trustedDir, "local.cred"), new byte[] { 1, 2, 3 });
                File.WriteAllBytes(Path.Combine(untrustedDir, "local.cred"), new byte[] { 1, 2, 3 });
                ResetCredentialHooks();
                LocalUnlock.DataDir = trustedDir;
                Assert(LocalUnlock.HasSavedCredential(),
                    "regression test double trusts credential inside its temp directory");
                LocalUnlock.DataDir = untrustedDir;
                Assert(!LocalUnlock.HasSavedCredential(),
                    "HasSavedCredential must reject a credential file outside trusted locations");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(trustedDir, true);
                Directory.Delete(untrustedDir, true);
            }
        });
        Test("EnsureCredentialEntropy validates existing entropy and generates 32 bytes", () =>
        {
            var dir = TempDir();
            try
            {
                ResetCredentialHooks();
                LocalUnlock.DataDir = dir;
                UseSyntheticCredentialHooks(allowDirectory: true, allowFileWrites: true);
                var expected = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
                File.WriteAllBytes(LocalUnlock.EntropyPath, expected);
                var actual = LocalUnlock.EnsureCredentialEntropy();
                Assert(actual.Length == 32 && actual.SequenceEqual(expected),
                    "existing 32-byte entropy must be read and returned");

                foreach (int length in new[] { 31, 33, 65 })
                {
                    File.WriteAllBytes(LocalUnlock.EntropyPath, new byte[length]);
                    bool rejected = false;
                    try { LocalUnlock.EnsureCredentialEntropy(); }
                    catch (InvalidDataException) { rejected = true; }
                    Assert(rejected, "credential entropy length " + length + " must be rejected");
                }

                File.Delete(LocalUnlock.EntropyPath);
                byte[] written = null;
                LocalUnlock.CreateProtectedFileHook = (path, bytes) =>
                {
                    written = (byte[])bytes.Clone();
                    File.WriteAllBytes(path, bytes);
                };
                var created = LocalUnlock.EnsureCredentialEntropy();
                Assert(created.Length == 32 && written != null && written.Length == 32 &&
                    File.Exists(LocalUnlock.EntropyPath) &&
                    File.ReadAllBytes(LocalUnlock.EntropyPath).SequenceEqual(created),
                    "missing entropy must be generated as 32 bytes");
                var again = LocalUnlock.EnsureCredentialEntropy();
                Assert(again.SequenceEqual(created), "existing entropy must be reused");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(dir, true);
            }
        });
        Test("MigrateLegacyCredentialIfNeeded rewrites legacy credential with entropy", () =>
        {
            var dir = TempDir();
            try
            {
                ResetCredentialHooks();
                LocalUnlock.DataDir = dir;
                UseSyntheticCredentialHooks(allowDirectory: true, allowFileWrites: true);
                var payload = Encoding.UTF8.GetBytes(
                    ".\nsynthetic-user\nSynthetic-Password-Only\nS-1-5-21-1-2-3-1001");
                var legacyBlob = SyntheticProtect(payload, null);
                File.WriteAllBytes(LocalUnlock.CredPath, legacyBlob);
                Assert(LocalUnlock.TryDecryptLegacyCredential(legacyBlob, out var decrypted) &&
                    decrypted.SequenceEqual(payload), "legacy synthetic payload must be decryptable without entropy");

                LocalUnlock.MigrateLegacyCredentialIfNeeded();

                Assert(File.Exists(LocalUnlock.EntropyPath) &&
                    new FileInfo(LocalUnlock.EntropyPath).Length == 32,
                    "migration must create a 32-byte entropy file");
                var entropy = File.ReadAllBytes(LocalUnlock.EntropyPath);
                var migrated = File.ReadAllBytes(LocalUnlock.CredPath);
                Assert(!migrated.SequenceEqual(legacyBlob), "migration must rewrite credential with entropy");
                Assert(SyntheticUnprotect(migrated, entropy).SequenceEqual(payload),
                    "migrated credential must decrypt with new entropy back to original payload");
                bool legacyRejected = false;
                try { SyntheticUnprotect(migrated, null); }
                catch (CryptographicException) { legacyRejected = true; }
                Assert(legacyRejected, "migrated credential must not decrypt without entropy");
                Assert(!File.Exists(LocalUnlock.CredPath + ".legacy.bak"),
                    "legacy backup must be removed after successful migration");
                Assert(!File.Exists(LocalUnlock.CredPath + ".tmp"),
                    "migration must not leave temporary credential file");
                Assert(!File.Exists(LocalUnlock.CredPath + ".prev"),
                    "migration must not leave previous credential backup");

                var snapshot = (byte[])migrated.Clone();
                LocalUnlock.MigrateLegacyCredentialIfNeeded();
                Assert(File.ReadAllBytes(LocalUnlock.CredPath).SequenceEqual(snapshot) &&
                    File.ReadAllBytes(LocalUnlock.EntropyPath).SequenceEqual(entropy),
                    "migration must be idempotent when entropy already exists");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(dir, true);
            }
        });
        Test("MigrateLegacyCredentialIfNeeded rolls back new entropy when rewrite fails", () =>
        {
            var dir = TempDir();
            try
            {
                ResetCredentialHooks();
                LocalUnlock.DataDir = dir;
                UseSyntheticCredentialHooks(allowDirectory: true, allowFileWrites: true);
                LocalUnlock.CreateProtectedFileHook = (path, bytes) =>
                {
                    if (path.EndsWith("local.cred.legacy.bak", StringComparison.OrdinalIgnoreCase))
                        throw new IOException("synthetic backup write failure");
                    File.WriteAllBytes(path, bytes);
                };
                var payload = Encoding.UTF8.GetBytes(
                    ".\nsynthetic-user\nSynthetic-Password-Only\nS-1-5-21-1-2-3-1001");
                var legacyBlob = SyntheticProtect(payload, null);
                File.WriteAllBytes(LocalUnlock.CredPath, legacyBlob);

                LocalUnlock.MigrateLegacyCredentialIfNeeded();

                Assert(File.ReadAllBytes(LocalUnlock.CredPath).SequenceEqual(legacyBlob),
                    "failed migration after entropy creation must keep legacy credential unchanged");
                Assert(!File.Exists(LocalUnlock.EntropyPath),
                    "failed migration must roll back newly created entropy");
                Assert(!File.Exists(LocalUnlock.CredPath + ".tmp") &&
                    !File.Exists(LocalUnlock.CredPath + ".prev") &&
                    !File.Exists(LocalUnlock.CredPath + ".legacy.bak"),
                    "failed migration must not leave temporary/backup files");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(dir, true);
            }
        });
        Test("MigrateLegacyCredentialIfNeeded rolls back rewritten credential when verification fails", () =>
        {
            var dir = TempDir();
            try
            {
                ResetCredentialHooks();
                LocalUnlock.DataDir = dir;
                UseSyntheticCredentialHooks(allowDirectory: true, allowFileWrites: true);
                LocalUnlock.UnprotectHook = (data, entropy) =>
                    entropy == null ? SyntheticUnprotect(data, null) : null;
                var payload = Encoding.UTF8.GetBytes(
                    ".\nsynthetic-user\nSynthetic-Password-Only\nS-1-5-21-1-2-3-1001");
                var legacyBlob = SyntheticProtect(payload, null);
                File.WriteAllBytes(LocalUnlock.CredPath, legacyBlob);

                LocalUnlock.MigrateLegacyCredentialIfNeeded();

                Assert(File.ReadAllBytes(LocalUnlock.CredPath).SequenceEqual(legacyBlob),
                    "failed verification must restore legacy credential");
                Assert(!File.Exists(LocalUnlock.EntropyPath),
                    "failed verification must roll back newly created entropy");
                Assert(!File.Exists(LocalUnlock.CredPath + ".tmp") &&
                    !File.Exists(LocalUnlock.CredPath + ".prev") &&
                    !File.Exists(LocalUnlock.CredPath + ".legacy.bak"),
                    "failed verification must not leave temporary/backup files");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(dir, true);
            }
        });
        Test("MigrateLegacyCredentialIfNeeded recovers interrupted credential backup before migrating", () =>
        {
            var dir = TempDir();
            try
            {
                ResetCredentialHooks();
                LocalUnlock.DataDir = dir;
                UseSyntheticCredentialHooks(allowDirectory: true, allowFileWrites: true);
                var payload = Encoding.UTF8.GetBytes(
                    ".\nsynthetic-user\nSynthetic-Password-Only\nS-1-5-21-1-2-3-1001");
                var legacyBlob = SyntheticProtect(payload, null);
                File.WriteAllBytes(LocalUnlock.CredPath + ".prev", legacyBlob);

                LocalUnlock.MigrateLegacyCredentialIfNeeded();

                Assert(File.Exists(LocalUnlock.CredPath) &&
                    File.Exists(LocalUnlock.EntropyPath) &&
                    !File.Exists(LocalUnlock.CredPath + ".prev"),
                    "interrupted backup must be recovered and migrated with entropy");
                var entropy = File.ReadAllBytes(LocalUnlock.EntropyPath);
                var migrated = File.ReadAllBytes(LocalUnlock.CredPath);
                Assert(SyntheticUnprotect(migrated, entropy).SequenceEqual(payload),
                    "recovered legacy credential must migrate to entropy-protected payload");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(dir, true);
            }
        });
        Test("MigrateLegacyCredentialIfNeeded migrates recovered legacy credential when entropy already exists", () =>
        {
            var dir = TempDir();
            try
            {
                ResetCredentialHooks();
                LocalUnlock.DataDir = dir;
                UseSyntheticCredentialHooks(allowDirectory: true, allowFileWrites: true);
                var payload = Encoding.UTF8.GetBytes(
                    ".\nsynthetic-user\nSynthetic-Password-Only\nS-1-5-21-1-2-3-1001");
                var legacyBlob = SyntheticProtect(payload, null);
                var staleEntropy = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
                File.WriteAllBytes(LocalUnlock.EntropyPath, staleEntropy);
                File.WriteAllBytes(LocalUnlock.CredPath + ".prev", legacyBlob);

                LocalUnlock.MigrateLegacyCredentialIfNeeded();

                var entropy = File.ReadAllBytes(LocalUnlock.EntropyPath);
                var migrated = File.ReadAllBytes(LocalUnlock.CredPath);
                Assert(!migrated.SequenceEqual(legacyBlob) &&
                    SyntheticUnprotect(migrated, entropy).SequenceEqual(payload),
                    "recovered legacy credential must be migrated using existing entropy");
                Assert(!File.Exists(LocalUnlock.CredPath + ".prev") &&
                    !File.Exists(LocalUnlock.CredPath + ".legacy.bak") &&
                    !File.Exists(LocalUnlock.CredPath + ".tmp"),
                    "recovered migration must not leave backup/temp files");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(dir, true);
            }
        });
        Test("SaveCredential replaces atomically with backup and recovers interrupted backup", () =>
        {
            var dir = TempDir();
            try
            {
                ResetCredentialHooks();
                LocalUnlock.DataDir = dir;
                UseSyntheticCredentialHooks(allowDirectory: true, allowFileWrites: true);
                const string syntheticSid = "S-1-5-21-1-2-3-2001";
                LocalUnlock.IdentitySidLookupHook = name =>
                    string.Equals(name, "synthetic-user", StringComparison.OrdinalIgnoreCase) ? syntheticSid : null;
                LocalUnlock.IdentityNameLookupHook = sid => sid == syntheticSid ? ".\\synthetic-user" : null;
                var stalePayload = Encoding.UTF8.GetBytes(".\nold-user\nOldSyntheticPassword\n");
                File.WriteAllBytes(LocalUnlock.CredPath + ".prev", SyntheticProtect(stalePayload, null));

                Assert(LocalUnlock.SaveCredential("synthetic-user", "Synthetic-Password-One"),
                    "SaveCredential must recover interrupted backup and replace atomically");
                Assert(!File.Exists(LocalUnlock.CredPath + ".prev") &&
                    !File.Exists(LocalUnlock.CredPath + ".tmp"),
                    "successful SaveCredential must remove temp/previous files");
                var entropy = File.ReadAllBytes(LocalUnlock.EntropyPath);
                var first = SyntheticUnprotect(File.ReadAllBytes(LocalUnlock.CredPath), entropy);
                Assert(Encoding.UTF8.GetString(first).Contains("Synthetic-Password-One"),
                    "first saved credential must decrypt with generated entropy");

                Assert(LocalUnlock.SaveCredential("synthetic-user", "Synthetic-Password-Two"),
                    "SaveCredential must replace an existing trusted credential");
                var second = SyntheticUnprotect(File.ReadAllBytes(LocalUnlock.CredPath), entropy);
                Assert(Encoding.UTF8.GetString(second).Contains("Synthetic-Password-Two") &&
                    !File.Exists(LocalUnlock.CredPath + ".prev") &&
                    !File.Exists(LocalUnlock.CredPath + ".tmp"),
                    "second save must keep new credential and remove previous backup");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(dir, true);
            }
        });
        Test("MigrateLegacyCredentialIfNeeded fails closed on untrusted directory and corrupt blob", () =>
        {
            var untrustedDir = TempDir();
            var trustedDir = TempDir();
            try
            {
                var payload = Encoding.UTF8.GetBytes(".\nsynthetic-user\nSynthetic-Password-Only\n");
                var legacyBlob = SyntheticProtect(payload, null);
                ResetCredentialHooks();
                LocalUnlock.DataDir = untrustedDir;
                UseSyntheticCredentialHooks(allowDirectory: false, allowFileWrites: true);
                File.WriteAllBytes(LocalUnlock.CredPath, legacyBlob);
                LocalUnlock.MigrateLegacyCredentialIfNeeded();
                Assert(File.ReadAllBytes(LocalUnlock.CredPath).SequenceEqual(legacyBlob),
                    "migration must not overwrite legacy credential in an untrusted directory");
                Assert(!File.Exists(LocalUnlock.EntropyPath),
                    "migration must not create entropy in an untrusted directory");

                ResetCredentialHooks();
                LocalUnlock.DataDir = trustedDir;
                UseSyntheticCredentialHooks(allowDirectory: true, allowFileWrites: true);
                var corrupt = new byte[] { 1, 2, 3, 4 };
                File.WriteAllBytes(LocalUnlock.CredPath, corrupt);
                LocalUnlock.MigrateLegacyCredentialIfNeeded();
                Assert(File.ReadAllBytes(LocalUnlock.CredPath).SequenceEqual(corrupt),
                    "undecryptable legacy credential must be left untouched");
                Assert(!File.Exists(LocalUnlock.EntropyPath),
                    "undecryptable legacy credential must not get new entropy");
                Assert(!File.Exists(LocalUnlock.CredPath + ".legacy.bak") &&
                    !File.Exists(LocalUnlock.CredPath + ".tmp"),
                    "failed migration must not leave backup/temp files");
            }
            finally
            {
                ResetCredentialHooks();
                Directory.Delete(untrustedDir, true);
                Directory.Delete(trustedDir, true);
            }
        });
        Test("LogRedactor masks accounts, addresses, phone key ids and exception details", () =>
        {
            Assert(LogRedactor.MaskAccount(@"CORP\alice") == "u***", "account mask must use fixed redacted form");
            Assert(!LogRedactor.MaskAccount(@"CORP\alice").Contains("alice") &&
                !LogRedactor.MaskAccount(@"CORP\alice").Contains("CORP"),
                "account mask must not reveal user or domain");
            Assert(LogRedactor.MaskAccount(null) == "" && LogRedactor.MaskAccount("") == "" &&
                LogRedactor.MaskAccount("   ") == "", "empty account must mask to empty");

            string maskedMac = LogRedactor.MaskAddress(Address);
            Assert(maskedMac != Address && maskedMac == "AA:**:**:EE:FF",
                "MAC mask must hide middle bytes: " + maskedMac);
            Assert(LogRedactor.MaskAddress("aa-bb-cc-dd-ee-ff") == maskedMac &&
                LogRedactor.MaskAddress("aabbccddeeff") == maskedMac,
                "MAC mask must handle dash and contiguous forms");
            string maskedPhone = LogRedactor.MaskAddress("phone:0123456789abcdef");
            Assert(!maskedPhone.Contains("0123456789abcdef") && maskedPhone == "phone:0123...",
                "phone logical address must expose only truncated key id: " + maskedPhone);
            Assert(LogRedactor.MaskPhoneKeyId("0123456789abcdef") == "0123...",
                "phone key id mask must keep only first 4 chars");
            Assert(!LogRedactor.MaskPhoneKeyId("abcd").Contains("abcd"),
                "short phone key id must not be printed in full");
            Assert(LogRedactor.MaskAddress("") == "" && LogRedactor.MaskAddress(null) == "",
                "empty address must mask to empty");
            string unknown = LogRedactor.MaskAddress("BluetoothLE#BluetoothLE00:11:22:33:44:55");
            Assert(unknown != "BluetoothLE#BluetoothLE00:11:22:33:44:55" && !unknown.Contains("11:22:33"),
                "unrecognized address must not be logged raw");

            var exception = new InvalidOperationException("password=secret C:\\Users\\alice\\config.ini",
                new Exception("inner-secret-value"));
            string redacted = LogRedactor.ForException(exception);
            Assert(!redacted.Contains("secret") && !redacted.Contains("alice") &&
                !redacted.Contains("password") && !redacted.Contains("config.ini") &&
                redacted.Contains("InvalidOperationException"),
                "exception redaction must keep only safe type/code: " + redacted);
            Assert(LogRedactor.ForException(null) == "", "null exception must mask to empty");
        });
        Test("RestrictFileToAdmins tightens legacy readable config and log files", () =>
        {
            var dir = TempDir();
            try
            {
                foreach (var name in new[] { "unlockserver.ini", "devices.json", "log_20261222.txt" })
                {
                    var file = Path.Combine(dir, name);
                    File.WriteAllText(file, "synthetic-fixture");
                    var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
                    var authenticatedSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
                    var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
                    var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                    var legacy = new FileSecurity();
                    legacy.SetAccessRuleProtection(true, false);
                    legacy.AddAccessRule(new FileSystemAccessRule(systemSid, FileSystemRights.FullControl, AccessControlType.Allow));
                    legacy.AddAccessRule(new FileSystemAccessRule(adminsSid, FileSystemRights.FullControl, AccessControlType.Allow));
                    legacy.AddAccessRule(new FileSystemAccessRule(usersSid, FileSystemRights.Read, AccessControlType.Allow));
                    legacy.AddAccessRule(new FileSystemAccessRule(authenticatedSid, FileSystemRights.Read, AccessControlType.Allow));
                    new FileInfo(file).SetAccessControl(legacy);

                    IpcSecurity.RestrictFileToAdmins(file);

                    var restricted = new FileInfo(file).GetAccessControl();
                    Assert(restricted.AreAccessRulesProtected, name + ": RestrictFileToAdmins must protect DACL");
                    foreach (FileSystemAccessRule rule in restricted.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                    {
                        if (rule.AccessControlType != AccessControlType.Allow) continue;
                        var sid = rule.IdentityReference as SecurityIdentifier;
                        Assert(sid != null && (sid.Equals(systemSid) || sid.Equals(adminsSid)),
                            name + ": legacy readable ACE was not removed");
                    }
                    // 恢复当前用户读权限后验证内容未被修改（Medium 会话无 Administrators 令牌，收紧后不可读）。
                    var currentSid = WindowsIdentity.GetCurrent().User;
                    var restore = new FileSecurity();
                    restore.SetAccessRuleProtection(true, false);
                    restore.AddAccessRule(new FileSystemAccessRule(currentSid, FileSystemRights.FullControl, AccessControlType.Allow));
                    new FileInfo(file).SetAccessControl(restore);
                    Assert(File.ReadAllText(file) == "synthetic-fixture",
                        name + ": ACL tightening must not alter file content");
                }
            }
            finally { Directory.Delete(dir, true); }
        });
        Test("USP2 fixed vectors match Android protocol", () =>
        {
            var key = HexBytes("000102030405060708090a0b0c0d0e0f");
            Assert(UnlockPhoneBeacon.CompanyId == 0xFFFF, "company id mismatch");
            Assert(UnlockPhoneBeacon.SlotSeconds == 5, "slot seconds mismatch");
            Assert(UnlockPhoneBeacon.PayloadLength == 22, "payload length mismatch");
            Assert(UnlockPhoneBeacon.Magic != null && HexLower(UnlockPhoneBeacon.Magic) == "55535032", "magic mismatch");
            Assert(HexLower(UnlockPhoneBeacon.ExpectedPayload(key, 1000)) == "55535032000003e85261261cac553d50a9771a91bdeb", "slot 1000 vector mismatch");
            Assert(HexLower(UnlockPhoneBeacon.ExpectedPayload(key, 1001)) == "55535032000003e9be9ba1233f24d244f1c734f6c718", "slot 1001 vector mismatch");
            Assert(UnlockPhoneBeacon.KeyId(key) == "918ef2367d1ea6d9", "KeyId vector mismatch");
            Assert(UnlockPhoneBeacon.FormatPairingCode(key) == "000102030405060708090A0B0C0D0E0F", "pairing code format mismatch");
            Assert(UnlockPhoneBeacon.SlotAt(0) == 0 && UnlockPhoneBeacon.SlotAt(4999) == 0 && UnlockPhoneBeacon.SlotAt(5000) == 1, "slot boundary mismatch");
            Assert(UnlockPhoneBeacon.SlotAt(4294967295L * 5000L) == 4294967295L && UnlockPhoneBeacon.SlotAt(4294967296L * 5000L) == 0, "slot wrap mismatch");
            Assert(UnlockPhoneBeacon.SlotAt(-1) == 4294967295L && UnlockPhoneBeacon.SlotAt(-5000) == 4294967295L && UnlockPhoneBeacon.SlotAt(-5001) == 4294967294L, "negative time must floor to uint32 slot");
            var payload = HexBytes("55535032000003e85261261cac553d50a9771a91bdeb");
            Assert(UnlockPhoneBeacon.TryParse(payload, out var parsedSlot, out var rotatingId, out var tag), "vector payload must parse");
            Assert(parsedSlot == 1000 && HexLower(rotatingId) == "5261261c" && HexLower(tag) == "ac553d50a9771a91bdeb", "parsed fields mismatch");
            Assert(!UnlockPhoneBeacon.TryParse(null, out parsedSlot, out rotatingId, out tag) && parsedSlot == 0 && rotatingId == null && tag == null, "null payload must fail closed");
            var wrongMagic = (byte[])payload.Clone(); wrongMagic[0] = 0x54;
            Assert(!UnlockPhoneBeacon.TryParse(wrongMagic, out parsedSlot, out rotatingId, out tag), "wrong magic must fail");
            Assert(parsedSlot == 0 && rotatingId == null && tag == null, "failed parse must clear outputs");
            Assert(!UnlockPhoneBeacon.TryParse(payload.Take(21).ToArray(), out _, out _, out _), "short payload must fail");
            Assert(!UnlockPhoneBeacon.TryParse(payload.Concat(new byte[] { 0 }).ToArray(), out _, out _, out _), "oversized payload must fail");
        });
        Test("USP2 verification accepts only adjacent slots and rejects tampering", () =>
        {
            var key = HexBytes("000102030405060708090a0b0c0d0e0f");
            var payload1000 = HexBytes("55535032000003e85261261cac553d50a9771a91bdeb");
            var payload1001 = HexBytes("55535032000003e9be9ba1233f24d244f1c734f6c718");
            const long slotMs = 5000;
            Assert(UnlockPhoneBeacon.TryVerify(key, payload1000, 1000L * slotMs, out var matched) && matched == 1000, "current slot must verify");
            Assert(UnlockPhoneBeacon.TryVerify(key, payload1000, 999L * slotMs, out matched) && matched == 1000, "slot-1 payload must verify");
            Assert(UnlockPhoneBeacon.TryVerify(key, payload1000, 1001L * slotMs - 1, out matched) && matched == 1000, "last ms of slot boundary must verify");
            Assert(UnlockPhoneBeacon.TryVerify(key, payload1000, 1001L * slotMs + slotMs - 1, out matched) && matched == 1000, "slot+1 payload must verify");
            Assert(UnlockPhoneBeacon.TryVerify(key, payload1001, 1000L * slotMs, out matched) && matched == 1001, "next slot payload must verify");
            Assert(!UnlockPhoneBeacon.TryVerify(key, payload1000, 999L * slotMs - 1, out matched) && matched == 0, "slot-2 must be rejected");
            Assert(!UnlockPhoneBeacon.TryVerify(key, payload1000, 1002L * slotMs, out matched) && matched == 0, "slot+2 must be rejected");
            for (int i = 0; i < payload1000.Length; i++)
            {
                var tampered = (byte[])payload1000.Clone(); tampered[i] ^= 1;
                Assert(!UnlockPhoneBeacon.TryVerify(key, tampered, 1000L * slotMs, out _), "tampered byte " + i + " must be rejected");
            }
            var wrongKey = (byte[])key.Clone(); wrongKey[0] ^= 1;
            Assert(!UnlockPhoneBeacon.TryVerify(wrongKey, payload1000, 1000L * slotMs, out _), "wrong key must be rejected");
            Assert(!UnlockPhoneBeacon.TryVerify(null, payload1000, 1000L * slotMs, out _), "null key must be rejected");
            Assert(!UnlockPhoneBeacon.TryVerify(new byte[15], payload1000, 1000L * slotMs, out _), "short key must be rejected");
            Assert(!UnlockPhoneBeacon.TryVerify(new byte[17], payload1000, 1000L * slotMs, out _), "long key must be rejected");
            Assert(!UnlockPhoneBeacon.TryVerify(key, null, 1000L * slotMs, out _), "null payload must be rejected");
            Assert(!UnlockPhoneBeacon.TryVerify(key, payload1000.Take(21).ToArray(), 1000L * slotMs, out _), "short payload must be rejected");
            Assert(!UnlockPhoneBeacon.TryVerify(key, payload1000.Concat(new byte[] { 0 }).ToArray(), 1000L * slotMs, out _), "long payload must be rejected");
            var badMagic = (byte[])payload1000.Clone(); badMagic[3] ^= 1;
            Assert(!UnlockPhoneBeacon.TryVerify(key, badMagic, 1000L * slotMs, out _), "bad magic must be rejected");
            var wrapPayload = UnlockPhoneBeacon.ExpectedPayload(key, uint.MaxValue);
            Assert(UnlockPhoneBeacon.TryVerify(key, wrapPayload, 2500, out matched) && matched == uint.MaxValue, "slot wrap -1 must verify");
            var zeroPayload = UnlockPhoneBeacon.ExpectedPayload(key, 0);
            Assert(UnlockPhoneBeacon.TryVerify(key, zeroPayload, 4294967295L * slotMs, out matched) && matched == 0, "slot wrap +1 must verify");
        });
        Test("USP2 pairing code accepts separators and rejects malformed input", () =>
        {
            var key = HexBytes("000102030405060708090a0b0c0d0e0f");
            Assert(UnlockPhoneBeacon.TryParsePairingCode("000102030405060708090A0B0C0D0E0F", out var parsed) && parsed.SequenceEqual(key), "plain pairing code must parse");
            Assert(UnlockPhoneBeacon.TryParsePairingCode("0001-0203-0405-0607-0809-0a0b-0c0d-0e0f", out parsed) && parsed.SequenceEqual(key), "hyphenated lowercase pairing code must parse");
            Assert(UnlockPhoneBeacon.TryParsePairingCode(" 0001 0203 0405 0607\t0809 0a0b 0c0d 0e0f\n", out parsed) && parsed.SequenceEqual(key), "whitespace pairing code must parse");
            foreach (var invalid in new[] {
                null, "", "----", "000102030405060708090a0b0c0d0e0", "000102030405060708090a0b0c0d0e0f0",
                "000102030405060708090a0b0c0d0e0g", "0001:0203:0405:0607:0809:0a0b:0c0d:0e0f",
                "0001_0203_0405_0607_0809_0a0b_0c0d_0e0f" })
            {
                Assert(!UnlockPhoneBeacon.TryParsePairingCode(invalid, out parsed) && parsed == null, "malformed pairing code must be rejected: " + (invalid ?? "<null>"));
            }
        });
        SecretStoreTests.RunAll();
        PhoneBeaconTests.RunAll();
        PhoneKeyStoreTests.RunAll();
        RemoteTlsTests.RunAll();
        Test("automatic lock waits for the desktop warning through a UI stall", () =>
        {
            long now = Stopwatch.GetTimestamp();
            var manager = Manager(() => now);
            Tick(manager);
            Assert(Get(manager, "_pending").ToString() == "Lock" && WanClient.Locks == 0,
                "automatic lock did not start a countdown");
            now += 60 * Stopwatch.Frequency;
            Tick(manager);
            Assert(WanClient.Locks == 0 && ToastService.Last == null, "a queued warning was skipped");
            Application.Current.Dispatcher.Drain();
            Assert(ToastService.Last != null, "the queued warning was not shown after the UI resumed");
            now += 60 * Stopwatch.Frequency;
            Tick(manager);
            Assert(WanClient.Locks == 0, "a visible warning was skipped while its timer was stalled");
            ToastService.Last.Timeout();
            Assert(WanClient.Locks == 0, "warning completion must not lock on the UI thread");
            Tick(manager);
            Assert(WanClient.Locks == 1, "automatic lock did not execute after the warning completed");
        });
        Test("lock-screen unlock keeps its monotonic deadline without a desktop warning", () =>
        {
            long now = Stopwatch.GetTimestamp();
            var manager = Manager(() => now);
            manager.isautounlock = true;
            manager.sessionSwitchClass.ProcessSessionLock(DateTime.UtcNow, false);
            LocalUnlock.Available = true;
            Nearby();
            Set(manager, "_deviceEnteredTime", now - 30 * Stopwatch.Frequency);
            Tick(manager);
            Assert(Get(manager, "_pending").ToString() == "Unlock" && ToastService.Last == null,
                "lock-screen countdown must not rely on a desktop warning");
            now += 10 * Stopwatch.Frequency - 1;
            Tick(manager);
            Assert(LocalUnlock.Requests == 0, "unlock started before the lock-screen countdown finished");
            now++;
            Tick(manager);
            FinishUnlock(manager);
            Assert(LocalUnlock.Requests == 1, "unlock did not run when the lock-screen countdown finished");
        });
        Test("a stalled remote unlock leaves monitoring and Stop responsive", () =>
        {
            var manager = Manager();
            manager.isautounlock = true;
            manager.useLocalUnlock = false;
            manager.actionWarnSeconds = 0;
            manager.sessionSwitchClass.ProcessSessionLock(DateTime.UtcNow, false);
            Nearby();
            Set(manager, "_deviceEnteredTime", SecondsAgo(60));
            using var entered = new ManualResetEventSlim();
            using var release = new ManualResetEventSlim();
            using var finished = new ManualResetEventSlim();
            CancellationToken observed = default;
            WanClient.RemoteUnlock = token =>
            {
                observed = token;
                entered.Set();
                release.Wait();
                finished.Set();
                return false;
            };

            var firstPoll = Task.Run(() => Tick(manager));
            try
            {
                Assert(entered.Wait(2000) && firstPoll.Wait(1000), "monitor held its lock during remote I/O");
                int statusUpdates = 0;
                manager.UpdategRssi = (_, _) => statusUpdates++;
                Tick(manager);
                Assert(statusUpdates == 1 && WanClient.Unlocks == 1, "monitor did not report status or issued a duplicate request");
                Assert(Task.Run(manager.Stop).Wait(1000), "Stop waited for the remote service");
                Assert(observed.IsCancellationRequested &&
                    Get(manager, "_unlockRequestCancellation") == null, "Stop did not detach and cancel the remote request");
            }
            finally
            {
                release.Set();
                firstPoll.GetAwaiter().GetResult();
            }
            Assert(finished.Wait(1000), "synthetic remote call did not finish");
            FinishUnlock(manager);
        });
        Test("a stalled local request leaves monitoring and Stop responsive", () =>
        {
            var manager = Manager();
            Nearby();
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true;
            var entered = new TaskCompletionSource<CancellationToken>(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            LocalUnlock.LocalRequest = (_, token) =>
            {
                entered.TrySetResult(token);
                release.Task.GetAwaiter().GetResult();
                return false;
            };
            var firstPoll = Task.Run(() => Tick(manager));
            try
            {
                Assert(entered.Task.Wait(2000) && firstPoll.Wait(1000), "monitor held its lock during local I/O");
                int updates = 0;
                manager.UpdategRssi = (_, _) => updates++;
                Tick(manager);
                Assert(updates == 1, "monitor did not keep updating presence");
                Assert(Task.Run(manager.Stop).Wait(1000), "Stop waited for the lock-screen component");
                Assert(entered.Task.Result.IsCancellationRequested, "Stop did not cancel the local request");
            }
            finally
            {
                release.TrySetResult(true);
                firstPoll.GetAwaiter().GetResult();
            }
            FinishUnlock(manager);
            Assert(LocalUnlock.Hint == null, "a cancelled local result changed lock-screen feedback");
        });
        Test("exit waits for the cancelled worker to withdraw its local request", () =>
        {
            WithChannels((console, _) =>
            {
                var manager = Manager();
                Nearby();
                LocalUnlock.Available = LocalUnlock.ClickUnlock = true;
                var entered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                var request = console.PathFor("req");
                LocalUnlock.LocalRequest = (_, token) => console.Request(() => entered.TrySetResult(true),
                    _ => release.Task.GetAwaiter().GetResult(), cancellation: token);

                Tick(manager);
                Task shutdown = null;
                try
                {
                    Assert(entered.Task.Wait(2000) && File.Exists(request), "the temporary request was not published");
                    shutdown = manager.StopAndDrainAsync();
                    Assert(!shutdown.IsCompleted, "exit finished before the worker could withdraw its request");
                }
                finally { release.TrySetResult(true); }
                Assert(shutdown.Wait(3000) && !File.Exists(request), "exit finished with a live temporary request");
            });
        });
        Test("unlock test fails when Windows accepts the lock request but never locks", () =>
        {
            var manager = Manager();
            LocalUnlock.Available = true;
            var result = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            manager.UnlockTestFinished = ok => result.TrySetResult(ok);
            Assert(manager.BeginUnlockTest(1, out _), "unlock test failed to start");
            Assert(result.Task.Wait(7000) && !result.Task.Result && WanClient.Locks == 1 && LocalUnlock.Requests == 0,
                "unlock test proceeded without a confirmed lock");
        });
        Test("unlock test verifies the transition from locked to unlocked", () =>
        {
            var manager = Manager();
            LocalUnlock.Available = true;
            WanClient.LockRequest = () => { WanClient.SessionLocked = true; return true; };
            LocalUnlock.LocalRequest = (_, _) => { WanClient.SessionLocked = false; return true; };
            var result = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            manager.UnlockTestFinished = ok => result.TrySetResult(ok);
            Assert(manager.BeginUnlockTest(1, out _), "unlock test failed to start");
            Assert(result.Task.Wait(4000) && result.Task.Result && LocalUnlock.Requests == 1,
                "unlock test did not confirm a real state transition in the simulated session");
        });
        Test("a remote-only unlock test dismisses any previous automatic countdown", () =>
        {
            var manager = Manager();
            Tick(manager);
            Application.Current.Dispatcher.Drain();
            var warning = ToastService.Last;
            Assert(warning != null && !warning.Dismissed, "no pending automatic countdown to dismiss");

            WanClient.LockRequest = () => { WanClient.SessionLocked = true; return true; };
            WanClient.RemoteUnlock = _ => { WanClient.SessionLocked = false; return true; };
            var result = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            manager.UnlockTestFinished = ok => result.TrySetResult(ok);
            Assert(manager.BeginUnlockTest(1, out _), "remote-only test failed to start");
            Application.Current.Dispatcher.Drain();
            Assert(warning.Dismissed, "the previous automatic countdown survived the test");
            Assert(result.Task.Wait(4000) && result.Task.Result && LocalUnlock.Requests == 0 && WanClient.Unlocks == 1,
                "the remote-only test did not verify the simulated session transition");
        });
        Test("exit cancels an unlock test before it can send a request", () =>
        {
            var manager = Manager();
            LocalUnlock.Available = true;
            var locked = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            WanClient.LockRequest = () => { WanClient.SessionLocked = true; locked.TrySetResult(true); return true; };
            bool completed = false;
            manager.UnlockTestFinished = _ => completed = true;
            Assert(manager.BeginUnlockTest(5, out _) && locked.Task.Wait(2000), "the simulated lock did not complete");
            Assert(manager.StopAndDrainAsync().Wait(2000) && LocalUnlock.Requests == 0 && !completed,
                "an unlock test kept running after exit");
        });
        Test("a queued unlock test result cannot outlive a stop or a newer test", () =>
        {
            var manager = Manager();
            var dispatcher = Application.Current.Dispatcher;
            dispatcher.HasAccess = false;
            WanClient.LockRequest = () => false;
            int staleResults = 0;
            manager.UnlockTestFinished = _ => staleResults++;
            Assert(manager.BeginUnlockTest(1, out _), "test did not start before stop");
            Assert(((Task)Get(manager, "_unlockTestWorker")).Wait(2000), "test did not queue its result before stop");
            manager.Stop();
            dispatcher.Drain();
            Assert(staleResults == 0, "a queued test result was delivered after stop");

            Assert(manager.BeginUnlockTest(1, out _), "first test did not start");
            Assert(((Task)Get(manager, "_unlockTestWorker")).Wait(2000), "first test did not queue its result");
            int currentResults = 0;
            manager.UnlockTestFinished = _ => currentResults++;
            Assert(manager.BeginUnlockTest(1, out _), "second test did not start");
            Assert(((Task)Get(manager, "_unlockTestWorker")).Wait(2000), "second test did not queue its result");
            dispatcher.Drain();
            Assert(staleResults == 0 && currentResults == 1, "the dispatcher did not keep only the current test result");
        });
        Test("a new console click waits for cancellation of its predecessor", () =>
        {
            var manager = Manager();
            Nearby();
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true;
            var entered = new TaskCompletionSource<CancellationToken>(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            LocalUnlock.LocalRequest = (_, token) =>
            {
                if (LocalUnlock.Requests > 1) return false;
                entered.TrySetResult(token);
                release.Task.GetAwaiter().GetResult();
                return true;
            };
            Tick(manager);
            var current = Guid.NewGuid();
            try
            {
                Assert(entered.Task.Wait(2000), "first console request did not start");
                LocalUnlock.ClickId = current;
                LocalUnlock.ClickUnlock = true;
                Tick(manager);
                Assert(entered.Task.Result.IsCancellationRequested && LocalUnlock.Requests == 1,
                    "the newer click started before the cancelled request released its session channel");
            }
            finally { release.TrySetResult(true); }
            FinishUnlock(manager);
            Assert(LocalUnlock.Requests == 2 && LocalUnlock.Hint == "fail" && LocalUnlock.HintClickId == current,
                "the newer click did not receive its own result");
        });
        Console.WriteLine("All regression scenarios passed (OS/Bluetooth side effects simulated).");
    }
}
