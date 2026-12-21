using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using UnlockServer;
using UnlockServer.Models;
using UnlockServer.Services;
using UnlockServer.ViewModels;
using UnlockServer.Views;
using System.Windows;

class Program
{
    const string Address = "AA:BB:CC:DD:EE:FF";
    static readonly BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;
    static void Set(object obj, string name, object value) => obj.GetType().GetField(name, Private).SetValue(obj, value);
    static object Get(object obj, string name) => obj.GetType().GetField(name, Private).GetValue(obj);
    static void Call(object obj, string name) => obj.GetType().GetMethod(name, Private).Invoke(obj, null);
    static void Assert(bool ok, string message) { if (!ok) throw new Exception(message); }
    static void Tick(UnlockManager manager) => Call(manager, "Tick");
    static void Expire(UnlockManager manager) => Set(manager, "_pendingUntil", DateTime.Now.AddSeconds(-1));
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
        ToastService.Last = null;
        LocalUnlock.ClickUnlock = LocalUnlock.Available = false;
        LocalUnlock.UnlockResult = true;
        LocalUnlock.Requests = 0;
        LocalUnlock.Hint = null;
        LocalUnlock.PresenceLocked = LocalUnlock.PresencePresent = false;
        LocalUnlock.RequestedSession = LocalUnlock.HintSession = null;
    }
    static UnlockManager Manager()
    {
        var manager = new UnlockManager { isautolock = true, lockOnlyWhenIdle = false, actionWarnSeconds = 10,
            sessionSwitchClass = new SessionSwitchClass(), manuallock = false };
        manager.SetBoundDevices(new[] { new BoundDevice { Address = Address } });
        Set(manager, "_bluetooth", BluetoothService.Shared);
        Set(manager, "_deviceLeftTime", (DateTime?)DateTime.Now.AddMinutes(-4));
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
        try { test(new SessionUnlockChannel(dir, 7), new SessionUnlockChannel(dir, 3)); }
        finally { Directory.Delete(dir, true); }
    }

    static void Main()
    {
        Test("manual unlock grace expires with no Bluetooth return", () =>
        {
            var manager = Manager();
            Set(manager, "_lastSoftwareLockTime", DateTime.Now);
            Call(manager, "HandleUserUnlockAfterSoftwareLock");
            Tick(manager);
            Assert(Get(manager, "_pending").ToString() == "None", "must suppress lock during grace");
            Set(manager, "_suppressLockUntil", DateTime.Now.AddSeconds(-1));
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
            Set(manager, "_deviceLeftTime", (DateTime?)DateTime.Now.AddMinutes(-1));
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
            var manager = Manager(); manager.isautounlock = true; manager.sessionSwitchClass.IsLocked = true;
            Nearby(); Tick(manager);
            BluetoothService.Shared.Devices[0].LastSeen = DateTime.Now.AddMinutes(-1);
            Set(manager, "_deviceEnteredTime", (DateTime?)DateTime.Now.AddMinutes(-1));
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
            manager.sessionSwitchClass.IsLocked = false;
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true;
            Tick(manager);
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
        Test("console failure is returned to its session without remote fallback", () =>
        {
            var manager = Manager(); Nearby();
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true; LocalUnlock.UnlockResult = false;
            Tick(manager);
            Assert(LocalUnlock.Hint == "fail" && LocalUnlock.HintSession == LocalUnlock.ClickSession && WanClient.Unlocks == 0,
                "failed console request was hidden or sent to remote service");
            Tick(manager);
            Assert(LocalUnlock.Hint == "fail", "fresh RSSI erased failure feedback");
        });
        Test("manual console click bypasses automatic retry cooldown", () =>
        {
            var manager = Manager(); Nearby(); manager.sessionSwitchClass.IsLocked = true;
            Set(manager, "isunlockfail", true);
            LocalUnlock.Available = LocalUnlock.ClickUnlock = true; Tick(manager);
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
                File.WriteAllText(remote.PathFor("now"), now.Ticks.ToString());
                Assert(!console.ConsumeClick(now) && File.Exists(remote.PathFor("now")), "stole remote session click");
                File.WriteAllText(console.PathFor("now"), now.Ticks.ToString());
                Assert(console.ConsumeClick(now) && !console.ConsumeClick(now), "click not consumed once");
                foreach (var value in new[] { "garbage", "-1", long.MaxValue.ToString(), now.AddSeconds(-21).Ticks.ToString() })
                {
                    File.WriteAllText(console.PathFor("now"), value);
                    Assert(!console.ConsumeClick(now), "accepted expired/future/invalid click");
                }
            });
        });
        Test("request waits for target authentication result, not remote unlocked state", () =>
        {
            WithChannels((console, remote) =>
            {
                int poll = 0;
                bool ok = console.Request(() => { }, _ =>
                {
                    poll++;
                    var token = File.ReadAllText(console.PathFor("req"));
                    if (poll == 1) File.WriteAllText(remote.PathFor("result"), token + "|ok");
                    if (poll == 2) File.WriteAllText(console.PathFor("result"), "old-token|ok");
                    if (poll == 3) File.WriteAllText(console.PathFor("result"), token + "|submitted");
                    if (poll == 4) File.WriteAllText(console.PathFor("result"), token + "|ok");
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
                    var token = File.ReadAllText(console.PathFor("req"));
                    bool competing = Task.Run(() => console.Request(() => { }, __ => { }, 1)).GetAwaiter().GetResult();
                    Assert(!competing && File.ReadAllText(console.PathFor("req")) == token,
                        "concurrent request replaced in-flight token");
                    File.WriteAllText(console.PathFor("result"), token + "|ok");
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
                    File.WriteAllText(console.PathFor("result"), File.ReadAllText(console.PathFor("req")) + "|fail"), 2),
                    "authentication failure reported success");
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
            Set(manager, "_deviceLeftTime", (DateTime?)DateTime.Now.AddMinutes(-4));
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
            manager.sessionSwitchClass.IsLocked = true;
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
            manager.sessionSwitchClass.IsLocked = false;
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
            Assert(vm.ScanHint.Contains("UnlockPhone-XXXX") && vm.ScanHint.Contains("02:55:4C"),
                "scan hint must tell users to search UnlockPhone-XXXX or 02:55:4C");
        });
        Console.WriteLine("All regression scenarios passed (OS/Bluetooth side effects simulated).");
    }
}
