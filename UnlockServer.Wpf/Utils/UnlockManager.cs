using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using InTheHand.Net.Bluetooth;
using UnlockServer.Models;
using UnlockServer.Services;
using UnlockServer.Views;

namespace UnlockServer
{
    public class UnlockManager
    {
        private UnlockServer.Services.BluetoothService _bluetooth;
        public SessionSwitchClass sessionSwitchClass;

        public bool isautolock;
        public bool isautounlock;
        public bool manuallock = true;
        public bool manualunlock;
        public bool lockWhenSeen;
        public int bletype;
        public int rssiyuzhi = -70;
        public int hysteresisDb = 8;
        public int presenceTimeout = 8;
        public bool requireAllDevices;
        public bool useLocalUnlock = true;
        public bool allowRemoteFallback;
        public int actionWarnSeconds = 10;
        public bool lockOnlyWhenIdle = true;
        public int idleLockSeconds = 30;

        public Action<string, bool> UpdategRssi;
        public Action<string, short, bool, string> UpdateDevicePresence;

        private readonly List<BoundDevice> _bound = new List<BoundDevice>();
        private readonly Dictionary<string, bool> _inRangeByAddress = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        private CancellationTokenSource _monitorCancellation;
        private bool _ownsScan;

        private int locktimecount;
        private bool isunlockfail;
        private readonly object lockLock = new object();

        private TimeSpan LockDelayTime = TimeSpan.FromSeconds(15);
        private TimeSpan UnlockDelayTime = TimeSpan.FromSeconds(3);
        private TimeSpan LockCooldown = TimeSpan.FromSeconds(20);
        private TimeSpan UnlockCooldown = TimeSpan.FromSeconds(8);

        public int lockDelay
        {
            get => (int)LockDelayTime.TotalSeconds;
            set => LockDelayTime = TimeSpan.FromSeconds(value > 0 ? value : 15);
        }

        public int unlockDelay
        {
            get => (int)UnlockDelayTime.TotalSeconds;
            set => UnlockDelayTime = TimeSpan.FromSeconds(value > 0 ? value : 3);
        }

        private DateTime lastLockTime = DateTime.MinValue;
        private DateTime lastUnLockTime = DateTime.MinValue;
        private DateTime? _deviceLeftTime;
        private DateTime? _deviceEnteredTime;
        private DateTime _lastTickLog = DateTime.MinValue;
        private bool _combinedInRange;
        private volatile bool _unlockTestRunning;
        private DateTime _lastSoftwareLockTime = DateTime.MinValue;
        private DateTime _suppressLockUntil = DateTime.MinValue;
        private enum PendingKind { None, Lock, Unlock }
        private PendingKind _pending = PendingKind.None;
        private DateTime _pendingUntil = DateTime.MinValue;
        private bool _userCancelledLock;
        private bool _userCancelledUnlock;
        private bool _seenNearbyAfterManualUnlock;
        // Toast state belongs to the UI thread. UI callbacks only post a cancellation
        // token; only the monitor executes actions after checking current presence.
        private ActionToast _actionToast;
        private int _pendingVersion;
        private int _cancelVersion;
        public Action<bool> UnlockTestFinished;

        public static bool IsValidBluetoothAddress(string address)
        {
            return !string.IsNullOrEmpty(address) &&
                   System.Text.RegularExpressions.Regex.IsMatch(address, @"^([0-9A-Fa-f]{2}[:-]?){5}[0-9A-Fa-f]{2}$");
        }

        public void SetBoundDevices(IEnumerable<BoundDevice> devices)
        {
            lock (lockLock)
            {
                DismissPending();
                var previous = new Dictionary<string, bool>(_inRangeByAddress, StringComparer.OrdinalIgnoreCase);
                _bound.Clear();
                _inRangeByAddress.Clear();
                if (devices != null)
                {
                    foreach (var d in devices)
                    {
                        if (d == null || string.IsNullOrWhiteSpace(d.Address)) continue;
                        if (!BoundDevice.IsPhoneLogicalAddress(d.Address))
                            d.Address = BluetoothDiscover.NormalizeAddress(d.Address) ?? d.Address;
                        _bound.Add(d);
                        if (previous.TryGetValue(d.Address, out var wasInRange))
                            _inRangeByAddress[d.Address] = wasInRange;
                    }
                }

                bletype = ResolveScanType();
                if (_bluetooth != null)
                {
                    _bluetooth.BluetoothType = bletype;
                    _bluetooth.PinAddresses(_bound.Where(x => x.Enabled).Select(x => x.Address));
                    _bluetooth.SetMaintainedAddresses(MaintainedAddresses());
                }
                LogHelper.WriteLine($"绑定设备 {_bound.Count} 台，扫描模式 {bletype}");
            }
        }

        /// <summary>
        /// 仅真实可连接 MAC 才允许“保持连接”：phone:&lt;KeyId&gt; 逻辑地址与旧版 USP1
        /// 固定虚拟地址（02:55:4C）只做在场标识，绝不发起 GATT/保持连接。
        /// </summary>
        private IEnumerable<string> MaintainedAddresses()
        {
            return _bound.Where(x => x.Enabled && x.MaintainConnection && x.BluetoothType != 1 &&
                    !BoundDevice.IsNonConnectablePhoneAddress(x.Address))
                .Select(x => x.Address)
                .ToArray();
        }

        public void setunlockaddress(string address)
        {
            if (string.IsNullOrWhiteSpace(address)) return;
            SetBoundDevices(new[]
            {
                new BoundDevice { Address = address, Enabled = true, BluetoothType = bletype == 1 ? 1 : 2 }
            });
        }

        public void Start()
        {
            if (_monitorCancellation != null) return;
            sessionSwitchClass = new SessionSwitchClass();
            try
            {
                bletype = ResolveScanType();
                _bluetooth = UnlockServer.Services.BluetoothService.Shared;
                _bluetooth.BluetoothType = bletype;
                _bluetooth.PinAddresses(_bound.Where(x => x.Enabled).Select(x => x.Address));
                _bluetooth.SetMaintainedAddresses(MaintainedAddresses());
                sessionSwitchClass.SessionLockAction = () =>
                {
                    LocalUnlock.ClearUnlockHint();
                    LocalUnlock.ClearPresence();
                    _bluetooth?.NotifySessionLocked();
                };
                sessionSwitchClass.SessionUnlockAction = () =>
                {
                    LocalUnlock.ClearPresence();
                    lock (lockLock)
                    {
                        _seenNearbyAfterManualUnlock = false;
                        DismissPending();
                        HandleUserUnlockAfterSoftwareLock();
                    }
                    _bluetooth?.NotifySessionUnlocked();
                };

                sessionSwitchClass.SessionConnectionChangedAction = () =>
                {
                    // 连接切换后重建扫描，避免依赖某次遗漏的锁定/解锁事件。
                    Task.Run(() => _bluetooth?.RestartWatchers("session connection changed"));
                };

                var radio = BluetoothRadio.Default;
                if (radio == null)
                {
                    sessionSwitchClass.Close();
                    throw new InvalidOperationException("没有找到本机蓝牙设备！");
                }

                _bluetooth.AddScanUser();
                _ownsScan = true;
                var cancellation = new CancellationTokenSource();
                _monitorCancellation = cancellation;
                var token = cancellation.Token;
                Task.Run(async () =>
                {
                    try
                    {
                        await Task.Delay(2000, token).ConfigureAwait(false);
                        while (!token.IsCancellationRequested)
                        {
                            lock (lockLock)
                            {
                                if (token.IsCancellationRequested) break;
                                try { Tick(); }
                                catch (Exception ex) { LogHelper.WriteLine($"监控循环错误: {LogRedactor.ForException(ex)}"); }
                            }
                            await Task.Delay(1000, token).ConfigureAwait(false);
                        }
                    }
                    catch (OperationCanceledException) { }
                    finally { cancellation.Dispose(); }
                });

                LogHelper.WriteLine("解锁监控已启动");
            }
            catch (Exception ex)
            {
                LogHelper.WriteLine($"启动蓝牙监控失败: {LogRedactor.ForException(ex)}");
                Stop();
                throw;
            }
        }

        public void Stop()
        {
            lock (lockLock)
            {
                _monitorCancellation?.Cancel();
                _monitorCancellation = null;
                DismissPending();
                // 保持连接只在监控期间生效：停止监控时释放 GATT 会话。
                _bluetooth?.SetMaintainedAddresses(Array.Empty<string>());
                sessionSwitchClass?.Close();
                if (_ownsScan)
                {
                    _ownsScan = false;
                    _bluetooth?.RemoveScanUser();
                }
                LogHelper.WriteLine("解锁监控已停止");
            }
        }

        public void ApplyRuntimeSettings(int threshold, int hysteresis, int timeout, int lockSec, int unlockSec,
            int warnSec, bool autoLock, bool autoUnlock, bool manualLock, bool manualUnlock, bool requireAll, bool localUnlock,
            bool onlyIdle, int idleSec, bool relockWhenSeen, bool remoteFallback = false)
        {
            lock (lockLock)
            {
                DismissPending();
                rssiyuzhi = threshold;
                hysteresisDb = hysteresis < 0 ? 0 : hysteresis;
                presenceTimeout = timeout;
                lockDelay = lockSec;
                unlockDelay = unlockSec;
                actionWarnSeconds = warnSec < 0 ? 0 : warnSec;
                isautolock = autoLock;
                isautounlock = autoUnlock;
                manuallock = manualLock;
                manualunlock = manualUnlock;
                lockWhenSeen = relockWhenSeen;
                requireAllDevices = requireAll;
                useLocalUnlock = localUnlock;
                allowRemoteFallback = remoteFallback;
                lockOnlyWhenIdle = onlyIdle;
                idleLockSeconds = idleSec < 1 ? 1 : idleSec;
            }
        }

        private int ResolveScanType()
        {
            var enabled = _bound.Where(d => d.Enabled).ToList();
            if (enabled.Count == 0) return 0;
            bool hasClassic = enabled.Any(d => d.BluetoothType == 1);
            bool hasBle = enabled.Any(d => d.BluetoothType != 1);
            if (hasClassic && hasBle) return 0;
            return hasClassic ? 1 : 2;
        }

        private void OnRssiUpdatedHandler(string address, short rssi, bool isRealRssi)
        {
            var text = isRealRssi && rssi > -100 ? $"{rssi} dBm" : (rssi > -100 ? "在范围内" : "不在范围");
            UpdateDevicePresence?.Invoke(address, rssi, rssi > -100, text);
        }

        private void OnDeviceStatusChangedHandler(string address, bool isInRange)
        {
            LogHelper.WriteLine($"设备 {LogRedactor.MaskAddress(address)} 观测状态: {(isInRange ? "在范围内" : "不在范围内")}");
        }

        private void Tick()
        {
            lock (lockLock)
            {
                var enabled = _bound.Where(d => d.Enabled).ToList();
                if (enabled.Count == 0)
                {
                    DismissPending();
                    if (LocalUnlock.ConsumeUnlockNow(out var emptySession))
                        LocalUnlock.WriteUnlockHint("away", emptySession);
                    return;
                }
                bool islocked = (sessionSwitchClass != null && sessionSwitchClass.IsLocked)
                    || WanClient.IsSessionLocked();
                if (!islocked) isunlockfail = false;
                if (_bluetooth == null) return;

                var snapshot = _bluetooth.GetDevices();
                var now = DateTime.Now;
                bool scanHealthy = !_bluetooth.LooksLikeScanStall();
                int scanSilence = _bluetooth.ScanSilenceSeconds;
                int inRangeCount = 0;
                int freshInRangeCount = 0;
                int presentCount = 0;
                short bestRssi = -100;

                foreach (var bound in enabled)
                {
                    // 未配对解锁广播只用于列表展示/点击配对，即使恰好与某个已绑定原始地址相同也绝不计入在场。
                    var found = snapshot.FirstOrDefault(p =>
                        !p.IsUnpairedPhoneBeacon &&
                        p.Address.Equals(bound.Address, StringComparison.OrdinalIgnoreCase));

                    bool inRange;
                    short rssi = -100;
                    string status;
                    bool connected = _bluetooth.IsAddressConnected(bound.Address);
                    bool hasRecentSignal = found != null && found.HasRecentSignal(now, presenceTimeout);
                    bool hasPresence = found != null && found.HasRecentPresence(now, presenceTimeout);
                    bool hadJudgement = _inRangeByAddress.TryGetValue(bound.Address, out var previousInRange);
                    bool freshHere = false;
                    // 设备级在场证据：连接、新鲜信号或仍在在场窗口内。
                    // 扫描停摆时沿用上次状态只用于推迟锁屏，不能当作“在附近”展示。
                    bool reportPresent = false;

                    if (hasRecentSignal)
                        rssi = found.Rssi;

                    if (connected)
                    {
                        inRange = true;
                        freshHere = true;
                        reportPresent = true;
                        status = rssi > -100 ? $"{rssi} dBm · 已连接" : "已连接";
                    }
                    else if (hasRecentSignal)
                    {
                        inRange = rssi > -100 && ApplyHysteresis(bound.Address, rssi, previousInRange);
                        freshHere = inRange;
                        reportPresent = inRange;
                        status = $"{rssi} dBm";
                    }
                    else if (hasPresence && (!hadJudgement || previousInRange))
                    {
                        // 收不到广播但仍在在场窗口内：只延长上一次的“在场”判定，避免误锁。
                        // 上一次已因信号太弱判为离开时，静默不能把它翻回在场。
                        inRange = true;
                        reportPresent = true;
                        status = "在附近 · 信号已过期";
                    }
                    else
                    {
                        inRange = !islocked && !scanHealthy && hadJudgement && previousInRange;
                        status = !scanHealthy || found?.LastSeen == DateTime.MinValue
                            ? "正在寻找"
                            : found == null ? "不在附近" : "已离开";
                    }

                    _inRangeByAddress[bound.Address] = inRange;
                    if (inRange) inRangeCount++;
                    if (reportPresent) presentCount++;
                    if (freshHere)
                    {
                        freshInRangeCount++;
                        if (rssi > bestRssi) bestRssi = rssi;
                    }

                    UpdateDevicePresence?.Invoke(bound.Address, rssi, reportPresent, status);
                }

                bool isInRange = requireAllDevices ? inRangeCount == enabled.Count : inRangeCount > 0;
                bool freshInRange = requireAllDevices ? freshInRangeCount == enabled.Count : freshInRangeCount > 0;
                bool isPresent = requireAllDevices ? presentCount == enabled.Count : presentCount > 0;
                _combinedInRange = isInRange;

                // 锁屏且设备最新信号可用时，允许锁屏上按 Enter 直接提交。
                // 只有启用本机解锁且已保存凭据时才授权，避免绕过用户开关。
                LocalUnlock.UpdatePresence(
                    useLocalUnlock && LocalUnlock.CanUnlock() && islocked && !_userCancelledUnlock,
                    freshInRange);

                // 展示的 dBm 只来自新鲜观测；混有“在场但过期”的设备时不再附加强度。
                var title = BuildPresenceSummary(enabled, presentCount,
                    presentCount == freshInRangeCount ? bestRssi : (short)-100, isPresent, scanHealthy);
                UpdategRssi?.Invoke(title, isPresent);

                var shouldLog = (DateTime.Now - _lastTickLog).TotalSeconds >= 15;
                if (shouldLog)
                {
                    _lastTickLog = DateTime.Now;
                    LogHelper.WriteLine(scanHealthy
                        ? $"监控: {inRangeCount}/{enabled.Count} 在范围内"
                        : $"监控: 扫描暂无广播 {scanSilence}s，保持上次状态 {inRangeCount}/{enabled.Count}");
                }

                if (_unlockTestRunning)
                    return;

                if (LocalUnlock.ConsumeUnlockNow(out var targetSession))
                {
                    HandleClickUnlock(targetSession, freshInRange);
                    return;
                }

                if (isunlockfail)
                {
                    locktimecount++;
                    if (locktimecount < 30) return;
                    isunlockfail = false;
                    locktimecount = 0;
                }

                if (_pending != PendingKind.None &&
                    Volatile.Read(ref _cancelVersion) == Volatile.Read(ref _pendingVersion))
                {
                    UserCancelPending();
                    return;
                }
                if (LocalUnlock.ConsumeUnlockCancel())
                {
                    // 取消后保持到设备离开：自动解锁与 Enter 都不再触发。
                    _userCancelledUnlock = true;
                    if (_pending == PendingKind.Unlock)
                    {
                        UserCancelPending();
                        return;
                    }
                }

                if (!isautolock && !isautounlock)
                {
                    DismissPending();
                    return;
                }

                if (isInRange)
                {
                    if (!islocked && freshInRange && sessionSwitchClass != null && !sessionSwitchClass.isUnlockBySoft)
                        _seenNearbyAfterManualUnlock = true;
                    _deviceLeftTime = null;
                    _userCancelledLock = false;
                    if (_pending == PendingKind.Lock)
                        DismissPending();
                    if (freshInRange && _deviceEnteredTime == null)
                    {
                        // 解锁延迟只在“信号新鲜”时开始累计：仅在场的静默期不算进入。
                        _deviceEnteredTime = DateTime.Now;
                        LogHelper.WriteLine("设备进入范围，开始解锁计时");
                    }

                    if (islocked && isautounlock && freshInRange)
                    {
                        // 人工 Win+L 在启动后任意时刻都不再被自动解开；只有程序自己发出且
                        // 5 秒内被 SessionLock 事件消费的软件锁标记才允许自动解锁。
                        if (manuallock && !sessionSwitchClass.isLockBySoft)
                        {
                            if (shouldLog) LogHelper.WriteLine("当前为人工锁定，已设置不干预");
                            return;
                        }

                        if (_userCancelledUnlock)
                        {
                            if (shouldLog) LogHelper.WriteLine("用户已取消本次解锁");
                            return;
                        }

                        var timeInRange = DateTime.Now - _deviceEnteredTime.Value;
                        if (timeInRange >= UnlockDelayTime &&
                            (DateTime.Now - lastUnLockTime) >= UnlockCooldown)
                        {
                            RequestAction(PendingKind.Unlock);
                        }
                    }
                    else if (_pending == PendingKind.Unlock)
                    {
                        DismissPending();
                    }
                }
                else if (!scanHealthy)
                {
                    DismissPending();
                    if (shouldLog) LogHelper.WriteLine("蓝牙扫描中断，暂不按离开处理");
                }
                else
                {
                    _deviceEnteredTime = null;
                    _userCancelledUnlock = false;
                    if (_pending == PendingKind.Unlock)
                        DismissPending();
                    if (_deviceLeftTime == null)
                    {
                        _deviceLeftTime = DateTime.Now;
                        LogHelper.WriteLine("设备离开范围，开始锁定计时");
                    }

                    if (!islocked && isautolock)
                    {
                        if (DateTime.Now < _suppressLockUntil)
                        {
                            if (shouldLog) LogHelper.WriteLine("自动锁屏冷却中，暂不锁屏");
                            return;
                        }

                        if (!sessionSwitchClass.isUnlockBySoft && manualunlock &&
                            !(lockWhenSeen && _seenNearbyAfterManualUnlock))
                        {
                            if (shouldLog) LogHelper.WriteLine("当前为人工解锁，已设置不干预");
                            return;
                        }

                        if (_userCancelledLock)
                        {
                            if (shouldLog) LogHelper.WriteLine("用户已取消本次锁屏");
                            return;
                        }

                        if (lockOnlyWhenIdle && GetIdleSeconds() < idleLockSeconds)
                        {
                            if (_pending == PendingKind.Lock)
                                DismissPending();
                            if (shouldLog) LogHelper.WriteLine("电脑仍在使用，暂不锁屏");
                            return;
                        }

                        var timeOutOfRange = DateTime.Now - _deviceLeftTime.Value;
                        if (timeOutOfRange >= LockDelayTime &&
                            (DateTime.Now - lastLockTime) >= LockCooldown)
                        {
                            RequestAction(PendingKind.Lock);
                        }
                    }
                    else if (_pending == PendingKind.Lock)
                    {
                        DismissPending();
                    }
                }
            }
        }

        private static string BuildPresenceSummary(List<BoundDevice> enabled, int inRangeCount, short bestRssi,
            bool isInRange, bool scanHealthy)
        {
            if (!scanHealthy && !isInRange)
                return "正在重新寻找设备";

            if (enabled.Count == 1)
            {
                var name = string.IsNullOrWhiteSpace(enabled[0].DisplayName) ? "设备" : enabled[0].DisplayName;
                if (isInRange)
                    return bestRssi > -100 ? $"{name} 在附近  ·  {bestRssi} dBm" : $"{name} 在附近";
                return $"{name} 不在附近";
            }

            if (isInRange)
                return bestRssi > -100
                    ? $"{inRangeCount}/{enabled.Count} 台在附近  ·  {bestRssi} dBm"
                    : $"{inRangeCount}/{enabled.Count} 台在附近";
            return "设备不在附近";
        }

        private bool ApplyHysteresis(string address, short rssi, bool previous)
        {
            var half = Math.Max(0, hysteresisDb) / 2;
            if (!_inRangeByAddress.ContainsKey(address))
                return rssi >= rssiyuzhi;
            if (previous) return rssi >= rssiyuzhi - half;
            return rssi >= rssiyuzhi + half;
        }

        private void HandleClickUnlock(uint targetSession, bool deviceHere)
        {
            // 点击来自物理控制台锁屏，与后台所在 RDP 会话是否锁定无关。
            if (!deviceHere)
            {
                LogHelper.WriteLine("点击解锁：设备不在旁边");
                LocalUnlock.WriteUnlockHint("away", targetSession);
                return;
            }

            LogHelper.WriteLine($"点击解锁：目标会话 {targetSession}，设备在旁边");
            _userCancelledUnlock = false;
            DismissPending();
            if (sessionSwitchClass != null)
            {
                // 点击解锁属于软件解锁：清除待消费的软件锁标记并记录来源。
                sessionSwitchClass.MarkSoftwareUnlockIssued();
            }
            if (!DoUnlock(targetSession))
            {
                if (sessionSwitchClass != null)
                    sessionSwitchClass.ClearSoftwareUnlockIssued();
                LogHelper.WriteLine("点击解锁失败");
                LocalUnlock.WriteUnlockHint("fail", targetSession);
            }
        }

        private void HandleUserUnlockAfterSoftwareLock()
        {
            if (sessionSwitchClass == null || sessionSwitchClass.isUnlockBySoft)
                return;
            if (_lastSoftwareLockTime == DateTime.MinValue)
                return;
            if ((DateTime.Now - _lastSoftwareLockTime).TotalSeconds > 20)
                return;

            _suppressLockUntil = DateTime.Now.AddMinutes(3);
            LogHelper.WriteLine("用户立即解锁，暂停自动锁屏 3 分钟");
            Application.Current?.Dispatcher?.BeginInvoke(new Action(() =>
                ToastService.Show("已暂停自动锁屏 3 分钟")));
        }

        public void MarkSoftwareLock()
        {
            _lastSoftwareLockTime = DateTime.Now;
            lastLockTime = DateTime.Now;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct LastInputInfo
        {
            public uint Size;
            public uint Time;
        }

        [DllImport("user32.dll")]
        private static extern bool GetLastInputInfo(ref LastInputInfo plii);

        private static int GetIdleSeconds()
        {
            var info = new LastInputInfo { Size = (uint)Marshal.SizeOf(typeof(LastInputInfo)) };
            if (!GetLastInputInfo(ref info))
                return 0;
            var idle = unchecked(Environment.TickCount - (int)info.Time);
            return idle < 0 ? 0 : idle / 1000;
        }

        private void RequestAction(PendingKind kind)
        {
            if (_pending == kind)
            {
                if (DateTime.Now >= _pendingUntil) ExecutePending(kind);
                return;
            }
            if (_pending != PendingKind.None)
                DismissPending();

            if (actionWarnSeconds <= 0)
            {
                ExecuteAction(kind);
                return;
            }

            _pending = kind;
            var version = Interlocked.Increment(ref _pendingVersion);
            _pendingUntil = DateTime.Now.AddSeconds(actionWarnSeconds);
            var title = kind == PendingKind.Lock ? "即将锁屏" : "即将解锁";
            LogHelper.WriteLine($"{title}，{actionWarnSeconds} 秒内可取消");

            bool locked = (sessionSwitchClass != null && sessionSwitchClass.IsLocked)
                || WanClient.IsSessionLocked();
            if (kind == PendingKind.Unlock)
                LocalUnlock.WriteUnlockWarn(actionWarnSeconds);

            if (kind == PendingKind.Unlock && locked)
                return;

            Application.Current?.Dispatcher?.BeginInvoke(new Action(() =>
            {
                if (Volatile.Read(ref _pendingVersion) != version) return;
                _actionToast?.Dismiss();
                _actionToast = ToastService.ShowAction(
                    title, "点击这条提示可取消本次操作", actionWarnSeconds,
                    () => Interlocked.Exchange(ref _cancelVersion, version),
                    () => { /* The monitor checks presence and executes on its next tick. */ });
            }));
        }

        private void ExecutePending(PendingKind kind)
        {
            if (_pending != kind) return;
            DismissPending();
            ExecuteAction(kind);
        }

        private void ExecuteAction(PendingKind kind)
        {
            if (kind == PendingKind.Lock)
            {
                LogHelper.WriteLine("执行锁屏");
                if (sessionSwitchClass != null)
                {
                    // 必须在真正调用 LockPc 之前记录软件锁标记，供随后的 SessionLock 事件消费。
                    sessionSwitchClass.MarkSoftwareLockIssued();
                }
                DoLock();
            }
            else if (kind == PendingKind.Unlock)
            {
                LogHelper.WriteLine("执行解锁");
                if (sessionSwitchClass != null)
                {
                    // 清除待消费的软件锁标记并标记本次为软件解锁。
                    sessionSwitchClass.MarkSoftwareUnlockIssued();
                }
                if (!DoUnlock())
                {
                    if (sessionSwitchClass != null)
                        sessionSwitchClass.ClearSoftwareUnlockIssued();
                    isunlockfail = true;
                }
            }
        }

        private void UserCancelPending()
        {
            if (_pending == PendingKind.None) return;
            var kind = _pending;
            DismissPending();
            if (kind == PendingKind.Lock)
            {
                _userCancelledLock = true;
                lastLockTime = DateTime.Now;
                LogHelper.WriteLine("用户取消本次锁屏");
                Application.Current?.Dispatcher?.BeginInvoke(new Action(() =>
                    ToastService.Show("已取消本次锁屏")));
            }
            else
            {
                _userCancelledUnlock = true;
                lastUnLockTime = DateTime.Now;
                LogHelper.WriteLine("用户取消本次解锁");
                Application.Current?.Dispatcher?.BeginInvoke(new Action(() =>
                    ToastService.Show("已取消本次解锁")));
            }
        }

        private void DismissPending()
        {
            if (_pending == PendingKind.None) return;
            _pending = PendingKind.None;
            _pendingUntil = DateTime.MinValue;
            var version = Interlocked.Increment(ref _pendingVersion);
            LocalUnlock.ClearUnlockWarn();
            Application.Current?.Dispatcher?.BeginInvoke(new Action(() =>
            {
                if (Volatile.Read(ref _pendingVersion) != version) return;
                _actionToast?.Dismiss();
                _actionToast = null;
            }));
        }

        private void DoLock()
        {
            MarkSoftwareLock();
            WanClient.LockPc();
            LogHelper.WriteLine("已执行锁屏");
        }

        private bool DoUnlock(uint? targetSession = null)
        {
            lastUnLockTime = DateTime.Now;
            _deviceEnteredTime = null;

            // 旧远程服务不支持会话寻址，显式本机点击不能回退并解开错误会话。
            if (targetSession.HasValue)
            {
                if (!useLocalUnlock || !LocalUnlock.CanUnlock())
                {
                    LogHelper.WriteLine("无法解锁：本机解锁未启用或未安装");
                    return false;
                }
                var local = LocalUnlock.RequestUnlock(targetSession);
                LogHelper.WriteLine($"本机解锁结果: {local}");
                return local;
            }

            if (useLocalUnlock && LocalUnlock.CanUnlock())
            {
                var local = LocalUnlock.RequestUnlock(null);
                LogHelper.WriteLine($"本机解锁结果: {local}");
                if (local) return true;
                if (!allowRemoteFallback || !WanClient.isConfigVal()) return false;
            }
            else if (!WanClient.isConfigVal())
            {
                LogHelper.WriteLine("无法解锁：请先启用本机解锁，或配置远程解锁服务");
                return false;
            }

            if (WanClient.TryUnlockRemote(out var remote, out var error))
            {
                LogHelper.WriteLine($"远程解锁结果: {remote}");
                return remote;
            }
            LogHelper.WriteLine($"远程解锁失败: {error}");
            return false;
        }

        public bool BeginUnlockTest(int delaySeconds, out string error)
        {
            error = null;
            if (_unlockTestRunning)
            {
                error = "已有解锁测试在进行。";
                return false;
            }

            if (!LocalUnlock.CanUnlock() && !WanClient.isConfigVal())
            {
                error = "请先启用本机解锁，或配置远程解锁服务。";
                return false;
            }

            if (sessionSwitchClass == null)
                sessionSwitchClass = new SessionSwitchClass();

            // 真实锁屏调用前先记录软件锁标记，只允许紧随其后的锁屏事件按软件锁处理。
            sessionSwitchClass.MarkSoftwareLockIssued();
            _unlockTestRunning = true;

            var wait = delaySeconds > 0 ? delaySeconds : 5;
            Task.Run(() =>
            {
                bool ok = false;
                try
                {
                    _bluetooth?.NotifySessionLocked();
                    DoLock();
                    Thread.Sleep(wait * 1000);
                    sessionSwitchClass.MarkSoftwareUnlockIssued();
                    var prevLocal = useLocalUnlock;
                    useLocalUnlock = LocalUnlock.CanUnlock() || prevLocal;
                    try { ok = DoUnlock(); }
                    finally
                    {
                        useLocalUnlock = prevLocal;
                        if (!ok) sessionSwitchClass.ClearSoftwareUnlockIssued();
                    }
                    LogHelper.WriteLine($"解锁测试结果: {ok}");
                }
                catch (Exception ex)
                {
                    LogHelper.WriteLine($"解锁测试失败: {LogRedactor.ForException(ex)}");
                }
                finally
                {
                    _unlockTestRunning = false;
                    var done = UnlockTestFinished;
                    if (done != null)
                    {
                        var dispatcher = Application.Current?.Dispatcher;
                        if (dispatcher != null && !dispatcher.CheckAccess())
                            dispatcher.BeginInvoke(new Action(() => done(ok)));
                        else
                            done(ok);
                    }
                }
            });
            return true;
        }
    }
}
