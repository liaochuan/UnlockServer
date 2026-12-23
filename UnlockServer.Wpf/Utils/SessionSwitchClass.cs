using Microsoft.Win32;
using System;

namespace UnlockServer
{
    /// <summary>
    /// 会话切换监听类
    /// </summary>
    public class SessionSwitchClass
    {
        private static readonly TimeSpan SoftwareMarkerValidity = TimeSpan.FromSeconds(5);
        private readonly object _stateLock = new object();
        private bool _softwareLockPending;
        private DateTime _softwareLockIssuedAtUtc = DateTime.MinValue;
        private bool _softwareUnlockPending;
        private DateTime _softwareUnlockIssuedAtUtc = DateTime.MinValue;

        /// <summary>
        /// 解屏后执行的委托
        /// </summary>
        public Action SessionUnlockAction { get; set; }

        /// <summary>
        /// 锁屏后执行的委托
        /// </summary>
        public Action SessionLockAction { get; set; }
        public Action SessionConnectionChangedAction { get; set; }

        public bool isUnlockBySoft { get; private set; }
        public bool isLockBySoft { get; private set; }
        public bool IsLocked { get; private set; }

        public SessionSwitchClass()
        {
            IsLocked = WanClient.IsSessionLocked();
            // 无法确认上次锁屏来源时一律按人工锁处理，绝不自动解锁。
            isLockBySoft = false;
            isUnlockBySoft = false;
            SystemEvents.SessionSwitch += SystemEvents_SessionSwitch;
        }

        public void Close()
        {
            SystemEvents.SessionSwitch -= SystemEvents_SessionSwitch;
        }

        /// <summary>
        /// 程序即将发出软件锁屏时调用：记录 UTC 时间与待消费标记。
        /// </summary>
        public void MarkSoftwareLockIssued()
        {
            lock (_stateLock)
            {
                _softwareLockPending = true;
                _softwareLockIssuedAtUtc = DateTime.UtcNow;
                _softwareUnlockPending = false;
                _softwareUnlockIssuedAtUtc = DateTime.MinValue;
            }
        }

        /// <summary>
        /// 程序即将发出软件解锁时调用：清除待消费的软件锁标记并记录软件解锁来源。
        /// </summary>
        public void MarkSoftwareUnlockIssued()
        {
            lock (_stateLock)
            {
                _softwareLockPending = false;
                _softwareLockIssuedAtUtc = DateTime.MinValue;
                _softwareUnlockPending = true;
                _softwareUnlockIssuedAtUtc = DateTime.UtcNow;
                isLockBySoft = false;
            }
        }

        internal void ClearSoftwareLockIssued()
        {
            lock (_stateLock)
            {
                _softwareLockPending = false;
                _softwareLockIssuedAtUtc = DateTime.MinValue;
            }
        }

        internal void ClearSoftwareUnlockIssued()
        {
            lock (_stateLock)
            {
                _softwareUnlockPending = false;
                _softwareUnlockIssuedAtUtc = DateTime.MinValue;
            }
        }

        /// <summary>
        /// 处理锁屏事件（生产事件回调与回归测试共用）。
        /// 仅当软件标记刚在 5 秒内发出且事件允许按软件锁处理时，才归类为软件锁屏。
        /// </summary>
        internal void ProcessSessionLock(DateTime nowUtc, bool softwareFlag)
        {
            lock (_stateLock)
            {
                bool accepted = false;
                if (softwareFlag && _softwareLockPending)
                {
                    var age = nowUtc - _softwareLockIssuedAtUtc;
                    accepted = age >= TimeSpan.Zero && age <= SoftwareMarkerValidity;
                }
                // 标记必须一次性消费，过期或人工事件后都不能延迟复用。
                _softwareLockPending = false;
                _softwareLockIssuedAtUtc = DateTime.MinValue;
                _softwareUnlockPending = false;
                _softwareUnlockIssuedAtUtc = DateTime.MinValue;
                isLockBySoft = accepted;
                IsLocked = true;
            }
            SessionLockAction?.Invoke();
        }

        /// <summary>
        /// 处理解锁事件（生产事件回调与回归测试共用）。
        /// 仅当软件解锁标记刚在 5 秒内发出且事件允许按软件解锁处理时，才归类为软件解锁；
        /// 过期/陈旧标记一次性清除并按人工解锁 fail-closed。
        /// </summary>
        internal void ProcessSessionUnlock(DateTime nowUtc, bool softwareFlag)
        {
            lock (_stateLock)
            {
                ApplySessionUnlock(nowUtc, softwareFlag);
            }
            SessionUnlockAction?.Invoke();
        }

        private void ApplySessionUnlock(DateTime nowUtc, bool softwareFlag)
        {
            bool accepted = false;
            if (softwareFlag && _softwareUnlockPending)
            {
                var age = nowUtc - _softwareUnlockIssuedAtUtc;
                accepted = age >= TimeSpan.Zero && age <= SoftwareMarkerValidity;
            }
            // 标记必须一次性消费，过期或人工事件后都不能延迟复用。
            _softwareLockPending = false;
            _softwareLockIssuedAtUtc = DateTime.MinValue;
            _softwareUnlockPending = false;
            _softwareUnlockIssuedAtUtc = DateTime.MinValue;
            isUnlockBySoft = accepted;
            isLockBySoft = false;
            IsLocked = false;
        }

        private void ClearPendingSoftwareMarkers()
        {
            lock (_stateLock)
            {
                _softwareLockPending = false;
                _softwareLockIssuedAtUtc = DateTime.MinValue;
                _softwareUnlockPending = false;
                _softwareUnlockIssuedAtUtc = DateTime.MinValue;
            }
        }

        /// <summary>
        /// 当前登录的用户变化（登录、注销和解锁屏）
        /// </summary>
        public void SystemEvents_SessionSwitch(object sender, SessionSwitchEventArgs e)
        {
            switch (e.Reason)
            {
                case SessionSwitchReason.SessionLogon:
                case SessionSwitchReason.SessionUnlock:
                    ProcessSessionUnlock(DateTime.UtcNow, true);
                    break;
                case SessionSwitchReason.SessionLock:
                    ProcessSessionLock(DateTime.UtcNow, true);
                    break;
                case SessionSwitchReason.ConsoleConnect:
                case SessionSwitchReason.ConsoleDisconnect:
                case SessionSwitchReason.RemoteConnect:
                case SessionSwitchReason.RemoteDisconnect:
                    // 切换连接不是人工锁定/解锁，不改变用户规则和三分钟冷却。
                    ClearPendingSoftwareMarkers();
                    lock (_stateLock)
                    {
                        IsLocked = WanClient.IsSessionLocked();
                    }
                    LogHelper.WriteLine($"会话连接变化: {e.Reason}, 会话 {WanClient.CurrentSessionId}");
                    SessionConnectionChangedAction?.Invoke();
                    break;
                case SessionSwitchReason.SessionLogoff:
                    ClearPendingSoftwareMarkers();
                    break;
            }
        }

    }
}
