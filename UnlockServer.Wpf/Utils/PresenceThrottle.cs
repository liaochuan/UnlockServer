using System;

namespace UnlockServer
{
    /// <summary>
    /// 在场标记续期节流。独立成类便于测试：旧实现用 int 差值判断，
    /// 首次调用时 now - int.MinValue 溢出成负数，导致标记永远写不出去。
    /// </summary>
    internal static class PresenceThrottle
    {
        public const int RenewMilliseconds = 2000;

        /// <summary>是否该写入/续期一次。lastTick 用 <see cref="long.MinValue"/> 表示从未写过。</summary>
        public static bool Due(long nowTick, long lastTick)
        {
            if (lastTick == long.MinValue) return true;
            // 按 uint 比较可正确处理 Environment.TickCount 的回绕（约 49 天一次）。
            return unchecked((uint)(nowTick - lastTick)) >= RenewMilliseconds;
        }
    }
}
