using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace UnlockServer
{
    // 临时指令按目标会话隔离；接收方只读取自己的文件，不能抢走其他锁屏的请求。
    internal sealed class SessionUnlockChannel
    {
        private static readonly ConcurrentDictionary<string, object> Gates = new ConcurrentDictionary<string, object>(StringComparer.OrdinalIgnoreCase);
        private readonly string _directory;
        private readonly uint _sessionId;

        public SessionUnlockChannel(string directory, uint sessionId)
        {
            if (sessionId == uint.MaxValue) throw new ArgumentOutOfRangeException(nameof(sessionId));
            _directory = directory;
            _sessionId = sessionId;
        }

        public string PathFor(string kind) => Path.Combine(_directory,
            "unlock." + _sessionId.ToString(CultureInfo.InvariantCulture) + "." + kind);

        /// <summary>
        /// IPC 目录对 BuiltinUsers 可写（多用户共享），只接受 SYSTEM、Administrators 或当前用户写出的文件，
        /// 防止同机其他用户伪造「点击解锁」或「认证成功」。
        /// </summary>
        private static bool IsTrustedWriter(string path)
        {
            try
            {
                var owner = new FileInfo(path).GetAccessControl()
                    .GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
                if (owner == null) return false;
                if (owner.IsWellKnown(WellKnownSidType.LocalSystemSid)) return true;
                if (owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) return true;
                using (var current = WindowsIdentity.GetCurrent())
                    return current != null && owner.Equals(current.User);
            }
            catch
            {
                return false;
            }
        }

        private static void TryDelete(string path)
        {
            try { File.Delete(path); } catch { }
        }

        public bool ConsumeClick(DateTime now)
        {
            try
            {
                var path = PathFor("now");
                if (!File.Exists(path)) return false;
                if (!IsTrustedWriter(path))
                {
                    // 自愈：删掉伪造文件，避免它一直挡住正常点击。
                    TryDelete(path);
                    return false;
                }
                var raw = File.ReadAllText(path).Trim();
                File.Delete(path);
                if (!long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var ticks)) return false;
                return ticks > 0 && ticks <= now.Ticks && now.Ticks - ticks <= TimeSpan.FromSeconds(20).Ticks;
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        public bool Request(Action pulse, Action<int> delay = null, int attempts = 50)
        {
            var gate = Gates.GetOrAdd(Path.GetFullPath(PathFor("req")), _ => new object());
            if (!Monitor.TryEnter(gate)) return false;
            try { return RequestCore(pulse, delay ?? Thread.Sleep, attempts); }
            finally { Monitor.Exit(gate); }
        }

        private bool RequestCore(Action pulse, Action<int> delay, int attempts)
        {
            var token = DateTime.UtcNow.Ticks.ToString(CultureInfo.InvariantCulture);
            var request = PathFor("req");
            var result = PathFor("result");
            Directory.CreateDirectory(_directory);
            try
            {
                // 一次请求只写一次。删除文件仅代表已提交，必须等待相同令牌的认证结果。
                File.WriteAllText(request, token, Encoding.ASCII);
                for (int i = 0; i < attempts; i++)
                {
                    pulse();
                    delay(400);
                    string reply;
                    if (!File.Exists(result)) continue;
                    if (!IsTrustedWriter(result))
                    {
                        TryDelete(result);
                        continue;
                    }
                    try { reply = File.ReadAllText(result).Trim(); }
                    catch (IOException) { continue; }
                    if (reply == token + "|ok") return true;
                    if (reply == token + "|fail") return false;
                }
                return false;
            }
            finally
            {
                // 超时后撤回自己的请求，避免稍后锁屏组件恢复时意外执行。
                try
                {
                    if (File.Exists(request) && File.ReadAllText(request).Trim() == token)
                        File.Delete(request);
                }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }
}
