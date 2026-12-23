using System;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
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

#if REGRESSION_TESTS
        internal static Action<string> DirectoryPrepareHook;
#endif

        public SessionUnlockChannel(string directory, uint sessionId)
        {
            if (sessionId == uint.MaxValue) throw new ArgumentOutOfRangeException(nameof(sessionId));
            _directory = directory;
            _sessionId = sessionId;
        }

        public string PathFor(string kind) => Path.Combine(_directory,
            "unlock." + _sessionId.ToString(CultureInfo.InvariantCulture) + "." + kind);

        /// <summary>16 字节高熵随机 nonce，编码为 32 位小写十六进制。</summary>
        internal static string NewNonce()
        {
            var bytes = new byte[16];
            using (var rng = RandomNumberGenerator.Create())
                rng.GetBytes(bytes);
            var builder = new StringBuilder(32);
            for (int i = 0; i < bytes.Length; i++)
                builder.Append(bytes[i].ToString("x2", CultureInfo.InvariantCulture));
            return builder.ToString();
        }

        /// <summary>严格解析 &lt;ticks&gt;|&lt;nonce32hex&gt;（ASCII，无空白/换行）。</summary>
        internal static bool ParseRequest(string raw, out long ticks, out string nonce)
        {
            ticks = 0;
            nonce = null;
            if (string.IsNullOrEmpty(raw)) return false;
            int separator = raw.IndexOf('|');
            if (separator <= 0) return false;
            if (raw.IndexOf('|', separator + 1) >= 0) return false;
            long parsedTicks;
            if (!long.TryParse(raw.Substring(0, separator), NumberStyles.None,
                    CultureInfo.InvariantCulture, out parsedTicks) || parsedTicks <= 0)
                return false;
            string token = raw.Substring(separator + 1);
            if (!IsValidNonce(token)) return false;
            ticks = parsedTicks;
            nonce = token;
            return true;
        }

        private static bool IsValidNonce(string value)
        {
            if (value == null || value.Length != 32) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            }
            return true;
        }

        private static void EnsureDirectory(string directory)
        {
#if REGRESSION_TESTS
            if (DirectoryPrepareHook != null)
            {
                DirectoryPrepareHook(directory);
                return;
            }
#endif
            IpcSecurity.EnsureAdminOnlyDirectory(directory);
        }

        private static bool TryWriteRequestFile(string path, string content)
        {
            try
            {
                if (File.Exists(path))
                {
                    if (!IpcSecurity.IsTrustedAdminFile(path, out _)) return false;
                    File.Delete(path);
                }
                WriteAsciiFileCreateNew(path, content);
                if (IpcSecurity.IsTrustedAdminFile(path, out _)) return true;
                TryDeleteCreatedFile(path);
                return false;
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        private static void WriteAsciiFileCreateNew(string path, string content)
        {
            var bytes = Encoding.ASCII.GetBytes(content ?? "");
#if REGRESSION_TESTS
            using (var stream = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true);
            }
#else
            var security = new FileSecurity();
            security.SetSecurityDescriptorSddlForm(IpcSecurity.AdminFileSddl);
            using (var stream = new FileStream(path, FileMode.CreateNew, FileSystemRights.WriteData,
                FileShare.None, 4096, FileOptions.WriteThrough, security))
            {
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true);
            }
#endif
        }

        private static void TryDeleteCreatedFile(string path)
        {
            try { File.Delete(path); } catch { }
        }

        public bool ConsumeClick(DateTime now)
        {
            try
            {
                var path = PathFor("now");
                if (!File.Exists(path)) return false;
                if (!IpcSecurity.IsTrustedAdminFile(path, out _)) return false;
                string raw;
                try { raw = File.ReadAllText(path); }
                catch (IOException) { return false; }
                catch (UnauthorizedAccessException) { return false; }
                File.Delete(path);
                if (!ParseRequest(raw, out var ticks, out _)) return false;
                return ticks <= now.Ticks &&
                    now.Ticks - ticks < TimeSpan.FromSeconds(20).Ticks;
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
            var ticks = DateTime.UtcNow.Ticks;
            var nonce = NewNonce();
            var content = ticks.ToString(CultureInfo.InvariantCulture) + "|" + nonce;
            var request = PathFor("req");
            var result = PathFor("result");
            bool wrote = false;
            try
            {
                EnsureDirectory(_directory);
                if (!TryWriteRequestFile(request, content)) return false;
                wrote = true;
                for (int i = 0; i < attempts; i++)
                {
                    pulse();
                    delay(400);
                    if (!File.Exists(result)) continue;
                    if (!IpcSecurity.IsTrustedAdminFile(result, out _)) continue;
                    string reply;
                    try { reply = File.ReadAllText(result); }
                    catch (IOException) { continue; }
                    catch (UnauthorizedAccessException) { continue; }
                    if (reply == nonce + "|ok") return true;
                    if (reply == nonce + "|fail") return false;
                }
                return false;
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
            finally
            {
                // 超时后仅撤回本次写入且仍可信的请求，避免误删其他请求或跟随不可信路径。
                if (wrote)
                {
                    try
                    {
                        if (File.Exists(request) &&
                            IpcSecurity.IsTrustedAdminFile(request, out _) &&
                            File.ReadAllText(request) == content)
                            File.Delete(request);
                    }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
        }
    }
}
