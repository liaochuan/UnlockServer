using System;
using System.Collections.Generic;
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

        public bool ConsumeClick(out Guid clickId, DateTime? now = null)
        {
            clickId = Guid.Empty;
            var path = PathFor("now");
            if (!File.Exists(path)) return false;
            if (!IpcSecurity.IsTrustedAdminFile(path, out _)) return false;

            // Claim the file before reading. A new click can recreate the original path
            // while this one is being read, without being deleted by this consumer.
            var claim = PathFor("now-" + Guid.NewGuid().ToString("N"));
            var claimed = false;
            try
            {
                File.Move(path, claim);
                claimed = true;
                if (!IpcSecurity.IsTrustedAdminFile(claim, out _)) return false;
                string raw;
                try { raw = File.ReadAllText(claim); }
                catch (IOException) { return false; }
                catch (UnauthorizedAccessException) { return false; }
                var parts = raw.Split('|');
                if (parts.Length < 2 || parts.Length > 3) return false;
                var time = parts[0];
                var nowTicks = (now ?? DateTime.UtcNow).Ticks;
                if (!long.TryParse(time, NumberStyles.None, CultureInfo.InvariantCulture, out var ticks) ||
                    ticks <= 0 || ticks > nowTicks || nowTicks - ticks >= TimeSpan.FromSeconds(20).Ticks)
                    return false;
                string token = parts[1];
                if (parts.Length == 3)
                {
                    if (!IsValidNonce(token) ||
                        !Guid.TryParseExact(parts[2], "B", out var tagged) || tagged == Guid.Empty)
                        return false;
                    clickId = tagged;
                    return true;
                }
                if (Guid.TryParseExact(token, "B", out var id) && id != Guid.Empty)
                {
                    clickId = id;
                    return true;
                }
                // 兼容旧版 Provider 的 ticks|nonce 点击格式（无 clickId）。
                return IsValidNonce(token);
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
            finally
            {
                if (claimed)
                {
                    try { File.Delete(claim); }
                    catch (IOException) { }
                    catch (UnauthorizedAccessException) { }
                }
            }
        }

        public bool WriteClickHint(Guid clickId, string code)
            => UpdateHint(pending => IsPendingClick(pending, clickId), code);

        public bool ClearFinishedClickHint()
            => UpdateHint(hint => hint == "away" || hint == "fail" || hint == "timeout", "");

        private static bool IsPendingClick(string pending, Guid clickId)
        {
            if (string.IsNullOrEmpty(pending)) return false;
            var fields = pending.Split('|');
            if (fields[0] != "waiting") return false;
            if (clickId == Guid.Empty) return fields.Length <= 2;
            return fields.Length == 3 && Guid.TryParseExact(fields[2], "B", out var pendingClick) &&
                pendingClick == clickId;
        }

        private bool UpdateHint(Func<string, bool> canReplace, string code)
        {
            try
            {
                var path = PathFor("hint");
                if (!File.Exists(path)) return false;
                if (!IpcSecurity.IsTrustedAdminFile(path, out _)) return false;
                // Both writers take a write-exclusive handle, so a retry cannot start
                // between checking the click ID and publishing the old response.
                using (var stream = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read))
                {
                    if (stream.Length > 96) return false;
                    string pending;
                    using (var reader = new StreamReader(stream, Encoding.ASCII, false, 128, true))
                        pending = reader.ReadToEnd();
                    if (!canReplace(pending)) return false;

                    var bytes = Encoding.ASCII.GetBytes(code);
                    stream.Position = 0;
                    stream.SetLength(0);
                    stream.Write(bytes, 0, bytes.Length);
                }
                return true;
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }
        }

        public bool Request(Action pulse, Action<int> delay = null, int attempts = 50,
            CancellationToken cancellation = default)
        {
            if (cancellation.IsCancellationRequested) return false;
            try
            {
                EnsureDirectory(_directory);
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }

            FileStream requestLock;
            try
            {
                // Keep the same lock file across requests. Closing the handle also releases
                // the lock when the requesting process exits unexpectedly.
                requestLock = new FileStream(PathFor("req-lock"), FileMode.OpenOrCreate,
                    FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) { return false; }
            catch (UnauthorizedAccessException) { return false; }

            using (requestLock)
                return RequestCore(pulse, delay, attempts, cancellation);
        }

        private bool RequestCore(Action pulse, Action<int> delay, int attempts, CancellationToken cancellation)
        {
            if (cancellation.IsCancellationRequested) return false;
            var ticks = DateTime.UtcNow.Ticks;
            var nonce = NewNonce();
            var content = ticks.ToString(CultureInfo.InvariantCulture) + "|" + nonce;
            var request = PathFor("req");
            var result = PathFor("result");
            bool wrote = false;
            try
            {
                if (!TryWriteRequestFile(request, content)) return false;
                wrote = true;
                for (int i = 0; i < attempts; i++)
                {
                    if (cancellation.IsCancellationRequested) return false;
                    pulse();
                    if (delay == null)
                    {
                        if (cancellation.WaitHandle.WaitOne(400)) return false;
                    }
                    else
                    {
                        delay(400);
                        if (cancellation.IsCancellationRequested) return false;
                    }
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
                // 超时/取消后仅撤回本次写入且仍可信的请求，避免误删其他请求或跟随不可信路径。
                if (wrote) WithdrawRequest(request, content);
            }
        }

        private static void WithdrawRequest(string request, string content)
        {
            for (int attempt = 0; ; attempt++)
            {
                try
                {
                    if (!File.Exists(request)) return;
                    if (!IpcSecurity.IsTrustedAdminFile(request, out _)) return;
                    if (File.ReadAllText(request) != content) return;
                    File.Delete(request);
                    return;
                }
                catch (FileNotFoundException) { return; }
                catch (DirectoryNotFoundException) { return; }
                catch (IOException ex) when (attempt < 4 &&
                    ((ex.HResult & 0xffff) == 32 || (ex.HResult & 0xffff) == 33))
                {
                    Thread.Sleep(25);
                }
                catch (IOException) { return; }
                catch (UnauthorizedAccessException) { return; }
            }
        }
    }
}
