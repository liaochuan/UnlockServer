using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace UnlockServer
{
    /// <summary>
    /// 严格 TLS 校验、有界读取与超时的远程通信客户端。
    /// </summary>
    public static class SslTcpClient
    {
        public const int MaxResponseBytes = 4096;
        public const int ConnectTimeoutMs = 5000;
        public const int TotalTimeoutMs = 10000;

        private const int MaxRequestBytes = RemoteUnlockProtocol.MaxRequestBytes;
        private const int CleanupWaitMs = 200;
        private static readonly Encoding StrictUtf8 = new UTF8Encoding(false, true);

        private sealed class Deadline
        {
            private readonly Stopwatch _stopwatch = Stopwatch.StartNew();
            private readonly int _totalMs;

            public Deadline(int totalMs)
            {
                _totalMs = totalMs;
            }

            public int RemainingMs
            {
                get
                {
                    long remaining = (long)_totalMs - _stopwatch.ElapsedMilliseconds;
                    if (remaining <= 0) return 0;
                    if (remaining > int.MaxValue) return int.MaxValue;
                    return (int)remaining;
                }
            }

            public bool IsExpired
            {
                get { return RemainingMs <= 0; }
            }
        }

        private sealed class ClientResult
        {
            public bool Success;
            public string Error;
            public string ResponseText;
        }

        private sealed class ConnectionResult
        {
            public bool Success;
            public string Error;
            public TcpClient Client;
            public SslStream Stream;
        }

        private sealed class OperationResult
        {
            public bool Success;
            public string Error;
        }

        /// <summary>
        /// 规范化证书公钥固定值；仅接受 64 位十六进制 SPKI SHA-256，返回小写形式。
        /// </summary>
        internal static string NormalizePin(string pin)
        {
            string normalized;
            return TryNormalizePin(pin, out normalized) ? normalized : null;
        }

        internal static bool TryNormalizePin(string pin, out string normalized)
        {
            normalized = null;
            if (pin == null) return false;
            var trimmed = pin.Trim();
            if (trimmed.Length != 64) return false;
            var chars = new char[64];
            for (int i = 0; i < trimmed.Length; i++)
            {
                char c = trimmed[i];
                if (c >= '0' && c <= '9') chars[i] = c;
                else if (c >= 'a' && c <= 'f') chars[i] = c;
                else if (c >= 'A' && c <= 'F') chars[i] = (char)(c + ('a' - 'A'));
                else return false;
            }
            normalized = new string(chars);
            return true;
        }

        /// <summary>
        /// 仅表示 TLS 握手、发送、完整接收有界响应成功；业务结果由调用方解析。
        /// spkiPinSha256 为空时使用系统信任链 + 主机名校验；非空时使用 SPKI 固定。
        /// </summary>
        public static bool RunClient(string host, int port, string requestJson, string spkiPinSha256,
            out string responseText, out string error, CancellationToken cancellation = default)
        {
            return RunClient(host, port, requestJson, spkiPinSha256, TotalTimeoutMs, ConnectTimeoutMs,
                out responseText, out error, cancellation);
        }

        internal static bool RunClient(string host, int port, string requestJson, string spkiPinSha256,
            int totalTimeoutMs, int connectTimeoutMs, out string responseText, out string error,
            CancellationToken cancellation = default)
        {
            ClientResult result = Task.Run(() => RunClientCoreAsync(host, port, requestJson, spkiPinSha256,
                totalTimeoutMs, connectTimeoutMs, cancellation)).GetAwaiter().GetResult();
            responseText = result.ResponseText;
            error = result.Error;
            return result.Success;
        }

        internal static async Task<bool> RunClientAsync(string host, int port, string requestJson,
            CancellationToken cancellation, TimeSpan timeout)
        {
            if (timeout <= TimeSpan.Zero || timeout.TotalMilliseconds > int.MaxValue)
                return false;
            int totalMs = (int)timeout.TotalMilliseconds;
            int connectMs = Math.Min(totalMs, ConnectTimeoutMs);
            // 兼容旧调用：允许空请求先完成连接/握手（仍受超时与取消约束）。
            var payload = string.IsNullOrEmpty(requestJson) ? "{}" : requestJson;
            var result = await RunClientCoreAsync(host, port, payload, "", totalMs, connectMs, cancellation)
                .ConfigureAwait(false);
            if (result.Success && !string.IsNullOrEmpty(result.ResponseText))
                LogHelper.WriteLine("TLS 响应字节数: " + Encoding.UTF8.GetByteCount(result.ResponseText));
            return result.Success;
        }

        private static async Task<ClientResult> RunClientCoreAsync(string host, int port, string requestJson,
            string spkiPinSha256, int totalTimeoutMs, int connectTimeoutMs, CancellationToken cancellation)
        {
            var result = new ClientResult();
            if (cancellation.IsCancellationRequested)
            {
                result.Error = "请求已取消";
                return result;
            }
            if (totalTimeoutMs <= 0 || connectTimeoutMs <= 0)
            {
                result.Error = "超时配置无效";
                return result;
            }

            bool pinMode = !string.IsNullOrWhiteSpace(spkiPinSha256);
            string normalizedPin = "";
            if (pinMode && !TryNormalizePin(spkiPinSha256, out normalizedPin))
            {
                result.Error = "证书固定值格式无效";
                return result;
            }
            if (!IsValidEndpoint(host, port))
            {
                result.Error = "服务器地址或端口无效";
                return result;
            }
            if (string.IsNullOrEmpty(requestJson))
            {
                result.Error = "请求内容为空";
                return result;
            }
            byte[] requestBytes;
            try
            {
                requestBytes = StrictUtf8.GetBytes(requestJson);
            }
            catch (Exception)
            {
                result.Error = "请求编码无效";
                return result;
            }
            if (requestBytes.Length == 0)
            {
                result.Error = "请求内容为空";
                return result;
            }
            if (requestBytes.Length > MaxRequestBytes)
            {
                result.Error = "请求超过大小限制";
                return result;
            }

            var deadline = new Deadline(totalTimeoutMs);
            TcpClient client = null;
            SslStream sslStream = null;
            bool aborted = false;
            Task pendingTask = null;
            try
            {
                var connection = await OpenTlsStreamAsync(host, port, pinMode, normalizedPin,
                    deadline, connectTimeoutMs, cancellation).ConfigureAwait(false);
                if (!connection.Success)
                {
                    result.Error = string.IsNullOrEmpty(connection.Error) ? "TLS 握手失败" : connection.Error;
                    return result;
                }
                client = connection.Client;
                sslStream = connection.Stream;

                pendingTask = sslStream.WriteAsync(requestBytes, 0, requestBytes.Length);
                if (!await WaitForAsync(pendingTask, deadline, 0, cancellation).ConfigureAwait(false))
                {
                    aborted = true;
                    result.Error = "发送请求超时";
                    LogHelper.WriteLine("TLS 请求发送超时");
                    return result;
                }
                try
                {
                    await pendingTask.ConfigureAwait(false);
                }
                catch (Exception)
                {
                    pendingTask = null;
                    result.Error = "发送请求失败";
                    LogHelper.WriteLine("TLS 请求发送失败");
                    return result;
                }
                pendingTask = null;

                pendingTask = sslStream.FlushAsync();
                if (!await WaitForAsync(pendingTask, deadline, 0, cancellation).ConfigureAwait(false))
                {
                    aborted = true;
                    result.Error = "发送请求超时";
                    LogHelper.WriteLine("TLS 请求发送超时");
                    return result;
                }
                try
                {
                    await pendingTask.ConfigureAwait(false);
                }
                catch (Exception)
                {
                    pendingTask = null;
                    result.Error = "发送请求失败";
                    LogHelper.WriteLine("TLS 请求发送失败");
                    return result;
                }
                pendingTask = null;

                using (var response = new MemoryStream())
                {
                    byte[] buffer = new byte[1024];
                    while (true)
                    {
                        if (deadline.IsExpired)
                        {
                            aborted = true;
                            result.ResponseText = null;
                            result.Error = "接收响应超时";
                            LogHelper.WriteLine("TLS 响应接收超时");
                            return result;
                        }
                        Task<int> readTask = sslStream.ReadAsync(buffer, 0, buffer.Length);
                        pendingTask = readTask;
                        if (!await WaitForAsync(readTask, deadline, 0, cancellation).ConfigureAwait(false))
                        {
                            aborted = true;
                            result.ResponseText = null;
                            result.Error = "接收响应超时";
                            LogHelper.WriteLine("TLS 响应接收超时");
                            return result;
                        }
                        int read;
                        try
                        {
                            read = await readTask.ConfigureAwait(false);
                        }
                        catch (IOException)
                        {
                            pendingTask = null;
                            result.ResponseText = null;
                            result.Error = "接收响应失败";
                            LogHelper.WriteLine("TLS 响应接收失败");
                            return result;
                        }
                        catch (Exception)
                        {
                            pendingTask = null;
                            result.ResponseText = null;
                            result.Error = "接收响应失败";
                            LogHelper.WriteLine("TLS 响应接收失败");
                            return result;
                        }
                        pendingTask = null;
                        if (deadline.IsExpired)
                        {
                            aborted = true;
                            result.ResponseText = null;
                            result.Error = "接收响应超时";
                            LogHelper.WriteLine("TLS 响应接收超时");
                            return result;
                        }
                        if (read <= 0) break;
                        if (response.Length + read > MaxResponseBytes)
                        {
                            result.ResponseText = null;
                            result.Error = "响应超过大小限制";
                            LogHelper.WriteLine("TLS 响应超过大小限制");
                            return result;
                        }
                        response.Write(buffer, 0, read);
                    }

                    byte[] responseBytes = response.ToArray();
                    try
                    {
                        result.ResponseText = StrictUtf8.GetString(responseBytes);
                    }
                    catch (Exception)
                    {
                        result.ResponseText = null;
                        result.Error = "响应编码无效";
                        LogHelper.WriteLine("TLS 响应编码无效");
                        return result;
                    }
                    LogHelper.WriteLine("TLS 响应字节数: " + responseBytes.Length);
                    result.Success = true;
                    return result;
                }
            }
            catch (Exception)
            {
                aborted = pendingTask != null && !pendingTask.IsCompleted;
                result.ResponseText = null;
                result.Success = false;
                result.Error = "TLS 通信失败";
                LogHelper.WriteLine("TLS 通信失败");
                return result;
            }
            finally
            {
                Cleanup(sslStream, client, aborted, pendingTask);
            }
        }

        /// <summary>
        /// 仅进行有界 TLS 握手与证书校验（不发送任何数据）。
        /// </summary>
        public static bool TestTls(string host, int port, string spkiPinSha256, out string error)
        {
            return TestTls(host, port, spkiPinSha256, TotalTimeoutMs, ConnectTimeoutMs, out error);
        }

        internal static bool TestTls(string host, int port, string spkiPinSha256,
            int totalTimeoutMs, int connectTimeoutMs, out string error)
        {
            OperationResult result = Task.Run(() => TestTlsAsync(host, port, spkiPinSha256,
                totalTimeoutMs, connectTimeoutMs)).GetAwaiter().GetResult();
            error = result.Error;
            return result.Success;
        }

        private static async Task<OperationResult> TestTlsAsync(string host, int port, string spkiPinSha256,
            int totalTimeoutMs, int connectTimeoutMs)
        {
            var result = new OperationResult();
            if (totalTimeoutMs <= 0 || connectTimeoutMs <= 0)
            {
                result.Error = "超时配置无效";
                return result;
            }

            bool pinMode = !string.IsNullOrWhiteSpace(spkiPinSha256);
            string normalizedPin = "";
            if (pinMode && !TryNormalizePin(spkiPinSha256, out normalizedPin))
            {
                result.Error = "证书固定值格式无效";
                return result;
            }
            if (!IsValidEndpoint(host, port))
            {
                result.Error = "服务器地址或端口无效";
                return result;
            }

            var deadline = new Deadline(totalTimeoutMs);
            ConnectionResult connection = null;
            try
            {
                connection = await OpenTlsStreamAsync(host, port, pinMode, normalizedPin,
                    deadline, connectTimeoutMs, default(CancellationToken)).ConfigureAwait(false);
                if (!connection.Success)
                {
                    result.Error = string.IsNullOrEmpty(connection.Error) ? "TLS 握手失败" : connection.Error;
                    return result;
                }
                if (deadline.IsExpired)
                {
                    result.Error = "TLS 握手超时";
                    LogHelper.WriteLine("TLS 握手超时");
                    return result;
                }
                result.Success = true;
                return result;
            }
            catch (Exception)
            {
                result.Error = "TLS 握手失败";
                return result;
            }
            finally
            {
                if (connection != null)
                {
                    DisposeQuietly(connection.Stream);
                    DisposeQuietly(connection.Client);
                }
            }
        }

        private static async Task<ConnectionResult> OpenTlsStreamAsync(string host, int port, bool pinMode,
            string normalizedPin, Deadline deadline, int connectTimeoutMs, CancellationToken cancellation)
        {
            var result = new ConnectionResult();
            TcpClient tcp = null;
            SslStream stream = null;
            bool aborted = false;
            Task pendingTask = null;
            try
            {
                if (deadline.IsExpired)
                {
                    result.Error = "TLS 握手超时";
                    LogHelper.WriteLine("TLS 握手超时");
                    return result;
                }

                tcp = new TcpClient();
                int connectWait = Math.Min(connectTimeoutMs, deadline.RemainingMs);
                if (connectWait <= 0)
                {
                    aborted = true;
                    result.Error = "连接服务器超时";
                    LogHelper.WriteLine("TLS 连接超时");
                    return result;
                }
                Task connectTask;
                try
                {
                    connectTask = tcp.ConnectAsync(host, port);
                }
                catch (Exception)
                {
                    result.Error = "无法连接服务器";
                    LogHelper.WriteLine("TLS 连接失败");
                    return result;
                }
                pendingTask = connectTask;
                if (cancellation.IsCancellationRequested)
                {
                    aborted = true;
                    result.Error = "请求已取消";
                    return result;
                }
                if (!await WaitForAsync(connectTask, deadline, connectWait, cancellation).ConfigureAwait(false))
                {
                    aborted = true;
                    bool deadlineExpired = deadline.IsExpired;
                    result.Error = deadlineExpired ? "TLS 握手超时" : "连接服务器超时";
                    LogHelper.WriteLine(deadlineExpired ? "TLS 握手超时" : "TLS 连接超时");
                    return result;
                }
                try
                {
                    await connectTask.ConfigureAwait(false);
                }
                catch (Exception)
                {
                    pendingTask = null;
                    result.Error = "无法连接服务器";
                    LogHelper.WriteLine("TLS 连接失败");
                    return result;
                }
                pendingTask = null;
                if (deadline.IsExpired)
                {
                    aborted = true;
                    result.Error = "TLS 握手超时";
                    LogHelper.WriteLine("TLS 握手超时");
                    return result;
                }

                string validationError = null;
                var callback = new RemoteCertificateValidationCallback((sender, certificate, chain, sslPolicyErrors) =>
                {
                    try
                    {
                        return ValidateServerCertificate(certificate, sslPolicyErrors,
                            pinMode ? normalizedPin : null, out validationError);
                    }
                    catch (Exception)
                    {
                        validationError = "证书校验异常";
                        return false;
                    }
                });
                var networkStream = tcp.GetStream();
                stream = new SslStream(networkStream, false, callback, null);

                // 使用实际配置的主机名作为 SNI；pin 模式不依赖系统信任链，但仍强制有效期。
                // 握手（含吊销检查）异步执行并由总截止时间约束；超时后关闭底层连接中止挂起操作。
                Task authTask = stream.AuthenticateAsClientAsync(host, null, SslProtocols.Tls12, !pinMode);
                pendingTask = authTask;
                if (!await WaitForAsync(authTask, deadline, 0, cancellation).ConfigureAwait(false))
                {
                    aborted = true;
                    result.Error = "TLS 握手超时";
                    LogHelper.WriteLine("TLS 握手超时");
                    return result;
                }
                try
                {
                    await authTask.ConfigureAwait(false);
                }
                catch (Exception)
                {
                    pendingTask = null;
                    result.Error = string.IsNullOrEmpty(validationError)
                        ? "TLS 握手失败"
                        : "TLS 证书校验失败：" + validationError;
                    LogHelper.WriteLine(result.Error);
                    return result;
                }
                pendingTask = null;
                if (deadline.IsExpired)
                {
                    aborted = true;
                    result.Error = "TLS 握手超时";
                    LogHelper.WriteLine("TLS 握手超时");
                    return result;
                }

                LogHelper.WriteLine("TLS 握手成功（协议 " + stream.SslProtocol +
                    (pinMode ? "，已使用证书固定" : "，系统信任校验") + "）");
                result.Success = true;
                result.Client = tcp;
                result.Stream = stream;
                tcp = null;
                stream = null;
                return result;
            }
            catch (Exception)
            {
                aborted = pendingTask != null && !pendingTask.IsCompleted;
                result.Error = "TLS 握手失败";
                LogHelper.WriteLine("TLS 握手失败");
                return result;
            }
            finally
            {
                if (tcp != null || stream != null)
                {
                    Cleanup(stream, tcp, aborted, pendingTask);
                }
            }
        }

        private static async Task<bool> WaitForAsync(Task task, Deadline deadline, int maxWaitMs,
            CancellationToken cancellation)
        {
            if (cancellation.IsCancellationRequested)
            {
                ObserveFault(task);
                return false;
            }
            int remaining = deadline.RemainingMs;
            if (remaining <= 0)
            {
                ObserveFault(task);
                return false;
            }
            int wait = (maxWaitMs > 0 && maxWaitMs < remaining) ? maxWaitMs : remaining;
            if (wait <= 0)
            {
                ObserveFault(task);
                return false;
            }
            if (!task.IsCompleted)
            {
                using (var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellation))
                {
                    Task delay = Task.Delay(wait, cts.Token);
                    Task completed = await Task.WhenAny(task, delay).ConfigureAwait(false);
                    cts.Cancel();
                    if (completed != task)
                    {
                        ObserveFault(task);
                        return false;
                    }
                }
            }
            if (deadline.IsExpired || cancellation.IsCancellationRequested)
            {
                ObserveFault(task);
                return false;
            }
            return true;
        }

        private static void ObserveFault(Task task)
        {
            if (task == null) return;
            task.ContinueWith(
                t => { var ignored = t.Exception; },
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                System.Threading.Tasks.TaskScheduler.Default);
        }

        private static void Cleanup(SslStream sslStream, TcpClient client, bool aborted, Task pendingTask)
        {
            if (aborted)
            {
                // 先关闭底层 socket 中止可能挂起的异步握手/读写，等待其短暂收敛后再释放流。
                if (client != null)
                {
                    try { client.Close(); } catch { }
                }
                if (pendingTask != null && !pendingTask.IsCompleted)
                {
                    try { pendingTask.Wait(CleanupWaitMs); } catch { }
                }
                DisposeQuietly(sslStream);
                DisposeQuietly(client);
                return;
            }
            DisposeQuietly(sslStream);
            DisposeQuietly(client);
        }

        /// <summary>
        /// 纯证书校验：有效期必查；pin 非空时校验 SPKI SHA-256，否则要求系统策略无任何错误。
        /// </summary>
        internal static bool ValidateServerCertificate(X509Certificate certificate, SslPolicyErrors sslPolicyErrors,
            string normalizedPin, out string error)
        {
            error = null;
            if (certificate == null)
            {
                error = "无服务器证书";
                return false;
            }

            X509Certificate2 cert2 = certificate as X509Certificate2;
            bool ownsCertificate = false;
            try
            {
                if (cert2 == null)
                {
                    cert2 = new X509Certificate2(certificate);
                    ownsCertificate = true;
                }

                DateTime now = DateTime.UtcNow;
                DateTime notBefore = cert2.NotBefore.ToUniversalTime();
                DateTime notAfter = cert2.NotAfter.ToUniversalTime();
                if (now < notBefore)
                {
                    error = "证书尚未生效";
                    return false;
                }
                if (now > notAfter)
                {
                    error = "证书已过期";
                    return false;
                }

                if (!string.IsNullOrEmpty(normalizedPin))
                {
                    string actualPin = ComputeSpkiPinSha256(cert2);
                    if (!ConstantTimeHexEquals(actualPin, normalizedPin))
                    {
                        error = "证书公钥不匹配";
                        return false;
                    }
                    return true;
                }

                if (sslPolicyErrors != SslPolicyErrors.None)
                {
                    error = "证书链或主机名校验失败";
                    return false;
                }
                return true;
            }
            catch (Exception)
            {
                error = "证书校验异常";
                return false;
            }
            finally
            {
                if (ownsCertificate && cert2 != null) cert2.Dispose();
            }
        }

        internal static string ComputeSpkiPinSha256(X509Certificate2 certificate)
        {
            byte[] spki = ExportSubjectPublicKeyInfo(certificate);
            using (var sha = SHA256.Create())
            {
                return ToHexLower(sha.ComputeHash(spki));
            }
        }

        /// <summary>
        /// 按 RFC 5280 组装 SubjectPublicKeyInfo DER（兼容 .NET Framework 4.8，未直接提供导出 API）。
        /// </summary>
        internal static byte[] ExportSubjectPublicKeyInfo(X509Certificate2 certificate)
        {
            if (certificate == null) throw new ArgumentNullException("certificate");
            var publicKey = certificate.PublicKey;
            if (publicKey == null || publicKey.Oid == null || string.IsNullOrEmpty(publicKey.Oid.Value))
                throw new CryptographicException("缺少公钥算法");
            byte[] keyValue = publicKey.EncodedKeyValue != null ? publicKey.EncodedKeyValue.RawData : null;
            if (keyValue == null || keyValue.Length == 0)
                throw new CryptographicException("缺少公钥内容");

            byte[] oid = EncodeOid(publicKey.Oid.Value);
            byte[] parameters = publicKey.EncodedParameters != null ? publicKey.EncodedParameters.RawData : null;
            byte[] algorithmContent = (parameters != null && parameters.Length > 0) ? Concat(oid, parameters) : oid;
            byte[] algorithmIdentifier = EncodeTlv(0x30, algorithmContent);

            byte[] bitStringContent = new byte[keyValue.Length + 1];
            bitStringContent[0] = 0;
            Buffer.BlockCopy(keyValue, 0, bitStringContent, 1, keyValue.Length);
            byte[] bitString = EncodeTlv(0x03, bitStringContent);

            return EncodeTlv(0x30, Concat(algorithmIdentifier, bitString));
        }

        private static bool ConstantTimeHexEquals(string left, string right)
        {
            if (left == null || right == null || left.Length != 64 || right.Length != 64)
                return false;
            int diff = 0;
            for (int i = 0; i < 64; i++)
            {
                int l = char.ToLowerInvariant(left[i]);
                int r = char.ToLowerInvariant(right[i]);
                diff |= l ^ r;
            }
            return diff == 0;
        }

        private static byte[] EncodeOid(string dotted)
        {
            if (string.IsNullOrEmpty(dotted)) throw new CryptographicException("OID 为空");
            var parts = dotted.Split('.');
            if (parts.Length < 2) throw new CryptographicException("OID 格式无效");
            ulong first;
            ulong second;
            if (!ulong.TryParse(parts[0], NumberStyles.None, CultureInfo.InvariantCulture, out first) ||
                !ulong.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out second) ||
                first > 2 || (first < 2 && second > 39))
                throw new CryptographicException("OID 格式无效");

            var content = new List<byte>();
            EncodeBase128(first * 40 + second, content);
            for (int i = 2; i < parts.Length; i++)
            {
                ulong arc;
                if (!ulong.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out arc))
                    throw new CryptographicException("OID 格式无效");
                EncodeBase128(arc, content);
            }
            return EncodeTlv(0x06, content.ToArray());
        }

        private static void EncodeBase128(ulong value, List<byte> destination)
        {
            var bytes = new List<byte>();
            bytes.Add((byte)(value & 0x7F));
            value >>= 7;
            while (value > 0)
            {
                bytes.Add((byte)((value & 0x7F) | 0x80));
                value >>= 7;
            }
            for (int i = bytes.Count - 1; i >= 0; i--)
                destination.Add(bytes[i]);
        }

        private static byte[] EncodeTlv(byte tag, byte[] content)
        {
            content = content ?? new byte[0];
            byte[] length = EncodeLength(content.Length);
            byte[] result = new byte[1 + length.Length + content.Length];
            result[0] = tag;
            Buffer.BlockCopy(length, 0, result, 1, length.Length);
            Buffer.BlockCopy(content, 0, result, 1 + length.Length, content.Length);
            return result;
        }

        private static byte[] EncodeLength(int length)
        {
            if (length < 0x80) return new[] { (byte)length };
            int count = 0;
            int value = length;
            while (value > 0)
            {
                count++;
                value >>= 8;
            }
            byte[] result = new byte[1 + count];
            result[0] = (byte)(0x80 | count);
            for (int i = count; i >= 1; i--)
            {
                result[i] = (byte)(length & 0xFF);
                length >>= 8;
            }
            return result;
        }

        private static byte[] Concat(byte[] first, byte[] second)
        {
            if (first == null) first = new byte[0];
            if (second == null) second = new byte[0];
            byte[] result = new byte[first.Length + second.Length];
            Buffer.BlockCopy(first, 0, result, 0, first.Length);
            Buffer.BlockCopy(second, 0, result, first.Length, second.Length);
            return result;
        }

        private static string ToHexLower(byte[] bytes)
        {
            const string digits = "0123456789abcdef";
            var builder = new StringBuilder(bytes.Length * 2);
            for (int i = 0; i < bytes.Length; i++)
            {
                builder.Append(digits[bytes[i] >> 4]);
                builder.Append(digits[bytes[i] & 0x0F]);
            }
            return builder.ToString();
        }

        private static bool IsValidEndpoint(string host, int port)
        {
            if (port < 1 || port > 65535) return false;
            if (string.IsNullOrWhiteSpace(host) || host.Length > 255) return false;
            if (host.Trim().Length != host.Length) return false;
            for (int i = 0; i < host.Length; i++)
            {
                char c = host[i];
                if (char.IsControl(c) || char.IsWhiteSpace(c) || c == '/' || c == '\\' ||
                    c == '@' || c == '?' || c == '#' || c == '[' || c == ']')
                    return false;
            }
            UriHostNameType type = Uri.CheckHostName(host);
            return type == UriHostNameType.Dns || type == UriHostNameType.IPv4 || type == UriHostNameType.IPv6;
        }

        private static void DisposeQuietly(IDisposable disposable)
        {
            if (disposable == null) return;
            try { disposable.Dispose(); }
            catch { }
        }
    }
}
