using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using UnlockServer;

[DataContract]
public sealed class RegressionUnlockRequest
{
    [DataMember(Name = "oriMac")] public string OriMac { get; set; }
    [DataMember(Name = "username")] public string Username { get; set; }
    [DataMember(Name = "passwd")] public string Passwd { get; set; }
}

sealed class LocalTlsServer : IDisposable
{
    readonly TcpListener listener;
    readonly CancellationTokenSource cts = new CancellationTokenSource();
    readonly Task serverTask;
    public int Port { get; }
    public Exception ServerError { get; private set; }

    public LocalTlsServer(X509Certificate2 cert, Func<SslStream, CancellationToken, Task> handler)
    {
        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        serverTask = Task.Run(async () =>
        {
            try
            {
                using var client = await listener.AcceptTcpClientAsync(cts.Token);
                using var ssl = new SslStream(client.GetStream(), false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = cert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                }, cts.Token);
                await handler(ssl, cts.Token);
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (IOException) { }
            catch (AuthenticationException) { }
            catch (Exception ex) { ServerError = ex; }
        });
    }

    public void Dispose()
    {
        cts.Cancel();
        try { listener.Stop(); } catch { }
        try { serverTask.Wait(3000); } catch { }
        cts.Dispose();
    }
}

sealed class StalledTcpServer : IDisposable
{
    readonly TcpListener listener;
    readonly CancellationTokenSource cts = new CancellationTokenSource();
    readonly Task acceptTask;
    public int Port { get; }

    public StalledTcpServer()
    {
        listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        acceptTask = Task.Run(async () =>
        {
            try
            {
                using var client = await listener.AcceptTcpClientAsync(cts.Token);
                await Task.Delay(30000, cts.Token);
            }
            catch (OperationCanceledException) { }
            catch (ObjectDisposedException) { }
            catch (IOException) { }
            catch (SocketException) { }
        });
    }

    public void Dispose()
    {
        cts.Cancel();
        try { listener.Stop(); } catch { }
        try { acceptTask.Wait(3000); } catch { }
        cts.Dispose();
    }
}

static class RemoteTlsTests
{
    static void Assert(bool ok, string message) { if (!ok) throw new Exception(message); }
    static void Test(string name, Action test) { test(); Console.WriteLine("PASS " + name); }

    static X509Certificate2 CreateServerCertificate(bool expired = false, bool notYetValid = false)
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());

        var now = DateTimeOffset.UtcNow;
        var notBefore = notYetValid ? now.AddDays(1) : (expired ? now.AddDays(-10) : now.AddMinutes(-5));
        var notAfter = notYetValid ? now.AddDays(2) : (expired ? now.AddDays(-1) : now.AddDays(1));
        using var ephemeral = req.CreateSelfSigned(notBefore, notAfter);
        // Windows SChannel 不支持服务端 EphemeralKeySet，使用非持久化 UserKeySet 并在释放时删除容器。
        return new X509Certificate2(ephemeral.Export(X509ContentType.Pfx, "synthetic"), "synthetic",
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
    }

    static string PinFor(X509Certificate2 cert) =>
        Convert.ToHexString(SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo())).ToLowerInvariant();

    static async Task<string> ReadRequest(SslStream ssl, CancellationToken token)
    {
        var buffer = new byte[8192];
        var text = new StringBuilder();
        while (text.Length < RemoteUnlockProtocol.MaxRequestBytes)
        {
            int read;
            try { read = await ssl.ReadAsync(buffer, 0, buffer.Length, token); }
            catch (IOException) { break; }
            if (read <= 0) break;
            text.Append(Encoding.UTF8.GetString(buffer, 0, read));
            try
            {
                using var doc = JsonDocument.Parse(text.ToString());
                return text.ToString();
            }
            catch (JsonException) { }
        }
        return text.ToString();
    }

    static async Task RespondWith(SslStream ssl, string body, CancellationToken token)
    {
        await ReadRequest(ssl, token);
        await WriteResponse(ssl, body, token);
    }

    static async Task WriteResponse(SslStream ssl, string body, CancellationToken token)
    {
        var bytes = Encoding.UTF8.GetBytes(body);
        await ssl.WriteAsync(bytes, 0, bytes.Length, token);
        await ssl.FlushAsync(token);
    }

    static string V2Response(string nonce, bool ok, long ts) =>
        "{\"v\":2,\"nonce\":\"" + nonce + "\",\"ok\":" + (ok ? "true" : "false") + ",\"ts\":" + ts + "}";

    public static void RunAll()
    {
        Test("RemoteUnlockProtocol serializes request JSON with escaping", () =>
        {
            const string username = "user\"name\\x\n\t\u0001";
            const string password = "p@ss\\\"\nline";
            Assert(RemoteUnlockProtocol.BuildRequest(username, password, out var json, out var error),
                "valid request must build: " + error);
            Assert(string.IsNullOrEmpty(error), "successful build must not set error");

            using (var doc = JsonDocument.Parse(json))
            {
                var root = doc.RootElement;
                Assert(root.GetProperty("oriMac").GetString() == "", "oriMac must be empty string");
                Assert(root.GetProperty("username").GetString() == username, "username round-trip mismatch");
                Assert(root.GetProperty("passwd").GetString() == password, "password round-trip mismatch");
            }

            var ser = new DataContractJsonSerializer(typeof(RegressionUnlockRequest));
            using (var ms = new MemoryStream(Encoding.UTF8.GetBytes(json)))
            {
                var dto = (RegressionUnlockRequest)ser.ReadObject(ms);
                Assert(dto.OriMac == "" && dto.Username == username && dto.Passwd == password,
                    "DataContractJsonSerializer must restore exact request fields");
            }

            const string injectUser = "\",\"passwd\":\"hacked";
            Assert(RemoteUnlockProtocol.BuildRequest(injectUser, password, out var injected, out _),
                "injection-shaped username must still build");
            using (var doc = JsonDocument.Parse(injected))
            {
                var root = doc.RootElement;
                Assert(root.GetProperty("username").GetString() == injectUser,
                    "quotes in username must not split JSON fields");
                Assert(root.GetProperty("passwd").GetString() == password,
                    "injection-shaped username must not overwrite passwd");
            }
        });

        Test("RemoteUnlockProtocol rejects oversized request", () =>
        {
            Assert(RemoteUnlockProtocol.BuildRequest(new string('a', 9000), "p", out var json, out var error) == false,
                "oversized request must fail");
            Assert(string.IsNullOrEmpty(json), "failed build must not emit request body");
            Assert(!string.IsNullOrEmpty(error), "failed build must report generic error");
        });

        Test("SslTcpClient rejects invalid host, port and pin before connecting", () =>
        {
            const string request = "{\"oriMac\":\"\",\"username\":\"u\",\"passwd\":\"p\"}";
            var invalid = new (string Host, int Port)[]
            {
                (null, 2084), ("", 2084), ("   ", 2084), ("bad host", 2084),
                ("http://localhost", 2084), ("localhost", 0), ("localhost", -1), ("localhost", 65536)
            };
            foreach (var item in invalid)
            {
                var sw = Stopwatch.StartNew();
                Assert(!SslTcpClient.RunClient(item.Host, item.Port, request, "", out var response, out var error),
                    "invalid endpoint must fail: " + item.Host + ":" + item.Port);
                sw.Stop();
                Assert(string.IsNullOrEmpty(response), "invalid endpoint must not produce response");
                Assert(!string.IsNullOrEmpty(error), "invalid endpoint must report error");
                Assert(sw.ElapsedMilliseconds < 1000, "invalid endpoint must fail immediately");
            }

            foreach (var badPin in new[] { "abcd", new string('g', 64), new string('a', 63), new string('a', 65) })
            {
                var sw = Stopwatch.StartNew();
                Assert(!SslTcpClient.RunClient("127.0.0.1", 1, request, badPin, out var response, out var error),
                    "malformed pin must fail: " + badPin.Length);
                sw.Stop();
                Assert(string.IsNullOrEmpty(response) && !string.IsNullOrEmpty(error),
                    "malformed pin must fail closed with error");
                Assert(sw.ElapsedMilliseconds < 1000, "malformed pin must fail before connecting");
            }
            var normalized = SslTcpClient.NormalizePin(new string('A', 64));
            Assert(normalized == new string('a', 64), "valid pin must normalize to lowercase hex");
            Assert(SslTcpClient.NormalizePin("abc") == null, "short pin must not normalize");
        });

        Test("SslTcpClient system trust rejects self-signed server", () =>
        {
            using var cert = CreateServerCertificate();
            using var server = new LocalTlsServer(cert, async (ssl, token) =>
            {
                await ReadRequest(ssl, token);
                var body = Encoding.UTF8.GetBytes("{\"ok\":true}");
                await ssl.WriteAsync(body, 0, body.Length, token);
                await ssl.FlushAsync(token);
            });
            const string request = "{\"oriMac\":\"\",\"username\":\"u\",\"passwd\":\"p\"}";
            var sw = Stopwatch.StartNew();
            Assert(!SslTcpClient.RunClient("127.0.0.1", server.Port, request, "", out var response, out var error),
                "self-signed certificate must fail system trust");
            sw.Stop();
            Assert(string.IsNullOrEmpty(response), "failed TLS must not produce response");
            Assert(!string.IsNullOrEmpty(error), "failed TLS must report error");
            Assert(sw.ElapsedMilliseconds < SslTcpClient.TotalTimeoutMs,
                "TLS rejection must not wait for total timeout");
        });

        Test("SslTcpClient pin accepts matching SPKI on self-signed server", () =>
        {
            using var cert = CreateServerCertificate();
            var expectedPin = PinFor(cert);
            Assert(SslTcpClient.ComputeSpkiPinSha256(cert) == expectedPin,
                "computed SPKI pin must match standard SubjectPublicKeyInfo DER hash");

            const string secretResponse = "synthetic-response-secret";
            Assert(RemoteUnlockProtocol.BuildRequest("synthetic-log-user", "synthetic-log-pass",
                    out var request, out var buildError),
                "synthetic request must build: " + buildError);
            LogHelper.Lines.Clear();
            var received = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var server = new LocalTlsServer(cert, async (ssl, token) =>
            {
                var text = await ReadRequest(ssl, token);
                received.TrySetResult(text);
                var body = Encoding.UTF8.GetBytes(secretResponse);
                await ssl.WriteAsync(body, 0, body.Length, token);
                await ssl.FlushAsync(token);
            });
            Assert(SslTcpClient.RunClient("127.0.0.1", server.Port, request, expectedPin, out var response, out var error),
                "matching SPKI pin must pass TLS: " + error);
            Assert(string.IsNullOrEmpty(error), "successful TLS must not set error");
            Assert(response == secretResponse, "bounded response must be returned");
            Assert(received.Task.Wait(1000) && received.Task.Result == request,
                "server must receive serialized request bytes");
            Assert(LogHelper.Lines.Any(line => line.Contains("TLS 握手成功")),
                "TLS handshake success must be logged");
            Assert(LogHelper.Lines.Any(line => line.Contains("TLS 响应字节数")),
                "response byte count must be logged");
            Assert(!LogHelper.Lines.Any(line => line.Contains(secretResponse) ||
                    line.Contains("synthetic-log-user") || line.Contains("synthetic-log-pass")),
                "raw response body or credentials must not be logged");
        });

        Test("SslTcpClient pin rejects wrong SPKI, expired and not-yet-valid certificates", () =>
        {
            using var cert = CreateServerCertificate();
            var wrongPin = new string('0', 64);
            using (var server = new LocalTlsServer(cert, (ssl, token) => RespondWith(ssl, "{\"ok\":true}", token)))
            {
                Assert(!SslTcpClient.RunClient("127.0.0.1", server.Port,
                        "{\"oriMac\":\"\",\"username\":\"u\",\"passwd\":\"p\"}", wrongPin, out var response, out var error),
                    "wrong SPKI pin must fail");
                Assert(string.IsNullOrEmpty(response) && !string.IsNullOrEmpty(error),
                    "wrong pin must fail closed with error");
            }

            using var expired = CreateServerCertificate(expired: true);
            var expiredPin = PinFor(expired);
            using (var server = new LocalTlsServer(expired, (ssl, token) => RespondWith(ssl, "{\"ok\":true}", token)))
            {
                Assert(!SslTcpClient.RunClient("127.0.0.1", server.Port,
                        "{\"oriMac\":\"\",\"username\":\"u\",\"passwd\":\"p\"}", expiredPin, out var response, out var error),
                    "expired certificate must fail even with matching SPKI pin");
                Assert(string.IsNullOrEmpty(response) && !string.IsNullOrEmpty(error),
                    "expired certificate must fail closed with error");
            }

            using var future = CreateServerCertificate(notYetValid: true);
            var futurePin = PinFor(future);
            using (var server = new LocalTlsServer(future, (ssl, token) => RespondWith(ssl, "{\"ok\":true}", token)))
            {
                Assert(!SslTcpClient.RunClient("127.0.0.1", server.Port,
                        "{\"oriMac\":\"\",\"username\":\"u\",\"passwd\":\"p\"}", futurePin, out var response, out var error),
                    "not-yet-valid certificate must fail even with matching SPKI pin");
                Assert(string.IsNullOrEmpty(response) && !string.IsNullOrEmpty(error),
                    "not-yet-valid certificate must fail closed with error");
            }
        });

        Test("SslTcpClient enforces MaxResponseBytes boundary", () =>
        {
            Assert(SslTcpClient.MaxResponseBytes == 4096 && SslTcpClient.ConnectTimeoutMs == 5000 &&
                SslTcpClient.TotalTimeoutMs == 10000, "transport limits must match contract");
            using var cert = CreateServerCertificate();
            var pin = PinFor(cert);
            const string request = "{\"oriMac\":\"\",\"username\":\"u\",\"passwd\":\"p\"}";

            using (var exact = new LocalTlsServer(cert, (ssl, token) => RespondWith(ssl, new string('x', 4096), token)))
            {
                Assert(SslTcpClient.RunClient("127.0.0.1", exact.Port, request, pin, out var response, out var error),
                    "exact MaxResponseBytes response must succeed: " + error);
                Assert(response.Length == 4096, "exact boundary response length mismatch");
            }

            using (var oversized = new LocalTlsServer(cert, async (ssl, token) =>
            {
                await ReadRequest(ssl, token);
                var bytes = Encoding.UTF8.GetBytes(new string('y', SslTcpClient.MaxResponseBytes + 1));
                await ssl.WriteAsync(bytes, 0, bytes.Length, token);
                await ssl.FlushAsync(token);
                await Task.Delay(2000, token);
            }))
            {
                var sw = Stopwatch.StartNew();
                Assert(!SslTcpClient.RunClient("127.0.0.1", oversized.Port, request, pin, out var response, out var error),
                    "response larger than MaxResponseBytes must fail");
                sw.Stop();
                Assert(string.IsNullOrEmpty(response), "oversized response must not be returned");
                Assert(!string.IsNullOrEmpty(error), "oversized response must report error");
                Assert(sw.ElapsedMilliseconds < 3000, "oversized response must fail immediately on crossing limit");
            }
        });

        Test("SslTcpClient times out when server sends partial response then stalls", () =>
        {
            using var cert = CreateServerCertificate();
            var pin = PinFor(cert);
            using var server = new LocalTlsServer(cert, async (ssl, token) =>
            {
                await ReadRequest(ssl, token);
                var half = Encoding.UTF8.GetBytes("{\"partial\":");
                await ssl.WriteAsync(half, 0, half.Length, token);
                await ssl.FlushAsync(token);
                await Task.Delay(30000, token);
            });
            const string request = "{\"oriMac\":\"\",\"username\":\"u\",\"passwd\":\"p\"}";
            var sw = Stopwatch.StartNew();
            Assert(!SslTcpClient.RunClient("127.0.0.1", server.Port, request, pin, out var response, out var error),
                "partial silent response must fail at total timeout");
            sw.Stop();
            Assert(string.IsNullOrEmpty(response), "timed-out response must not be returned");
            Assert(!string.IsNullOrEmpty(error), "timeout must report error");
            Assert(sw.ElapsedMilliseconds <= SslTcpClient.TotalTimeoutMs + 1500,
                "partial silent response exceeded bounded total timeout: " + sw.ElapsedMilliseconds);
        });

        Test("SslTcpClient.TestTls succeeds normally and stays bounded on stalled handshake", () =>
        {
            const int totalTimeoutMs = 1000;
            const int connectTimeoutMs = 700;
            const string request = "{\"oriMac\":\"\",\"username\":\"u\",\"passwd\":\"p\"}";

            using (var cert = CreateServerCertificate())
            {
                var pin = PinFor(cert);
                using var server = new LocalTlsServer(cert, async (ssl, token) => await Task.Delay(2000, token));
                var sw = Stopwatch.StartNew();
                Assert(SslTcpClient.TestTls("127.0.0.1", server.Port, pin, out var error),
                    "normal pinned TestTls handshake must succeed: " + error);
                sw.Stop();
                Assert(string.IsNullOrEmpty(error), "successful TestTls must not set error");
                Assert(sw.ElapsedMilliseconds < SslTcpClient.TotalTimeoutMs,
                    "normal TestTls handshake exceeded total default timeout");
            }

            using (var stalled = new StalledTcpServer())
            {
                var sw = Stopwatch.StartNew();
                Assert(!SslTcpClient.TestTls("127.0.0.1", stalled.Port, "", totalTimeoutMs, connectTimeoutMs,
                        out var error),
                    "stalled TestTls handshake must fail at total deadline");
                sw.Stop();
                Assert(!string.IsNullOrEmpty(error), "stalled TestTls handshake must report error");
                Assert(sw.ElapsedMilliseconds <= totalTimeoutMs + 800,
                    "TestTls exceeded bounded timeout on stalled handshake: " + sw.ElapsedMilliseconds);
            }

            using (var stalled = new StalledTcpServer())
            {
                var sw = Stopwatch.StartNew();
                Assert(!SslTcpClient.RunClient("127.0.0.1", stalled.Port, request, "",
                        totalTimeoutMs, connectTimeoutMs, out var response, out var error),
                    "RunClient stalled handshake must fail at total deadline");
                sw.Stop();
                Assert(string.IsNullOrEmpty(response) && !string.IsNullOrEmpty(error),
                    "RunClient stalled handshake must fail closed with error");
                Assert(sw.ElapsedMilliseconds <= totalTimeoutMs + 800,
                    "RunClient exceeded bounded timeout on stalled handshake: " + sw.ElapsedMilliseconds);
            }
        });

        Test("SslTcpClient times out on slow-drip response within total deadline", () =>
        {
            const int totalTimeoutMs = 1200;
            const int connectTimeoutMs = 800;
            using var cert = CreateServerCertificate();
            var pin = PinFor(cert);
            using var server = new LocalTlsServer(cert, async (ssl, token) =>
            {
                await ReadRequest(ssl, token);
                var body = Encoding.UTF8.GetBytes("{\"ok\":false}");
                for (int i = 0; i < body.Length; i++)
                {
                    await ssl.WriteAsync(body, i, 1, token);
                    await ssl.FlushAsync(token);
                    await Task.Delay(150, token);
                }
                await Task.Delay(30000, token);
            });
            const string request = "{\"oriMac\":\"\",\"username\":\"u\",\"passwd\":\"p\"}";
            var sw = Stopwatch.StartNew();
            Assert(!SslTcpClient.RunClient("127.0.0.1", server.Port, request, pin,
                    totalTimeoutMs, connectTimeoutMs, out var response, out var error),
                "slow-drip response must fail at total deadline");
            sw.Stop();
            Assert(string.IsNullOrEmpty(response), "slow-drip timed-out response must not be returned");
            Assert(!string.IsNullOrEmpty(error), "slow-drip timeout must report error");
            Assert(sw.ElapsedMilliseconds <= totalTimeoutMs + 800,
                "slow-drip response exceeded bounded total deadline: " + sw.ElapsedMilliseconds);
        });

        Test("RemoteUnlockProtocol builds v2 request with nonce, ts and escaping", () =>
        {
            const string username = "user\"name\\x\n\t\u0001";
            const string password = "p@ss\\\"\nline";
            const string nonce = "0123456789abcdef0123456789abcdef";
            const long ts = 1700000000;
            Assert(RemoteUnlockProtocol.BuildRequest(username, password, nonce, ts, out var json, out var error),
                "valid v2 request must build: " + error);
            Assert(string.IsNullOrEmpty(error), "successful v2 build must not set error");
            using (var doc = JsonDocument.Parse(json))
            {
                var root = doc.RootElement;
                Assert(root.GetProperty("v").GetInt32() == 2, "v must be 2");
                Assert(root.GetProperty("action").GetString() == "unlock", "action must be unlock");
                Assert(root.GetProperty("oriMac").GetString() == "", "oriMac must be empty");
                Assert(root.GetProperty("username").GetString() == username, "username escaping round-trip mismatch");
                Assert(root.GetProperty("passwd").GetString() == password, "passwd escaping round-trip mismatch");
                Assert(root.GetProperty("nonce").GetString() == nonce, "nonce must match request nonce");
                Assert(root.GetProperty("ts").GetInt64() == ts, "ts must match request timestamp");
            }

            long before = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            Assert(RemoteUnlockProtocol.BuildRequest(username, password, out var autoJson, out var autoError),
                "default v2 request must build: " + autoError);
            long after = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            using (var doc = JsonDocument.Parse(autoJson))
            {
                var root = doc.RootElement;
                var autoNonce = root.GetProperty("nonce").GetString();
                var autoTs = root.GetProperty("ts").GetInt64();
                Assert(root.GetProperty("v").GetInt32() == 2 && root.GetProperty("action").GetString() == "unlock",
                    "default builder must emit v2 fields");
                Assert(autoNonce != null && autoNonce.Length == 32 &&
                    autoNonce.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')),
                    "default builder must emit 32 lowercase hex nonce");
                Assert(autoTs >= before && autoTs <= after, "default builder ts must be current unix seconds");
                Assert(root.GetProperty("username").GetString() == username &&
                    root.GetProperty("passwd").GetString() == password,
                    "default builder must preserve escaping");
            }

            Assert(!RemoteUnlockProtocol.BuildRequest("u", "p", "0123456789ABCDEF0123456789abcdef", ts,
                    out var badJson, out var badError), "uppercase nonce must be rejected");
            Assert(string.IsNullOrEmpty(badJson) && !string.IsNullOrEmpty(badError),
                "invalid nonce must fail closed without request body");
        });

        Test("RemoteUnlockProtocol v2 response parser validates nonce, version, ok, ts and size", () =>
        {
            const string nonce = "0123456789abcdef0123456789abcdef";
            const string wrongNonce = "1123456789abcdef0123456789abcdef";
            var now = DateTimeOffset.FromUnixTimeSeconds(1700000000);
            const long ts = 1700000000;

            Assert(RemoteUnlockProtocol.TryParseV2Response(V2Response(nonce, true, ts), nonce, now,
                    out var ok, out var error) && ok && string.IsNullOrEmpty(error),
                "matching nonce/ok/ts must pass");
            Assert(RemoteUnlockProtocol.TryParseV2Response(V2Response(nonce, true, ts - 120), nonce, now,
                    out ok, out _) && ok, "ts now-120 must pass inclusive boundary");
            Assert(RemoteUnlockProtocol.TryParseV2Response(V2Response(nonce, true, ts + 120), nonce, now,
                    out ok, out _) && ok, "ts now+120 must pass inclusive boundary");
            foreach (long badTs in new[] { ts - 121, ts + 121, ts - 3600, ts + 3600, 0, long.MinValue, long.MaxValue })
            {
                Assert(!RemoteUnlockProtocol.TryParseV2Response(V2Response(nonce, true, badTs), nonce, now,
                        out ok, out error) && !ok, "ts outside +/-120s must fail: " + badTs);
                Assert(!string.IsNullOrEmpty(error), "ts failure must report generic reason");
            }
            Assert(RemoteUnlockProtocol.TryParseV2Response(V2Response(nonce, false, ts), nonce, now,
                    out ok, out _) && !ok, "valid ok=false response must parse but report ok=false");

            var badResponses = new[]
            {
                V2Response(wrongNonce, true, ts),
                V2Response(nonce.ToUpperInvariant(), true, ts),
                "{\"v\":2,\"ok\":true,\"ts\":1700000000}",
                "{\"v\":2,\"nonce\":\"\",\"ok\":true,\"ts\":1700000000}",
                "{\"v\":2,\"nonce\":\"" + nonce + "\",\"ok\":true}",
                "{\"v\":2,\"nonce\":\"" + nonce + "\",\"ok\":\"true\",\"ts\":1700000000}",
                "{\"v\":2,\"nonce\":\"" + nonce + "\",\"ok\":1,\"ts\":1700000000}",
                "{\"v\":2,\"nonce\":\"" + nonce + "\",\"ts\":1700000000}",
                "{\"v\":1,\"nonce\":\"" + nonce + "\",\"ok\":true,\"ts\":1700000000}",
                "{\"v\":\"2\",\"nonce\":\"" + nonce + "\",\"ok\":true,\"ts\":1700000000}",
                "{\"nonce\":\"" + nonce + "\",\"ok\":true,\"ts\":1700000000}",
                "{\"v\":2,\"nonce\":\"" + nonce + "\",\"ok\":true,\"ts\":\"1700000000\"}",
                "{\"oriMac\":\"\",\"username\":\"u\",\"passwd\":\"p\"}",
                "{\"ok\":true}",
                "{\"v\":2,\"nonce\":\"" + nonce + "\",\"ok\":true,\"ts\":1700000000} trailing",
                "{\"v\":2,\"nonce\":\"" + nonce + "\",\"ok\":true,\"ts\":1700000000,\"v\":2}",
                "{\"v\":2,\"nonce\":\"" + nonce + "\",\"ok\":true,\"ts\":1700000000.0}",
                "not json", "", "null", "[]", "{"
            };
            foreach (var bad in badResponses)
            {
                Assert(!RemoteUnlockProtocol.TryParseV2Response(bad, nonce, now, out ok, out error),
                    "invalid v2 response must be rejected: " + bad);
                Assert(!ok, "invalid response must leave ok=false: " + bad);
                Assert(!string.IsNullOrEmpty(error), "invalid response must report generic reason");
                Assert(!error.Contains("passwd") && !error.Contains("nonce\":\""),
                    "error must not echo raw response");
            }

            var valid = V2Response(nonce, true, ts);
            var exact = valid + new string(' ', 4096 - Encoding.UTF8.GetByteCount(valid));
            Assert(Encoding.UTF8.GetByteCount(exact) == 4096, "test setup must build exact 4096-byte response");
            Assert(RemoteUnlockProtocol.TryParseV2Response(exact, nonce, now, out ok, out _) && ok,
                "exact 4096-byte response must pass");
            var oversized = valid + new string(' ', 4097 - Encoding.UTF8.GetByteCount(valid));
            Assert(!RemoteUnlockProtocol.TryParseV2Response(oversized, nonce, now, out ok, out error) && !ok,
                "response larger than 4096 bytes must fail");
            Assert(!string.IsNullOrEmpty(error), "oversized response must report generic reason");
        });

        Test("RemoteProtocolMode defaults to legacy and only v2 enables v2", () =>
        {
            Assert(RemoteUnlockProtocol.ParseMode(null) == RemoteProtocolMode.Legacy &&
                RemoteUnlockProtocol.ParseMode("") == RemoteProtocolMode.Legacy &&
                RemoteUnlockProtocol.ParseMode("legacy") == RemoteProtocolMode.Legacy &&
                RemoteUnlockProtocol.ParseMode("unknown") == RemoteProtocolMode.Legacy,
                "missing/unknown mode must default to legacy");
            Assert(RemoteUnlockProtocol.ParseMode("v2") == RemoteProtocolMode.V2 &&
                RemoteUnlockProtocol.ParseMode(" V2 ") == RemoteProtocolMode.V2,
                "explicit v2 mode must parse");
            Assert(RemoteUnlockProtocol.NormalizeModeSetting(null) == "legacy" &&
                RemoteUnlockProtocol.NormalizeModeSetting("bogus") == "legacy" &&
                RemoteUnlockProtocol.NormalizeModeSetting("v2") == "v2",
                "normalized setting value must be legacy or v2");
        });

        // WanClient.UnlockPc 将协议模式、TLS pin 与 IsSessionLocked 委托给
        // RemoteUnlockProtocol.ExecuteUnlock；回归工程用测试桩替代 WanClient 的本地锁/计数，
        // 因此这里直接覆盖 WanClient 实际使用的同一条 v2/legacy 生产分支。
        Test("WanClient v2 mode rejects wrong nonce even when local session is unlocked", () =>
        {
            using var cert = CreateServerCertificate();
            var pin = PinFor(cert);
            const string user = "synthetic-v2-user";
            const string pass = "synthetic-v2-pass";

            using (var server = new LocalTlsServer(cert, async (ssl, token) =>
            {
                var req = await ReadRequest(ssl, token);
                using var doc = JsonDocument.Parse(req);
                var reqNonce = doc.RootElement.GetProperty("nonce").GetString();
                var wrong = (reqNonce[0] == '0' ? '1' : '0') + reqNonce.Substring(1);
                await WriteResponse(ssl, V2Response(wrong, true, DateTimeOffset.UtcNow.ToUnixTimeSeconds()), token);
            }))
            {
                bool localChecked = false;
                LogHelper.Lines.Clear();
                bool result = RemoteUnlockProtocol.ExecuteUnlock(RemoteProtocolMode.V2, "127.0.0.1", server.Port,
                    user, pass, pin, () => { localChecked = true; return false; }, out var error);
                Assert(!result, "v2 wrong nonce must fail even when local session reports unlocked");
                Assert(!localChecked, "v2 mode must not consult local session state");
                Assert(!string.IsNullOrEmpty(error), "v2 failure must report generic error");
                Assert(LogHelper.Lines.Any(line => line.Contains("v2") && line.Contains("失败")),
                    "v2 failure must be logged");
                Assert(!LogHelper.Lines.Any(line => line.Contains(pass) || line.Contains(user) ||
                    line.Contains("{\"v\":2")), "v2 failure log must not contain credentials or raw response");
            }

            string capturedRequest = null;
            using (var server = new LocalTlsServer(cert, async (ssl, token) =>
            {
                capturedRequest = await ReadRequest(ssl, token);
                using var doc = JsonDocument.Parse(capturedRequest);
                var reqNonce = doc.RootElement.GetProperty("nonce").GetString();
                await WriteResponse(ssl, V2Response(reqNonce, true, DateTimeOffset.UtcNow.ToUnixTimeSeconds()), token);
            }))
            {
                bool localChecked = false;
                LogHelper.Lines.Clear();
                bool result = RemoteUnlockProtocol.ExecuteUnlock(RemoteProtocolMode.V2, "127.0.0.1", server.Port,
                    user, pass, pin, () => { localChecked = true; return false; }, out var error);
                Assert(result && string.IsNullOrEmpty(error), "valid v2 response must succeed: " + error);
                Assert(!localChecked, "v2 success must not depend on local session state");
                Assert(LogHelper.Lines.Any(line => line.Contains("v2") && line.Contains("校验通过")),
                    "v2 success must be logged");
                Assert(!LogHelper.Lines.Any(line => line.Contains(pass) || line.Contains(user) ||
                    line.Contains("{\"v\":2")), "v2 success log must not contain credentials or raw response");
                using var doc = JsonDocument.Parse(capturedRequest);
                var root = doc.RootElement;
                var nonce = root.GetProperty("nonce").GetString();
                Assert(root.GetProperty("v").GetInt32() == 2 && root.GetProperty("action").GetString() == "unlock" &&
                    root.GetProperty("oriMac").GetString() == "" &&
                    root.GetProperty("username").GetString() == user &&
                    root.GetProperty("passwd").GetString() == pass,
                    "v2 request must contain protocol fields and credentials");
                Assert(nonce != null && nonce.Length == 32 &&
                    nonce.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')),
                    "v2 request nonce must be 32 lowercase hex");
                long reqTs = root.GetProperty("ts").GetInt64();
                Assert(Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - reqTs) <= 5,
                    "v2 request ts must be current unix seconds");
            }

            using (var server = new LocalTlsServer(cert, async (ssl, token) =>
            {
                await ReadRequest(ssl, token);
                await WriteResponse(ssl, "{\"ok\":true}", token);
            }))
            {
                bool localChecked = false;
                bool result = RemoteUnlockProtocol.ExecuteUnlock(RemoteProtocolMode.V2, "127.0.0.1", server.Port,
                    user, pass, pin, () => { localChecked = true; return false; }, out var error);
                Assert(!result && !localChecked && !string.IsNullOrEmpty(error),
                    "v2 mode must reject forged v1 response even when local session is unlocked");
            }

            using (var server = new LocalTlsServer(cert, async (ssl, token) =>
            {
                var req = await ReadRequest(ssl, token);
                using var doc = JsonDocument.Parse(req);
                var reqNonce = doc.RootElement.GetProperty("nonce").GetString();
                await WriteResponse(ssl, V2Response(reqNonce, false, DateTimeOffset.UtcNow.ToUnixTimeSeconds()), token);
            }))
            {
                bool localChecked = false;
                bool result = RemoteUnlockProtocol.ExecuteUnlock(RemoteProtocolMode.V2, "127.0.0.1", server.Port,
                    user, pass, pin, () => { localChecked = true; return false; }, out var error);
                Assert(!result && !localChecked && !string.IsNullOrEmpty(error),
                    "v2 ok=false must fail even when local session is unlocked");
            }
        });

        Test("WanClient legacy mode keeps explicit legacy judgment and logs limitation", () =>
        {
            using var cert = CreateServerCertificate();
            var pin = PinFor(cert);
            const string user = "synthetic-legacy-user";
            const string pass = "synthetic-legacy-pass";

            string capturedRequest = null;
            using (var server = new LocalTlsServer(cert, async (ssl, token) =>
            {
                capturedRequest = await ReadRequest(ssl, token);
                await WriteResponse(ssl, "{\"ok\":true}", token);
            }))
            {
                bool localChecked = false;
                LogHelper.Lines.Clear();
                bool result = RemoteUnlockProtocol.ExecuteUnlock(RemoteProtocolMode.Legacy, "127.0.0.1", server.Port,
                    user, pass, pin, () => { localChecked = true; return false; }, out var error);
                Assert(result && string.IsNullOrEmpty(error), "legacy mode must succeed when local session is unlocked");
                Assert(localChecked, "legacy mode must retain local session compatibility judgment");
                Assert(LogHelper.Lines.Any(line => line.Contains("legacy 判定") && line.Contains("未校验响应")),
                    "legacy mode must log that response was not validated");
                using var doc = JsonDocument.Parse(capturedRequest);
                var root = doc.RootElement;
                Assert(!root.TryGetProperty("v", out _) && !root.TryGetProperty("nonce", out _) &&
                    root.GetProperty("oriMac").GetString() == "" &&
                    root.GetProperty("username").GetString() == user &&
                    root.GetProperty("passwd").GetString() == pass,
                    "legacy mode must keep legacy request shape and not mix v2 fields");
            }

            using (var server = new LocalTlsServer(cert, async (ssl, token) =>
            {
                await ReadRequest(ssl, token);
                await WriteResponse(ssl, "{\"v\":2,\"nonce\":\"" + new string('a', 32) +
                    "\",\"ok\":true,\"ts\":" + DateTimeOffset.UtcNow.ToUnixTimeSeconds() + "}", token);
            }))
            {
                bool localChecked = false;
                LogHelper.Lines.Clear();
                bool result = RemoteUnlockProtocol.ExecuteUnlock(RemoteProtocolMode.Legacy, "127.0.0.1", server.Port,
                    user, pass, pin, () => { localChecked = true; return true; }, out var error);
                Assert(!result && localChecked && !string.IsNullOrEmpty(error),
                    "legacy mode must not accept a v2 response as success when local session stays locked");
                Assert(LogHelper.Lines.Any(line => line.Contains("legacy 判定")),
                    "legacy failure must log explicit legacy judgment");
            }
        });
    }
}
