using System;
using System.Globalization;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace UnlockServer
{
    /// <summary>
    /// 远程解锁协议模式。legacy 为默认兼容模式，v2 必须校验服务端响应。
    /// </summary>
    public enum RemoteProtocolMode
    {
        Legacy = 0,
        V2 = 1
    }

    /// <summary>
    /// 远程解锁协议序列化、响应解析与解锁流程判定。
    /// </summary>
    public static class RemoteUnlockProtocol
    {
        public const int MaxRequestBytes = 8192;
        public const int MaxResponseBytes = 4096;
        public const int MaxClockSkewSeconds = 120;
        public const int ProtocolVersion = 2;
        public const string LegacyModeSetting = "legacy";
        public const string V2ModeSetting = "v2";

        [DataContract]
        internal sealed class UnlockRequestDto
        {
            [DataMember(Name = "v", Order = 0)]
            public int Version { get; set; }

            [DataMember(Name = "action", Order = 1)]
            public string Action { get; set; }

            [DataMember(Name = "oriMac", Order = 2)]
            public string OriMac { get; set; }

            [DataMember(Name = "username", Order = 3)]
            public string Username { get; set; }

            [DataMember(Name = "passwd", Order = 4)]
            public string Passwd { get; set; }

            [DataMember(Name = "nonce", Order = 5)]
            public string Nonce { get; set; }

            [DataMember(Name = "ts", Order = 6)]
            public long Ts { get; set; }
        }

        [DataContract]
        internal sealed class LegacyUnlockRequestDto
        {
            [DataMember(Name = "oriMac", Order = 0)]
            public string OriMac { get; set; }

            [DataMember(Name = "username", Order = 1)]
            public string Username { get; set; }

            [DataMember(Name = "passwd", Order = 2)]
            public string Passwd { get; set; }
        }

        /// <summary>
        /// 解析配置中的协议模式；缺失、空值或未知值一律回退 legacy（默认兼容模式）。
        /// </summary>
        public static RemoteProtocolMode ParseMode(string value)
        {
            var trimmed = (value ?? "").Trim();
            return string.Equals(trimmed, V2ModeSetting, StringComparison.OrdinalIgnoreCase)
                ? RemoteProtocolMode.V2
                : RemoteProtocolMode.Legacy;
        }

        /// <summary>
        /// 规范化为写入配置的值：仅 "legacy" 或 "v2"。
        /// </summary>
        public static string NormalizeModeSetting(string value)
        {
            return ParseMode(value) == RemoteProtocolMode.V2 ? V2ModeSetting : LegacyModeSetting;
        }

        /// <summary>
        /// 生成 32 位小写十六进制随机 nonce。
        /// </summary>
        public static string NewNonce()
        {
            byte[] bytes = new byte[16];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(bytes);
            }
            const string digits = "0123456789abcdef";
            var builder = new StringBuilder(32);
            for (int i = 0; i < bytes.Length; i++)
            {
                builder.Append(digits[bytes[i] >> 4]);
                builder.Append(digits[bytes[i] & 0x0F]);
            }
            return builder.ToString();
        }

        /// <summary>
        /// 构造 v2 解锁请求（自动生成新 nonce 与当前 Unix 秒时间戳）。
        /// 使用 DataContractJsonSerializer，禁止字符串拼接 JSON。
        /// </summary>
        public static bool BuildRequest(string username, string password, out string requestJson, out string error)
        {
            return BuildRequest(username, password, NewNonce(), DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
                out requestJson, out error);
        }

        /// <summary>
        /// 使用指定 nonce 与时间戳构造 v2 解锁请求。
        /// </summary>
        public static bool BuildRequest(string username, string password, string nonce, long timestampSeconds,
            out string requestJson, out string error)
        {
            requestJson = null;
            error = null;
            if (!IsValidNonce(nonce))
            {
                error = "nonce 无效";
                return false;
            }
            if (timestampSeconds <= 0)
            {
                error = "时间戳无效";
                return false;
            }
            var request = new UnlockRequestDto
            {
                Version = ProtocolVersion,
                Action = "unlock",
                OriMac = "",
                Username = username ?? "",
                Passwd = password ?? "",
                Nonce = nonce,
                Ts = timestampSeconds
            };
            return TrySerializeRequest(request, out requestJson, out error);
        }

        private static bool BuildLegacyRequest(string username, string password, out string requestJson, out string error)
        {
            requestJson = null;
            error = null;
            var request = new LegacyUnlockRequestDto
            {
                OriMac = "",
                Username = username ?? "",
                Passwd = password ?? ""
            };
            return TrySerializeRequest(request, out requestJson, out error);
        }

        private static bool TrySerializeRequest(object request, out string requestJson, out string error)
        {
            requestJson = null;
            error = null;
            try
            {
                var serializer = new DataContractJsonSerializer(request.GetType());
                byte[] payload;
                using (var stream = new MemoryStream())
                {
                    serializer.WriteObject(stream, request);
                    payload = stream.ToArray();
                }
                if (payload.Length == 0)
                {
                    error = "请求序列化结果为空";
                    return false;
                }
                if (payload.Length > MaxRequestBytes)
                {
                    error = "请求超过大小限制";
                    return false;
                }
                requestJson = Encoding.UTF8.GetString(payload);
                return true;
            }
            catch (Exception)
            {
                requestJson = null;
                error = "请求序列化失败";
                return false;
            }
        }

        /// <summary>
        /// 解析并校验 v2 响应（使用当前 UTC 时间校验 ts）。
        /// 返回 true 表示响应信封合法且 nonce/ts 通过校验，此时 ok 为服务端布尔结果；
        /// 任一校验失败均返回 false 且 ok=false。
        /// </summary>
        public static bool TryParseV2Response(string responseJson, string expectedNonce, out bool ok, out string error)
        {
            return TryParseV2Response(responseJson, expectedNonce, DateTimeOffset.UtcNow, out ok, out error);
        }

        /// <summary>
        /// 解析并校验 v2 响应；utcNow 用于校验服务端 ts 与本地时间差不超过 120 秒。
        /// </summary>
        public static bool TryParseV2Response(string responseJson, string expectedNonce, DateTimeOffset utcNow,
            out bool ok, out string error)
        {
            return TryParseV2ResponseCore(responseJson, expectedNonce, utcNow.ToUnixTimeSeconds(), out ok, out error);
        }

        private static bool TryParseV2ResponseCore(string responseJson, string expectedNonce, long nowUnixSeconds,
            out bool ok, out string error)
        {
            ok = false;
            error = null;
            if (string.IsNullOrEmpty(responseJson))
            {
                error = "响应为空";
                return false;
            }
            if (Encoding.UTF8.GetByteCount(responseJson) > MaxResponseBytes)
            {
                error = "响应超过大小限制";
                return false;
            }
            if (!IsValidNonce(expectedNonce))
            {
                error = "预期 nonce 无效";
                return false;
            }

            var reader = new StrictJsonReader(responseJson);
            if (!reader.TryReadObjectStart())
            {
                error = "响应不是合法 JSON 对象";
                return false;
            }

            bool hasVersion = false;
            bool hasNonce = false;
            bool hasOk = false;
            bool hasTs = false;
            string nonce = null;
            bool responseOk = false;
            long responseTs = 0;

            reader.SkipWhitespace();
            if (!reader.IsAtEnd && reader.Current == '}')
            {
                reader.Advance();
            }
            else
            {
                while (true)
                {
                    string key;
                    if (!reader.TryReadString(out key))
                    {
                        error = "响应不是合法 JSON";
                        return false;
                    }
                    if (!reader.TryReadColon())
                    {
                        error = "响应不是合法 JSON";
                        return false;
                    }

                    if (key == "v")
                    {
                        if (hasVersion)
                        {
                            error = "响应包含重复字段";
                            return false;
                        }
                        long version;
                        if (!reader.TryReadInteger(out version))
                        {
                            error = "版本字段格式错误";
                            return false;
                        }
                        if (version != ProtocolVersion)
                        {
                            error = "版本不匹配";
                            return false;
                        }
                        hasVersion = true;
                    }
                    else if (key == "nonce")
                    {
                        if (hasNonce)
                        {
                            error = "响应包含重复字段";
                            return false;
                        }
                        string value;
                        if (!reader.TryReadString(out value))
                        {
                            error = "nonce 字段格式错误";
                            return false;
                        }
                        nonce = value;
                        hasNonce = true;
                    }
                    else if (key == "ok")
                    {
                        if (hasOk)
                        {
                            error = "响应包含重复字段";
                            return false;
                        }
                        bool value;
                        if (!reader.TryReadBool(out value))
                        {
                            error = "ok 字段缺失或类型错误";
                            return false;
                        }
                        responseOk = value;
                        hasOk = true;
                    }
                    else if (key == "ts")
                    {
                        if (hasTs)
                        {
                            error = "响应包含重复字段";
                            return false;
                        }
                        long value;
                        if (!reader.TryReadInteger(out value))
                        {
                            error = "时间戳字段格式错误";
                            return false;
                        }
                        responseTs = value;
                        hasTs = true;
                    }
                    else
                    {
                        // 允许服务端附加扩展字段，但仍要求整体是合法 JSON。
                        if (!reader.TrySkipValue(1))
                        {
                            error = "响应不是合法 JSON";
                            return false;
                        }
                    }

                    reader.SkipWhitespace();
                    if (reader.IsAtEnd)
                    {
                        error = "响应不是合法 JSON";
                        return false;
                    }
                    char delimiter = reader.Current;
                    if (delimiter == ',')
                    {
                        reader.Advance();
                        continue;
                    }
                    if (delimiter == '}')
                    {
                        reader.Advance();
                        break;
                    }
                    error = "响应不是合法 JSON";
                    return false;
                }
            }

            if (!reader.TryReadEnd())
            {
                error = "响应包含多余内容";
                return false;
            }
            if (!hasVersion)
            {
                error = "版本不匹配";
                return false;
            }
            if (!hasNonce)
            {
                error = "nonce 缺失";
                return false;
            }
            if (!hasOk)
            {
                error = "ok 缺失或类型错误";
                return false;
            }
            if (!hasTs)
            {
                error = "版本不匹配（缺少时间戳）";
                return false;
            }
            if (!ConstantTimeEquals(expectedNonce, nonce))
            {
                error = "nonce 不匹配";
                return false;
            }
            if (responseTs > nowUnixSeconds + MaxClockSkewSeconds ||
                responseTs < nowUnixSeconds - MaxClockSkewSeconds)
            {
                error = "时间戳超出允许范围";
                return false;
            }

            ok = responseOk;
            return true;
        }

        /// <summary>
        /// 执行一次远程解锁尝试。WanClient 根据 RemoteProtocolMode 与配置调用此方法。
        /// v2 分支与 legacy 分支互斥：v2 必须校验响应且绝不参考本地会话状态；
        /// legacy 保留旧请求格式与 IsSessionLocked()==false 判定，并记录明确日志。
        /// </summary>
        public static bool ExecuteUnlock(RemoteProtocolMode mode, string host, int port, string username,
            string password, string tlsSpkiPinSha256, Func<bool> isSessionLocked, out string error,
            CancellationToken cancellation = default)
        {
            error = null;
            if (cancellation.IsCancellationRequested)
            {
                error = "请求已取消";
                return false;
            }
            try
            {
                if (mode == RemoteProtocolMode.V2)
                {
                    string nonce = NewNonce();
                    long requestTs = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                    string requestJson;
                    if (!BuildRequest(username, password, nonce, requestTs, out requestJson, out error))
                    {
                        LogHelper.WriteLine("远程解锁失败: " + error);
                        return false;
                    }

                    string responseText;
                    if (!SslTcpClient.RunClient(host, port, requestJson, tlsSpkiPinSha256,
                            out responseText, out error, cancellation))
                    {
                        LogHelper.WriteLine("远程解锁失败: " + error);
                        return false;
                    }
                    if (string.IsNullOrEmpty(responseText))
                    {
                        error = "空响应";
                        LogHelper.WriteLine("远程解锁失败: 空响应");
                        return false;
                    }

                    bool serverOk;
                    string validationError;
                    if (!TryParseV2Response(responseText, nonce, DateTimeOffset.UtcNow,
                            out serverOk, out validationError))
                    {
                        error = "v2 响应校验失败: " + validationError;
                        LogHelper.WriteLine("远程解锁失败: " + error);
                        return false;
                    }
                    if (!serverOk)
                    {
                        error = "服务端返回失败";
                        LogHelper.WriteLine("远程解锁未成功: v2 响应 ok=false");
                        return false;
                    }

                    error = null;
                    LogHelper.WriteLine("远程解锁成功（v2 响应校验通过：nonce/ok/ts）");
                    return true;
                }

                // legacy：兼容未升级服务端，发送旧请求格式；TLS 修复仍生效。
                // 该分支不解析/校验 v2 响应，仅按本地会话状态判定，并明确记录限制。
                string legacyRequestJson;
                if (!BuildLegacyRequest(username, password, out legacyRequestJson, out error))
                {
                    LogHelper.WriteLine("远程解锁失败: " + error);
                    return false;
                }

                string legacyResponseText;
                if (!SslTcpClient.RunClient(host, port, legacyRequestJson, tlsSpkiPinSha256,
                        out legacyResponseText, out error, cancellation))
                {
                    LogHelper.WriteLine("远程解锁失败: " + error);
                    return false;
                }
                if (string.IsNullOrEmpty(legacyResponseText))
                {
                    error = "空响应";
                    LogHelper.WriteLine("远程解锁失败: 空响应");
                    return false;
                }

                bool unlocked = isSessionLocked != null && !isSessionLocked();
                LogHelper.WriteLine(unlocked
                    ? "远程解锁成功（legacy 判定：兼容模式，仅依据本地会话状态，未校验响应内容）"
                    : "远程解锁未成功（legacy 判定：兼容模式，本地会话仍锁定）");
                if (!unlocked)
                {
                    error = "本地会话仍锁定";
                }
                return unlocked;
            }
            catch (Exception)
            {
                error = "通信异常";
                LogHelper.WriteLine("远程解锁失败: 通信异常");
                return false;
            }
        }

        private static bool IsValidNonce(string nonce)
        {
            if (nonce == null || nonce.Length != 32) return false;
            for (int i = 0; i < nonce.Length; i++)
            {
                char c = nonce[i];
                if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
            }
            return true;
        }

        private static bool ConstantTimeEquals(string expected, string actual)
        {
            if (expected == null || actual == null) return false;
            int diff = expected.Length ^ actual.Length;
            int length = Math.Max(expected.Length, actual.Length);
            for (int i = 0; i < length; i++)
            {
                int left = i < expected.Length ? expected[i] : 0;
                int right = i < actual.Length ? actual[i] : 0;
                diff |= left ^ right;
            }
            return diff == 0;
        }

        /// <summary>
        /// 严格 JSON 读取器（仅解析响应所需子集，不依赖外部包）。
        /// </summary>
        private sealed class StrictJsonReader
        {
            private readonly string _text;

            public int Index;

            public StrictJsonReader(string text)
            {
                _text = text;
                Index = 0;
            }

            public bool IsAtEnd
            {
                get { return Index >= _text.Length; }
            }

            public char Current
            {
                get { return _text[Index]; }
            }

            public void Advance()
            {
                Index++;
            }

            public void SkipWhitespace()
            {
                while (Index < _text.Length)
                {
                    char c = _text[Index];
                    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') Index++;
                    else break;
                }
            }

            public bool TryReadObjectStart()
            {
                SkipWhitespace();
                if (Index >= _text.Length || _text[Index] != '{') return false;
                Index++;
                return true;
            }

            public bool TryReadColon()
            {
                SkipWhitespace();
                if (Index >= _text.Length || _text[Index] != ':') return false;
                Index++;
                return true;
            }

            public bool TryReadString(out string value)
            {
                value = null;
                SkipWhitespace();
                if (Index >= _text.Length || _text[Index] != '"') return false;
                Index++;
                var builder = new StringBuilder();
                while (Index < _text.Length)
                {
                    char c = _text[Index++];
                    if (c == '"')
                    {
                        value = builder.ToString();
                        return true;
                    }
                    if (c < 0x20) return false;
                    if (c != '\\')
                    {
                        builder.Append(c);
                        continue;
                    }
                    if (Index >= _text.Length) return false;
                    char esc = _text[Index++];
                    switch (esc)
                    {
                        case '"': builder.Append('"'); break;
                        case '\\': builder.Append('\\'); break;
                        case '/': builder.Append('/'); break;
                        case 'b': builder.Append('\b'); break;
                        case 'f': builder.Append('\f'); break;
                        case 'n': builder.Append('\n'); break;
                        case 'r': builder.Append('\r'); break;
                        case 't': builder.Append('\t'); break;
                        case 'u':
                            if (Index + 4 > _text.Length) return false;
                            int code = 0;
                            for (int i = 0; i < 4; i++)
                            {
                                char h = _text[Index++];
                                int digit;
                                if (h >= '0' && h <= '9') digit = h - '0';
                                else if (h >= 'a' && h <= 'f') digit = h - 'a' + 10;
                                else if (h >= 'A' && h <= 'F') digit = h - 'A' + 10;
                                else return false;
                                code = (code << 4) | digit;
                            }
                            builder.Append((char)code);
                            break;
                        default:
                            return false;
                    }
                }
                return false;
            }

            public bool TryReadInteger(out long value)
            {
                value = 0;
                SkipWhitespace();
                int start = Index;
                if (Index < _text.Length && _text[Index] == '-') Index++;
                if (Index >= _text.Length || _text[Index] < '0' || _text[Index] > '9')
                {
                    Index = start;
                    return false;
                }
                if (_text[Index] == '0')
                {
                    Index++;
                    if (Index < _text.Length && _text[Index] >= '0' && _text[Index] <= '9')
                    {
                        Index = start;
                        return false;
                    }
                }
                else
                {
                    while (Index < _text.Length && _text[Index] >= '0' && _text[Index] <= '9') Index++;
                }
                if (Index < _text.Length)
                {
                    char next = _text[Index];
                    if (next == '.' || next == 'e' || next == 'E')
                    {
                        Index = start;
                        return false;
                    }
                }
                string token = _text.Substring(start, Index - start);
                if (!long.TryParse(token, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out value))
                {
                    value = 0;
                    Index = start;
                    return false;
                }
                return true;
            }

            public bool TryReadBool(out bool value)
            {
                value = false;
                SkipWhitespace();
                if (MatchLiteral("true"))
                {
                    value = true;
                    return true;
                }
                if (MatchLiteral("false"))
                {
                    value = false;
                    return true;
                }
                return false;
            }

            public bool TryReadEnd()
            {
                SkipWhitespace();
                return Index >= _text.Length;
            }

            public bool TrySkipValue(int depth)
            {
                if (depth > 16) return false;
                SkipWhitespace();
                if (Index >= _text.Length) return false;
                char c = _text[Index];
                if (c == '"')
                {
                    string ignored;
                    return TryReadString(out ignored);
                }
                if (c == '{') return TrySkipObject(depth);
                if (c == '[') return TrySkipArray(depth);
                if (c == 't') return MatchLiteral("true");
                if (c == 'f') return MatchLiteral("false");
                if (c == 'n') return MatchLiteral("null");
                if (c == '-' || (c >= '0' && c <= '9')) return TrySkipNumber();
                return false;
            }

            private bool MatchLiteral(string literal)
            {
                if (Index + literal.Length > _text.Length) return false;
                if (string.CompareOrdinal(_text, Index, literal, 0, literal.Length) != 0) return false;
                Index += literal.Length;
                return true;
            }

            private bool TrySkipObject(int depth)
            {
                Index++;
                SkipWhitespace();
                if (Index < _text.Length && _text[Index] == '}')
                {
                    Index++;
                    return true;
                }
                while (true)
                {
                    string key;
                    if (!TryReadString(out key)) return false;
                    if (!TryReadColon()) return false;
                    if (!TrySkipValue(depth + 1)) return false;
                    SkipWhitespace();
                    if (Index >= _text.Length) return false;
                    char c = _text[Index];
                    if (c == ',')
                    {
                        Index++;
                        continue;
                    }
                    if (c == '}')
                    {
                        Index++;
                        return true;
                    }
                    return false;
                }
            }

            private bool TrySkipArray(int depth)
            {
                Index++;
                SkipWhitespace();
                if (Index < _text.Length && _text[Index] == ']')
                {
                    Index++;
                    return true;
                }
                while (true)
                {
                    if (!TrySkipValue(depth + 1)) return false;
                    SkipWhitespace();
                    if (Index >= _text.Length) return false;
                    char c = _text[Index];
                    if (c == ',')
                    {
                        Index++;
                        continue;
                    }
                    if (c == ']')
                    {
                        Index++;
                        return true;
                    }
                    return false;
                }
            }

            private bool TrySkipNumber()
            {
                SkipWhitespace();
                int start = Index;
                if (Index < _text.Length && _text[Index] == '-') Index++;
                if (Index >= _text.Length)
                {
                    Index = start;
                    return false;
                }
                if (_text[Index] == '0')
                {
                    Index++;
                }
                else if (_text[Index] >= '1' && _text[Index] <= '9')
                {
                    while (Index < _text.Length && _text[Index] >= '0' && _text[Index] <= '9') Index++;
                }
                else
                {
                    Index = start;
                    return false;
                }
                if (Index < _text.Length && _text[Index] == '.')
                {
                    Index++;
                    if (Index >= _text.Length || _text[Index] < '0' || _text[Index] > '9')
                    {
                        Index = start;
                        return false;
                    }
                    while (Index < _text.Length && _text[Index] >= '0' && _text[Index] <= '9') Index++;
                }
                if (Index < _text.Length && (_text[Index] == 'e' || _text[Index] == 'E'))
                {
                    Index++;
                    if (Index < _text.Length && (_text[Index] == '+' || _text[Index] == '-')) Index++;
                    if (Index >= _text.Length || _text[Index] < '0' || _text[Index] > '9')
                    {
                        Index = start;
                        return false;
                    }
                    while (Index < _text.Length && _text[Index] >= '0' && _text[Index] <= '9') Index++;
                }
                return true;
            }
        }
    }
}
