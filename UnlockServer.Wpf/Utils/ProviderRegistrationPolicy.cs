using System;
using System.IO;

namespace UnlockServer
{
    /// <summary>
    /// 凭据提供程序注册有效性判定（纯路径逻辑，测试可注入注册值与文件信任结果，不访问真实注册表）。
    /// 要求 LM Credential Providers 键存在、CLSID InprocServer32 默认值存在且等于受信安装目录下的
    /// UnlockServer.Provider.dll 规范路径，并且目标文件通过可信文件校验。
    /// </summary>
    internal static class ProviderRegistrationPolicy
    {
        internal static bool IsValid(
            bool credentialProviderKeyExists,
            string registeredInprocServerPath,
            string installDirectory,
            string providerDllName,
            Func<string, bool> isTrustedTargetFile)
        {
            if (!credentialProviderKeyExists) return false;
            if (isTrustedTargetFile == null) return false;
            if (string.IsNullOrWhiteSpace(registeredInprocServerPath) ||
                string.IsNullOrWhiteSpace(installDirectory) ||
                string.IsNullOrWhiteSpace(providerDllName))
                return false;

            try
            {
                if (!Path.IsPathRooted(registeredInprocServerPath) || !Path.IsPathRooted(installDirectory))
                    return false;

                string expectedPath = Path.Combine(installDirectory, providerDllName);
                if (!IpcSecurity.IsDirectChildFile(expectedPath, installDirectory, providerDllName))
                    return false;

                string expectedFull = Path.GetFullPath(expectedPath).TrimEnd('\\');
                string registeredFull = Path.GetFullPath(registeredInprocServerPath).TrimEnd('\\');
                if (!IpcSecurity.IsDirectChildFile(registeredFull, installDirectory, providerDllName))
                    return false;
                if (!string.Equals(registeredFull, expectedFull, StringComparison.OrdinalIgnoreCase))
                    return false;

                return isTrustedTargetFile(expectedFull);
            }
            catch
            {
                return false;
            }
        }
    }
}
