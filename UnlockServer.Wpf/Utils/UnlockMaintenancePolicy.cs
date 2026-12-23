using System;
using System.IO;

namespace UnlockServer
{
    internal enum LegacyDataFileOutcome
    {
        TightenedTrustedFile,
        RemovedUntrustedFile,
        FailedCredentialFile,
        FailedNonCredentialFile
    }

    /// <summary>
    /// 启动/安装时的数据目录维护策略（纯逻辑，可在回归测试中验证）：
    /// 仅在管理员且数据目录已存在时执行迁移；旧版凭据/熵文件迁移失败必须失败关闭并提示重填密码，
    /// 其余旧版 IPC/日志文件迁移失败仅记录，不阻断后续清理。重复执行结果保持一致。
    /// </summary>
    internal static class UnlockMaintenancePolicy
    {
        internal static bool ShouldHardenExistingDataDirectory(bool isAdministrator, bool dataDirectoryExists)
        {
            return isAdministrator && dataDirectoryExists;
        }

        internal static bool IsCredentialDataFile(string path)
        {
            var name = Path.GetFileName(path) ?? "";
            return string.Equals(name, "cred.entropy", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(name, "local.cred", StringComparison.OrdinalIgnoreCase) ||
                name.StartsWith("local.cred.", StringComparison.OrdinalIgnoreCase);
        }

        internal static LegacyDataFileOutcome ClassifyLegacyFileResult(string path, bool succeeded, bool removed)
        {
            if (succeeded)
                return removed ? LegacyDataFileOutcome.RemovedUntrustedFile : LegacyDataFileOutcome.TightenedTrustedFile;
            return IsCredentialDataFile(path)
                ? LegacyDataFileOutcome.FailedCredentialFile
                : LegacyDataFileOutcome.FailedNonCredentialFile;
        }
    }
}
