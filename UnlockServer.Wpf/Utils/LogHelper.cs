using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;

namespace UnlockServer
{
    /// <summary>
    /// 日志助手类。日志目录/文件收紧为 SYSTEM/Administrators 独占；
    /// 非管理员或受限环境下不崩溃，但向控制台/事件记录失败并保持最小可用（仅写入已存在且可写的路径）。
    /// </summary>
    public static class LogHelper
    {
        private static readonly object lockObj = new object();
        private static readonly string logDirectory = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "Logs");
        private static string logFilePath;
        private static string attemptedDirectory;
        private static string hardenedDirectory;
        private static string attemptedFilePath;
        private static bool directoryWarningReported;
        private static readonly int maxLogFileSizeInMB = 10;
        private static readonly int maxLogFileLines = 10000;
        private static readonly int maxRetainedLogFiles = 100;
        private static readonly int maxLogRetentionDays = 30;
        private static int currentLineCount = 0;

        static LogHelper()
        {
            try
            {
                logFilePath = Path.Combine(logDirectory, $"log_{DateTime.Now:yyyyMMdd}.txt");
                EnsureLogDirectory(logDirectory);
                TryRestrictLogFile(logFilePath);
                InitializeLineCount();
                CleanupOldLogFiles(logDirectory, DateTime.Now, logFilePath, maxRetainedLogFiles, maxLogRetentionDays);
            }
            catch (Exception ex)
            {
                logFilePath = null;
                ReportHardeningFailure("初始化日志失败: " + LogRedactor.ForException(ex));
            }
        }

        private static void EnsureLogDirectory(string directory)
        {
            if (string.IsNullOrEmpty(directory)) return;
            if (!string.Equals(directory, logDirectory, StringComparison.OrdinalIgnoreCase))
            {
                // 非默认注入目录（测试）只创建目录，不收紧 ACL。
                Directory.CreateDirectory(directory);
                return;
            }
            if (string.Equals(attemptedDirectory, logDirectory, StringComparison.OrdinalIgnoreCase)) return;
            attemptedDirectory = logDirectory;

            try
            {
                Directory.CreateDirectory(logDirectory);
            }
            catch (Exception ex)
            {
                ReportHardeningFailure("创建日志目录失败: " + LogRedactor.ForException(ex));
                return;
            }

            try
            {
                IpcSecurity.EnsureAdminOnlyDirectory(logDirectory);
                hardenedDirectory = logDirectory;
            }
            catch (Exception ex)
            {
                ReportHardeningFailure("收紧日志目录为管理员独占失败（需以管理员运行）: " +
                    LogRedactor.ForException(ex));
            }
        }

        private static void TryRestrictLogFile(string path)
        {
            if (string.IsNullOrEmpty(path)) return;
            if (string.Equals(attemptedFilePath, path, StringComparison.OrdinalIgnoreCase)) return;
            if (!File.Exists(path)) return;
            attemptedFilePath = path;

            if (!string.Equals(hardenedDirectory, logDirectory, StringComparison.OrdinalIgnoreCase))
            {
                if (!directoryWarningReported)
                {
                    directoryWarningReported = true;
                    ReportHardeningFailure("日志目录未收紧为管理员独占，跳过日志文件 ACL 收紧（需以管理员运行）: " + path);
                }
                return;
            }

            try
            {
                IpcSecurity.RestrictFileToAdmins(path);
            }
            catch (Exception ex)
            {
                ReportHardeningFailure("收紧日志文件为管理员独占失败（需以管理员运行）: " +
                    LogRedactor.ForException(ex));
            }
        }

        private static void TryRestrictBackupFile(string path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
            if (!string.Equals(hardenedDirectory, logDirectory, StringComparison.OrdinalIgnoreCase)) return;
            try
            {
                IpcSecurity.RestrictFileToAdmins(path);
            }
            catch (Exception ex)
            {
                ReportHardeningFailure("收紧日志备份为管理员独占失败（需以管理员运行）: " +
                    LogRedactor.ForException(ex));
            }
        }

        private static void EnsureLogFileExists()
        {
            if (File.Exists(logFilePath)) return;
            using (File.Create(logFilePath)) { }
            attemptedFilePath = null;
        }

        private static void ReportHardeningFailure(string message)
        {
            try { Console.WriteLine(message); } catch { }
            try { Trace.WriteLine(message); } catch { }
            try { EventLog.WriteEntry("Application", message, EventLogEntryType.Warning); } catch { }
        }

        private static void InitializeLineCount()
        {
            try
            {
                if (!string.IsNullOrEmpty(logFilePath) && File.Exists(logFilePath))
                {
                    currentLineCount = File.ReadAllLines(logFilePath).Length;
                }
                else
                {
                    currentLineCount = 0;
                }
            }
            catch
            {
                currentLineCount = 0;
            }
        }

        public static void WriteLine(string message)
        {
            var now = DateTime.Now;
            string logMessage = $"[{now:yyyy-MM-dd HH:mm:ss}] {message}";

#if DEBUG
            System.Diagnostics.Debug.WriteLine(logMessage);
#endif
            WriteToConsole(logMessage);

            WriteToFile(logDirectory, logMessage, now);
        }

        public static void WriteLine(string format, params object[] args)
        {
            WriteLine(string.Format(format, args));
        }

        private static void WriteToConsole(string message)
        {
            try { Console.WriteLine(message); }
            catch (IOException) { }
            catch (ObjectDisposedException) { }
        }

        private static void WriteToFile(string directory, string message, DateTime now)
        {
            try
            {
                lock (lockObj)
                {
                    if (string.IsNullOrEmpty(logFilePath)) return;
                    var todayPath = Path.Combine(directory, $"log_{now:yyyyMMdd}.txt");
                    bool dayChanged = !string.Equals(logFilePath, todayPath, StringComparison.OrdinalIgnoreCase);
                    if (dayChanged)
                    {
                        logFilePath = todayPath;
                        attemptedFilePath = null;
                        InitializeLineCount();
                    }
                    EnsureLogDirectory(directory);
                    EnsureLogFileExists();
                    TryRestrictLogFile(logFilePath);

                    string rotatedBackup = CheckAndRotateLogFile();
                    if (!string.IsNullOrEmpty(rotatedBackup))
                    {
                        TryRestrictBackupFile(rotatedBackup);
                        EnsureLogFileExists();
                        TryRestrictLogFile(logFilePath);
                    }
                    if (dayChanged || !string.IsNullOrEmpty(rotatedBackup))
                        CleanupOldLogFiles(directory, now, logFilePath, maxRetainedLogFiles, maxLogRetentionDays);

                    using (StreamWriter sw = new StreamWriter(logFilePath, true, Encoding.UTF8))
                    {
                        sw.WriteLine(message);
                    }

                    currentLineCount++;
                }
            }
            catch (Exception ex)
            {
                WriteToConsole($"写入日志文件失败: {LogRedactor.ForException(ex)}");
            }
        }

        /// <summary>
        /// 删除超过保留天数或数量上限的历史日志（仅匹配 log_yyyyMMdd.txt / log_yyyyMMdd_HHmmss.txt）；
        /// 当前活动日志、非日志文件与重解析点一律跳过，删除失败不影响正常写日志。
        /// </summary>
        private static int CleanupOldLogFiles(string directory, DateTime now, string activeLogFilePath,
            int maxFiles, int maxAgeDays)
        {
            int deleted = 0;
            try
            {
                if (string.IsNullOrEmpty(directory) || !Directory.Exists(directory)) return 0;
                string activeFullPath = string.IsNullOrEmpty(activeLogFilePath)
                    ? null
                    : Path.GetFullPath(activeLogFilePath);
                DateTime cutoffUtc = now.ToUniversalTime().AddDays(-Math.Max(0, maxAgeDays));
                var candidates = new List<FileInfo>();
                foreach (string path in Directory.EnumerateFiles(directory, "log_*.txt", SearchOption.TopDirectoryOnly))
                {
                    try
                    {
                        var info = new FileInfo(path);
                        if (!info.Exists || !IsLogFileName(info.Name)) continue;
                        if (activeFullPath != null &&
                            string.Equals(info.FullName, activeFullPath, StringComparison.OrdinalIgnoreCase))
                            continue;
                        if ((info.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        candidates.Add(info);
                    }
                    catch
                    {
                    }
                }

                candidates.Sort((left, right) =>
                {
                    int compared = right.LastWriteTimeUtc.CompareTo(left.LastWriteTimeUtc);
                    return compared != 0 ? compared : string.CompareOrdinal(right.Name, left.Name);
                });

                for (int i = 0; i < candidates.Count; i++)
                {
                    bool beyondCount = maxFiles >= 0 && i >= maxFiles;
                    bool tooOld = maxAgeDays >= 0 && candidates[i].LastWriteTimeUtc < cutoffUtc;
                    if (!beyondCount && !tooOld) continue;
                    try
                    {
                        File.Delete(candidates[i].FullName);
                        deleted++;
                    }
                    catch
                    {
                    }
                }
            }
            catch
            {
            }
            return deleted;
        }

        private static bool IsLogFileName(string fileName)
        {
            if (string.IsNullOrEmpty(fileName) ||
                !fileName.StartsWith("log_", StringComparison.OrdinalIgnoreCase) ||
                !fileName.EndsWith(".txt", StringComparison.OrdinalIgnoreCase))
                return false;
            int stemLength = fileName.Length - "log_".Length - ".txt".Length;
            if (stemLength != 8 && stemLength != 15) return false;
            for (int i = 0; i < stemLength; i++)
            {
                char ch = fileName["log_".Length + i];
                if (i == 8)
                {
                    if (stemLength != 15 || ch != '_') return false;
                    continue;
                }
                if (ch < '0' || ch > '9') return false;
            }
            return true;
        }

        private static string CheckAndRotateLogFile()
        {
            try
            {
                FileInfo fileInfo = new FileInfo(logFilePath);
                bool needRotate = false;

                if (fileInfo.Exists)
                {
                    if (fileInfo.Length > maxLogFileSizeInMB * 1024 * 1024)
                    {
                        needRotate = true;
                    }
                    else if (currentLineCount >= maxLogFileLines)
                    {
                        needRotate = true;
                    }
                }

                if (needRotate)
                {
                    string backupPath = Path.Combine(
                        Path.GetDirectoryName(logFilePath),
                        $"log_{DateTime.Now:yyyyMMdd_HHmmss}.txt"
                    );
                    File.Move(logFilePath, backupPath);
                    currentLineCount = 0;
                    attemptedFilePath = null;
                    return backupPath;
                }
            }
            catch
            {
            }
            return null;
        }
    }
}
