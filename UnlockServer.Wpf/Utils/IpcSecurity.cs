using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace UnlockServer
{
    /// <summary>
    /// 本机 IPC/凭据目录与文件的管理员独占安全策略。
    /// 所有拒绝路径均 fail closed；日志只记录路径与原因，不读取或输出文件内容。
    /// </summary>
    public static partial class IpcSecurity
    {
        public const string DataDirectorySddl = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        public const string AdminFileSddl = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

        private const int SeFileObject = 1;
        private const uint OwnerSecurityInformation = 0x00000001;
        private const uint DaclSecurityInformation = 0x00000004;
        private const uint ProtectedDaclSecurityInformation = 0x80000000;
        private const uint SddlRevision1 = 1;

        private const uint FileAttributeDirectory = 0x00000010;
        private const uint FileAttributeReparsePoint = 0x00000400;
        private const uint InvalidFileAttributes = 0xFFFFFFFF;

        private const uint FileReadAttributes = 0x00000080;
        private const uint ReadControl = 0x00020000;
        private const uint WriteDac = 0x00040000;
        private const uint WriteOwner = 0x00080000;
        private const uint Delete = 0x00010000;
        private const uint FileWriteData = 0x00000002;
        private const uint FileAppendData = 0x00000004;
        private const uint FileWriteEa = 0x00000010;
        private const uint FileDeleteChild = 0x00000040;
        private const uint FileWriteAttributes = 0x00000100;
        private const uint GenericAll = 0x10000000;
        private const uint GenericWrite = 0x40000000;

        // 写类权限：创建文件/目录、写入/追加、删除、改 ACL、改属主等。
        private const uint WriteRightsMask =
            FileWriteData | FileAppendData | FileWriteEa | FileDeleteChild | FileWriteAttributes |
            Delete | WriteDac | WriteOwner | GenericWrite | GenericAll;

        private const uint FileAllAccess = 0x001F01FF;

        private const uint ShareRead = 0x00000001;
        private const uint ShareWrite = 0x00000002;
        private const uint ShareDelete = 0x00000004;
        private const uint OpenExisting = 3;
        private const uint FileFlagBackupSemantics = 0x02000000;
        private const uint FileFlagOpenReparsePoint = 0x00200000;
        private const int FileAttributeTagInfoClass = 9;

        private const int ErrorFileNotFound = 2;
        private const int ErrorPathNotFound = 3;
        private const int ErrorFileExists = 80;
        private const int ErrorAlreadyExists = 183;

        private const string SystemSidString = "S-1-5-18";
        private const string AdminsSidString = "S-1-5-32-544";
        private const string TrustedInstallerSidString = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        private static readonly SecurityIdentifier SystemSid = new SecurityIdentifier(SystemSidString);
        private static readonly SecurityIdentifier AdminsSid = new SecurityIdentifier(AdminsSidString);
        private static readonly SecurityIdentifier TrustedInstallerSid = new SecurityIdentifier(TrustedInstallerSidString);

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes
        {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            [MarshalAs(UnmanagedType.Bool)]
            public bool bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct FileAttributeTagInfo
        {
            public uint FileAttributes;
            public uint ReparseTag;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetFileAttributesW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeleteFileW(string lpFileName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool RemoveDirectoryW(string lpPathName);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CreateDirectoryW(string lpPathName, ref SecurityAttributes lpSecurityAttributes);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            IntPtr lpSecurityAttributes, uint dwCreationDisposition,
            uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetFileInformationByHandleEx(
            IntPtr hFile, int fileInformationClass, out FileAttributeTagInfo lpFileInformation, uint dwBufferSize);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr hMem);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string stringSecurityDescriptor, uint stringSDRevision,
            out IntPtr securityDescriptor, out uint securityDescriptorSize);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ConvertStringSidToSidW(string stringSid, out IntPtr sid);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetNamedSecurityInfoW(
            string pObjectName, int objectType, uint securityInfo,
            out IntPtr ppsidOwner, out IntPtr ppsidGroup, out IntPtr ppDacl, out IntPtr ppSacl,
            out IntPtr ppSecurityDescriptor);

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint SetNamedSecurityInfoW(
            string pObjectName, int objectType, uint securityInfo,
            IntPtr psidOwner, IntPtr psidGroup, IntPtr pDacl, IntPtr pSacl);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint GetSecurityInfo(
            IntPtr handle, int objectType, uint securityInfo,
            out IntPtr ppsidOwner, out IntPtr ppsidGroup, out IntPtr ppDacl, out IntPtr ppSacl,
            out IntPtr ppSecurityDescriptor);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint SetSecurityInfo(
            IntPtr handle, int objectType, uint securityInfo,
            IntPtr psidOwner, IntPtr psidGroup, IntPtr pDacl, IntPtr pSacl);

        [DllImport("advapi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetSecurityDescriptorDacl(
            IntPtr pSecurityDescriptor,
            [MarshalAs(UnmanagedType.Bool)] out bool bDaclPresent,
            out IntPtr pDacl,
            [MarshalAs(UnmanagedType.Bool)] out bool bDaclDefaulted);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern uint GetSecurityDescriptorLength(IntPtr pSecurityDescriptor);

        /// <summary>
        /// 创建或验证目录仅 SYSTEM/Administrators 完全控制；拒绝重解析点与不可信属主。
        /// 已存在的目录必须是 SYSTEM/Administrators 属主且不是重解析点，随后收紧为受保护 DACL；
        /// 不存在时原子地带 SDDL 创建并设置属主为 Administrators，设置失败则删除并抛出。
        /// </summary>
        public static void EnsureAdminOnlyDirectory(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                throw new ArgumentException("目录路径不能为空", nameof(path));

            string full = NormalizeLocalPath(path);
            bool exists;
            CheckDirectoryAncestry(full, out exists);
            if (exists)
            {
                TightenExistingAdminDirectory(full);
                return;
            }

            CreateAdminDirectory(full);
        }

        /// <summary>
        /// 设置显式受保护 DACL（SYSTEM/Administrators FullControl），用于配置/日志/凭据等。
        /// 目标必须是已存在的非重解析普通文件；打开句柄时不共享，设置前校验属性。
        /// </summary>
        public static void RestrictFileToAdmins(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
                throw new ArgumentException("文件路径不能为空", nameof(path));

            string full = NormalizeLocalPath(path);
            IntPtr handle = CreateFileW(
                full,
                FileReadAttributes | ReadControl | WriteDac,
                0, // FileShare.None：校验与设置期间独占
                IntPtr.Zero,
                OpenExisting,
                FileFlagBackupSemantics | FileFlagOpenReparsePoint,
                IntPtr.Zero);

            if (handle == new IntPtr(-1))
            {
                int error = Marshal.GetLastWin32Error();
                if (error == ErrorFileNotFound || error == ErrorPathNotFound)
                    throw new FileNotFoundException("文件不存在", full);
                throw new UnauthorizedAccessException("打开文件以设置管理员权限失败 (Win32 " + error + "): " + full);
            }

            try
            {
                FileAttributeTagInfo info;
                if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfoClass, out info,
                    (uint)Marshal.SizeOf(typeof(FileAttributeTagInfo))))
                {
                    throw new UnauthorizedAccessException(
                        "读取文件属性失败 (Win32 " + Marshal.GetLastWin32Error() + "): " + full);
                }
                if ((info.FileAttributes & FileAttributeReparsePoint) != 0)
                    throw new UnauthorizedAccessException("拒绝重解析点文件: " + full);
                if ((info.FileAttributes & FileAttributeDirectory) != 0)
                    throw new UnauthorizedAccessException("目标不是文件: " + full);

                uint setResult = ApplySddlDacl(full, handle, AdminFileSddl);
                if (setResult != 0)
                {
                    throw new UnauthorizedAccessException(
                        "设置管理员文件 DACL 失败 (Win32 " + setResult + "): " + full);
                }

                RawSecurityDescriptor descriptor = ReadHandleSecurityDescriptor(handle);
                string reason;
                if (!ValidateAdminOnlyFileDescriptor(descriptor, out reason))
                    throw new UnauthorizedAccessException("管理员文件 DACL 校验失败: " + reason);
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        /// <summary>
        /// 仅当路径位于 Program Files/Windows 等管理员安装目录时返回 true（目录链校验到盘符）。
        /// 拒绝 UNC/相对路径、重解析点、非系统属主或存在非管理员写权限的路径段。
        /// </summary>
        public static bool IsUnderTrustedInstallRoot(string path)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(path)) return false;
                if (path.IndexOf('\0') >= 0) return false;
                if (!Path.IsPathRooted(path)) return false;

                string full = Path.GetFullPath(path);
                if (!IsLocalDrivePath(full)) return false;
                string trimmed = full.Length > 3 ? full.TrimEnd('\\') : full;
                if (trimmed.IndexOf(':', 2) >= 0) return false; // 拒绝备用数据流
                if (HasUnsafePathSegment(trimmed)) return false;
                string trustedRoot;
                if (!TryGetTrustedRoot(trimmed, out trustedRoot)) return false;

                foreach (string component in GetPathComponents(trimmed))
                {
                    uint attributes = GetFileAttributesW(component);
                    if (attributes == InvalidFileAttributes)
                    {
                        int error = Marshal.GetLastWin32Error();
                        if (error == ErrorFileNotFound || error == ErrorPathNotFound) break;
                        return false;
                    }
                    if ((attributes & FileAttributeReparsePoint) != 0) return false;

                    RawSecurityDescriptor descriptor;
                    try { descriptor = ReadPathSecurityDescriptor(component); }
                    catch { return false; }

                    if (descriptor == null || descriptor.Owner == null ||
                        !IsTrustedInstallOwner(descriptor.Owner))
                        return false;
                    // 盘符根等上层目录（如 C:\ 默认允许 Authenticated Users 建目录）不能重解析，
                    // 但真正需要保证不可被普通用户写入的是受信任安装根及其子路径。
                    if (IsSameOrUnder(component, trustedRoot))
                    {
                        string reason;
                        if (!ValidateNoUntrustedWrite(descriptor, true, true, out reason))
                            return false;
                    }
                }
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// 纯路径校验：path 必须恰好是 directory 的直接子文件且文件名等于 expectedFileName。
        /// 拒绝相对路径、UNC、备用数据流、重解析/非法路径段与大小写/分隔符差异之外的任何绕行。
        /// </summary>
        internal static bool IsDirectChildFile(string path, string directory, string expectedFileName)
        {
            try
            {
                if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(directory) ||
                    string.IsNullOrWhiteSpace(expectedFileName))
                    return false;
                if (expectedFileName.IndexOf('\\') >= 0 || expectedFileName.IndexOf('/') >= 0 ||
                    expectedFileName.IndexOf(':') >= 0 || expectedFileName == "." || expectedFileName == "..")
                    return false;

                string fullPath = NormalizeLocalPath(path);
                string fullDirectory = NormalizeLocalPath(directory);
                if (!string.Equals(Path.GetFileName(fullPath), expectedFileName, StringComparison.OrdinalIgnoreCase))
                    return false;
                string parent = Path.GetDirectoryName(fullPath);
                return string.Equals(parent, fullDirectory, StringComparison.OrdinalIgnoreCase);
            }
            catch
            {
                return false;
            }
        }

#if !REGRESSION_TESTS
        /// <summary>
        /// 文件校验：存在、非目录、非重解析点（打开句柄用 FILE_FLAG_OPEN_REPARSE_POINT 后读取属性）、
        /// 属主为 SYSTEM/Administrators、DACL 不含非 SYSTEM/Administrators 的写 ACE。
        /// </summary>
        public static bool IsTrustedAdminFile(string path, out string reason)
        {
            return IsTrustedAdminFileCore(path, out reason);
        }
#endif

        internal static bool IsTrustedAdminFileCore(string path, out string reason)
        {
            reason = "";
            if (string.IsNullOrWhiteSpace(path))
            {
                reason = "路径为空";
                return false;
            }

            string full;
            try
            {
                full = NormalizeLocalPath(path);
            }
            catch (Exception ex)
            {
                reason = "路径无效: " + ex.Message;
                return false;
            }

            IntPtr handle = CreateFileW(
                full,
                FileReadAttributes | ReadControl,
                ShareRead | ShareWrite | ShareDelete,
                IntPtr.Zero,
                OpenExisting,
                FileFlagBackupSemantics | FileFlagOpenReparsePoint,
                IntPtr.Zero);

            if (handle == new IntPtr(-1))
            {
                int error = Marshal.GetLastWin32Error();
                if (error == ErrorFileNotFound || error == ErrorPathNotFound)
                    reason = "文件不存在";
                else
                    reason = "无法打开文件 (Win32 " + error + ")";
                return false;
            }

            try
            {
                FileAttributeTagInfo info;
                if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfoClass, out info,
                    (uint)Marshal.SizeOf(typeof(FileAttributeTagInfo))))
                {
                    reason = "读取文件属性失败 (Win32 " + Marshal.GetLastWin32Error() + ")";
                    return false;
                }
                if ((info.FileAttributes & FileAttributeReparsePoint) != 0)
                {
                    reason = "重解析点";
                    return false;
                }
                if ((info.FileAttributes & FileAttributeDirectory) != 0)
                {
                    reason = "是目录而不是文件";
                    return false;
                }

                RawSecurityDescriptor descriptor = ReadHandleSecurityDescriptor(handle);
                return ValidateTrustedAdminFileDescriptor(descriptor, out reason);
            }
            catch (Exception ex)
            {
                reason = "检查失败: " + ex.Message;
                return false;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        private static bool HasTrustedAdminOwnerNonReparseCore(string path, out string full, out string reason)
        {
            full = null;
            reason = "";
            if (string.IsNullOrWhiteSpace(path))
            {
                reason = "路径为空";
                return false;
            }
            try { full = NormalizeLocalPath(path); }
            catch (Exception ex)
            {
                reason = "路径无效: " + ex.Message;
                return false;
            }

            IntPtr handle = CreateFileW(
                full,
                FileReadAttributes | ReadControl,
                ShareRead | ShareWrite | ShareDelete,
                IntPtr.Zero,
                OpenExisting,
                FileFlagBackupSemantics | FileFlagOpenReparsePoint,
                IntPtr.Zero);
            if (handle == new IntPtr(-1))
            {
                int error = Marshal.GetLastWin32Error();
                if (error == ErrorFileNotFound || error == ErrorPathNotFound)
                    reason = "文件不存在";
                else
                    reason = "无法打开文件 (Win32 " + error + ")";
                return false;
            }
            try
            {
                FileAttributeTagInfo info;
                if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfoClass, out info,
                    (uint)Marshal.SizeOf(typeof(FileAttributeTagInfo))))
                {
                    reason = "读取文件属性失败 (Win32 " + Marshal.GetLastWin32Error() + ")";
                    return false;
                }
                if ((info.FileAttributes & FileAttributeReparsePoint) != 0)
                {
                    reason = "重解析点";
                    return false;
                }
                if ((info.FileAttributes & FileAttributeDirectory) != 0)
                {
                    reason = "是目录而不是文件";
                    return false;
                }
                RawSecurityDescriptor descriptor = ReadHandleSecurityDescriptor(handle);
                if (descriptor == null || descriptor.Owner == null)
                {
                    reason = "缺少安全描述符或属主";
                    return false;
                }
                if (!IsSystemOrAdmins(descriptor.Owner))
                {
                    reason = "属主不是 SYSTEM/Administrators: " + descriptor.Owner.Value;
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                reason = "检查失败: " + ex.Message;
                return false;
            }
            finally
            {
                CloseHandle(handle);
            }
        }

        /// <summary>
        /// 旧版升级/迁移：仅当目标是普通文件、非重解析且属主为 SYSTEM/Administrators 时，
        /// 设置受保护管理员独占 DACL 并复验；旧版宽松 DACL 被收紧而不是继续接受。
        /// 属主不可信、重解析点、目录或失败均返回 false，由调用方安全清理或失败关闭。
        /// </summary>
        public static bool TryTightenLegacyTrustedOwnerFile(string path, out string reason)
        {
            string full;
            if (!HasTrustedAdminOwnerNonReparseCore(path, out full, out reason)) return false;
            try
            {
                RestrictFileToAdmins(full);
            }
            catch (Exception ex)
            {
                reason = "收紧 DACL 失败: " + ex.Message;
                return false;
            }
            return IsTrustedAdminFileCore(full, out reason);
        }

        /// <summary>
        /// 不跟随重解析点安全删除普通文件或重解析链接本身（不删除链接目标，不递归删除普通目录）。
        /// 用于卸载与旧版不可信文件的受控清理。
        /// </summary>
        public static bool TryDeleteFileNoFollow(string path, out string reason)
        {
            reason = "";
            if (string.IsNullOrWhiteSpace(path))
            {
                reason = "路径为空";
                return false;
            }
            string full;
            try { full = NormalizeLocalPath(path); }
            catch (Exception ex)
            {
                reason = "路径无效: " + ex.Message;
                return false;
            }

            bool isDirectory = false;
            IntPtr handle = CreateFileW(
                full,
                FileReadAttributes | ReadControl,
                ShareRead | ShareWrite | ShareDelete,
                IntPtr.Zero,
                OpenExisting,
                FileFlagBackupSemantics | FileFlagOpenReparsePoint,
                IntPtr.Zero);
            if (handle == new IntPtr(-1))
            {
                int error = Marshal.GetLastWin32Error();
                if (error == ErrorFileNotFound || error == ErrorPathNotFound) return true;
                // 属主文件 DACL 拒绝打开时，退回到不跟随的路径属性检查，仍由父目录权限决定是否可删除。
                uint attributes = GetFileAttributesW(full);
                if (attributes == InvalidFileAttributes)
                {
                    error = Marshal.GetLastWin32Error();
                    if (error == ErrorFileNotFound || error == ErrorPathNotFound) return true;
                    reason = "无法检查文件属性 (Win32 " + error + ")";
                    return false;
                }
                bool reparse = (attributes & FileAttributeReparsePoint) != 0;
                isDirectory = (attributes & FileAttributeDirectory) != 0;
                if (isDirectory && !reparse)
                {
                    reason = "目标是目录";
                    return false;
                }
            }
            else
            {
                try
                {
                    FileAttributeTagInfo info;
                    if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfoClass, out info,
                        (uint)Marshal.SizeOf(typeof(FileAttributeTagInfo))))
                    {
                        reason = "读取文件属性失败 (Win32 " + Marshal.GetLastWin32Error() + ")";
                        return false;
                    }
                    bool reparse = (info.FileAttributes & FileAttributeReparsePoint) != 0;
                    isDirectory = (info.FileAttributes & FileAttributeDirectory) != 0;
                    if (isDirectory && !reparse)
                    {
                        reason = "目标是目录";
                        return false;
                    }
                }
                finally
                {
                    CloseHandle(handle);
                }
            }

            bool deleted = isDirectory ? RemoveDirectoryW(full) : DeleteFileW(full);
            if (!deleted)
            {
                int error = Marshal.GetLastWin32Error();
                if (error == ErrorFileNotFound || error == ErrorPathNotFound) return true;
                reason = "删除失败 (Win32 " + error + ")";
                return false;
            }
            return true;
        }

        /// <summary>
        /// 旧版数据目录文件迁移：可信属主文件收紧为管理员独占并复验；
        /// 其余文件（不可信属主/未知/重解析链接）不授予信任，改为安全删除。
        /// 返回 true 表示文件已可信收紧（removed=false）或已安全删除（removed=true）。
        /// </summary>
        public static bool TryHardenOrRemoveLegacyFile(string path, out bool removed, out string reason)
        {
            removed = false;
            reason = "";
            string full;
            string classifyReason;
            if (HasTrustedAdminOwnerNonReparseCore(path, out full, out classifyReason))
            {
                // 属主可信：只收紧 DACL，失败时绝不删除可信文件（凭据/数据保留现场）。
                string tightenReason;
                if (TryTightenLegacyTrustedOwnerFile(path, out tightenReason)) return true;
                reason = tightenReason;
                return false;
            }
            string deleteReason;
            if (TryDeleteFileNoFollow(path, out deleteReason))
            {
                removed = true;
                reason = classifyReason;
                return true;
            }
            reason = classifyReason + "; 安全删除失败: " + deleteReason;
            return false;
        }

        private static bool ValidateTrustedAdminFileDescriptor(RawSecurityDescriptor descriptor, out string reason)
        {
            reason = "";
            if (descriptor == null || descriptor.Owner == null)
            {
                reason = "缺少安全描述符或属主";
                return false;
            }
            if (!IsSystemOrAdmins(descriptor.Owner))
            {
                reason = "属主不是 SYSTEM/Administrators: " + descriptor.Owner.Value;
                return false;
            }
            if (descriptor.DiscretionaryAcl == null)
            {
                reason = "DACL 缺失";
                return false;
            }
            return ValidateNoUntrustedWrite(descriptor, false, false, out reason);
        }

        private static bool ValidateAdminOnlyFileDescriptor(RawSecurityDescriptor descriptor, out string reason)
        {
            reason = "";
            if (descriptor == null || descriptor.DiscretionaryAcl == null)
            {
                reason = "缺少 DACL";
                return false;
            }
            if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0)
            {
                reason = "DACL 未受保护";
                return false;
            }
            if (!ValidateNoUntrustedWrite(descriptor, false, false, out reason)) return false;
            if (!OnlyTrustedAdminAllowAces(descriptor, out reason)) return false;
            if (!HasFullControl(descriptor, SystemSid) || !HasFullControl(descriptor, AdminsSid))
            {
                reason = "缺少 SYSTEM/Administrators 完全控制";
                return false;
            }
            return true;
        }

        private static void CheckDirectoryAncestry(string fullPath, out bool exists)
        {
            exists = false;
            var components = GetPathComponents(fullPath);
            for (int i = 0; i < components.Count; i++)
            {
                string component = components[i];
                bool isLast = i == components.Count - 1;
                uint attributes = GetFileAttributesW(component);
                if (attributes == InvalidFileAttributes)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ErrorFileNotFound || error == ErrorPathNotFound)
                    {
                        exists = false;
                        return;
                    }
                    throw new UnauthorizedAccessException(
                        "检查目录路径失败 (Win32 " + error + "): " + component);
                }
                if ((attributes & FileAttributeReparsePoint) != 0)
                    throw new UnauthorizedAccessException("拒绝重解析点路径: " + component);
                if (!isLast)
                {
                    if ((attributes & FileAttributeDirectory) == 0)
                        throw new UnauthorizedAccessException("父路径不是目录: " + component);
                }
                else
                {
                    if ((attributes & FileAttributeDirectory) == 0)
                        throw new UnauthorizedAccessException("目标路径不是目录: " + fullPath);
                    exists = true;
                }
            }
        }

        private static void RequireNonReparseDirectory(string path)
        {
            uint attributes = GetFileAttributesW(path);
            if (attributes == InvalidFileAttributes)
            {
                throw new UnauthorizedAccessException(
                    "目录不存在或无法访问 (Win32 " + Marshal.GetLastWin32Error() + "): " + path);
            }
            if ((attributes & FileAttributeReparsePoint) != 0)
                throw new UnauthorizedAccessException("拒绝重解析点目录: " + path);
            if ((attributes & FileAttributeDirectory) == 0)
                throw new UnauthorizedAccessException("目标不是目录: " + path);
        }

        private static void TightenExistingAdminDirectory(string path)
        {
            RequireNonReparseDirectory(path);
            RawSecurityDescriptor descriptor = ReadPathSecurityDescriptor(path);
            if (descriptor == null || descriptor.Owner == null || !IsSystemOrAdmins(descriptor.Owner))
            {
                string owner = descriptor != null && descriptor.Owner != null ? descriptor.Owner.Value : "未知";
                throw new UnauthorizedAccessException("目录属主不可信: " + owner + " (" + path + ")");
            }

            uint result = ApplySddlDacl(path, IntPtr.Zero, DataDirectorySddl);
            if (result != 0)
            {
                throw new UnauthorizedAccessException(
                    "设置管理员目录 DACL 失败 (Win32 " + result + "): " + path);
            }
            ValidateAdminDirectory(path);
        }

        private static void CreateAdminDirectory(string path)
        {
            IntPtr securityDescriptor = IntPtr.Zero;
            bool created;
            try
            {
                if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    DataDirectorySddl, SddlRevision1, out securityDescriptor, out _))
                {
                    throw new UnauthorizedAccessException(
                        "无法构造管理员目录安全描述符 (Win32 " + Marshal.GetLastWin32Error() + ")");
                }

                var attributes = new SecurityAttributes
                {
                    nLength = Marshal.SizeOf(typeof(SecurityAttributes)),
                    lpSecurityDescriptor = securityDescriptor,
                    bInheritHandle = false
                };

                created = CreateDirectoryW(path, ref attributes);
                if (!created)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ErrorAlreadyExists || error == ErrorFileExists)
                    {
                        TightenExistingAdminDirectory(path);
                        return;
                    }
                    throw new UnauthorizedAccessException(
                        "创建管理员目录失败 (Win32 " + error + "): " + path);
                }
            }
            finally
            {
                if (securityDescriptor != IntPtr.Zero) LocalFree(securityDescriptor);
            }

            if (!created) return;
            try
            {
                RequireNonReparseDirectory(path);
                SetDirectoryOwnerToAdmins(path);
                ValidateAdminDirectory(path);
            }
            catch
            {
                TryDeleteCreatedDirectory(path);
                throw;
            }
        }

        private static void SetDirectoryOwnerToAdmins(string path)
        {
            IntPtr adminsSid = IntPtr.Zero;
            try
            {
                if (!ConvertStringSidToSidW(AdminsSidString, out adminsSid) || adminsSid == IntPtr.Zero)
                {
                    throw new UnauthorizedAccessException(
                        "无法构造 Administrators SID (Win32 " + Marshal.GetLastWin32Error() + ")");
                }
                uint result = SetNamedSecurityInfoW(
                    path, SeFileObject, OwnerSecurityInformation, adminsSid, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
                if (result != 0)
                {
                    throw new UnauthorizedAccessException(
                        "设置目录属主为 Administrators 失败 (Win32 " + result + ")");
                }
            }
            finally
            {
                if (adminsSid != IntPtr.Zero) LocalFree(adminsSid);
            }
        }

        private static void TryDeleteCreatedDirectory(string path)
        {
            try
            {
                // 新建目录的 DACL 只授予 SYSTEM/Administrators；当前创建者仍是属主，可临时改回自身
                // 以清理失败创建的目录，避免留下不完整状态。
                using (WindowsIdentity identity = WindowsIdentity.GetCurrent())
                {
                    SecurityIdentifier user = identity != null ? identity.User : null;
                    if (user != null)
                    {
                        IntPtr descriptor = IntPtr.Zero;
                        try
                        {
                            string sddl = "D:P(A;;FA;;;" + user.Value + ")";
                            if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
                                sddl, SddlRevision1, out descriptor, out _))
                            {
                                bool present;
                                IntPtr dacl;
                                bool defaulted;
                                if (GetSecurityDescriptorDacl(descriptor, out present, out dacl, out defaulted) &&
                                    present && dacl != IntPtr.Zero)
                                {
                                    SetNamedSecurityInfoW(path, SeFileObject, DaclSecurityInformation,
                                        IntPtr.Zero, IntPtr.Zero, dacl, IntPtr.Zero);
                                }
                            }
                        }
                        finally
                        {
                            if (descriptor != IntPtr.Zero) LocalFree(descriptor);
                        }
                    }
                }
                if (Directory.Exists(path)) Directory.Delete(path, false);
            }
            catch
            {
                // best effort：清理失败不覆盖原始错误
            }
        }

        private static void ValidateAdminDirectory(string path)
        {
            uint attributes = GetFileAttributesW(path);
            if (attributes == InvalidFileAttributes)
            {
                throw new UnauthorizedAccessException(
                    "目录不存在或无法访问 (Win32 " + Marshal.GetLastWin32Error() + "): " + path);
            }
            if ((attributes & FileAttributeReparsePoint) != 0)
                throw new UnauthorizedAccessException("目录是重解析点: " + path);
            if ((attributes & FileAttributeDirectory) == 0)
                throw new UnauthorizedAccessException("目标不是目录: " + path);

            RawSecurityDescriptor descriptor = ReadPathSecurityDescriptor(path);
            if (descriptor == null || descriptor.Owner == null || !IsSystemOrAdmins(descriptor.Owner))
            {
                string owner = descriptor != null && descriptor.Owner != null ? descriptor.Owner.Value : "未知";
                throw new UnauthorizedAccessException("目录属主不是 SYSTEM/Administrators: " + owner);
            }
            if (descriptor.DiscretionaryAcl == null)
                throw new UnauthorizedAccessException("目录 DACL 缺失");
            if ((descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0)
                throw new UnauthorizedAccessException("目录 DACL 未受保护");

            string reason;
            if (!ValidateNoUntrustedWrite(descriptor, false, false, out reason))
                throw new UnauthorizedAccessException("目录 DACL 校验失败: " + reason);
            if (!OnlyTrustedAdminAllowAces(descriptor, out reason))
                throw new UnauthorizedAccessException("目录 DACL 校验失败: " + reason);
            if (!HasFullControl(descriptor, SystemSid) || !HasFullControl(descriptor, AdminsSid))
                throw new UnauthorizedAccessException("目录 DACL 缺少 SYSTEM/Administrators 完全控制");
        }

        private static uint ApplySddlDacl(string path, IntPtr handle, string sddl)
        {
            IntPtr descriptor = IntPtr.Zero;
            try
            {
                if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl, SddlRevision1, out descriptor, out _))
                {
                    throw new UnauthorizedAccessException(
                        "无法解析安全描述符 SDDL (Win32 " + Marshal.GetLastWin32Error() + ")");
                }
                bool present;
                IntPtr dacl;
                bool defaulted;
                if (!GetSecurityDescriptorDacl(descriptor, out present, out dacl, out defaulted) ||
                    !present || dacl == IntPtr.Zero)
                {
                    throw new UnauthorizedAccessException("安全描述符缺少 DACL");
                }

                uint flags = DaclSecurityInformation | ProtectedDaclSecurityInformation;
                if (handle != IntPtr.Zero)
                    return SetSecurityInfo(handle, SeFileObject, flags, IntPtr.Zero, IntPtr.Zero, dacl, IntPtr.Zero);
                return SetNamedSecurityInfoW(path, SeFileObject, flags, IntPtr.Zero, IntPtr.Zero, dacl, IntPtr.Zero);
            }
            finally
            {
                if (descriptor != IntPtr.Zero) LocalFree(descriptor);
            }
        }

        private static RawSecurityDescriptor ReadPathSecurityDescriptor(string path)
        {
            IntPtr owner, group, dacl, sacl, descriptor;
            uint error = GetNamedSecurityInfoW(
                path, SeFileObject, OwnerSecurityInformation | DaclSecurityInformation,
                out owner, out group, out dacl, out sacl, out descriptor);
            if (error != 0)
                throw new UnauthorizedAccessException("读取安全信息失败 (Win32 " + error + "): " + path);
            try
            {
                return CopySecurityDescriptor(descriptor);
            }
            finally
            {
                if (descriptor != IntPtr.Zero) LocalFree(descriptor);
            }
        }

        private static RawSecurityDescriptor ReadHandleSecurityDescriptor(IntPtr handle)
        {
            IntPtr owner, group, dacl, sacl, descriptor;
            uint error = GetSecurityInfo(
                handle, SeFileObject, OwnerSecurityInformation | DaclSecurityInformation,
                out owner, out group, out dacl, out sacl, out descriptor);
            if (error != 0)
                throw new UnauthorizedAccessException("读取文件安全信息失败 (Win32 " + error + ")");
            try
            {
                return CopySecurityDescriptor(descriptor);
            }
            finally
            {
                if (descriptor != IntPtr.Zero) LocalFree(descriptor);
            }
        }

        private static RawSecurityDescriptor CopySecurityDescriptor(IntPtr descriptor)
        {
            if (descriptor == IntPtr.Zero) throw new UnauthorizedAccessException("安全描述符为空");
            uint length = GetSecurityDescriptorLength(descriptor);
            if (length == 0 || length > int.MaxValue)
                throw new UnauthorizedAccessException("安全描述符长度无效");
            var bytes = new byte[(int)length];
            Marshal.Copy(descriptor, bytes, 0, bytes.Length);
            return new RawSecurityDescriptor(bytes, 0);
        }

        private static bool ValidateNoUntrustedWrite(
            RawSecurityDescriptor descriptor, bool skipInheritOnly, bool allowTrustedInstaller, out string reason)
        {
            reason = "";
            RawAcl dacl = descriptor != null ? descriptor.DiscretionaryAcl : null;
            if (dacl == null)
            {
                reason = "DACL 缺失";
                return false;
            }

            for (int i = 0; i < dacl.Count; i++)
            {
                var ace = dacl[i] as QualifiedAce;
                if (ace == null) continue;
                if (ace.AceQualifier != AceQualifier.AccessAllowed) continue;
                if (skipInheritOnly && (ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
                if ((ace.AccessMask & WriteRightsMask) == 0) continue;
                if (IsSystemOrAdmins(ace.SecurityIdentifier)) continue;
                if (allowTrustedInstaller && IsTrustedInstaller(ace.SecurityIdentifier)) continue;
                string sid = ace.SecurityIdentifier != null ? ace.SecurityIdentifier.Value : "未知";
                reason = "非 SYSTEM/Administrators SID 拥有写权限: " + sid;
                return false;
            }
            return true;
        }

        private static bool OnlyTrustedAdminAllowAces(RawSecurityDescriptor descriptor, out string reason)
        {
            reason = "";
            RawAcl dacl = descriptor != null ? descriptor.DiscretionaryAcl : null;
            if (dacl == null)
            {
                reason = "DACL 缺失";
                return false;
            }
            for (int i = 0; i < dacl.Count; i++)
            {
                var ace = dacl[i] as QualifiedAce;
                if (ace == null) continue;
                if (ace.AceQualifier != AceQualifier.AccessAllowed) continue;
                if (IsSystemOrAdmins(ace.SecurityIdentifier)) continue;
                string sid = ace.SecurityIdentifier != null ? ace.SecurityIdentifier.Value : "未知";
                reason = "DACL 含非管理员 Allow ACE: " + sid;
                return false;
            }
            return true;
        }

        private static bool HasFullControl(RawSecurityDescriptor descriptor, SecurityIdentifier sid)
        {
            RawAcl dacl = descriptor != null ? descriptor.DiscretionaryAcl : null;
            if (dacl == null || sid == null) return false;
            for (int i = 0; i < dacl.Count; i++)
            {
                var ace = dacl[i] as QualifiedAce;
                if (ace == null || ace.AceQualifier != AceQualifier.AccessAllowed) continue;
                if (ace.SecurityIdentifier == null || !ace.SecurityIdentifier.Equals(sid)) continue;
                if ((ace.AccessMask & FileAllAccess) == FileAllAccess ||
                    (ace.AccessMask & GenericAll) != 0)
                    return true;
            }
            return false;
        }

        private static bool IsSystemOrAdmins(SecurityIdentifier sid)
        {
            return sid != null && (sid.Equals(SystemSid) || sid.Equals(AdminsSid));
        }

        private static bool IsTrustedInstaller(SecurityIdentifier sid)
        {
            return sid != null && sid.Equals(TrustedInstallerSid);
        }

        private static bool IsTrustedInstallOwner(SecurityIdentifier sid)
        {
            return IsSystemOrAdmins(sid) || IsTrustedInstaller(sid);
        }

        private static bool IsLocalDrivePath(string fullPath)
        {
            if (string.IsNullOrEmpty(fullPath) || fullPath.Length < 3) return false;
            if (!char.IsLetter(fullPath[0]) || fullPath[1] != ':' || fullPath[2] != '\\') return false;
            return true;
        }

        private static string NormalizeLocalPath(string path)
        {
            if (path.IndexOf('\0') >= 0) throw new ArgumentException("路径包含非法字符");
            string full = Path.GetFullPath(path);
            if (!IsLocalDrivePath(full)) throw new ArgumentException("仅支持本地盘符路径");
            string trimmed = full.Length > 3 ? full.TrimEnd('\\') : full;
            if (trimmed.IndexOf(':', 2) >= 0) throw new ArgumentException("路径包含非法冒号");
            if (HasUnsafePathSegment(trimmed)) throw new ArgumentException("路径包含非法路径段");
            return trimmed;
        }

        private static bool HasUnsafePathSegment(string fullPath)
        {
            if (fullPath == null || fullPath.Length <= 3) return false;
            string[] parts = fullPath.Substring(3).Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                string part = parts[i];
                if (part == "." || part == "..") return true;
                if (part.Length > 0 && (part[part.Length - 1] == '.' || part[part.Length - 1] == ' '))
                    return true;
            }
            return false;
        }

        private static bool TryGetTrustedRoot(string fullPath, out string trustedRoot)
        {
            trustedRoot = null;
            var roots = new List<string>();
            AddRoot(roots, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
            AddRoot(roots, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
            AddRoot(roots, Environment.GetFolderPath(Environment.SpecialFolder.Windows));
            AddRoot(roots, Environment.GetEnvironmentVariable("ProgramW6432"));
            AddRoot(roots, Environment.GetEnvironmentVariable("SystemRoot"));

            foreach (string rootPath in roots)
            {
                string root;
                try { root = Path.GetFullPath(rootPath).TrimEnd('\\'); }
                catch { continue; }
                if (root.Length < 3) continue;
                if (IsSameOrUnder(fullPath, root))
                {
                    trustedRoot = root;
                    return true;
                }
            }
            return false;
        }

        private static bool IsSameOrUnder(string path, string root)
        {
            if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(root)) return false;
            if (string.Equals(path, root, StringComparison.OrdinalIgnoreCase)) return true;
            return path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase);
        }

        private static void AddRoot(List<string> roots, string root)
        {
            if (string.IsNullOrWhiteSpace(root)) return;
            roots.Add(root);
        }

        private static List<string> GetPathComponents(string fullPath)
        {
            var components = new List<string>();
            string root = fullPath.Substring(0, 3);
            components.Add(root);
            string rest = fullPath.Substring(3);
            string current = root;
            string[] parts = rest.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < parts.Length; i++)
            {
                current = Path.Combine(current, parts[i]);
                components.Add(current);
            }
            return components;
        }
    }
}
