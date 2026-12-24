#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <string>
#include <vector>
#include <cstdio>
#include <cstring>
#include <stdexcept>

// 将实际 Provider 的文件与事件操作重定向到临时目录，绝不接触已安装组件、
// 用户凭据或 LogonUI；认证结果由测试显式调用 ReportResult 注入。
// 测试要求以提升后的管理员会话运行：临时目录与 IPC 文件属主为
// BUILTIN\Administrators、DACL 仅 SYSTEM/Administrators，并走真实生产校验。
static std::wstring testRoot;
static DWORD testConsole = 0xFFFFFFFF;
static bool failStopEvent = false;
static bool failWorkerStart = false;
static LONG failWorkerWait = 0;
static LONG mouseDowns = 0;
static ULONGLONG testUptime = 0;
static ULONGLONG testFileTime = 0;
static int workerStarts = 0;
static HANDLE testWorker = nullptr;

static HANDLE RawCreateFile(const std::wstring& path, DWORD access, DWORD share,
    LPSECURITY_ATTRIBUTES sa, DWORD disposition, DWORD flags)
{
    return CreateFileW(path.c_str(), access, share, sa, disposition, flags, nullptr);
}
static BOOL RawDeleteFile(const std::wstring& path) { return DeleteFileW(path.c_str()); }
static DWORD RawGetAttributes(const std::wstring& path) { return GetFileAttributesW(path.c_str()); }

static std::wstring Redirect(const wchar_t* path)
{
    if (!path) return testRoot;
    std::wstring value(path);
    if (value == L"C:\\ProgramData\\UnlockServer" || value == L"C:\\ProgramData\\UnlockServer\\")
        return testRoot;
    const wchar_t* name = wcsrchr(path, L'\\');
    return testRoot + L"\\" + (name ? name + 1 : path);
}
static std::wstring Redirect(const std::wstring& path) { return Redirect(path.c_str()); }
static HANDLE TestCreateFile(const wchar_t* path, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
    DWORD disposition, DWORD flags, HANDLE templateFile)
{
    return CreateFileW(Redirect(path).c_str(), access, share, sa, disposition, flags, templateFile);
}
static BOOL TestDeleteFile(const wchar_t* path) { return DeleteFileW(Redirect(path).c_str()); }
static HANDLE TestCreateEvent(LPSECURITY_ATTRIBUTES sa, BOOL manual, BOOL initial, const wchar_t* name)
{
    if (!name && failStopEvent)
    {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    auto testName = L"Local\\UnlockServer.ProtocolTest." + std::to_wstring(GetCurrentProcessId());
    return CreateEventW(sa, manual, initial, name ? testName.c_str() : nullptr);
}
static HANDLE TestCreateThread(LPSECURITY_ATTRIBUTES security, SIZE_T stackSize, LPTHREAD_START_ROUTINE start,
    LPVOID argument, DWORD flags, LPDWORD id)
{
    ++workerStarts;
    if (failWorkerStart)
    {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    HANDLE thread = CreateThread(security, stackSize, start, argument, flags, id);
    if (thread)
        DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &testWorker, 0, FALSE, DUPLICATE_SAME_ACCESS);
    return thread;
}
static DWORD TestWait(DWORD count, const HANDLE* handles, BOOL waitAll, DWORD timeout)
{
    if (InterlockedExchange(&failWorkerWait, 0))
        return WAIT_FAILED;
    return WaitForMultipleObjects(count, handles, waitAll, timeout);
}
// Worker notification tests must never touch the real lock desktop or send input.
static HDESK TestOpenInputDesktop(DWORD, BOOL, ACCESS_MASK) { return nullptr; }
static HDESK TestOpenDesktop(LPCWSTR, DWORD, BOOL, ACCESS_MASK) { return nullptr; }
static BOOL TestEnumWindows(WNDENUMPROC, LPARAM) { return TRUE; }
static BOOL TestEnumDesktopWindows(HDESK, WNDENUMPROC, LPARAM) { return TRUE; }
static UINT TestSendInput(UINT count, LPINPUT input, int)
{
    for (UINT i = 0; i < count; ++i)
    {
        if (input[i].type == INPUT_MOUSE && (input[i].mi.dwFlags & MOUSEEVENTF_LEFTDOWN))
            InterlockedIncrement(&mouseDowns);
    }
    return count;
}
static DWORD TestConsoleId() { return testConsole; }
static ULONGLONG TestTickCount64() { return testUptime ? testUptime : GetTickCount64(); }
static void TestSystemTimeAsFileTime(FILETIME* time)
{
    if (!testFileTime)
    {
        GetSystemTimeAsFileTime(time);
        return;
    }
    ULARGE_INTEGER ticks;
    ticks.QuadPart = testFileTime;
    time->dwLowDateTime = ticks.LowPart;
    time->dwHighDateTime = ticks.HighPart;
}

static bool CreateJunction(const std::wstring& link, const std::wstring& target)
{
    if (!CreateDirectoryW(target.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) return false;
    std::wstring cmd = L"cmd.exe /c mklink /J \"" + link + L"\" \"" + target + L"\"";
    std::vector<wchar_t> mutableCmd(cmd.begin(), cmd.end());
    mutableCmd.push_back(0);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(nullptr, mutableCmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
        nullptr, nullptr, &si, &pi))
        return false;
    WaitForSingleObject(pi.hProcess, 5000);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    DWORD attrs = GetFileAttributesW(link.c_str());
    return code == 0 && attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

#define CreateFileW TestCreateFile
#define DeleteFileW TestDeleteFile
#define CreateEventW TestCreateEvent
#define CreateThread TestCreateThread
#define WaitForMultipleObjects TestWait
#define OpenInputDesktop TestOpenInputDesktop
#define OpenDesktopW TestOpenDesktop
#define EnumWindows TestEnumWindows
#define EnumDesktopWindows TestEnumDesktopWindows
#define SendInput TestSendInput
#define WTSGetActiveConsoleSessionId TestConsoleId
#define GetTickCount64 TestTickCount64
#define GetSystemTimeAsFileTime TestSystemTimeAsFileTime
#include "../../UnlockServer.Provider/Provider.cpp"
#undef GetTickCount64
#undef GetSystemTimeAsFileTime

static void Check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
    printf("PASS %s\n", message);
}

static bool EnablePrivilege(const wchar_t* name)
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    LUID luid = {};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid))
    {
        TOKEN_PRIVILEGES tp = {};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        if (AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr))
            ok = GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}

static bool IsElevatedAdmin()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation = {};
    DWORD size = 0;
    bool elevated = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
        elevation.TokenIsElevated != 0;
    CloseHandle(token);
    if (!elevated) return false;
    PSID admins = nullptr;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    BOOL member = FALSE;
    if (!AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0, &admins))
        return false;
    BOOL checked = CheckTokenMembership(nullptr, admins, &member);
    FreeSid(admins);
    return checked && member;
}

static bool EnsureTrustedAdminOwner(const std::wstring& path)
{
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    DWORD err = GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        &owner, nullptr, nullptr, nullptr, &sd);
    bool alreadyTrusted = err == ERROR_SUCCESS && IsTrustedAdminSid(owner);
    if (sd) LocalFree(sd);
    if (err != ERROR_SUCCESS) return false;
    if (alreadyTrusted) return true;
    PSID admins = nullptr;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (!AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0, &admins))
        return false;
    std::vector<wchar_t> mutablePath(path.begin(), path.end());
    mutablePath.push_back(0);
    err = SetNamedSecurityInfoW(mutablePath.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        admins, nullptr, nullptr, nullptr);
    FreeSid(admins);
    return err == ERROR_SUCCESS;
}

static bool ApplyExplicitDaclWithAdminOwner(const std::wstring& path, const wchar_t* sddl, bool setOwnerAdmin)
{
    if (setOwnerAdmin && !EnsureTrustedAdminOwner(path)) return false;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr))
        return false;
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL dacl = nullptr;
    bool ok = GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present && dacl;
    DWORD err = ERROR_INVALID_SECURITY_DESCR;
    if (ok)
    {
        std::vector<wchar_t> mutablePath(path.begin(), path.end());
        mutablePath.push_back(0);
        err = SetNamedSecurityInfoW(mutablePath.data(), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, dacl, nullptr);
    }
    if (sd) LocalFree(sd);
    return ok && err == ERROR_SUCCESS;
}

static bool ApplyAdminOnlySecurity(const std::wstring& path, bool directory, bool setOwnerAdmin)
{
    const wchar_t* sddl = directory
        ? L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        : L"D:P(A;;FA;;;SY)(A;;FA;;;BA)";
    return ApplyExplicitDaclWithAdminOwner(path, sddl, setOwnerAdmin);
}

static bool SetFileOwnerToCurrentUser(const std::wstring& actualPath)
{
    std::wstring sidText;
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    bool haveSid = false;
    if (size)
    {
        std::vector<BYTE> buffer(size);
        if (GetTokenInformation(token, TokenUser, buffer.data(), size, &size))
        {
            auto* user = (TOKEN_USER*)buffer.data();
            LPWSTR text = nullptr;
            if (ConvertSidToStringSidW(user->User.Sid, &text) && text)
            {
                sidText = text;
                LocalFree(text);
                haveSid = true;
            }
        }
    }
    CloseHandle(token);
    if (!haveSid) return false;
    PSID sid = nullptr;
    if (!ConvertStringSidToSidW(sidText.c_str(), &sid) || !sid) return false;
    std::vector<wchar_t> mutablePath(actualPath.begin(), actualPath.end());
    mutablePath.push_back(0);
    DWORD err = SetNamedSecurityInfoW(mutablePath.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
        sid, nullptr, nullptr, nullptr);
    LocalFree(sid);
    return err == ERROR_SUCCESS;
}

static bool ApplyUsersCreateFiles(const std::wstring& directory)
{
    if (!ApplyAdminOnlySecurity(directory, true, true)) return false;
    PSID users = nullptr;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    if (!AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS,
            0, 0, 0, 0, 0, 0, &users))
        return false;
    PACL oldDacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    DWORD err = GetNamedSecurityInfoW(directory.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        nullptr, nullptr, &oldDacl, nullptr, &sd);
    PACL newDacl = nullptr;
    if (err == ERROR_SUCCESS)
    {
        EXPLICIT_ACCESSW entry = {};
        entry.grfAccessPermissions = FILE_WRITE_DATA; // FILE_ADD_FILE / CreateFiles
        entry.grfAccessMode = GRANT_ACCESS;
        entry.grfInheritance = NO_INHERITANCE;
        entry.Trustee.TrusteeForm = TRUSTEE_IS_SID;
        entry.Trustee.ptstrName = (LPWSTR)users;
        err = SetEntriesInAclW(1, &entry, oldDacl, &newDacl);
    }
    if (sd) LocalFree(sd);
    if (err == ERROR_SUCCESS)
    {
        std::vector<wchar_t> mutablePath(directory.begin(), directory.end());
        mutablePath.push_back(0);
        err = SetNamedSecurityInfoW(mutablePath.data(), SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, newDacl, nullptr);
    }
    if (newDacl) LocalFree(newDacl);
    FreeSid(users);
    return err == ERROR_SUCCESS;
}

static bool WriteBytesRaw(const std::wstring& actualPath, const void* data, DWORD length)
{
    RawDeleteFile(actualPath);
    HANDLE h = RawCreateFile(actualPath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = length == 0 || WriteFile(h, data, length, &written, nullptr);
    if (ok && length != 0) ok = written == length;
    CloseHandle(h);
    return ok != FALSE;
}

static std::string ReadActual(const std::wstring& actualPath)
{
    HANDLE h = RawCreateFile(actualPath, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL);
    if (h == INVALID_HANDLE_VALUE) return "";
    char buffer[512] = {};
    DWORD read = 0;
    BOOL ok = ReadFile(h, buffer, sizeof(buffer) - 1, &read, nullptr);
    CloseHandle(h);
    if (!ok) return "";
    buffer[read] = 0;
    return buffer;
}

static bool WriteAdminOnlyFileActual(const std::wstring& actualPath, const char* text)
{
    if (!WriteBytesRaw(actualPath, text, (DWORD)strlen(text))) return false;
    return ApplyAdminOnlySecurity(actualPath, false, true);
}

// 现有测试辅助改为写管理员属主、仅 SYSTEM/Administrators DACL 的可信 IPC 文件。
static bool WriteTextFile(const wchar_t* path, const char* text)
{
    std::wstring actual = Redirect(path);
    RawDeleteFile(actual);
    return WriteTextFileSddl(path, text);
}

// 写属主为当前普通用户（非 SYSTEM/BUILTIN\Administrators）的不可信文件。
static bool WriteCurrentUserOwnedFile(const wchar_t* path, const char* text)
{
    std::wstring actual = Redirect(path);
    if (!WriteAdminOnlyFileActual(actual, text)) return false;
    return SetFileOwnerToCurrentUser(actual);
}

static void DeleteProviderFile(const std::wstring& path)
{
    RawDeleteFile(Redirect(path.c_str()));
}

static std::string Read(const std::wstring& path)
{
    char raw[256] = {};
    ReadUtf8File(path.c_str(), raw, sizeof(raw));
    return raw;
}

static std::wstring CurrentUserSid()
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return L"";
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &size);
    std::wstring result;
    if (size)
    {
        std::vector<BYTE> buffer(size);
        if (GetTokenInformation(token, TokenUser, buffer.data(), size, &size))
        {
            auto* user = (TOKEN_USER*)buffer.data();
            LPWSTR text = nullptr;
            if (ConvertSidToStringSidW(user->User.Sid, &text) && text)
            {
                result = text;
                LocalFree(text);
            }
        }
    }
    CloseHandle(token);
    return result;
}

static std::string NewTestNonce()
{
    char nonce[33] = {};
    Check(NewNonce32(nonce), "generate random 32-hex nonce");
    Check(IsLowerHexNonce32(nonce), "generated nonce is 32 lowercase hex");
    return nonce;
}

static std::string RequestText(unsigned long long ticks, const std::string& nonce)
{
    char raw[128] = {};
    sprintf_s(raw, "%llu|%s", ticks, nonce.c_str());
    return raw;
}

static void Request(unsigned long long ticks, const std::string& nonce)
{
    Check(WriteTextFile(kReqPath.c_str(), RequestText(ticks, nonce).c_str()), "write isolated request");
}

static bool ParseNonceAndTicks(const std::string& text, unsigned long long& ticks, char nonce[33])
{
    const size_t sep = text.find('|');
    if (sep == std::string::npos) return false;
    const size_t baseLength = sep + 1 + 32;
    if (text.size() != baseLength && text.size() != baseLength + 1 + 38) return false;
    if (text.size() > baseLength && text[baseLength] != '|') return false;
    if (!ReadNonceToken(text.substr(0, baseLength).c_str(), nonce)) return false;
    char* end = nullptr;
    ticks = _strtoui64(text.c_str(), &end, 10);
    return end == text.c_str() + sep && ticks > 0;
}

static bool DaclOnlyAdminAllowAces(PACL dacl)
{
    if (!dacl) return false;
    ACL_SIZE_INFORMATION info = {};
    if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation)) return false;
    for (DWORD i = 0; i < info.AceCount; i++)
    {
        void* raw = nullptr;
        if (!GetAce(dacl, i, &raw) || !raw) return false;
        const ACE_HEADER* header = (const ACE_HEADER*)raw;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
        const ACCESS_ALLOWED_ACE* ace = (const ACCESS_ALLOWED_ACE*)raw;
        if (!IsTrustedAdminSid((PSID)&ace->SidStart)) return false;
    }
    return info.AceCount > 0;
}

static bool FileDaclOnlyAdmin(const std::wstring& actualPath)
{
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    DWORD err = GetNamedSecurityInfoW(actualPath.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        nullptr, nullptr, &dacl, nullptr, &sd);
    bool ok = false;
    if (err == ERROR_SUCCESS && sd)
    {
        SECURITY_DESCRIPTOR_CONTROL control = 0;
        DWORD revision = 0;
        ok = GetSecurityDescriptorControl(sd, &control, &revision) &&
            (control & SE_DACL_PROTECTED) != 0 && DaclOnlyAdminAllowAces(dacl);
    }
    if (sd) LocalFree(sd);
    return ok;
}

static bool FileDaclProtectedAndAdminWritesOnly(const std::wstring& actualPath)
{
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    DWORD err = GetNamedSecurityInfoW(actualPath.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
        nullptr, nullptr, &dacl, nullptr, &sd);
    bool ok = false;
    if (err == ERROR_SUCCESS && sd)
    {
        SECURITY_DESCRIPTOR_CONTROL control = 0;
        DWORD revision = 0;
        ok = GetSecurityDescriptorControl(sd, &control, &revision) &&
            (control & SE_DACL_PROTECTED) != 0 && DaclAllowsOnlyAdminWrites(dacl);
    }
    if (sd) LocalFree(sd);
    return ok;
}

static bool EventDaclOnlyAdmin(PACL dacl)
{
    if (!dacl) return false;
    ACL_SIZE_INFORMATION info = {};
    if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation)) return false;
    for (DWORD i = 0; i < info.AceCount; i++)
    {
        void* raw = nullptr;
        if (!GetAce(dacl, i, &raw) || !raw) return false;
        const ACE_HEADER* header = (const ACE_HEADER*)raw;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
        const ACCESS_ALLOWED_ACE* ace = (const ACCESS_ALLOWED_ACE*)raw;
        if (!IsTrustedAdminSid((PSID)&ace->SidStart)) return false;
        if ((ace->Mask & (GENERIC_ALL | EVENT_ALL_ACCESS)) == 0) return false;
    }
    return info.AceCount > 0;
}

static BYTE testEntropy[32] = {};
static std::wstring EntropyFilePath() { return testRoot + L"\\cred.entropy"; }
static std::wstring CredFilePath() { return testRoot + L"\\local.cred"; }
static void WriteEntropyFile(const BYTE* data, DWORD len)
{
    Check(WriteBytesRaw(EntropyFilePath(), data, len), "write synthetic credential entropy in temp directory");
    Check(ApplyAdminOnlySecurity(EntropyFilePath(), false, true), "entropy file is admin-owned admin-only");
}
static void DeleteEntropyFile()
{
    DeleteProviderFile(kCredEntropyPath);
    RawDeleteFile(EntropyFilePath());
}
static void TruncateCredentialFile()
{
    std::wstring path = CredFilePath();
    HANDLE file = RawCreateFile(path, GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL);
    Check(file != INVALID_HANDLE_VALUE, "open synthetic credential for truncation");
    LARGE_INTEGER sz = {};
    bool ok = GetFileSizeEx(file, &sz) && sz.QuadPart > 4;
    std::vector<BYTE> raw;
    if (ok)
    {
        raw.resize((size_t)sz.QuadPart);
        DWORD read = 0;
        ok = ReadFile(file, raw.data(), (DWORD)raw.size(), &read, nullptr) && read == raw.size();
    }
    CloseHandle(file);
    Check(ok, "read synthetic credential for truncation");
    file = RawCreateFile(path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL);
    DWORD written = 0;
    DWORD half = (DWORD)raw.size() / 2;
    ok = file != INVALID_HANDLE_VALUE && WriteFile(file, raw.data(), half, &written, nullptr) && written == half;
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    Check(ok, "truncate synthetic credential blob");
}
static void SaveDummyCredential(const wchar_t* sidOverride = nullptr, const char* username = "ProtocolTestUser")
{
    std::wstring sid = sidOverride ? std::wstring(sidOverride) : CurrentUserSid();
    char sidUtf8[128] = {};
    WideCharToMultiByte(CP_UTF8, 0, sid.c_str(), -1, sidUtf8, sizeof(sidUtf8), nullptr, nullptr);
    std::string value = std::string(".\n") + username + "\nNotARealPassword\n" + sidUtf8;
    DATA_BLOB input = { (DWORD)value.size(), (BYTE*)value.data() }, entropy = { 32, testEntropy }, encrypted = {};
    Check(CryptProtectData(&input, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE, &encrypted) != FALSE,
        "protect synthetic test data with entropy");
    WriteEntropyFile(testEntropy, 32);
    Check(WriteBytesRaw(CredFilePath(), encrypted.pbData, encrypted.cbData), "save synthetic credentials in temp directory");
    Check(ApplyAdminOnlySecurity(CredFilePath(), false, true), "credential file is admin-owned admin-only");
    LocalFree(encrypted.pbData);
}

static void CheckClickRetryTimeout()
{
    testConsole = CurrentSessionId();
    Check(WriteNowFile() && HintCode() == 3, "first click records its own waiting state");
    std::string firstNow = Read(kNowPath);
    unsigned long long ticks = 0;
    char firstNonce[33] = {};
    Check(ParseNonceAndTicks(firstNow, ticks, firstNonce), "click now file carries ticks and nonce");
    Check(WriteNowFile(), "retry publishes a second click");
    std::string secondNow = Read(kNowPath);
    char secondNonce[33] = {};
    Check(ParseNonceAndTicks(secondNow, ticks, secondNonce), "retry now file carries ticks and nonce");
    Check(strcmp(firstNonce, secondNonce) != 0, "retry uses a fresh nonce");
    DeleteProviderFile(kNowPath);
    DeleteProviderFile(kHintPath);

    const char* waiting = "waiting|10000|{11111111-1111-1111-1111-111111111111}";
    Check(WriteTextFile(kHintPath.c_str(), waiting), "write click waiting hint fixture");
    testUptime = 34000;
    Check(HintCode() == 3, "click waiting hint stays pending before its deadline");
    testUptime = 35000;
    Check(HintCode() == 4, "click waiting hint times out at its own deadline");
    testUptime = 0;
    DeleteProviderFile(kHintPath);
}

static void CheckCountdownLastSecond()
{
    testFileTime = 100000000;
    const auto expiry = std::to_string(NowDotNetTicks() + 9000000);
    Check(WriteTextFile(kWarnPath.c_str(), expiry.c_str()), "write isolated subsecond countdown");
    int seconds = 0;
    Check(GetWarnRemain(&seconds) && seconds == 1, "countdown remains visible during its final second");
    testFileTime += 9000000;
    Check(!GetWarnRemain(&seconds) && seconds == 0, "countdown disappears at expiry");

    const auto tagged = std::to_string(NowDotNetTicks() + 20000000) + "|10000|12000";
    Check(WriteTextFile(kWarnPath.c_str(), tagged.c_str()), "write isolated monotonic countdown");
    testUptime = 10500;
    testFileTime += 36000000000;
    Check(GetWarnRemain(&seconds) && seconds == 2, "a wall clock jump forward cannot expire a countdown");
    testFileTime = 100000000;
    testUptime = 11999;
    Check(GetWarnRemain(&seconds) && seconds == 1, "a wall clock jump backward cannot extend a countdown");
    testUptime = 12000;
    Check(!GetWarnRemain(&seconds) && seconds == 0, "a monotonic countdown expires on schedule");
    testUptime = 9999;
    Check(!GetWarnRemain(&seconds), "a countdown created later in a previous uptime is ignored");
    testUptime = 0;
    testFileTime = 0;
    DeleteProviderFile(kWarnPath);
}

class TestUser : public ICredentialProviderUser
{
public:
    TestUser(const wchar_t* username, const wchar_t* sid) : _name(QualifiedAccount(L".", username)), _sid(sid) {}
    IFACEMETHODIMP QueryInterface(REFIID, void**) { return E_NOINTERFACE; }
    IFACEMETHODIMP_(ULONG) AddRef() { return 1; }
    IFACEMETHODIMP_(ULONG) Release() { return 1; }
    IFACEMETHODIMP GetSid(LPWSTR* sid) { return SHStrDupW(_sid, sid); }
    IFACEMETHODIMP GetProviderID(GUID*) { return E_NOTIMPL; }
    IFACEMETHODIMP GetStringValue(REFPROPERTYKEY key, LPWSTR* value)
    {
        *value = nullptr;
        return IsEqualPropertyKey(key, PKEY_Identity_QualifiedUserName) ? SHStrDupW(_name.c_str(), value) : E_NOTIMPL;
    }
    IFACEMETHODIMP GetValue(REFPROPERTYKEY, PROPVARIANT*) { return E_NOTIMPL; }

private:
    std::wstring _name;
    const wchar_t* _sid;
};

class TestUserArray : public ICredentialProviderUserArray
{
public:
    TestUserArray(TestUser& first, TestUser* second) : _users{ &first, second } {}
    IFACEMETHODIMP QueryInterface(REFIID, void**) { return E_NOINTERFACE; }
    IFACEMETHODIMP_(ULONG) AddRef() { return 1; }
    IFACEMETHODIMP_(ULONG) Release() { return 1; }
    IFACEMETHODIMP SetProviderFilter(REFGUID) { return E_NOTIMPL; }
    IFACEMETHODIMP GetAccountOptions(CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS*) { return E_NOTIMPL; }
    IFACEMETHODIMP GetCount(DWORD* count) { *count = _users[1] ? 2 : 1; return S_OK; }
    IFACEMETHODIMP GetAt(DWORD index, ICredentialProviderUser** user)
    {
        *user = index < ARRAYSIZE(_users) ? _users[index] : nullptr;
        return *user ? S_OK : E_INVALIDARG;
    }

private:
    TestUser* _users[2];
};

static void CheckAccountAssociation()
{
    TestUser other(L"OtherSyntheticUser", L"S-1-5-21-1-2-3-1001");
    const wchar_t* configuredSid = L"S-1-5-21-1-2-3-1002";
    TestUser configured(L"ProtocolTestUser", configuredSid);
    TestUserArray both(other, &configured);
    SaveDummyCredential(L"S-1-5-21-1-2-3-1001");
    auto* provider = new UnlockProvider();
    Check(SUCCEEDED(provider->SetUsageScenario(CPUS_UNLOCK_WORKSTATION, 0)), "create test provider");
    provider->SetUserArray(&both);
    ICredentialProviderCredential* credential = nullptr;
    Check(SUCCEEDED(provider->GetCredentialAt(0, &credential)), "configured account has a credential tile");
    ICredentialProviderCredential2* tile = nullptr;
    Check(SUCCEEDED(credential->QueryInterface(IID_ICredentialProviderCredential2, (void**)&tile)),
        "credential exposes account association");
    PWSTR sid = nullptr;
    Check(SUCCEEDED(tile->GetUserSid(&sid)) && sid && wcscmp(sid, configuredSid) == 0,
        "tile matches configured account even when another user is first and the stored SID is stale");
    CoTaskMemFree(sid);

    std::string nonce = NewTestNonce();
    Request(NowDotNetTicks(), nonce);
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response;
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION data = {};
    CREDENTIAL_PROVIDER_STATUS_ICON icon;
    PWSTR text = nullptr;
    tile->GetSerialization(&response, &data, &text, &icon);
    Check(response == CPGSR_RETURN_CREDENTIAL_FINISHED && data.rgbSerialization,
        "a matching account can serialize the existing authorized request");
    SecureZeroMemory(data.rgbSerialization, data.cbSerialization);
    CoTaskMemFree(data.rgbSerialization);
    tile->ReportResult(0, 0, &text, &icon);

    SaveDummyCredential(nullptr, "OtherSyntheticUser");
    nonce = NewTestNonce();
    Request(NowDotNetTicks(), nonce);
    tile->GetSerialization(&response, &data, &text, &icon);
    Check(!data.rgbSerialization && Read(kResultPath) == nonce + "|fail",
        "a configuration change cannot reuse a tile associated with a different account");
    if (text) CoTaskMemFree(text);

    SaveDummyCredential();
    TestUserArray otherOnly(other, nullptr);
    provider->SetUserArray(&otherOnly);
    DWORD count = 1, selected = 0;
    BOOL autoLogon = TRUE;
    provider->GetCredentialCount(&count, &selected, &autoLogon);
    Check(count == 0 && !autoLogon, "no tile is offered for an unrelated listed account");
    tile->Release();
    credential->Release();
    provider->Release();
}

int wmain(int argc, wchar_t** argv)
{
    if (argc != 2) return 2;
    if (!IsElevatedAdmin())
    {
        fprintf(stderr, "Provider protocol tests require an elevated administrator session.\n");
        return 1;
    }
    EnablePrivilege(SE_RESTORE_NAME);
    EnablePrivilege(SE_TAKE_OWNERSHIP_NAME);
    testRoot = argv[1];
    CreateDirectoryW(testRoot.c_str(), nullptr);
    try
    {
        Check(ApplyAdminOnlySecurity(testRoot, true, true), "test root is admin-owned and admin-only");
        Check(IsTrustedIpcDirectory(testRoot), "admin-only temp directory passes trust validation");
        testConsole = CurrentSessionId();
        for (int i = 0; i < 32; i++) testEntropy[i] = (BYTE)(0x40 + i);
        Check(kReqPath.find(L"unlock." + std::to_wstring(CurrentSessionId()) + L".req") != std::wstring::npos,
            "Provider path includes its own session");

        Check(WriteNowFile(), "console click writes session-scoped request");
        std::string nowText = Read(kNowPath);
        unsigned long long nowTicks = 0;
        char nowNonce[33] = {};
        Check(!nowText.empty() && ParseNonceAndTicks(nowText, nowTicks, nowNonce),
            "console click writes ticks|nonce now file");
        Check(nowTicks > 0 && nowTicks <= NowDotNetTicks() + 10000000ULL, "now timestamp is current");
        Check(IsTrustedIpcFile(kNowPath), "now file is admin-only trusted");
        Check(IsTrustedIpcFile(kHintPath), "hint file is admin-only trusted");
        Check(FileDaclOnlyAdmin(Redirect(kNowPath)), "now file DACL grants only SYSTEM/Administrators");
        Check(HintCode() == 3, "console click shows waiting state");
        DeleteProviderFile(kNowPath);
        testConsole = CurrentSessionId() + 10;
        Check(!WriteNowFile() && Read(kNowPath).empty(), "remote lock screen cannot request console login");
        testConsole = CurrentSessionId();

        auto* cred = new UnlockCredential();
        cred->RuntimeClassInitialize(CPUS_LOGON);
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response;
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION data = {};
        PWSTR text = nullptr;
        CREDENTIAL_PROVIDER_STATUS_ICON icon;
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_NO_CREDENTIAL_NOT_FINISHED && !data.rgbSerialization,
            "selecting tile without Bluetooth-authorized request submits nothing");

        DeleteProviderFile(kReqPath);
        DeleteProviderFile(kResultPath);
        DeleteProviderFile(kPresencePath);
        g_presenceBlockedUntil = 0;

        // 请求格式与时间窗：严格 ticks|nonce32hex，拒绝旧格式/非法 nonce/过期/过远未来。
        std::string probeNonce = NewTestNonce();
        Request(NowDotNetTicks() - 21ULL * 10000000ULL, probeNonce);
        Check(!IsUnlockRequested(), "expired requests rejected");
        Request(NowDotNetTicks() + 2ULL * 10000000ULL, probeNonce);
        Check(!IsUnlockRequested(), "future requests beyond tolerance rejected");
        Request(NowDotNetTicks(), probeNonce);
        Check(IsUnlockRequested(), "fresh ticks|nonce request accepted");
        unsigned long long tickNow = NowDotNetTicks();
        Request(tickNow + 5000000ULL, probeNonce); // +0.5s
        Check(IsUnlockRequested(), "future request within one second tolerance accepted");
        char parsedNonce[33] = {};
        Check(ReadNonceToken(RequestText(tickNow, probeNonce).c_str(), parsedNonce) &&
            strcmp(parsedNonce, probeNonce.c_str()) == 0, "ReadNonceToken parses valid ticks|nonce");
        for (const char* invalid : {
            "12345", "12345|", "|0123456789abcdef0123456789abcdef",
            "12345|0123456789abcdef0123456789abcde",
            "12345|0123456789abcdef0123456789abcdef0",
            "12345|0123456789ABCDEF0123456789ABCDEF",
            "12345|0123456789abcdef0123456789abcdeg",
            "12345|0123456789abcdef0123456789abcdef|extra",
            "abc|0123456789abcdef0123456789abcdef",
            "-1|0123456789abcdef0123456789abcdef" })
        {
            Request(NowDotNetTicks(), probeNonce);
            Check(WriteTextFile(kReqPath.c_str(), invalid), "write invalid trusted request fixture");
            Check(!IsUnlockRequested(), "invalid request format rejected");
            char ignored[33] = {};
            Check(!ReadNonceToken(invalid, ignored), "ReadNonceToken rejects invalid format");
        }
        DeleteProviderFile(kReqPath);

        SaveDummyCredential();
        std::string nonce = NewTestNonce();
        Request(NowDotNetTicks(), nonce);
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_RETURN_CREDENTIAL_FINISHED && data.rgbSerialization,
            "fresh authorized request serializes synthetic credentials");
        SecureZeroMemory(data.rgbSerialization, data.cbSerialization);
        CoTaskMemFree(data.rgbSerialization);
        Check(Read(kReqPath).empty() && Read(kResultPath) == nonce + "|submitted",
            "serialization consumes request and reports nonce-scoped submitted");
        cred->ReportResult((NTSTATUS)0xC000006D, 0, &text, &icon);
        Check(Read(kResultPath) == nonce + "|fail", "failed authentication acknowledges original nonce");
        if (text) CoTaskMemFree(text);
        nonce = NewTestNonce();
        Request(NowDotNetTicks(), nonce);
        cred->GetSerialization(&response, &data, &text, &icon);
        SecureZeroMemory(data.rgbSerialization, data.cbSerialization);
        CoTaskMemFree(data.rgbSerialization);
        cred->ReportResult(0, 0, &text, &icon);
        Check(Read(kResultPath) == nonce + "|ok", "successful authentication acknowledges original nonce");
        if (text) CoTaskMemFree(text);

        // 附加熵：错误/缺失/长度非法熵与截断 blob 均必须拒绝提交。
        auto expectRejected = [&](const char* message)
        {
            CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE r;
            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION d = {};
            PWSTR t = nullptr;
            CREDENTIAL_PROVIDER_STATUS_ICON ic;
            std::string rejectNonce = NewTestNonce();
            Request(NowDotNetTicks(), rejectNonce);
            cred->GetSerialization(&r, &d, &t, &ic);
            if (t) CoTaskMemFree(t);
            if (d.rgbSerialization)
            {
                SecureZeroMemory(d.rgbSerialization, d.cbSerialization);
                CoTaskMemFree(d.rgbSerialization);
            }
            Check(r == CPGSR_NO_CREDENTIAL_NOT_FINISHED && !d.rgbSerialization &&
                Read(kResultPath) == rejectNonce + "|fail", message);
            DeleteProviderFile(kReqPath);
        };

        SaveDummyCredential();
        BYTE wrongEntropy[32] = {};
        memcpy(wrongEntropy, testEntropy, sizeof(wrongEntropy));
        wrongEntropy[0] ^= 0xFF;
        WriteEntropyFile(wrongEntropy, 32);
        expectRejected("wrong credential entropy is rejected");

        SaveDummyCredential();
        DeleteEntropyFile();
        expectRejected("missing credential entropy is rejected");

        SaveDummyCredential();
        WriteEntropyFile(testEntropy, 31);
        expectRejected("31-byte credential entropy is rejected");
        WriteEntropyFile(testEntropy, 33);
        expectRejected("33-byte credential entropy is rejected");
        BYTE oversizedEntropy[65] = {};
        memcpy(oversizedEntropy, testEntropy, 32);
        WriteEntropyFile(oversizedEntropy, 65);
        expectRejected("oversized credential entropy is rejected");

        SaveDummyCredential();
        TruncateCredentialFile();
        expectRejected("truncated credential blob is rejected");

        // 正向管理员属主夹具 + 真实校验函数直接验证。
        SaveDummyCredential();
        Check(IsTrustedIpcFile(kCredPath), "admin-owned credential file accepted");
        Check(IsTrustedIpcFile(kCredEntropyPath), "admin-owned credential entropy accepted");

        // 反向：属主为当前普通用户 SID。
        SaveDummyCredential();
        Check(SetFileOwnerToCurrentUser(CredFilePath()), "make credential file current-user owned fixture");
        Check(!IsTrustedIpcFile(kCredPath), "real trust check rejects current-user-owned credential file");
        wchar_t d[256], u[256], p[256], s[256];
        Check(!DpapiUnprotectFile(kCredPath.c_str(), d, u, p, s, 256),
            "credential unprotect rejects current-user-owned credential file");
        SaveDummyCredential();
        Check(SetFileOwnerToCurrentUser(EntropyFilePath()), "make credential entropy current-user owned fixture");
        Check(!IsTrustedIpcFile(kCredEntropyPath), "real trust check rejects current-user-owned credential entropy");
        BYTE readEntropy[32] = {};
        Check(!ReadCredentialEntropy(kCredEntropyPath.c_str(), readEntropy),
            "credential entropy reader rejects current-user-owned entropy");
        SaveDummyCredential();
        Check(ReadCredentialEntropy(kCredEntropyPath.c_str(), readEntropy) &&
            memcmp(readEntropy, testEntropy, sizeof(readEntropy)) == 0,
            "credential entropy is read from isolated admin-only test file");
        SaveDummyCredential();
        DeleteEntropyFile();
        Check(!ReadCredentialEntropy(kCredEntropyPath.c_str(), readEntropy),
            "missing credential entropy is rejected by reader");
        SaveDummyCredential();

        DeleteEntropyFile();
        std::wstring entropyTarget = testRoot + L"\\entropy-reparse-target";
        Check(CreateJunction(EntropyFilePath(), entropyTarget), "create entropy reparse junction");
        Check(!ReadCredentialEntropy(kCredEntropyPath.c_str(), readEntropy),
            "reparse-point credential entropy is rejected by reader");
        Check(!IsTrustedIpcFile(kCredEntropyPath),
            "real trust check rejects reparse-point credential entropy");
        RemoveDirectoryW(EntropyFilePath().c_str());
        RemoveDirectoryW(entropyTarget.c_str());
        SaveDummyCredential();

        RawDeleteFile(CredFilePath());
        std::wstring credLink = testRoot + L"\\local.cred";
        std::wstring credTarget = testRoot + L"\\cred-reparse-target";
        Check(CreateJunction(credLink, credTarget), "create credential reparse junction");
        Check(!IsTrustedIpcFile(kCredPath),
            "real trust check rejects reparse-point credential file");
        Check(!DpapiUnprotectFile(kCredPath.c_str(), d, u, p, s, 256),
            "credential unprotect rejects reparse-point credential file");
        RemoveDirectoryW(credLink.c_str());
        RemoveDirectoryW(credTarget.c_str());
        SaveDummyCredential();

        // 旧版 provider.log（含 OW 写 ACE）在打开时收紧 DACL；不可信属主日志拒绝写入。
        std::wstring logActual = Redirect(kLogPath);
        RawDeleteFile(logActual);
        std::string legacyLog = "legacy log line\r\n";
        Check(WriteBytesRaw(logActual, legacyLog.data(), (DWORD)legacyLog.size()),
            "write legacy provider.log fixture");
        Check(ApplyExplicitDaclWithAdminOwner(logActual,
            L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;AU)", true),
            "legacy provider.log fixture has admin owner and old OW ACE");
        Check(!IsTrustedIpcFile(kLogPath), "legacy provider.log with OW ACE rejected before migration");
        ProvLog("legacy migration probe");
        std::string migratedLog = ReadActual(logActual);
        Check(migratedLog.find("legacy log line") != std::string::npos &&
            migratedLog.find("legacy migration probe") != std::string::npos,
            "ProvLog appends to legacy provider.log after tightening");
        Check(IsTrustedIpcFile(kLogPath), "ProvLog tightens legacy provider.log to trusted admin-only DACL");
        Check(FileDaclProtectedAndAdminWritesOnly(logActual),
            "tightened provider.log DACL is protected and has no non-admin write ACE");
        Check(FileDaclOnlyAdmin(logActual),
            "tightened provider.log DACL grants only SYSTEM/Administrators (legacy AU read removed)");

        RawDeleteFile(logActual);
        std::string untrustedLog = "untrusted log content\r\n";
        Check(WriteBytesRaw(logActual, untrustedLog.data(), (DWORD)untrustedLog.size()),
            "write untrusted provider.log fixture");
        Check(ApplyExplicitDaclWithAdminOwner(logActual,
            L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;AU)", true) &&
            SetFileOwnerToCurrentUser(logActual),
            "legacy provider.log fixture owned by current user");
        Check(!IsTrustedIpcFile(kLogPath), "current-user-owned provider.log rejected");
        ProvLog("must not append to untrusted log");
        Check(ReadActual(logActual) == untrustedLog,
            "ProvLog refuses untrusted-owner provider.log without modifying it");
        RawDeleteFile(logActual);

        // IPC 反向信任矩阵：全部拒绝且不提交凭据。
        auto expectNoSubmit = [&](const char* message)
        {
            CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE r;
            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION empty = {};
            PWSTR t = nullptr;
            CREDENTIAL_PROVIDER_STATUS_ICON ic;
            cred->GetSerialization(&r, &empty, &t, &ic);
            if (t) CoTaskMemFree(t);
            bool submitted = empty.rgbSerialization != nullptr;
            if (submitted)
            {
                SecureZeroMemory(empty.rgbSerialization, empty.cbSerialization);
                CoTaskMemFree(empty.rgbSerialization);
            }
            Check(r == CPGSR_NO_CREDENTIAL_NOT_FINISHED && !submitted, message);
        };

        DeleteProviderFile(kReqPath);
        DeleteProviderFile(kPresencePath);
        DeleteProviderFile(kResultPath);
        SaveDummyCredential();

        std::string badReqNonce = NewTestNonce();
        std::string badReq = RequestText(NowDotNetTicks(), badReqNonce);
        Check(WriteCurrentUserOwnedFile(kReqPath.c_str(), badReq.c_str()),
            "write current-user-owned request fixture");
        Check(!IsTrustedIpcFile(kReqPath), "current-user-owned request file rejected");
        Check(!IsUnlockRequested(), "current-user-owned request is not accepted");
        expectNoSubmit("untrusted-owner request does not submit credentials");
        DeleteProviderFile(kReqPath);
        DeleteProviderFile(kResultPath);

        char presence[64] = {};
        sprintf_s(presence, "%llu", NowDotNetTicks() + 8ULL * 10000000ULL);
        Check(WriteCurrentUserOwnedFile(kPresencePath.c_str(), presence),
            "write current-user-owned presence fixture");
        Check(!HasFreshPresence(), "current-user-owned presence rejected");
        expectNoSubmit("untrusted-owner presence does not submit credentials");
        DeleteProviderFile(kPresencePath);
        DeleteProviderFile(kResultPath);

        // 目录对 Users 有 CreateFiles：即使文件本身管理员独占也拒绝。
        std::wstring badDir = testRoot + L"\\baddir";
        CreateDirectoryW(badDir.c_str(), nullptr);
        Check(ApplyUsersCreateFiles(badDir), "create directory fixture with Users CreateFiles");
        Check(!IsTrustedIpcDirectory(badDir), "directory with Users CreateFiles rejected");
        std::wstring savedRoot = testRoot;
        testRoot = badDir;
        std::wstring badDirReqActual = Redirect(kReqPath);
        Check(WriteAdminOnlyFileActual(badDirReqActual, RequestText(NowDotNetTicks(), NewTestNonce()).c_str()),
            "write admin-only request file inside untrusted directory fixture");
        Check(!IsTrustedIpcFile(kReqPath), "request file under Users-writable directory rejected");
        Check(!IsUnlockRequested(), "request under untrusted directory is not accepted");
        expectNoSubmit("untrusted directory request does not submit credentials");
        testRoot = savedRoot;
        RawDeleteFile(badDirReqActual);
        RemoveDirectoryW(badDir.c_str());
        DeleteProviderFile(kReqPath);
        DeleteProviderFile(kResultPath);

        // 重解析点 request 文件（目录 junction）拒绝。
        DeleteProviderFile(kReqPath);
        std::wstring reqLink = Redirect(kReqPath);
        std::wstring reqTarget = testRoot + L"\\req-reparse-target";
        Check(CreateJunction(reqLink, reqTarget), "create request reparse junction");
        Check(!IsTrustedIpcFile(kReqPath), "reparse-point request file rejected");
        Check(!IsUnlockRequested(), "reparse-point request is not accepted");
        expectNoSubmit("reparse-point request does not submit credentials");
        RemoveDirectoryW(reqLink.c_str());
        RemoveDirectoryW(reqTarget.c_str());
        DeleteProviderFile(kReqPath);
        DeleteProviderFile(kResultPath);

        // 旧版宽松 DACL（管理员属主但含 OW 写 ACE）的 IPC 文件不再被接受。
        std::wstring legacyReqActual = Redirect(kReqPath);
        std::string legacyReqText = RequestText(NowDotNetTicks(), NewTestNonce());
        Check(WriteBytesRaw(legacyReqActual, legacyReqText.data(), (DWORD)legacyReqText.size()),
            "write legacy broad-DACL request fixture");
        Check(ApplyExplicitDaclWithAdminOwner(legacyReqActual,
            L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;AU)", true),
            "legacy request has admin owner and old broad DACL");
        Check(!IsTrustedIpcFile(kReqPath), "legacy broad-DACL request rejected");
        Check(!IsUnlockRequested(), "legacy broad-DACL request is not accepted");
        expectNoSubmit("legacy broad-DACL request does not submit credentials");
        DeleteProviderFile(kReqPath);
        DeleteProviderFile(kResultPath);

        // 结果文件被篡改/属主不可信：拒绝覆盖且不提交凭据。
        std::string tamperNonce = NewTestNonce();
        std::string tampered = tamperNonce + "|ok";
        Check(WriteCurrentUserOwnedFile(kResultPath.c_str(), tampered.c_str()),
            "write tampered current-user-owned result fixture");
        Check(!IsTrustedIpcFile(kResultPath), "tampered result file rejected");
        std::string validReqNonce = NewTestNonce();
        Request(NowDotNetTicks(), validReqNonce);
        expectNoSubmit("tampered result file prevents credential submission");
        Check(ReadActual(Redirect(kResultPath)) == tampered, "tampered result file left unchanged");
        WriteResult(validReqNonce.c_str(), "submitted");
        Check(ReadActual(Redirect(kResultPath)) == tampered && !IsTrustedIpcFile(kResultPath),
            "WriteResult refuses to overwrite untrusted result file");
        DeleteProviderFile(kResultPath);
        DeleteProviderFile(kReqPath);

        // 可靠的可信结果文件会被本次 nonce 覆盖，不匹配旧 nonce 的结果不会误用。
        std::string oldNonce = NewTestNonce();
        Check(WriteTextFile(kResultPath.c_str(), (oldNonce + "|ok").c_str()),
            "write trusted stale result fixture");
        std::string freshNonce = NewTestNonce();
        Request(NowDotNetTicks(), freshNonce);
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_RETURN_CREDENTIAL_FINISHED && data.rgbSerialization,
            "trusted request with stale trusted result still serializes");
        SecureZeroMemory(data.rgbSerialization, data.cbSerialization);
        CoTaskMemFree(data.rgbSerialization);
        cred->ReportResult((NTSTATUS)0xC000006D, 0, &text, &icon);
        if (text) CoTaskMemFree(text);
        Check(Read(kResultPath) == freshNonce + "|fail", "result is bound to current request nonce");
        DeleteProviderFile(kReqPath);
        DeleteProviderFile(kResultPath);

        // 锁屏上按 Enter：后台写入的短时在场标记可独立放行一次提交。
        testConsole = CurrentSessionId();
        g_presenceBlockedUntil = 0;
        DeleteProviderFile(kPresencePath);
        DeleteProviderFile(kResultPath);
        Check(!HasFreshPresence(), "no presence file disables manual submit");
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_NO_CREDENTIAL_NOT_FINISHED, "missing presence must not submit");

        sprintf_s(presence, "%llu", NowDotNetTicks() + 8ULL * 10000000ULL);
        Check(WriteTextFile(kPresencePath.c_str(), presence), "write isolated presence");
        Check(HasFreshPresence(), "fresh presence recognized");
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_RETURN_CREDENTIAL_FINISHED && data.rgbSerialization,
            "fresh presence authorizes manual enter submit");
        SecureZeroMemory(data.rgbSerialization, data.cbSerialization);
        CoTaskMemFree(data.rgbSerialization);
        std::string manualResult = Read(kResultPath);
        Check(manualResult.size() == 42 && IsLowerHexNonce32(manualResult.substr(0, 32).c_str()) &&
            manualResult.substr(32) == "|submitted", "manual submit reports generated nonce|submitted");
        cred->ReportResult(0, 0, &text, &icon);
        if (text) CoTaskMemFree(text);
        Check(Read(kResultPath) == manualResult.substr(0, 32) + "|ok",
            "manual submit acknowledges generated nonce");
        DeleteProviderFile(kResultPath);

        testConsole = CurrentSessionId() + 10;
        sprintf_s(presence, "%llu", NowDotNetTicks() + 8ULL * 10000000ULL);
        Check(WriteTextFile(kPresencePath.c_str(), presence), "rewrite presence for remote check");
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_NO_CREDENTIAL_NOT_FINISHED, "remote lock screen cannot use local presence");
        testConsole = CurrentSessionId();

        sprintf_s(presence, "%llu", NowDotNetTicks() + 9ULL * 10000000ULL);
        Check(WriteTextFile(kPresencePath.c_str(), presence) && HasFreshPresence(), "9s presence accepted");
        sprintf_s(presence, "%llu", NowDotNetTicks() + 11ULL * 10000000ULL);
        Check(WriteTextFile(kPresencePath.c_str(), presence) && !HasFreshPresence(), "beyond tolerance rejected");

        sprintf_s(presence, "%llu", NowDotNetTicks() - 10000000ULL);
        Check(WriteTextFile(kPresencePath.c_str(), presence), "write expired presence");
        Check(!HasFreshPresence(), "expired presence rejected");
        sprintf_s(presence, "%llu", NowDotNetTicks() + 60ULL * 10000000ULL);
        Check(WriteTextFile(kPresencePath.c_str(), presence), "write far-future presence");
        Check(!HasFreshPresence(), "far-future presence rejected");
        DeleteProviderFile(kPresencePath);

        // 在场标记只放行人工提交，不触发 SetSelected 自动登录。
        sprintf_s(presence, "%llu", NowDotNetTicks() + 8ULL * 10000000ULL);
        Check(WriteTextFile(kPresencePath.c_str(), presence), "write presence for manual-only check");
        BOOL autoLogon = TRUE;
        cred->SetSelected(&autoLogon);
        Check(autoLogon == FALSE, "fresh presence keeps the tile manual");
        DeleteProviderFile(kPresencePath);
        autoLogon = FALSE;
        cred->SetSelected(&autoLogon);
        Check(autoLogon == FALSE, "no presence keeps the tile manual");
        std::string selectNonce = NewTestNonce();
        Request(NowDotNetTicks(), selectNonce);
        autoLogon = FALSE;
        cred->SetSelected(&autoLogon);
        Check(autoLogon == TRUE, "explicit unlock request still auto-submits");
        DeleteProviderFile(kReqPath);
        DeleteProviderFile(kResultPath);

        // 事件 DACL：旧宽松 DACL 在打开时被收紧为仅 SYSTEM/Administrators。
        PSECURITY_DESCRIPTOR worldSd = nullptr;
        Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;WD)", SDDL_REVISION_1, &worldSd, nullptr) != FALSE,
            "build permissive event security descriptor fixture");
        SECURITY_ATTRIBUTES worldSa = { sizeof(worldSa), worldSd, FALSE };
        HANDLE looseEvent = TestCreateEvent(&worldSa, FALSE, FALSE, L"loose");
        LocalFree(worldSd);
        Check(looseEvent != nullptr, "create permissive event fixture");
        HANDLE pulseEvent = CreatePulseEvent();
        Check(pulseEvent != nullptr, "CreatePulseEvent opens and tightens existing event");
        PACL eventDacl = nullptr;
        PSECURITY_DESCRIPTOR eventSd = nullptr;
        Check(GetSecurityInfo(pulseEvent, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
            nullptr, nullptr, &eventDacl, nullptr, &eventSd) == ERROR_SUCCESS && eventSd != nullptr,
            "read tightened pulse event DACL");
        SECURITY_DESCRIPTOR_CONTROL eventControl = 0;
        DWORD eventRevision = 0;
        Check(GetSecurityDescriptorControl(eventSd, &eventControl, &eventRevision) &&
            (eventControl & SE_DACL_PROTECTED) != 0, "pulse event DACL is protected");
        Check(EventDaclOnlyAdmin(eventDacl), "pulse event DACL grants only SYSTEM/Administrators full access");
        LocalFree(eventSd);
        CloseHandle(pulseEvent);
        CloseHandle(looseEvent);

        DWORD adjacent = 0xFFFFFFFF;
        Check(cred->GetSubmitButtonValue(FID_SUBMIT, &adjacent) == S_OK && adjacent == FID_SUBMIT,
            "standalone submit button is adjacent to itself");
        Check(cred->GetSubmitButtonValue(FID_TITLE, &adjacent) == E_NOTIMPL,
            "non-submit fields are not submit buttons");
        LPWSTR submitText = nullptr;
        Check(cred->GetStringValue(FID_SUBMIT, &submitText) == S_OK &&
            submitText && wcscmp(submitText, L"解锁") == 0,
            "submit button exposes its label text");
        if (submitText) CoTaskMemFree(submitText);

        auto* provider = new UnlockProvider();
        provider->SetUsageScenario(CPUS_UNLOCK_WORKSTATION, 0);
        DWORD fieldCount = 0;
        Check(provider->GetFieldDescriptorCount(&fieldCount) == S_OK && fieldCount == FID_COUNT,
            "field count includes the provider label and submit button");
        CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* submitDesc = nullptr;
        Check(provider->GetFieldDescriptorAt(FID_SUBMIT, &submitDesc) == S_OK &&
            submitDesc && submitDesc->cpft == CPFT_SUBMIT_BUTTON &&
            IsEqualGUID(submitDesc->guidFieldType, CPFG_STANDALONE_SUBMIT_BUTTON),
            "submit field is a standalone submit button");
        if (submitDesc)
        {
            if (submitDesc->pszLabel) CoTaskMemFree(submitDesc->pszLabel);
            CoTaskMemFree(submitDesc);
        }
        CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* labelDesc = nullptr;
        Check(provider->GetFieldDescriptorAt(FID_PROVIDER_LABEL, &labelDesc) == S_OK &&
            labelDesc && labelDesc->cpft == CPFT_SMALL_TEXT &&
            IsEqualGUID(labelDesc->guidFieldType, CPFG_CREDENTIAL_PROVIDER_LABEL),
            "provider label field keeps the label extension");
        if (labelDesc)
        {
            if (labelDesc->pszLabel) CoTaskMemFree(labelDesc->pszLabel);
            CoTaskMemFree(labelDesc);
        }
        CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* titleDesc = nullptr;
        GUID emptyGuid = {};
        Check(provider->GetFieldDescriptorAt(FID_TITLE, &titleDesc) == S_OK &&
            titleDesc && titleDesc->cpft == CPFT_LARGE_TEXT &&
            IsEqualGUID(titleDesc->guidFieldType, emptyGuid),
            "visible title is not the provider label field");
        if (titleDesc)
        {
            if (titleDesc->pszLabel) CoTaskMemFree(titleDesc->pszLabel);
            CoTaskMemFree(titleDesc);
        }
        provider->Release();

        CheckClickRetryTimeout();
        CheckCountdownLastSecond();
        CheckAccountAssociation();

        cred->Release();
        printf("Provider protocol tests passed without calling Windows logon.\n");
        return 0;
    }
    catch (const std::exception& e) { fprintf(stderr, "%s\n", e.what()); return 1; }
}
