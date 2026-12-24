#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <commctrl.h>
#include <aclapi.h>
#include <sddl.h>
#include <bcrypt.h>
#include <dpapi.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <propkey.h>
#include <strsafe.h>
#include <shlobj.h>
#include <shlguid.h>
#include <shlwapi.h>
#include <algorithm>
#include <charconv>
#include <climits>
#include <memory>
#include <stdlib.h>
#include <new>
#include <string>
#include <vector>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "credui.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "uuid.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

static HMODULE g_hModule = nullptr;
static LONG g_dllRef = 0;

static const GUID CLSID_UnlockServerProvider =
{ 0xa31e8c27, 0x9b14, 0x4f6d, { 0x8e, 0x52, 0x1c, 0x7a, 0x9d, 0x04, 0xe6, 0xb3 } };

static const wchar_t kProviderKey[] =
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\{A31E8C27-9B14-4F6D-8E52-1C7A9D04E6B3}";
static const wchar_t kEventName[] = L"Global\\UnlockServer.UnlockPulse";
static DWORD CurrentSessionId()
{
    DWORD id = 0xFFFFFFFF;
    ProcessIdToSessionId(GetCurrentProcessId(), &id);
    return id;
}

struct ProviderPaths
{
    std::wstring credential, entropy, request, warning, cancel, now, hint, result, presence, log;

    ProviderPaths()
    {
        PWSTR programData = nullptr;
        HRESULT hr = SHGetKnownFolderPath(FOLDERID_ProgramData, 0, nullptr, &programData);
        std::wstring directory = SUCCEEDED(hr) && programData ? programData : L"";
        CoTaskMemFree(programData);
        if (directory.empty()) return;

        directory += L"\\UnlockServer\\";
        // Every LogonUI reads only its own session's request and feedback.
        const auto session = directory + L"unlock." + std::to_wstring(CurrentSessionId()) + L".";
        credential = directory + L"local.cred";
        entropy = directory + L"cred.entropy";
        log = directory + L"provider.log";
        request = session + L"req";
        warning = session + L"warn";
        cancel = session + L"cancel";
        now = session + L"now";
        hint = session + L"hint";
        result = session + L"result";
        presence = session + L"presence";
    }
};

static const ProviderPaths& Paths()
{
    // Shell folder lookup must run outside DllMain's loader lock.
    static const ProviderPaths paths;
    return paths;
}

#define kCredPath Paths().credential
#define kCredEntropyPath Paths().entropy
#define kReqPath Paths().request
#define kWarnPath Paths().warning
#define kCancelPath Paths().cancel
#define kNowPath Paths().now
#define kHintPath Paths().hint
#define kResultPath Paths().result
#define kPresencePath Paths().presence
#define kLogPath Paths().log

enum FieldId { FID_TILE = 0, FID_PROVIDER_LABEL = 1, FID_TITLE = 2, FID_SUBTITLE = 3, FID_UNLOCK_NOW = 4, FID_CANCEL = 5, FID_SUBMIT = 6, FID_COUNT = 7 };

static HBITMAP CreateTileBitmap()
{
    const int W = 128;
    const int H = 128;
    BITMAPINFO bmi = {};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = W;
    bmi.bmiHeader.biHeight = -H;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;

    HDC screen = GetDC(nullptr);
    void* bits = nullptr;
    HDC dc = CreateCompatibleDC(screen);
    HBITMAP bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!bmp)
    {
        DeleteDC(dc);
        ReleaseDC(nullptr, screen);
        return nullptr;
    }

    HGDIOBJ old = SelectObject(dc, bmp);
    RECT rc = { 0, 0, W, H };
    HBRUSH bg = CreateSolidBrush(RGB(20, 92, 160));
    FillRect(dc, &rc, bg);
    DeleteObject(bg);

    HPEN pen = CreatePen(PS_SOLID, 10, RGB(255, 255, 255));
    HGDIOBJ oldPen = SelectObject(dc, pen);
    MoveToEx(dc, 64, 22, nullptr);
    LineTo(dc, 64, 106);
    MoveToEx(dc, 38, 46, nullptr);
    LineTo(dc, 64, 22);
    LineTo(dc, 90, 46);
    LineTo(dc, 64, 64);
    MoveToEx(dc, 38, 82, nullptr);
    LineTo(dc, 64, 106);
    LineTo(dc, 90, 82);
    LineTo(dc, 64, 64);
    SelectObject(dc, oldPen);
    DeleteObject(pen);

    SelectObject(dc, old);
    DeleteDC(dc);
    ReleaseDC(nullptr, screen);
    return bmp;
}

static bool IsTrustedAdminSid(PSID sid);

static void ProvLog(const char* msg)
{
    // provider.log 仅允许 SYSTEM/Administrators 完全控制；不再给 Users/Authenticated Users 只读。
    // 打开或新建后都重设受保护 DACL：旧版含 OW/附加写或 AU 只读 ACE 的 provider.log 会被收紧；
    // 只接受非重解析、非目录、属主为 SYSTEM/Administrators 的日志文件，绝不跟随重解析点。
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &sd, nullptr))
        return;
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    HANDLE h = CreateFileW(kLogPath.c_str(), FILE_APPEND_DATA | READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        &sa, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE)
    {
        DWORD openError = GetLastError();
        if (openError == ERROR_FILE_NOT_FOUND || openError == ERROR_PATH_NOT_FOUND)
        {
            h = CreateFileW(kLogPath.c_str(), FILE_APPEND_DATA | READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                &sa, CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        }
    }

    bool ready = false;
    if (h != INVALID_HANDLE_VALUE)
    {
        FILE_ATTRIBUTE_TAG_INFO tag = {};
        if (GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) &&
            (tag.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0)
        {
            PSID owner = nullptr;
            PSECURITY_DESCRIPTOR fileSd = nullptr;
            if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                    &owner, nullptr, nullptr, nullptr, &fileSd) == ERROR_SUCCESS &&
                owner && IsTrustedAdminSid(owner))
            {
                BOOL present = FALSE;
                BOOL defaulted = FALSE;
                PACL dacl = nullptr;
                if (GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) &&
                    present && dacl &&
                    SetSecurityInfo(h, SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS)
                {
                    ready = true;
                }
            }
            if (fileSd) LocalFree(fileSd);
        }
    }
    if (sd) LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) return;
    if (!ready)
    {
        CloseHandle(h);
        return;
    }

    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[512];
    int n = sprintf_s(line, "%04d-%02d-%02d %02d:%02d:%02d %s\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, msg ? msg : "");
    if (n > 0)
    {
        DWORD w = 0;
        WriteFile(h, line, (DWORD)n, &w, nullptr);
    }
    CloseHandle(h);
}

static void SafeRelease(IUnknown** pp)
{
    if (pp && *pp)
    {
        auto* value = *pp;
        *pp = nullptr;
        value->Release();
    }
}

// 事件仅允许 SYSTEM 与 Administrators 完全访问；创建后无条件重设 DACL，
// 以便收紧旧版本已存在的宽松事件。
static HANDLE CreatePulseEvent()
{
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr))
        return nullptr;
    SECURITY_ATTRIBUTES sa = { sizeof(sa), sd, FALSE };
    HANDLE h = CreateEventW(&sa, FALSE, FALSE, kEventName);
    if (h != nullptr)
    {
        BOOL daclPresent = FALSE;
        BOOL daclDefaulted = FALSE;
        PACL dacl = nullptr;
        bool ok = GetSecurityDescriptorDacl(sd, &daclPresent, &dacl, &daclDefaulted) &&
            daclPresent && dacl != nullptr &&
            SetSecurityInfo(h, SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
        if (!ok)
        {
            CloseHandle(h);
            h = nullptr;
        }
    }
    LocalFree(sd);
    return h;
}

static bool IsTrustedAdminSid(PSID sid)
{
    if (!sid || !IsValidSid(sid)) return false;
    LPWSTR text = nullptr;
    bool trusted = false;
    if (ConvertSidToStringSidW(sid, &text) && text)
    {
        trusted = _wcsicmp(text, L"S-1-5-18") == 0 || _wcsicmp(text, L"S-1-5-32-544") == 0;
        LocalFree(text);
    }
    return trusted;
}

static bool DaclAllowsOnlyAdminWrites(PACL dacl)
{
    if (!dacl) return false;
    ACL_SIZE_INFORMATION info = {};
    if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation)) return false;
    const DWORD writeMask =
        FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_DELETE_CHILD |
        FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    for (DWORD i = 0; i < info.AceCount; i++)
    {
        void* raw = nullptr;
        if (!GetAce(dacl, i, &raw) || !raw) return false;
        const ACE_HEADER* header = (const ACE_HEADER*)raw;
        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE)
        {
            const ACCESS_ALLOWED_ACE* ace = (const ACCESS_ALLOWED_ACE*)raw;
            if ((ace->Mask & writeMask) == 0) continue;
            PSID sid = (PSID)&ace->SidStart;
            if (!IsTrustedAdminSid(sid)) return false;
            continue;
        }
        if (header->AceType == ACCESS_DENIED_ACE_TYPE ||
            header->AceType == SYSTEM_AUDIT_ACE_TYPE ||
            header->AceType == SYSTEM_ALARM_ACE_TYPE ||
            header->AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE ||
            header->AceType == SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE ||
            header->AceType == SYSTEM_SCOPED_POLICY_ID_ACE_TYPE)
            continue;
        return false; // 未知或对象/回调 Allow ACE 一律拒绝
    }
    return true;
}

// 文件/目录通用校验：非重解析、类型匹配、属主 SYSTEM/Administrators、
// DACL 中任何非上述 SID 的写/删除/改权限/取得所有权 Allow ACE 均拒绝。
static bool ValidateTrustedIpcObject(const std::wstring& path, bool expectDirectory)
{
    if (path.empty()) return false;
    HANDLE h = CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    bool trusted = false;
    FILE_ATTRIBUTE_TAG_INFO tag = {};
    if (GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) &&
        (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        (((tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) == expectDirectory))
    {
        PSID owner = nullptr;
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &owner, nullptr, &dacl, nullptr, &sd) == ERROR_SUCCESS &&
            owner && dacl && IsTrustedAdminSid(owner) && DaclAllowsOnlyAdminWrites(dacl))
            trusted = true;
        if (sd) LocalFree(sd);
    }
    CloseHandle(h);
    return trusted;
}

static std::wstring ParentDirectory(const std::wstring& path)
{
    size_t end = path.size();
    while (end > 0 && (path[end - 1] == L'\\' || path[end - 1] == L'/')) end--;
    if (end == 0) return L"";
    size_t pos = path.find_last_of(L"\\/", end - 1);
    if (pos == std::wstring::npos) return L"";
    if (pos == 2 && path.size() >= 3 && path[1] == L':') return path.substr(0, 3);
    if (pos == 0) return L"";
    return path.substr(0, pos);
}

static bool IsTrustedIpcDirectory(const std::wstring& path)
{
    return !path.empty() && ValidateTrustedIpcObject(path, true);
}

// IPC 文件安全校验：文件本身与所在目录都必须非重解析、属主为 SYSTEM/Administrators、
// 且 DACL 不含非上述 SID 的写/删除/改权限/取得所有权 Allow ACE。
static bool IsTrustedIpcFile(const std::wstring& path)
{
    if (path.empty()) return false;
    if (!ValidateTrustedIpcObject(path, false)) return false;
    std::wstring parent = ParentDirectory(path);
    return !parent.empty() && ValidateTrustedIpcObject(parent, true);
}

static bool IpcPathExists(const std::wstring& path)
{
    if (path.empty()) return false;
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

static bool DeleteTrustedIpcFile(const std::wstring& path)
{
    if (!IsTrustedIpcFile(path)) return false;
    return DeleteFileW(path.c_str()) != FALSE;
}

static bool ReadCredentialEntropy(const wchar_t* path, BYTE* outEntropy)
{
    if (!path || !outEntropy) return false;
    SecureZeroMemory(outEntropy, 32);
    if (!*path || !IsTrustedIpcFile(path)) return false;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    bool ok = false;
    FILE_ATTRIBUTE_TAG_INFO tag = {};
    LARGE_INTEGER sz = {};
    if (GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) &&
        (tag.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) == 0 &&
        GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 64)
    {
        BYTE buffer[64] = {};
        DWORD want = (DWORD)sz.QuadPart;
        DWORD read = 0;
        if (ReadFile(h, buffer, want, &read, nullptr) && read == want && read == 32)
        {
            CopyMemory(outEntropy, buffer, 32);
            ok = true;
        }
        SecureZeroMemory(buffer, sizeof(buffer));
    }
    CloseHandle(h);
    if (!ok) SecureZeroMemory(outEntropy, 32);
    return ok;
}

static bool IsLowerHexNonce32(const char* value)
{
    if (!value) return false;
    for (int i = 0; i < 32; i++)
    {
        char c = value[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return value[32] == 0;
}

static bool NewNonce32(char out[33])
{
    if (!out) return false;
    out[0] = 0;
    BYTE bytes[16] = {};
    NTSTATUS status = BCryptGenRandom(nullptr, bytes, (ULONG)sizeof(bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status != 0)
    {
        SecureZeroMemory(bytes, sizeof(bytes));
        return false;
    }
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 16; i++)
    {
        out[i * 2] = hex[(bytes[i] >> 4) & 0xF];
        out[i * 2 + 1] = hex[bytes[i] & 0xF];
    }
    out[32] = 0;
    SecureZeroMemory(bytes, sizeof(bytes));
    return true;
}

// 从 "<ticks>|<nonce32hex>" 文本中读取 32 位小写 hex nonce；严格拒绝空白/额外分隔符/旧格式。
static bool ReadNonceToken(const char* raw, char* outNonce)
{
    if (outNonce) outNonce[0] = 0;
    if (!raw || !outNonce) return false;
    const char* sep = strchr(raw, '|');
    if (!sep || sep == raw) return false;
    if (strchr(sep + 1, '|') != nullptr) return false;
    if (!IsLowerHexNonce32(sep + 1)) return false;
    for (const char* p = raw; p < sep; p++)
        if (*p < '0' || *p > '9') return false;
    memcpy(outNonce, sep + 1, 33);
    return true;
}

static bool ReadUtf8File(const wchar_t* path, char* buf, DWORD bufSize)
{
    if (!path || !buf || bufSize < 2) return false;
    if (!IsTrustedIpcFile(path)) return false;
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    FILE_ATTRIBUTE_TAG_INFO tag = {};
    if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) ||
        (tag.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0)
    {
        CloseHandle(h);
        return false;
    }
    DWORD read = 0;
    BOOL ok = ReadFile(h, buf, bufSize - 1, &read, nullptr);
    CloseHandle(h);
    if (!ok) return false;
    buf[read] = 0;
    return read > 0;
}

static unsigned long long NowDotNetTicks();

static bool IsUnlockRequested(char* nonceOut = nullptr)
{
    char raw[128] = {};
    if (!ReadUtf8File(kReqPath.c_str(), raw, sizeof(raw))) return false;
    char nonce[33] = {};
    if (!ReadNonceToken(raw, nonce)) return false;
    char* end = nullptr;
    unsigned long long ticks = _strtoui64(raw, &end, 10);
    const char* sep = strchr(raw, '|');
    if (!end || end != sep || ticks == 0) return false;
    unsigned long long nowTicks = NowDotNetTicks();
    const unsigned long long futureTolerance = 1ULL * 10000000ULL;
    if (ticks > nowTicks && ticks - nowTicks > futureTolerance) return false;
    if (ticks <= nowTicks && nowTicks - ticks >= 20ULL * 10000000ULL) return false;
    if (nonceOut) memcpy(nonceOut, nonce, 33);
    return true;
}

static unsigned long long NowDotNetTicks()
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER now;
    now.LowPart = ft.dwLowDateTime;
    now.HighPart = ft.dwHighDateTime;
    const unsigned long long epochDiff = 504911232000000000ULL;
    return now.QuadPart + epochDiff;
}

// 后台在锁屏期间写入的短时在场标记：允许锁屏上按 Enter 直接提交。
// 只接受未来 10 秒内的到期时间；认证失败后 30 秒内忽略，避免连按 Enter 触发账户锁定。
static volatile ULONGLONG g_presenceBlockedUntil = 0;
static bool HasFreshPresence()
{
    if (g_presenceBlockedUntil && GetTickCount64() < g_presenceBlockedUntil) return false;
    char raw[64] = {};
    if (!ReadUtf8File(kPresencePath.c_str(), raw, sizeof(raw))) return false;
    unsigned long long ticks = 0;
    if (sscanf_s(raw, "%llu", &ticks) != 1 || ticks == 0) return false;
    unsigned long long nowTicks = NowDotNetTicks();
    return ticks > nowTicks && ticks - nowTicks <= 10ULL * 10000000ULL;
}

static bool GetWarnRemain(int* seconds)
{
    if (!seconds) return false;
    *seconds = 0;
    char raw[64] = {};
    if (!ReadUtf8File(kWarnPath.c_str(), raw, sizeof(raw))) return false;
    const auto end = raw + strlen(raw);
    const auto separator = strchr(raw, '|');
    unsigned long long deadline = 0;
    const auto legacyEnd = separator ? separator : end;
    const auto legacy = std::from_chars(raw, legacyEnd, deadline);
    if (legacy.ec != std::errc() || legacy.ptr != legacyEnd || !deadline) return false;

    unsigned long long now = 0;
    unsigned long long ticksPerSecond = 10000000;
    if (separator)
    {
        const auto deadlineSeparator = strchr(separator + 1, '|');
        if (!deadlineSeparator) return false;
        unsigned long long started = 0;
        const auto start = std::from_chars(separator + 1, deadlineSeparator, started);
        const auto expiry = std::from_chars(deadlineSeparator + 1, end, deadline);
        if (start.ec != std::errc() || start.ptr != deadlineSeparator ||
            expiry.ec != std::errc() || expiry.ptr != end) return false;
        now = GetTickCount64();
        if (now < started) return false;
        ticksPerSecond = 1000;
    }
    else
    {
        now = NowDotNetTicks();
    }
    if (now >= deadline) return false;
    *seconds = static_cast<int>((std::min)((deadline - now - 1) / ticksPerSecond + 1,
        static_cast<unsigned long long>(INT_MAX)));
    return true;
}

class InputDesktopAttachment
{
public:
    InputDesktopAttachment() : _original(GetThreadDesktop(GetCurrentThreadId()))
    {
        if (!_original) return;
        constexpr ACCESS_MASK access = DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_SWITCHDESKTOP | GENERIC_ALL;
        _input = OpenInputDesktop(0, FALSE, access);
        if (!_input)
            _input = OpenDesktopW(L"Winlogon", 0, FALSE, access);
        if (_input && !SetThreadDesktop(_input))
        {
            CloseDesktop(_input);
            _input = nullptr;
        }
    }

    ~InputDesktopAttachment()
    {
        if (!_input) return;
        SetThreadDesktop(_original);
        CloseDesktop(_input);
    }

    InputDesktopAttachment(const InputDesktopAttachment&) = delete;
    InputDesktopAttachment& operator=(const InputDesktopAttachment&) = delete;

private:
    HDESK _original;
    HDESK _input = nullptr;
};

static void SendAbsMouse(int x, int y, DWORD extraFlags)
{
    int w = GetSystemMetrics(SM_CXSCREEN);
    int h = GetSystemMetrics(SM_CYSCREEN);
    if (w <= 0) w = 1920;
    if (h <= 0) h = 1080;
    INPUT in = {};
    in.type = INPUT_MOUSE;
    in.mi.dx = (LONG)((x * 65535LL) / w);
    in.mi.dy = (LONG)((y * 65535LL) / h);
    in.mi.dwFlags = MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_MOVE | extraFlags;
    SendInput(1, &in, sizeof(INPUT));
}

static BOOL CALLBACK EnumLockWnd(HWND hwnd, LPARAM lp)
{
    if (!IsWindowVisible(hwnd)) return TRUE;
    wchar_t cls[128] = {};
    wchar_t title[128] = {};
    GetClassNameW(hwnd, cls, 128);
    GetWindowTextW(hwnd, title, 128);
    bool hit = wcsstr(cls, L"LockScreen") != nullptr
        || wcsstr(cls, L"LockApp") != nullptr
        || _wcsicmp(cls, L"Windows.UI.Core.CoreWindow") == 0
        || wcsstr(title, L"Lock") != nullptr
        || wcsstr(title, L"锁屏") != nullptr;
    if (!hit) return TRUE;

    HWND* out = (HWND*)lp;
    if (out && !*out)
        *out = hwnd;

    RECT rc = {};
    GetWindowRect(hwnd, &rc);
    LPARAM pos = MAKELPARAM((rc.left + rc.right) / 2, (rc.top + rc.bottom) / 2);
    PostMessageW(hwnd, WM_LBUTTONDOWN, MK_LBUTTON, pos);
    PostMessageW(hwnd, WM_LBUTTONUP, 0, pos);
    PostMessageW(hwnd, WM_KEYDOWN, VK_SPACE, 0);
    PostMessageW(hwnd, WM_KEYUP, VK_SPACE, 0);
    return TRUE;
}

// 用户刚有输入（按键/点击）时，锁屏通常已经自己划开，合成拖拽只会制造多余的鼠标动画。
static bool UserRecentlyActive(DWORD withinMs = 2500)
{
    LASTINPUTINFO li = { sizeof(LASTINPUTINFO) };
    if (!GetLastInputInfo(&li)) return false;
    return GetTickCount() - li.dwTime < withinMs;
}

static void DismissLockWallpaper(HANDLE stop)
{
    if (WaitForSingleObject(stop, 0) != WAIT_TIMEOUT) return;
    InputDesktopAttachment desktop;

    HWND lockWnd = nullptr;
    EnumWindows(EnumLockWnd, (LPARAM)&lockWnd);
    HDESK desk = GetThreadDesktop(GetCurrentThreadId());
    if (desk)
        EnumDesktopWindows(desk, EnumLockWnd, (LPARAM)&lockWnd);
    if (lockWnd)
        SetForegroundWindow(lockWnd);

    int w = GetSystemMetrics(SM_CXSCREEN);
    int h = GetSystemMetrics(SM_CYSCREEN);
    if (w <= 0) w = 1920;
    if (h <= 0) h = 1080;
    int x = w / 2;

    if (WaitForSingleObject(stop, 0) != WAIT_TIMEOUT) return;
    int y = h - 30;
    SendAbsMouse(x, y, MOUSEEVENTF_LEFTDOWN);
    bool stopped = WaitForSingleObject(stop, 20) != WAIT_TIMEOUT;
    for (int i = 1; i <= 10 && !stopped; i++)
    {
        y = h - 30 - i * (h / 12);
        SendAbsMouse(x, y, 0);
        stopped = WaitForSingleObject(stop, 12) != WAIT_TIMEOUT;
    }
    SendAbsMouse(x, stopped ? y : 40, MOUSEEVENTF_LEFTUP);
    if (stopped || WaitForSingleObject(stop, 30) != WAIT_TIMEOUT) return;
    SendAbsMouse(x, h / 2, 0);
    SendAbsMouse(x, h / 2, MOUSEEVENTF_LEFTDOWN);
    SendAbsMouse(x, h / 2, MOUSEEVENTF_LEFTUP);

    ProvLog("DismissLockWallpaper");
}

static void PulseUnlock()
{
    HANDLE h = CreatePulseEvent();
    if (!h) return;
    SetEvent(h);
    CloseHandle(h);
}

// Provider 写出的 IPC 文件仅授予 SYSTEM/Administrators 完全控制；
// 已有文件必须是非重解析的可信文件，写入前后都校验安全描述符与父目录。
static bool WriteTextFileSddl(const wchar_t* path, const char* text)
{
    if (!path || !text) return false;
    std::wstring target(path);
    std::wstring parent = ParentDirectory(target);
    if (parent.empty() || !IsTrustedIpcDirectory(parent)) return false;
    if (IpcPathExists(target))
    {
        if (!IsTrustedIpcFile(target)) return false;
        if (!DeleteFileW(path)) return false;
    }

    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &sd, nullptr))
        return false;
    SECURITY_ATTRIBUTES sa = {};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    DWORD size = (DWORD)strlen(text);
    bool ok = WriteFile(h, text, size, &written, nullptr) && written == size;
    CloseHandle(h);
    if (!ok) return false;
    if (!IsTrustedIpcFile(target))
    {
        DeleteFileW(path);
        return false;
    }
    return true;
}

static bool WriteHintFile(const char* text)
{
    // 与托管端独占写句柄协调：短暂重试共享冲突，避免点击/结果提示互相覆盖。
    for (int attempt = 0; attempt < 3; ++attempt)
    {
        if (WriteTextFileSddl(kHintPath.c_str(), text)) return true;
        if (GetLastError() != ERROR_SHARING_VIOLATION) return false;
        Sleep(10);
    }
    return false;
}

static void WriteResult(const char* nonce, const char* status)
{
    if (!nonce || !IsLowerHexNonce32(nonce) || !status) return;
    char text[64] = {};
    sprintf_s(text, "%s|%s", nonce, status);
    if (WriteTextFileSddl(kResultPath.c_str(), text)) PulseUnlock();
}

static int HintCode()
{
    char raw[96] = {};
    if (!ReadUtf8File(kHintPath.c_str(), raw, sizeof(raw))) return 0;
    if (strcmp(raw, "away") == 0) return 1;
    if (strcmp(raw, "fail") == 0) return 2;
    if (strcmp(raw, "waiting") == 0) return 3;
    if (strcmp(raw, "timeout") == 0) return 4;
    constexpr char prefix[] = "waiting|";
    constexpr size_t prefixLength = sizeof(prefix) - 1;
    if (strncmp(raw, prefix, prefixLength) == 0)
    {
        ULONGLONG started = 0;
        auto end = strchr(raw + prefixLength, '|');
        if (!end) end = raw + strlen(raw);
        auto parsed = std::from_chars(raw + prefixLength, end, started);
        if (parsed.ec != std::errc() || parsed.ptr != end) return 0;
        const auto now = GetTickCount64();
        return started <= now && now - started < 25000 ? 3 : 4;
    }
    return 0;
}

static const wchar_t* HintText()
{
    switch (HintCode())
    {
    case 1: return L"设备不在附近，请确认蓝牙已开启后重试";
    case 2: return L"解锁失败，请检查密码与组件版本后重试";
    case 3: return L"正在确认设备";
    case 4: return L"等待超时，请确认后台监控已启动并更新锁屏组件";
    default: return nullptr;
    }
}

static bool WriteNowFile()
{
    // 只有物理控制台上的点击才向后台申请；不在远程锁屏触发本机蓝牙登录。
    if (CurrentSessionId() != WTSGetActiveConsoleSessionId()) return false;
    char nonce[33] = {};
    if (!NewNonce32(nonce)) return false;
    GUID click = {};
    wchar_t clickId[39] = {};
    if (FAILED(CoCreateGuid(&click)) || !StringFromGUID2(click, clickId, ARRAYSIZE(clickId)))
        return false;
    char line[160] = {};
    sprintf_s(line, "%llu|%s|%ls", NowDotNetTicks(), nonce, clickId);
    char waiting[96] = {};
    sprintf_s(waiting, "waiting|%llu|%ls", GetTickCount64(), clickId);
    if (!WriteHintFile(waiting)) return false;
    if (!WriteTextFileSddl(kNowPath.c_str(), line))
    {
        WriteHintFile("fail");
        return false;
    }
    PulseUnlock();
    return true;
}

static void WriteCancelFile()
{
    char line[32] = {};
    sprintf_s(line, "%llu", NowDotNetTicks());
    if (WriteTextFileSddl(kCancelPath.c_str(), line))
        DeleteTrustedIpcFile(kWarnPath);
}

static bool DpapiUnprotectFile(const wchar_t* path, wchar_t* domain, wchar_t* user, wchar_t* pass, wchar_t* sid, DWORD cch)
{
    domain[0] = user[0] = 0;
    if (pass) pass[0] = 0;
    if (sid) sid[0] = 0;

    if (!IsTrustedIpcFile(path))
    {
        ProvLog("credential file rejected: untrusted or unsafe");
        return false;
    }

    BYTE entropyBytes[32] = {};
    if (!ReadCredentialEntropy(kCredEntropyPath.c_str(), entropyBytes))
    {
        ProvLog("credential entropy missing or invalid");
        return false;
    }

    bool ok = false;
    HANDLE h = INVALID_HANDLE_VALUE;
    BYTE* blob = nullptr;
    DWORD blobSize = 0;
    wchar_t* wide = nullptr;
    size_t wideBytes = 0;
    do
    {
        h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (h == INVALID_HANDLE_VALUE) break;

        FILE_ATTRIBUTE_TAG_INFO tag = {};
        if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tag, sizeof(tag)) ||
            (tag.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0)
            break;

        LARGE_INTEGER sz = {};
        if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64 * 1024) break;
        blobSize = (DWORD)sz.QuadPart;
        blob = (BYTE*)LocalAlloc(LMEM_FIXED, blobSize);
        if (!blob) break;
        DWORD read = 0;
        if (!ReadFile(h, blob, blobSize, &read, nullptr) || read != blobSize) break;

        DATA_BLOB in = { blobSize, blob }, out = {}, entropy = { 32, entropyBytes };
        if (!CryptUnprotectData(&in, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out))
        {
            ProvLog("CryptUnprotectData failed");
            break;
        }

        int wlen = out.cbData > 0
            ? MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)out.pbData, (int)out.cbData, nullptr, 0)
            : 0;
        if (wlen > 0)
        {
            wideBytes = ((size_t)wlen + 1) * sizeof(wchar_t);
            wide = (wchar_t*)LocalAlloc(LMEM_FIXED, wideBytes);
            if (wide)
            {
                MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)out.pbData, (int)out.cbData, wide, wlen);
                wide[wlen] = 0;
            }
        }
        if (out.pbData)
        {
            SecureZeroMemory(out.pbData, out.cbData);
            LocalFree(out.pbData);
            out.pbData = nullptr;
        }
        if (!wide) break;

        wchar_t* p1 = wcschr(wide, L'\n');
        if (!p1) break;
        *p1 = 0;
        wchar_t* p2 = wcschr(p1 + 1, L'\n');
        if (!p2) break;
        *p2 = 0;
        wchar_t* p3 = wcschr(p2 + 1, L'\n');
        if (p3) *p3 = 0;

        StringCchCopyW(domain, cch, wide[0] ? wide : L".");
        StringCchCopyW(user, cch, p1 + 1);
        if (pass && p2[1]) StringCchCopyW(pass, cch, p2 + 1);
        if (sid && p3)
            StringCchCopyW(sid, cch, p3 + 1);
        ok = user[0] != 0 && (!pass || pass[0] != 0);
    } while (false);

    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (blob)
    {
        SecureZeroMemory(blob, blobSize);
        LocalFree(blob);
    }
    if (wide)
    {
        SecureZeroMemory(wide, wideBytes);
        LocalFree(wide);
    }
    SecureZeroMemory(entropyBytes, sizeof(entropyBytes));
    if (!ok)
    {
        domain[0] = user[0] = 0;
        if (pass) pass[0] = 0;
        if (sid) sid[0] = 0;
    }
    return ok;
}

static std::wstring QualifiedAccount(const wchar_t* domain, const wchar_t* user)
{
    wchar_t computer[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD size = ARRAYSIZE(computer);
    if (wcscmp(domain, L".") == 0 && GetComputerNameW(computer, &size))
        domain = computer;
    return std::wstring(domain) + L"\\" + user;
}

static std::wstring FindAccountSid(ICredentialProviderUserArray* users, DWORD count, const std::wstring& account,
    const wchar_t* fallbackSid)
{
    std::vector<std::wstring> listedSids;
    for (DWORD i = 0; i < count; ++i)
    {
        ICredentialProviderUser* user = nullptr;
        if (FAILED(users->GetAt(i, &user)) || !user) continue;
        PWSTR sid = nullptr;
        PWSTR name = nullptr;
        user->GetSid(&sid);
        user->GetStringValue(PKEY_Identity_QualifiedUserName, &name);
        if (sid && sid[0])
            listedSids.emplace_back(sid);
        bool matches = sid && sid[0] && name && _wcsicmp(name, account.c_str()) == 0;
        CoTaskMemFree(name);
        CoTaskMemFree(sid);
        user->Release();
        if (matches)
            return listedSids.back();
    }
    if (fallbackSid && fallbackSid[0])
    {
        const auto saved = std::find(listedSids.begin(), listedSids.end(), std::wstring(fallbackSid));
        if (saved != listedSids.end()) return *saved;
    }

    BYTE accountSid[SECURITY_MAX_SID_SIZE] = {};
    DWORD sidSize = sizeof(accountSid);
    wchar_t domain[256] = {};
    DWORD domainSize = ARRAYSIZE(domain);
    SID_NAME_USE use;
    if (listedSids.empty() || !LookupAccountNameW(nullptr, account.c_str(), accountSid, &sidSize, domain, &domainSize, &use))
        return L"";
    PWSTR resolved = nullptr;
    if (!ConvertSidToStringSidW(accountSid, &resolved)) return L"";
    const auto match = std::find(listedSids.begin(), listedSids.end(), resolved);
    LocalFree(resolved);
    return match == listedSids.end() ? L"" : *match;
}

static void UnicodeStringInit(UNICODE_STRING* us, wchar_t* s)
{
    size_t len = 0;
    StringCchLengthW(s, 512, &len);
    us->Buffer = s;
    us->Length = (USHORT)(len * sizeof(wchar_t));
    us->MaximumLength = (USHORT)((len + 1) * sizeof(wchar_t));
}

static HRESULT PackUnlockLogon(const wchar_t* domain, const wchar_t* user, const wchar_t* pass,
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, BYTE** prgb, DWORD* pcb)
{
    KERB_INTERACTIVE_UNLOCK_LOGON kiul = {};
    kiul.Logon.MessageType = (cpus == CPUS_UNLOCK_WORKSTATION)
        ? KerbWorkstationUnlockLogon
        : KerbInteractiveLogon;

    wchar_t d[256], u[256], p[256];
    StringCchCopyW(d, 256, domain && domain[0] ? domain : L".");
    StringCchCopyW(u, 256, user);
    StringCchCopyW(p, 256, pass);
    UnicodeStringInit(&kiul.Logon.LogonDomainName, d);
    UnicodeStringInit(&kiul.Logon.UserName, u);
    UnicodeStringInit(&kiul.Logon.Password, p);

    const KERB_INTERACTIVE_LOGON* pkilIn = &kiul.Logon;
    DWORD cb = sizeof(kiul)
        + pkilIn->LogonDomainName.Length
        + pkilIn->UserName.Length
        + pkilIn->Password.Length;

    auto* out = (KERB_INTERACTIVE_UNLOCK_LOGON*)CoTaskMemAlloc(cb);
    if (!out) return E_OUTOFMEMORY;
    ZeroMemory(out, cb);
    out->Logon.MessageType = pkilIn->MessageType;
    ZeroMemory(&out->LogonId, sizeof(out->LogonId));

    BYTE* cursor = (BYTE*)out + sizeof(*out);

    auto append = [&](UNICODE_STRING* dest, const UNICODE_STRING* src)
    {
        dest->Length = src->Length;
        dest->MaximumLength = src->Length;
        dest->Buffer = (PWSTR)(cursor - (BYTE*)out);
        if (src->Length)
            CopyMemory(cursor, src->Buffer, src->Length);
        cursor += src->Length;
    };

    append(&out->Logon.LogonDomainName, &kiul.Logon.LogonDomainName);
    append(&out->Logon.UserName, &kiul.Logon.UserName);
    append(&out->Logon.Password, &kiul.Logon.Password);

    *prgb = (BYTE*)out;
    *pcb = cb;
    SecureZeroMemory(p, sizeof(p));
    return S_OK;
}

static HRESULT RetrieveNegotiateAuthPackage(ULONG* pul)
{
    HANDLE hLsa = nullptr;
    NTSTATUS n = LsaConnectUntrusted(&hLsa);
    if (n != 0) return HRESULT_FROM_NT(n);
    LSA_STRING name;
    name.Buffer = (PCHAR)"Negotiate";
    name.Length = 9;
    name.MaximumLength = 10;
    n = LsaLookupAuthenticationPackage(hLsa, &name, pul);
    LsaDeregisterLogonProcess(hLsa);
    return n == 0 ? S_OK : HRESULT_FROM_NT(n);
}

class UnlockCredential : public ICredentialProviderCredential2
{
public:
    UnlockCredential() : _ref(1), _cpus(CPUS_INVALID), _events(nullptr), _manualSubmit(false),
        _accountAvailable(true)
    {
        _sid[0] = 0;
        _requestNonce[0] = 0;
        InterlockedIncrement(&g_dllRef);
    }
    ~UnlockCredential()
    {
        SafeRelease((IUnknown**)&_events);
        InterlockedDecrement(&g_dllRef);
    }

    HRESULT RuntimeClassInitialize(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus)
    {
        _cpus = cpus;
        return S_OK;
    }

    void SetSid(const wchar_t* sid)
    {
        StringCchCopyW(_sid, ARRAYSIZE(_sid), sid ? sid : L"");
    }

    void SetAccount(const wchar_t* sid, const std::wstring& account, bool available)
    {
        StringCchCopyW(_sid, ARRAYSIZE(_sid), sid ? sid : L"");
        _account = account;
        _accountAvailable = available;
    }

    void RefreshWarnUi()
    {
        if (!_events) return;
        int remain = 0;
        bool warn = GetWarnRemain(&remain);
        wchar_t title[96] = {};
        if (warn)
            swprintf_s(title, L"即将解锁  %d 秒", remain);
        else
            StringCchCopyW(title, 96, L"蓝牙解锁");
        const wchar_t* hint = HintText();
        SetStatusText(title, hint ? hint :
            (warn ? L"点下面「取消本次解锁」可停止" :
                (HasFreshPresence() ? L"设备在附近，按 Enter 解锁" : L"点「点击解锁」，设备在旁边即可解开")));
    }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv)
    {
        if (riid == IID_IUnknown || riid == IID_ICredentialProviderCredential ||
            riid == IID_ICredentialProviderCredential2)
        {
            *ppv = static_cast<ICredentialProviderCredential2*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&_ref); }
    IFACEMETHODIMP_(ULONG) Release()
    {
        LONG c = InterlockedDecrement(&_ref);
        if (!c) delete this;
        return c;
    }

    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* ev)
    {
        if (ev) ev->AddRef();
        SafeRelease((IUnknown**)&_events);
        _events = ev;
        return S_OK;
    }
    void SetStatusText(const wchar_t* title, const wchar_t* subtitle)
    {
        auto* events = _events;
        if (!events) return;
        events->AddRef();
        events->SetFieldString(this, FID_TITLE, title);
        if (_events == events)
            events->SetFieldString(this, FID_SUBTITLE, subtitle);
        events->Release();
    }
    IFACEMETHODIMP UnAdvise()
    {
        SafeRelease((IUnknown**)&_events);
        return S_OK;
    }
    IFACEMETHODIMP SetSelected(BOOL* autoLogon)
    {
        // 在场标记只放行人工按 Enter/点击提交；这里不再因在场返回 TRUE，
        // 否则 Windows 会显示单「登录」按钮的自动登录界面，或吞掉磁贴上的 Enter。
        *autoLogon = IsUnlockRequested() ? TRUE : FALSE;
        return S_OK;
    }
    IFACEMETHODIMP SetDeselected() { return S_OK; }
    IFACEMETHODIMP GetFieldState(DWORD fid, CREDENTIAL_PROVIDER_FIELD_STATE* pfs, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pfis)
    {
        *pfis = CPFIS_NONE;
        if (fid == FID_PROVIDER_LABEL)
            *pfs = CPFS_HIDDEN;
        else if (fid == FID_TILE || fid == FID_TITLE)
            *pfs = CPFS_DISPLAY_IN_BOTH;
        else
            *pfs = CPFS_DISPLAY_IN_SELECTED_TILE;
        return S_OK;
    }
    IFACEMETHODIMP GetStringValue(DWORD fid, LPWSTR* ppsz)
    {
        int remain = 0;
        bool warn = GetWarnRemain(&remain);
        wchar_t buf[96] = {};
        const wchar_t* text = L"";
        if (fid == FID_PROVIDER_LABEL)
        {
            text = L"蓝牙解锁";
        }
        else if (fid == FID_TITLE)
        {
            if (warn)
            {
                swprintf_s(buf, L"即将解锁  %d 秒", remain);
                text = buf;
            }
            else
                text = L"蓝牙解锁";
        }
        else if (fid == FID_SUBTITLE)
        {
            const wchar_t* hint = HintText();
            if (hint)
                text = hint;
            else if (warn)
                text = L"点下面「取消本次解锁」可停止";
            else if (HasFreshPresence())
                text = L"设备在附近，按 Enter 解锁";
            else
                text = L"点「点击解锁」，设备在旁边即可解开";
        }
        else if (fid == FID_UNLOCK_NOW)
        {
            text = L"点击解锁";
        }
        else if (fid == FID_CANCEL)
        {
            text = L"取消本次解锁";
        }
        else if (fid == FID_SUBMIT)
        {
            text = L"解锁";
        }
        return SHStrDupW(text, ppsz);
    }
    IFACEMETHODIMP GetBitmapValue(DWORD fid, HBITMAP* phbmp)
    {
        if (!phbmp) return E_INVALIDARG;
        *phbmp = nullptr;
        if (fid != FID_TILE) return E_NOTIMPL;
        *phbmp = CreateTileBitmap();
        return *phbmp ? S_OK : E_OUTOFMEMORY;
    }
    IFACEMETHODIMP GetCheckboxValue(DWORD, BOOL*, LPWSTR*) { return E_NOTIMPL; }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo)
    {
        // 独立提交按钮：相邻字段返回自身 ID，锁屏按 Enter/点击磁贴按钮都能触发提交。
        if (dwFieldID != FID_SUBMIT || !pdwAdjacentTo) return E_NOTIMPL;
        *pdwAdjacentTo = FID_SUBMIT;
        return S_OK;
    }
    IFACEMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) { return E_NOTIMPL; }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD, DWORD, LPWSTR*) { return E_NOTIMPL; }
    IFACEMETHODIMP SetStringValue(DWORD, LPCWSTR) { return E_NOTIMPL; }
    IFACEMETHODIMP SetCheckboxValue(DWORD, BOOL) { return E_NOTIMPL; }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) { return E_NOTIMPL; }
    IFACEMETHODIMP CommandLinkClicked(DWORD fid)
    {
        if (fid == FID_UNLOCK_NOW)
        {
            bool requested = WriteNowFile();
            ProvLog(requested ? "user requested console click unlock" : "click unlock rejected: not console or write failed");
            SetStatusText(L"蓝牙解锁", requested ? L"正在确认设备" : L"请在本机锁屏上使用蓝牙解锁，并确认组件已正确安装");
            return S_OK;
        }
        if (fid != FID_CANCEL) return E_NOTIMPL;
        WriteCancelFile();
        ProvLog("user cancelled pending unlock");
        SetStatusText(L"已取消本次解锁", L"设备离开后再靠近才会再次解锁");
        return S_OK;
    }

    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        LPWSTR* ppszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
    {
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        *ppszOptionalStatusText = nullptr;
        *pcpsiOptionalStatusIcon = CPSI_NONE;
        ZeroMemory(pcpcs, sizeof(*pcpcs));

        // 自动解锁走 unlock.req；锁屏上按 Enter 由后台写的短时在场标记放行。
        if (!_accountAvailable) return S_OK;
        char token[33] = {};
        bool requested = IsUnlockRequested(token);
        _manualSubmit = !requested;
        if (!requested)
        {
            if (!HasFreshPresence())
            {
                ProvLog("GetSerialization: no request and no fresh presence");
                return S_OK;
            }
            // 与「点击解锁」一致：远程锁屏不能借本机蓝牙登录。
            if (CurrentSessionId() != WTSGetActiveConsoleSessionId())
            {
                ProvLog("presence submit rejected: not console session");
                return S_OK;
            }
            if (!NewNonce32(token))
            {
                ProvLog("GetSerialization: nonce generation failed");
                return S_OK;
            }
            ProvLog("GetSerialization: manual submit with fresh presence");
        }
        memcpy(_requestNonce, token, 33);

        // 已有结果文件必须可信，防止预置/篡改的结果误导后续验证。
        if (IpcPathExists(kResultPath) && !IsTrustedIpcFile(kResultPath))
        {
            ProvLog("GetSerialization: rejected untrusted result file");
            SHStrDupW(L"解锁结果文件来源不可信，已拒绝。", ppszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }

        wchar_t domain[256] = {}, user[256] = {}, pass[256] = {}, fileSid[256] = {};
        if (!DpapiUnprotectFile(kCredPath.c_str(), domain, user, pass, fileSid, ARRAYSIZE(fileSid)))
        {
            WriteResult(token, "fail");
            if (requested) DeleteTrustedIpcFile(kReqPath);
            ProvLog("GetSerialization: no saved credential");
            SHStrDupW(L"Windows password is not saved.", ppszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }
        if (!_sid[0] && fileSid[0])
            StringCchCopyW(_sid, ARRAYSIZE(_sid), fileSid);
        if (!_account.empty() && _wcsicmp(_account.c_str(), QualifiedAccount(domain, user).c_str()) != 0)
        {
            SecureZeroMemory(pass, sizeof(pass));
            WriteResult(token, "fail");
            if (requested) DeleteTrustedIpcFile(kReqPath);
            ProvLog("GetSerialization: saved account changed");
            SHStrDupW(L"已配置的 Windows 账号已变更。请重新进入锁屏后重试。", ppszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }

        // 请求/在场文件必须是 SYSTEM/Administrators 属主且无可被普通用户写入的 DACL。
        if (!IsTrustedIpcFile(requested ? kReqPath : kPresencePath))
        {
            ProvLog("GetSerialization: rejected untrusted IPC file");
            if (requested) WriteResult(token, "fail");
            _requestNonce[0] = 0;
            SHStrDupW(L"解锁请求来源不可信，已拒绝。", ppszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }

        BYTE* rgb = nullptr;
        DWORD cb = 0;
        HRESULT hr = PackUnlockLogon(domain, user, pass, _cpus, &rgb, &cb);
        SecureZeroMemory(pass, sizeof(pass));
        if (FAILED(hr))
        {
            WriteResult(token, "fail");
            if (requested) DeleteTrustedIpcFile(kReqPath);
            ProvLog("GetSerialization: pack failed");
            return hr;
        }

        ULONG authPkg = 0;
        hr = RetrieveNegotiateAuthPackage(&authPkg);
        if (FAILED(hr))
        {
            CoTaskMemFree(rgb);
            WriteResult(token, "fail");
            if (requested) DeleteTrustedIpcFile(kReqPath);
            ProvLog("GetSerialization: auth package failed");
            return hr;
        }

        pcpcs->ulAuthenticationPackage = authPkg;
        pcpcs->cbSerialization = cb;
        pcpcs->rgbSerialization = rgb;
        pcpcs->clsidCredentialProvider = CLSID_UnlockServerProvider;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        if (requested) DeleteTrustedIpcFile(kReqPath);
        WriteResult(token, "submitted");
        ProvLog("GetSerialization: submitted");
        return S_OK;
    }

    IFACEMETHODIMP ReportResult(NTSTATUS status, NTSTATUS, LPWSTR* ppsz, CREDENTIAL_PROVIDER_STATUS_ICON* icon)
    {
        *ppsz = nullptr;
        *icon = CPSI_NONE;
        WriteResult(_requestNonce, status == 0 ? "ok" : "fail");
        _requestNonce[0] = 0;
        if (status != 0)
        {
        // 连续人工提交失败会触发账户锁定策略：30 秒内忽略在场标记并撤掉它。
            if (_manualSubmit)
            {
                g_presenceBlockedUntil = GetTickCount64() + 30000;
                DeleteTrustedIpcFile(kPresencePath);
            }

            const wchar_t* message = L"Windows 拒绝登录：密码错误，或该账户只允许 Windows Hello 登录。";
            if (status == (NTSTATUS)0xC0000234) message = L"账户已被锁定，请稍后再试。";
            else if (status == (NTSTATUS)0xC0000071) message = L"密码已过期，请先在 Windows 中更新密码。";
            SHStrDupW(message, ppsz);

            char detail[96] = {};
            sprintf_s(detail, "ReportResult: logon failed 0x%08X", (unsigned)status);
            ProvLog(detail);
            *icon = CPSI_ERROR;
        }
        else
            ProvLog("ReportResult: logon succeeded");
        return S_OK;
    }

    IFACEMETHODIMP GetUserSid(LPWSTR* sid)
    {
        if (!_sid[0])
        {
            *sid = nullptr;
            return S_FALSE;
        }
        return SHStrDupW(_sid, sid);
    }

private:
    LONG _ref;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus;
    ICredentialProviderCredentialEvents* _events;
    wchar_t _sid[256];
    std::wstring _account;
    bool _accountAvailable;
    char _requestNonce[33];
    bool _manualSubmit;
};

class UnlockProvider : public ICredentialProvider, public ICredentialProviderSetUserArray
{
public:
    UnlockProvider() : _ref(1), _cpus(CPUS_INVALID), _events(nullptr), _upAdvise(0),
        _cred(nullptr), _watchWindow(nullptr), _watchGeneration(0), _accountAvailable(true)
    {
        _userSid[0] = 0;
        InterlockedIncrement(&g_dllRef);
    }
    ~UnlockProvider()
    {
        StopWatcher();
        if (_cred) _cred->Release();
        SafeRelease((IUnknown**)&_events);
        InterlockedDecrement(&g_dllRef);
    }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv)
    {
        if (riid == IID_IUnknown || riid == IID_ICredentialProvider)
            *ppv = static_cast<ICredentialProvider*>(this);
        else if (riid == IID_ICredentialProviderSetUserArray)
            *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
        else
        {
            *ppv = nullptr;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }
    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&_ref); }
    IFACEMETHODIMP_(ULONG) Release()
    {
        LONG c = InterlockedDecrement(&_ref);
        if (!c) delete this;
        return c;
    }

    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD)
    {
        if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION)
            return E_NOTIMPL;
        _cpus = cpus;
        if (_cred) { _cred->Release(); _cred = nullptr; }
        _cred = new (std::nothrow) UnlockCredential();
        if (!_cred) return E_OUTOFMEMORY;
        _cred->SetAccount(_userSid, _account, _accountAvailable);
        ProvLog(cpus == CPUS_UNLOCK_WORKSTATION ? "SetUsageScenario unlock" : "SetUsageScenario logon");
        return _cred->RuntimeClassInitialize(cpus);
    }
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) { return E_NOTIMPL; }

    IFACEMETHODIMP Advise(ICredentialProviderEvents* ev, UINT_PTR up)
    {
        if (ev) ev->AddRef();
        UnAdvise();
        _events = ev;
        _upAdvise = up;
        if (!_events) return S_OK;
        HRESULT hr = StartWatcher();
        if (FAILED(hr))
        {
            UnAdvise();
            ProvLog("failed to start lock-screen monitoring");
        }
        return hr;
    }
    IFACEMETHODIMP UnAdvise()
    {
        StopWatcher();
        SafeRelease((IUnknown**)&_events);
        return S_OK;
    }

    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdw) { *pdw = FID_COUNT; return S_OK; }
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD i, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd)
    {
        if (i >= FID_COUNT || !ppcpfd) return E_INVALIDARG;
        auto* fd = (CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*)CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR));
        if (!fd) return E_OUTOFMEMORY;
        ZeroMemory(fd, sizeof(*fd));
        fd->dwFieldID = i;
        if (i == FID_TILE)
        {
            fd->cpft = CPFT_TILE_IMAGE;
            fd->guidFieldType = CPFG_CREDENTIAL_PROVIDER_LOGO;
            SHStrDupW(L"Image", &fd->pszLabel);
        }
        else if (i == FID_PROVIDER_LABEL)
        {
            fd->cpft = CPFT_SMALL_TEXT;
            fd->guidFieldType = CPFG_CREDENTIAL_PROVIDER_LABEL;
            SHStrDupW(L"蓝牙解锁", &fd->pszLabel);
        }
        else if (i == FID_TITLE)
        {
            fd->cpft = CPFT_LARGE_TEXT;
            SHStrDupW(L"蓝牙解锁", &fd->pszLabel);
        }
        else if (i == FID_UNLOCK_NOW)
        {
            fd->cpft = CPFT_COMMAND_LINK;
            SHStrDupW(L"点击解锁", &fd->pszLabel);
        }
        else if (i == FID_CANCEL)
        {
            fd->cpft = CPFT_COMMAND_LINK;
            SHStrDupW(L"取消本次解锁", &fd->pszLabel);
        }
        else if (i == FID_SUBMIT)
        {
            fd->cpft = CPFT_SUBMIT_BUTTON;
            fd->guidFieldType = CPFG_STANDALONE_SUBMIT_BUTTON;
            SHStrDupW(L"解锁", &fd->pszLabel);
        }
        else
        {
            fd->cpft = CPFT_SMALL_TEXT;
            SHStrDupW(L"状态", &fd->pszLabel);
        }
        *ppcpfd = fd;
        return S_OK;
    }

    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault)
    {
        const bool available = _cred && _accountAvailable;
        *pdwCount = available ? 1 : 0;
        *pdwDefault = available ? 0 : CREDENTIAL_PROVIDER_NO_DEFAULT;
        BOOL autoLogon = available && IsUnlockRequested() ? TRUE : FALSE;
        *pbAutoLogonWithDefault = autoLogon;
        if (autoLogon) ProvLog("GetCredentialCount auto-logon");
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialAt(DWORD i, ICredentialProviderCredential** ppcpc)
    {
        if (i != 0 || !_cred || !_accountAvailable) return E_INVALIDARG;
        return _cred->QueryInterface(IID_ICredentialProviderCredential, (void**)ppcpc);
    }

    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users)
    {
        _userSid[0] = 0;
        _account.clear();
        _accountAvailable = !users;
        if (!users) return S_OK;
        DWORD count = 0;
        if (SUCCEEDED(users->GetCount(&count)))
        {
            if (count == 0)
                _accountAvailable = true;
            else
            {
                wchar_t domain[256] = {}, username[256] = {}, fileSid[256] = {};
                if (DpapiUnprotectFile(kCredPath.c_str(), domain, username, nullptr, fileSid, ARRAYSIZE(fileSid)))
                {
                    _account = QualifiedAccount(domain, username);
                    std::wstring sid = FindAccountSid(users, count, _account, fileSid);
                    if (!sid.empty())
                    {
                        StringCchCopyW(_userSid, ARRAYSIZE(_userSid), sid.c_str());
                        ProvLog("SetUserArray got SID");
                    }
                    _accountAvailable = !sid.empty();
                }
            }
        }
        if (_cred)
            _cred->SetAccount(_userSid, _account, _accountAvailable);
        return S_OK;
    }

private:
    enum : UINT { WatcherMessage = WM_APP + 1 };
    enum : LPARAM { RefreshFields = 1, Reenumerate = 2 };

    struct WatcherContext
    {
        HWND window;
        UINT_PTR generation;
        HANDLE stop = nullptr;
        HMODULE module = nullptr;

        ~WatcherContext()
        {
            if (stop) CloseHandle(stop);
        }

        bool IsStopping() const { return WaitForSingleObject(stop, 0) != WAIT_TIMEOUT; }

        void Post(LPARAM changes) const
        {
            if (!IsStopping())
                PostMessageW(window, WatcherMessage, generation, changes);
        }
    };

    static HRESULT LastWin32Failure()
    {
        const DWORD error = GetLastError();
        return HRESULT_FROM_WIN32(error ? error : ERROR_GEN_FAILURE);
    }

    HRESULT StartWatcher()
    {
        _watchWindow = CreateWindowExW(0, L"STATIC", nullptr, 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, nullptr, nullptr);
        if (!_watchWindow) return LastWin32Failure();
        if (!SetWindowSubclass(_watchWindow, WatcherWindowProc, 1, reinterpret_cast<DWORD_PTR>(this)))
            return E_FAIL;

        _stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!_stop) return LastWin32Failure();

        static LONG64 generation = 0;
        _watchGeneration = static_cast<UINT_PTR>(InterlockedIncrement64(&generation));
        auto state = std::unique_ptr<WatcherContext>(new (std::nothrow) WatcherContext{ _watchWindow, _watchGeneration });
        if (!state) return E_OUTOFMEMORY;
        auto process = GetCurrentProcess();
        if (!DuplicateHandle(process, _stop, process, &state->stop, 0, FALSE, DUPLICATE_SAME_ACCESS))
            return LastWin32Failure();

        // The worker owns its signal and module reference until it stops.
        if (g_hModule && !GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
            reinterpret_cast<LPCWSTR>(g_hModule), &state->module))
            return LastWin32Failure();

        auto* workerState = state.release();
        HANDLE thread = CreateThread(nullptr, 0, WatcherThread, workerState, 0, nullptr);
        if (!thread)
        {
            HRESULT hr = LastWin32Failure();
            if (workerState->module) FreeLibrary(workerState->module);
            delete workerState;
            return hr;
        }
        CloseHandle(thread);
        return S_OK;
    }

    void StopWatcher()
    {
        _watchGeneration = 0;
        auto window = _watchWindow;
        _watchWindow = nullptr;
        if (_stop)
        {
            SetEvent(_stop);
            CloseHandle(_stop);
            _stop = nullptr;
        }
        if (window)
        {
            RemoveWindowSubclass(window, WatcherWindowProc, 1);
            DestroyWindow(window);
        }
    }

    static LRESULT CALLBACK WatcherWindowProc(HWND window, UINT message, WPARAM generation, LPARAM changes,
        UINT_PTR, DWORD_PTR data)
    {
        if (message != WatcherMessage)
            return DefSubclassProc(window, message, generation, changes);

        auto* self = reinterpret_cast<UnlockProvider*>(data);
        if (self->_watchWindow != window || self->_watchGeneration != generation)
            return 0;

        // A Windows callback can re-enter UnAdvise or replace the credential.
        self->AddRef();
        if ((changes & Reenumerate) && self->_events)
        {
            auto* events = self->_events;
            events->AddRef();
            events->CredentialsChanged(self->_upAdvise);
            events->Release();
        }
        if ((changes & RefreshFields) && self->_watchWindow == window &&
            self->_watchGeneration == generation && self->_cred)
        {
            auto* credential = self->_cred;
            credential->AddRef();
            credential->RefreshWarnUi();
            credential->Release();
        }
        self->Release();
        return 0;
    }

    static DWORD WINAPI WatcherThread(LPVOID param)
    {
        std::unique_ptr<WatcherContext> state(static_cast<WatcherContext*>(param));
        HANDLE pulse = CreatePulseEvent();
        HANDLE waits[2] = { state->stop, pulse };
        bool warnActive = false;
        int lastRemain = -1;
        int lastHintCode = 0;
        bool presenceActive = false;
        ULONGLONG waitingSince = 0;
        bool unlockRequestActive = false;
        while (true)
        {
            DWORD wait = WaitForMultipleObjects(pulse ? 2 : 1, waits, FALSE, 400);
            if (wait != WAIT_TIMEOUT && wait != WAIT_OBJECT_0 + 1)
            {
                if (wait == WAIT_FAILED) ProvLog("lock-screen monitor wait failed");
                break;
            }

            int remain = 0;
            bool warn = GetWarnRemain(&remain);
            bool warningStarted = warn && !warnActive;
            bool refresh = warn != warnActive || (warn && remain != lastRemain);
            warnActive = warn;
            lastRemain = remain;

            // 未校验安全描述符的 req 不触发合成鼠标/键盘注入，避免被伪造文件用来干扰锁屏。
            bool unlockReq = IsUnlockRequested() && IsTrustedIpcFile(kReqPath);

            bool presence = HasFreshPresence();
            if (presence != presenceActive)
            {
                presenceActive = presence;
                refresh = true;
            }

            int hintCode = HintCode();
            if (hintCode == 3)
            {
                if (!waitingSince) waitingSince = GetTickCount64();
                if (GetTickCount64() - waitingSince >= 25000)
                {
                    WriteHintFile("timeout");
                    hintCode = 4;
                }
            }
            else waitingSince = 0;
            if (hintCode != lastHintCode)
            {
                lastHintCode = hintCode;
                refresh = true;
            }

            if (refresh)
                state->Post(RefreshFields | (warningStarted ? Reenumerate : 0));

            if (warningStarted && !state->IsStopping())
            {
                // 只滑一次，把锁屏壁纸划开，倒计时磁贴才能看见；用户刚有输入时不需要。
                if (!UserRecentlyActive()) DismissLockWallpaper(state->stop);
                ProvLog("pending unlock, show countdown");
            }

            if (unlockReq && !state->IsStopping())
            {
                if (!unlockRequestActive)
                {
                    unlockRequestActive = true;
                    if (!UserRecentlyActive()) DismissLockWallpaper(state->stop);
                }
                ProvLog("CredentialsChanged");
                state->Post(Reenumerate);
            }
            else
            {
                unlockRequestActive = false;
            }
        }
        if (pulse) CloseHandle(pulse);
        HMODULE module = state->module;
        state.reset();
        if (module) FreeLibraryAndExitThread(module, 0);
        return 0;
    }

    LONG _ref;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus;
    ICredentialProviderEvents* _events;
    UINT_PTR _upAdvise;
    UnlockCredential* _cred;
    HWND _watchWindow;
    UINT_PTR _watchGeneration;
    HANDLE _stop = nullptr;
    wchar_t _userSid[128];
    std::wstring _account;
    bool _accountAvailable;
};

class ClassFactory : public IClassFactory
{
public:
    ClassFactory() : _ref(1) { InterlockedIncrement(&g_dllRef); }
    ~ClassFactory() { InterlockedDecrement(&g_dllRef); }

    IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv)
    {
        if (riid == IID_IUnknown || riid == IID_IClassFactory)
        {
            *ppv = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&_ref); }
    IFACEMETHODIMP_(ULONG) Release()
    {
        LONG c = InterlockedDecrement(&_ref);
        if (!c) delete this;
        return c;
    }
    IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv)
    {
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto* p = new (std::nothrow) UnlockProvider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    IFACEMETHODIMP LockServer(BOOL f) { if (f) InterlockedIncrement(&g_dllRef); else InterlockedDecrement(&g_dllRef); return S_OK; }

private:
    LONG _ref;
};

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        g_hModule = h;
        DisableThreadLibraryCalls(h);
    }
    return TRUE;
}

STDAPI DllCanUnloadNow() { return g_dllRef > 0 ? S_FALSE : S_OK; }

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)
{
    if (rclsid != CLSID_UnlockServerProvider) return CLASS_E_CLASSNOTAVAILABLE;
    auto* f = new (std::nothrow) ClassFactory();
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(riid, ppv);
    f->Release();
    return hr;
}

static HRESULT WriteReg(HKEY root, const wchar_t* sub, const wchar_t* name, const wchar_t* value)
{
    HKEY k = nullptr;
    LONG e = RegCreateKeyExW(root, sub, 0, nullptr, 0, KEY_WRITE, nullptr, &k, nullptr);
    if (e != ERROR_SUCCESS) return HRESULT_FROM_WIN32(e);
    e = RegSetValueExW(k, name, 0, REG_SZ, (const BYTE*)value, (DWORD)((wcslen(value) + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return HRESULT_FROM_WIN32(e);
}

STDAPI DllRegisterServer()
{
    wchar_t path[MAX_PATH] = {};
    GetModuleFileNameW(g_hModule, path, MAX_PATH);
    HRESULT hr = WriteReg(HKEY_CLASSES_ROOT,
        L"CLSID\\{A31E8C27-9B14-4F6D-8E52-1C7A9D04E6B3}", nullptr, L"UnlockServer Credential Provider");
    if (SUCCEEDED(hr))
        hr = WriteReg(HKEY_CLASSES_ROOT,
            L"CLSID\\{A31E8C27-9B14-4F6D-8E52-1C7A9D04E6B3}\\InprocServer32", nullptr, path);
    if (SUCCEEDED(hr))
        hr = WriteReg(HKEY_CLASSES_ROOT,
            L"CLSID\\{A31E8C27-9B14-4F6D-8E52-1C7A9D04E6B3}\\InprocServer32", L"ThreadingModel", L"Apartment");
    if (SUCCEEDED(hr))
        hr = WriteReg(HKEY_LOCAL_MACHINE, kProviderKey, nullptr, L"UnlockServer");
    return hr;
}

STDAPI DllUnregisterServer()
{
    RegDeleteTreeW(HKEY_CLASSES_ROOT, L"CLSID\\{A31E8C27-9B14-4F6D-8E52-1C7A9D04E6B3}");
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, kProviderKey);
    return S_OK;
}
