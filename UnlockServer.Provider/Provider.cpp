#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <dpapi.h>
#include <credentialprovider.h>
#include <ntsecapi.h>
#include <strsafe.h>
#include <shlguid.h>
#include <shlwapi.h>
#include <new>
#include <string>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "credui.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "crypt32.lib")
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
static const wchar_t kCredPath[] = L"C:\\ProgramData\\UnlockServer\\local.cred";
static DWORD CurrentSessionId()
{
    DWORD id = 0xFFFFFFFF;
    ProcessIdToSessionId(GetCurrentProcessId(), &id);
    return id;
}

static std::wstring SessionPath(const wchar_t* kind)
{
    return L"C:\\ProgramData\\UnlockServer\\unlock." + std::to_wstring(CurrentSessionId()) + L"." + kind;
}

// 每个 LogonUI 只消费自身会话的指令，RDP 与物理控制台不会抢同一个文件。
static const std::wstring kReqPath = SessionPath(L"req");
static const std::wstring kWarnPath = SessionPath(L"warn");
static const std::wstring kCancelPath = SessionPath(L"cancel");
static const std::wstring kNowPath = SessionPath(L"now");
static const std::wstring kHintPath = SessionPath(L"hint");
static const std::wstring kResultPath = SessionPath(L"result");
static const std::wstring kPresencePath = SessionPath(L"presence");
static const wchar_t kLogPath[] = L"C:\\ProgramData\\UnlockServer\\provider.log";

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

static void ProvLog(const char* msg)
{
    // provider.log 由 SYSTEM 创建，目录收紧后需显式给 Users 读，便于诊断脚本收集。
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa = {};
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)(A;;FR;;;AU)", SDDL_REVISION_1, &sd, nullptr))
    {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
    }
    HANDLE h = CreateFileW(kLogPath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
        sa.lpSecurityDescriptor ? &sa : nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (sd) LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) return;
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
        (*pp)->Release();
        *pp = nullptr;
    }
}

static HANDLE CreatePulseEvent()
{
    SECURITY_DESCRIPTOR sd;
    InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&sd, TRUE, nullptr, FALSE);
    SECURITY_ATTRIBUTES sa = { sizeof(sa), &sd, FALSE };
    return CreateEventW(&sa, FALSE, FALSE, kEventName);
}

// IPC 目录允许 BuiltinUsers 写入（多用户共享），因此必须校验文件属主：
// 只接受 SYSTEM、Administrators 或本次要登录的账户，挡住同机其他用户伪造请求。
static bool IsTrustedIpcOwner(const std::wstring& path, const wchar_t* expectedSid)
{
    HANDLE h = CreateFileW(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    bool trusted = false;
    if (GetSecurityInfo(h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
            &owner, nullptr, nullptr, nullptr, &sd) == ERROR_SUCCESS && owner)
    {
        LPWSTR sidText = nullptr;
        if (ConvertSidToStringSidW(owner, &sidText) && sidText)
        {
            trusted = _wcsicmp(sidText, L"S-1-5-18") == 0
                || _wcsicmp(sidText, L"S-1-5-32-544") == 0
                || (expectedSid && *expectedSid && _wcsicmp(sidText, expectedSid) == 0);
            LocalFree(sidText);
        }
    }
    if (sd) LocalFree(sd);
    CloseHandle(h);
    return trusted;
}

static bool ReadUtf8File(const wchar_t* path, char* buf, DWORD bufSize)
{
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD read = 0;
    BOOL ok = ReadFile(h, buf, bufSize - 1, &read, nullptr);
    CloseHandle(h);
    if (!ok) return false;
    buf[read] = 0;
    return read > 0;
}

static bool IsUnlockRequested(unsigned long long* token = nullptr)
{
    char raw[64] = {};
    if (!ReadUtf8File(kReqPath.c_str(), raw, sizeof(raw))) return false;
    unsigned long long ticks = 0;
    if (sscanf_s(raw, "%llu", &ticks) != 1 || ticks == 0) return false;

    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER now;
    now.LowPart = ft.dwLowDateTime;
    now.HighPart = ft.dwHighDateTime;
    const unsigned long long epochDiff = 504911232000000000ULL;
    unsigned long long nowTicks = now.QuadPart + epochDiff;
    if (nowTicks < ticks || nowTicks - ticks >= 20ULL * 10000000ULL) return false;
    if (token) *token = ticks;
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
    unsigned long long ticks = 0;
    if (sscanf_s(raw, "%llu", &ticks) != 1 || ticks == 0) return false;
    unsigned long long nowTicks = NowDotNetTicks();
    if (nowTicks >= ticks) return false;
    *seconds = (int)((ticks - nowTicks) / 10000000ULL);
    return *seconds > 0;
}

static void AttachInputDesktop()
{
    HDESK input = OpenInputDesktop(0, FALSE,
        DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_SWITCHDESKTOP | GENERIC_ALL);
    if (!input)
        input = OpenDesktopW(L"Winlogon", 0, FALSE,
            DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_SWITCHDESKTOP | GENERIC_ALL);
    if (!input) return;
    SetThreadDesktop(input);
    CloseDesktop(input);
}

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

static void DismissLockWallpaper()
{
    AttachInputDesktop();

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

    SendAbsMouse(x, h - 30, MOUSEEVENTF_LEFTDOWN);
    Sleep(20);
    for (int i = 1; i <= 10; i++)
    {
        SendAbsMouse(x, h - 30 - i * (h / 12), 0);
        Sleep(12);
    }
    SendAbsMouse(x, 40, MOUSEEVENTF_LEFTUP);
    Sleep(30);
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

// 会话用户 SID：Provider 写出的 now/cancel/hint/result 需要让该用户读取，
// 目录收紧后这些文件默认只有 SYSTEM/Administrators 可访问。
static wchar_t g_sessionSid[256] = {};

// 以受限 DACL 创建文件：SYSTEM/Administrators 完全控制，可选再授予一个 SID 指定权限。
// rights 为 SDDL 权限串（如 L"FRSD" = 泛读 + 删除）。
static bool WriteTextFileSddl(const wchar_t* path, const char* text, const wchar_t* sid, const wchar_t* rights)
{
    std::wstring sddl = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)";
    const wchar_t* aclSid = (sid && *sid) ? sid : L"AU";
    if (rights && *rights)
        sddl += std::wstring(L"(A;;") + rights + L";;;" + aclSid + L")";

    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa = {};
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr))
    {
        sa.nLength = sizeof(sa);
        sa.lpSecurityDescriptor = sd;
        sa.bInheritHandle = FALSE;
    }

    // 先删再建：避免复用攻击者预置的同名文件（属主/DACL 会保留下来）。
    DeleteFileW(path);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        sa.lpSecurityDescriptor ? &sa : nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (sd) LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    DWORD size = (DWORD)strlen(text);
    bool ok = WriteFile(h, text, size, &written, nullptr) && written == size;
    CloseHandle(h);
    return ok;
}

static bool WriteTextFile(const wchar_t* path, const char* text)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    DWORD size = (DWORD)strlen(text);
    bool ok = WriteFile(h, text, size, &written, nullptr) && written == size;
    CloseHandle(h);
    return ok;
}

static void WriteResult(unsigned long long token, const char* status)
{
    if (!token) return;
    char text[64] = {};
    sprintf_s(text, "%llu|%s", token, status);
    WriteTextFileSddl(kResultPath.c_str(), text, g_sessionSid, L"FR");
    PulseUnlock();
}

static int HintCode()
{
    char raw[32] = {};
    if (!ReadUtf8File(kHintPath.c_str(), raw, sizeof(raw))) return 0;
    if (strcmp(raw, "away") == 0) return 1;
    if (strcmp(raw, "fail") == 0) return 2;
    if (strcmp(raw, "waiting") == 0) return 3;
    if (strcmp(raw, "timeout") == 0) return 4;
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
    char line[32] = {};
    sprintf_s(line, "%llu", NowDotNetTicks());
    WriteTextFileSddl(kHintPath.c_str(), "waiting", g_sessionSid, L"FRSD");
    if (!WriteTextFileSddl(kNowPath.c_str(), line, g_sessionSid, L"FRSD"))
    {
        WriteTextFileSddl(kHintPath.c_str(), "fail", g_sessionSid, L"FRSD");
        return false;
    }
    PulseUnlock();
    return true;
}

static void WriteCancelFile()
{
    char line[32] = {};
    sprintf_s(line, "%llu", NowDotNetTicks());
    WriteTextFileSddl(kCancelPath.c_str(), line, g_sessionSid, L"FRSD");
    DeleteFileW(kWarnPath.c_str());
}

static bool DpapiUnprotectFile(const wchar_t* path, wchar_t* domain, wchar_t* user, wchar_t* pass, wchar_t* sid, DWORD cch)
{
    domain[0] = user[0] = pass[0] = 0;
    if (sid) sid[0] = 0;

    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 64 * 1024)
    {
        CloseHandle(h);
        return false;
    }
    DWORD n = (DWORD)sz.QuadPart;
    BYTE* blob = (BYTE*)LocalAlloc(LMEM_FIXED, n);
    DWORD read = 0;
    BOOL ok = ReadFile(h, blob, n, &read, nullptr);
    CloseHandle(h);
    if (!ok || read != n)
    {
        LocalFree(blob);
        return false;
    }

    DATA_BLOB in = {}, out = {};
    in.pbData = blob;
    in.cbData = read;
    if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out))
    {
        LocalFree(blob);
        ProvLog("CryptUnprotectData failed");
        return false;
    }
    LocalFree(blob);

    int wlen = MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)out.pbData, (int)out.cbData, nullptr, 0);
    wchar_t* wide = (wchar_t*)LocalAlloc(LMEM_FIXED, (wlen + 1) * sizeof(wchar_t));
    MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)out.pbData, (int)out.cbData, wide, wlen);
    wide[wlen] = 0;
    LocalFree(out.pbData);

    wchar_t* p1 = wcschr(wide, L'\n');
    if (!p1) { LocalFree(wide); return false; }
    *p1 = 0;
    wchar_t* p2 = wcschr(p1 + 1, L'\n');
    if (!p2) { LocalFree(wide); return false; }
    *p2 = 0;
    wchar_t* p3 = wcschr(p2 + 1, L'\n');
    if (p3) *p3 = 0;

    StringCchCopyW(domain, cch, wide[0] ? wide : L".");
    StringCchCopyW(user, cch, p1 + 1);
    StringCchCopyW(pass, cch, p2 + 1);
    if (sid && p3)
        StringCchCopyW(sid, cch, p3 + 1);

    SecureZeroMemory(wide, (wlen + 1) * sizeof(wchar_t));
    LocalFree(wide);
    return user[0] != 0 && pass[0] != 0;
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
    UnlockCredential() : _ref(1), _cpus(CPUS_INVALID), _events(nullptr), _requestToken(0), _manualSubmit(false)
    {
        _sid[0] = 0;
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
        StringCchCopyW(g_sessionSid, ARRAYSIZE(g_sessionSid), sid ? sid : L"");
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
        _events->SetFieldString(this, FID_TITLE, title);
        const wchar_t* hint = HintText();
        if (hint)
            _events->SetFieldString(this, FID_SUBTITLE, hint);
        else if (warn)
            _events->SetFieldString(this, FID_SUBTITLE, L"点下面「取消本次解锁」可停止");
        else if (HasFreshPresence())
            _events->SetFieldString(this, FID_SUBTITLE, L"设备在附近，按 Enter 解锁");
        else
            _events->SetFieldString(this, FID_SUBTITLE, L"点「点击解锁」，设备在旁边即可解开");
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
        SafeRelease((IUnknown**)&_events);
        _events = ev;
        if (_events) _events->AddRef();
        return S_OK;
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
            if (_events)
            {
                _events->SetFieldString(this, FID_TITLE, L"蓝牙解锁");
                _events->SetFieldString(this, FID_SUBTITLE, requested ? L"正在确认设备" : L"请在本机锁屏上使用蓝牙解锁，并确认组件已正确安装");
            }
            return S_OK;
        }
        if (fid != FID_CANCEL) return E_NOTIMPL;
        WriteCancelFile();
        ProvLog("user cancelled pending unlock");
        if (_events)
        {
            _events->SetFieldString(this, FID_TITLE, L"已取消本次解锁");
            _events->SetFieldString(this, FID_SUBTITLE, L"设备离开后再靠近才会再次解锁");
        }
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
        unsigned long long token = 0;
        bool requested = IsUnlockRequested(&token);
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
            token = NowDotNetTicks();
            ProvLog("GetSerialization: manual submit with fresh presence");
        }
        _requestToken = token;

        wchar_t domain[256] = {}, user[256] = {}, pass[256] = {}, fileSid[256] = {};
        if (!DpapiUnprotectFile(kCredPath, domain, user, pass, fileSid, ARRAYSIZE(fileSid)))
        {
            WriteResult(token, "fail");
            DeleteFileW(kReqPath.c_str());
            ProvLog("GetSerialization: no saved credential");
            SHStrDupW(L"Windows password is not saved.", ppszOptionalStatusText);
            *pcpsiOptionalStatusIcon = CPSI_ERROR;
            return S_OK;
        }
        if (!_sid[0] && fileSid[0])
            StringCchCopyW(_sid, ARRAYSIZE(_sid), fileSid);

        // 只接受 SYSTEM、Administrators 或本次登录账户写入的请求，防止同机其他用户伪造。
        const wchar_t* expectedSid = fileSid[0] ? fileSid : (_sid[0] ? _sid : nullptr);
        if (!IsTrustedIpcOwner(requested ? kReqPath : kPresencePath, expectedSid))
        {
            ProvLog("GetSerialization: rejected untrusted IPC owner");
            if (requested) WriteResult(token, "fail");
            DeleteFileW(kReqPath.c_str());
            // 自愈：删掉伪造的在场标记，避免它一直挡住 Enter 解锁。
            DeleteFileW(kPresencePath.c_str());
            _requestToken = 0;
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
            DeleteFileW(kReqPath.c_str());
            ProvLog("GetSerialization: pack failed");
            return hr;
        }

        ULONG authPkg = 0;
        hr = RetrieveNegotiateAuthPackage(&authPkg);
        if (FAILED(hr))
        {
            CoTaskMemFree(rgb);
            WriteResult(token, "fail");
            DeleteFileW(kReqPath.c_str());
            ProvLog("GetSerialization: auth package failed");
            return hr;
        }

        pcpcs->ulAuthenticationPackage = authPkg;
        pcpcs->cbSerialization = cb;
        pcpcs->rgbSerialization = rgb;
        pcpcs->clsidCredentialProvider = CLSID_UnlockServerProvider;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        DeleteFileW(kReqPath.c_str());
        WriteResult(token, "submitted");
        ProvLog("GetSerialization: submitted");
        return S_OK;
    }

    IFACEMETHODIMP ReportResult(NTSTATUS status, NTSTATUS, LPWSTR* ppsz, CREDENTIAL_PROVIDER_STATUS_ICON* icon)
    {
        *ppsz = nullptr;
        *icon = CPSI_NONE;
        WriteResult(_requestToken, status == 0 ? "ok" : "fail");
        _requestToken = 0;
        if (status != 0)
        {
            WriteTextFileSddl(kHintPath.c_str(), "fail", g_sessionSid, L"FRSD");
        // 连续人工提交失败会触发账户锁定策略：30 秒内忽略在场标记并撤掉它。
            if (_manualSubmit)
            {
                g_presenceBlockedUntil = GetTickCount64() + 30000;
                DeleteFileW(kPresencePath.c_str());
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
    unsigned long long _requestToken;
    bool _manualSubmit;
};

class UnlockProvider : public ICredentialProvider, public ICredentialProviderSetUserArray
{
public:
    UnlockProvider() : _ref(1), _cpus(CPUS_INVALID), _events(nullptr), _upAdvise(0),
        _cred(nullptr), _stop(nullptr), _thread(nullptr), _warnActive(false), _lastRemain(-1), _hintCode(0),
        _presenceActive(false)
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
        if (_userSid[0]) _cred->SetSid(_userSid);
        ProvLog(cpus == CPUS_UNLOCK_WORKSTATION ? "SetUsageScenario unlock" : "SetUsageScenario logon");
        return _cred->RuntimeClassInitialize(cpus);
    }
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) { return E_NOTIMPL; }

    IFACEMETHODIMP Advise(ICredentialProviderEvents* ev, UINT_PTR up)
    {
        SafeRelease((IUnknown**)&_events);
        _events = ev;
        if (_events) _events->AddRef();
        _upAdvise = up;
        StartWatcher();
        return S_OK;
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
        *pdwCount = 1;
        *pdwDefault = 0;
        BOOL autoLogon = IsUnlockRequested() ? TRUE : FALSE;
        *pbAutoLogonWithDefault = autoLogon;
        if (autoLogon) ProvLog("GetCredentialCount auto-logon");
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialAt(DWORD i, ICredentialProviderCredential** ppcpc)
    {
        if (i != 0 || !_cred) return E_INVALIDARG;
        return _cred->QueryInterface(IID_ICredentialProviderCredential, (void**)ppcpc);
    }

    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users)
    {
        _userSid[0] = 0;
        if (!users) return S_OK;
        DWORD count = 0;
        if (FAILED(users->GetCount(&count)) || count == 0) return S_OK;
        ICredentialProviderUser* user = nullptr;
        if (SUCCEEDED(users->GetAt(0, &user)) && user)
        {
            LPWSTR sid = nullptr;
            if (SUCCEEDED(user->GetSid(&sid)) && sid)
            {
                StringCchCopyW(_userSid, ARRAYSIZE(_userSid), sid);
                StringCchCopyW(g_sessionSid, ARRAYSIZE(g_sessionSid), sid);
                CoTaskMemFree(sid);
                ProvLog("SetUserArray got SID");
            }
            user->Release();
        }
        if (_cred && _userSid[0])
            _cred->SetSid(_userSid);
        return S_OK;
    }

private:
    void StartWatcher()
    {
        StopWatcher();
        _stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        _thread = CreateThread(nullptr, 0, WatcherThread, this, 0, nullptr);
    }
    void StopWatcher()
    {
        if (_stop) SetEvent(_stop);
        if (_thread)
        {
            WaitForSingleObject(_thread, 2000);
            CloseHandle(_thread);
            _thread = nullptr;
        }
        if (_stop) { CloseHandle(_stop); _stop = nullptr; }
    }

    static DWORD WINAPI WatcherThread(LPVOID param)
    {
        auto* self = (UnlockProvider*)param;
        HANDLE pulse = CreatePulseEvent();
        HANDLE waits[2] = { self->_stop, pulse };
        ULONGLONG waitingSince = 0;
        while (true)
        {
            DWORD w = WaitForMultipleObjects(pulse ? 2 : 1, waits, FALSE, 400);
            if (w == WAIT_OBJECT_0) break;

            int remain = 0;
            bool warn = GetWarnRemain(&remain);
            // 未校验属主的 req 不触发合成鼠标/键盘注入，避免被伪造文件用来干扰锁屏。
            bool unlockReq = IsUnlockRequested()
                && IsTrustedIpcOwner(kReqPath, self->_userSid[0] ? self->_userSid : nullptr);

            if (warn && !self->_warnActive)
            {
                self->_warnActive = true;
                if (self->_events)
                    self->_events->CredentialsChanged(self->_upAdvise);
                if (self->_cred)
                    self->_cred->RefreshWarnUi();
                // 只滑一次，把锁屏壁纸划开，倒计时磁贴才能看见；用户刚有输入时不需要。
                if (!UserRecentlyActive()) DismissLockWallpaper();
                ProvLog("pending unlock, show countdown");
            }
            else if (warn)
            {
                if (self->_cred && remain != self->_lastRemain)
                    self->_cred->RefreshWarnUi();
            }
            else if (!warn && self->_warnActive)
            {
                self->_warnActive = false;
                if (self->_cred)
                    self->_cred->RefreshWarnUi();
            }

            bool presence = HasFreshPresence();
            if (presence != self->_presenceActive)
            {
                self->_presenceActive = presence;
                if (self->_cred) self->_cred->RefreshWarnUi();
            }

            int hintCode = HintCode();
            if (hintCode == 3)
            {
                if (!waitingSince) waitingSince = GetTickCount64();
                if (GetTickCount64() - waitingSince >= 25000)
                {
                    WriteTextFileSddl(kHintPath.c_str(), "timeout", g_sessionSid, L"FRSD");
                    hintCode = 4;
                }
            }
            else waitingSince = 0;
            if (self->_cred && hintCode != self->_hintCode)
            {
                self->_hintCode = hintCode;
                self->_cred->RefreshWarnUi();
            }

            self->_lastRemain = remain;

            if (unlockReq && self->_events)
            {
                if (!UserRecentlyActive()) DismissLockWallpaper();
                ProvLog("CredentialsChanged");
                self->_events->CredentialsChanged(self->_upAdvise);
            }
        }
        if (pulse) CloseHandle(pulse);
        return 0;
    }

    LONG _ref;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO _cpus;
    ICredentialProviderEvents* _events;
    UINT_PTR _upAdvise;
    UnlockCredential* _cred;
    HANDLE _stop;
    HANDLE _thread;
    wchar_t _userSid[128];
    bool _warnActive;
    int _lastRemain;
    int _hintCode;
    bool _presenceActive;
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
        ProvLog("DllMain attach");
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
