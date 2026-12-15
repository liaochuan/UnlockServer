#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>
#include <vector>
#include <cstdio>
#include <stdexcept>

// 将实际 Provider 的文件与事件操作重定向到临时目录，绝不接触已安装组件、
// 用户凭据或 LogonUI；认证结果由测试显式调用 ReportResult 注入。
static std::wstring testRoot;
static DWORD testConsole = 0xFFFFFFFF;
static std::wstring Redirect(const wchar_t* path)
{
    const wchar_t* name = wcsrchr(path, L'\\');
    return testRoot + L"\\" + (name ? name + 1 : path);
}
static HANDLE TestCreateFile(const wchar_t* path, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
    DWORD disposition, DWORD flags, HANDLE templateFile)
{
    return CreateFileW(Redirect(path).c_str(), access, share, sa, disposition, flags, templateFile);
}
static BOOL TestDeleteFile(const wchar_t* path) { return DeleteFileW(Redirect(path).c_str()); }
static HANDLE TestCreateEvent(LPSECURITY_ATTRIBUTES sa, BOOL manual, BOOL initial, const wchar_t* name)
{
    auto testName = L"Local\\UnlockServer.ProtocolTest." + std::to_wstring(GetCurrentProcessId());
    return CreateEventW(sa, manual, initial, name ? testName.c_str() : nullptr);
}
static DWORD TestConsoleId() { return testConsole; }
#define CreateFileW TestCreateFile
#define DeleteFileW TestDeleteFile
#define CreateEventW TestCreateEvent
#define WTSGetActiveConsoleSessionId TestConsoleId
#include "../../UnlockServer.Provider/Provider.cpp"

static void Check(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
    printf("PASS %s\n", message);
}
static void Request(unsigned long long ticks)
{
    char raw[64]; sprintf_s(raw, "%llu", ticks);
    Check(WriteTextFile(kReqPath.c_str(), raw), "write isolated request");
}
static std::string Read(const std::wstring& path)
{
    char raw[128] = {};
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

static void SaveDummyCredential(const wchar_t* sidOverride = nullptr)
{
    std::wstring sid = sidOverride ? std::wstring(sidOverride) : CurrentUserSid();
    char sidUtf8[128] = {};
    WideCharToMultiByte(CP_UTF8, 0, sid.c_str(), -1, sidUtf8, sizeof(sidUtf8), nullptr, nullptr);
    std::string value = std::string(".\nProtocolTestUser\nNotARealPassword\n") + sidUtf8;
    DATA_BLOB input = { (DWORD)value.size(), (BYTE*)value.data() }, encrypted = {};
    Check(CryptProtectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_LOCAL_MACHINE, &encrypted) != FALSE,
        "protect synthetic test data");
    HANDLE file = TestCreateFile(kCredPath, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0;
    bool ok = file != INVALID_HANDLE_VALUE && WriteFile(file, encrypted.pbData, encrypted.cbData, &written, nullptr);
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    LocalFree(encrypted.pbData);
    Check(ok, "save synthetic credentials only in temp directory");
}
int wmain(int argc, wchar_t** argv)
{
    if (argc != 2) return 2;
    testRoot = argv[1];
    CreateDirectoryW(testRoot.c_str(), nullptr);
    try
    {
        testConsole = CurrentSessionId();
        Check(kReqPath.find(L"unlock." + std::to_wstring(CurrentSessionId()) + L".req") != std::wstring::npos,
            "Provider path includes its own session");
        Check(WriteNowFile() && !Read(kNowPath).empty(), "console click writes session-scoped request");
        Check(HintCode() == 3, "console click shows waiting state");
        DeleteFileW(kNowPath.c_str());
        testConsole = CurrentSessionId() + 10;
        Check(!WriteNowFile() && Read(kNowPath).empty(), "remote lock screen cannot request console login");

        auto* cred = new UnlockCredential();
        cred->RuntimeClassInitialize(CPUS_LOGON);
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE response;
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION data = {};
        PWSTR text = nullptr;
        CREDENTIAL_PROVIDER_STATUS_ICON icon;
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_NO_CREDENTIAL_NOT_FINISHED && !data.rgbSerialization,
            "selecting tile without Bluetooth-authorized request submits nothing");
        Request(NowDotNetTicks() - 21ULL * 10000000ULL);
        Check(!IsUnlockRequested(), "expired requests rejected");
        Request(NowDotNetTicks() + 10ULL * 10000000ULL);
        Check(!IsUnlockRequested(), "future requests rejected");

        SaveDummyCredential();
        auto token = NowDotNetTicks(); Request(token);
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_RETURN_CREDENTIAL_FINISHED && data.rgbSerialization,
            "fresh authorized request serializes synthetic credentials");
        SecureZeroMemory(data.rgbSerialization, data.cbSerialization);
        CoTaskMemFree(data.rgbSerialization);
        Check(Read(kReqPath).empty() && Read(kResultPath) == std::to_string(token) + "|submitted",
            "serialization consumes request but does not report authentication success");
        cred->ReportResult((NTSTATUS)0xC000006D, 0, &text, &icon);
        Check(Read(kResultPath) == std::to_string(token) + "|fail", "failed authentication acknowledges original token");
        if (text) CoTaskMemFree(text);
        token = NowDotNetTicks(); Request(token);
        cred->GetSerialization(&response, &data, &text, &icon);
        SecureZeroMemory(data.rgbSerialization, data.cbSerialization);
        CoTaskMemFree(data.rgbSerialization);
        cred->ReportResult(0, 0, &text, &icon);
        Check(Read(kResultPath) == std::to_string(token) + "|ok", "successful authentication acknowledges original token");

        // 属主校验：请求文件属主与保存的账户 SID 不一致时必须拒绝提交。
        token = NowDotNetTicks(); Request(token);
        SaveDummyCredential(L"S-1-5-21-9-9-9-1001");
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_NO_CREDENTIAL_NOT_FINISHED && !data.rgbSerialization,
            "request for an untrusted account is rejected");
        DeleteFileW(kReqPath.c_str());
        SaveDummyCredential();

        // 锁屏上按 Enter：后台写入的短时在场标记可独立放行一次提交。
        testConsole = CurrentSessionId();
        g_presenceBlockedUntil = 0;
        DeleteFileW(kPresencePath.c_str());
        Check(!HasFreshPresence(), "no presence file disables manual submit");
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_NO_CREDENTIAL_NOT_FINISHED, "missing presence must not submit");

        char presence[64] = {};
        sprintf_s(presence, "%llu", NowDotNetTicks() + 8ULL * 10000000ULL);
        Check(WriteTextFile(kPresencePath.c_str(), presence), "write isolated presence");
        Check(HasFreshPresence(), "fresh presence recognized");
        cred->GetSerialization(&response, &data, &text, &icon);
        Check(response == CPGSR_RETURN_CREDENTIAL_FINISHED && data.rgbSerialization,
            "fresh presence authorizes manual enter submit");
        SecureZeroMemory(data.rgbSerialization, data.cbSerialization);
        CoTaskMemFree(data.rgbSerialization);
        cred->ReportResult(0, 0, &text, &icon);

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
        DeleteFileW(kPresencePath.c_str());

        // 在场标记只放行人工提交，不触发 SetSelected 自动登录。
        sprintf_s(presence, "%llu", NowDotNetTicks() + 8ULL * 10000000ULL);
        Check(WriteTextFile(kPresencePath.c_str(), presence), "write presence for manual-only check");
        BOOL autoLogon = TRUE;
        cred->SetSelected(&autoLogon);
        Check(autoLogon == FALSE, "fresh presence keeps the tile manual");
        DeleteFileW(kPresencePath.c_str());
        autoLogon = FALSE;
        cred->SetSelected(&autoLogon);
        Check(autoLogon == FALSE, "no presence keeps the tile manual");
        token = NowDotNetTicks(); Request(token);
        autoLogon = FALSE;
        cred->SetSelected(&autoLogon);
        Check(autoLogon == TRUE, "explicit unlock request still auto-submits");
        DeleteFileW(kReqPath.c_str());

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

        cred->Release();
        printf("Provider protocol tests passed without calling Windows logon.\n");
        return 0;
    }
    catch (const std::exception& e) { fprintf(stderr, "%s\n", e.what()); return 1; }
}
