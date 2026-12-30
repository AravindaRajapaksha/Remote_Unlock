#include "PhoneKeyCredentialProviderGuids.h"
#include "PhoneKeyProvider.h"
#include "PhoneKeyCredential.h"
#include "IpcPipeClient.h"

#include <shlwapi.h>
#include <cassert>
#include <iostream>
#include <memory>
#include <string>
#include <vector>

using namespace phonekey::cp;

namespace
{
    int g_passed = 0;

    void Require(bool condition, const char* description)
    {
        if (!condition)
        {
            std::cerr << "[FAIL] " << description << "\n";
            std::exit(1);
        }
        ++g_passed;
    }

    class FakeCredentialProviderUser final : public ICredentialProviderUser
    {
    public:
        FakeCredentialProviderUser(std::wstring sid, std::wstring name)
            : _sid(std::move(sid)), _name(std::move(name)) {}

        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == IID_IUnknown || riid == IID_ICredentialProviderUser)
            {
                *ppv = static_cast<ICredentialProviderUser*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }
        IFACEMETHODIMP_(ULONG) AddRef() override { return ++_refs; }
        IFACEMETHODIMP_(ULONG) Release() override
        {
            ULONG r = --_refs;
            if (r == 0) delete this;
            return r;
        }
        IFACEMETHODIMP GetSid(LPWSTR* sid) override { return SHStrDupW(_sid.c_str(), sid); }
        IFACEMETHODIMP GetProviderID(GUID* providerID) override { *providerID = GUID_NULL; return S_OK; }
        IFACEMETHODIMP GetStringValue(REFPROPERTYKEY, LPWSTR* stringValue) override { return SHStrDupW(_name.c_str(), stringValue); }
        IFACEMETHODIMP GetValue(REFPROPERTYKEY, PROPVARIANT*) override { return E_NOTIMPL; }

    private:
        std::atomic<ULONG> _refs{ 1 };
        std::wstring _sid;
        std::wstring _name;
    };

    class FakeUserArray final : public ICredentialProviderUserArray
    {
    public:
        explicit FakeUserArray(std::vector<FakeCredentialProviderUser*> users) : _users(std::move(users)) {}

        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == IID_IUnknown || riid == IID_ICredentialProviderUserArray)
            {
                *ppv = static_cast<ICredentialProviderUserArray*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }
        IFACEMETHODIMP_(ULONG) AddRef() override { return ++_refs; }
        IFACEMETHODIMP_(ULONG) Release() override
        {
            ULONG r = --_refs;
            if (r == 0)
            {
                for (auto* u : _users) u->Release();
                delete this;
            }
            return r;
        }
        IFACEMETHODIMP SetProviderFilter(REFGUID) override { return S_OK; }
        IFACEMETHODIMP GetAccountOptions(CREDENTIAL_PROVIDER_ACCOUNT_OPTIONS* opts) override
        {
            *opts = CPAO_NONE;
            return S_OK;
        }
        IFACEMETHODIMP GetCount(DWORD* count) override
        {
            *count = static_cast<DWORD>(_users.size());
            return S_OK;
        }
        IFACEMETHODIMP GetAt(DWORD index, ICredentialProviderUser** user) override
        {
            if (index >= _users.size()) return E_INVALIDARG;
            _users[index]->AddRef();
            *user = _users[index];
            return S_OK;
        }

    private:
        std::atomic<ULONG> _refs{ 1 };
        std::vector<FakeCredentialProviderUser*> _users;
    };

    class MockIpcTransport final : public IPhoneKeyIpcTransport
    {
    public:
        ServiceStatusResult nextStatus;
        AuthSessionResult nextRequestResult;
        AuthSessionResult nextPollResult;
        AuthSessionResult nextCancelResult;
        int cancelCallCount = 0;
        std::wstring lastBoundSid;
        std::wstring lastBoundNonce;

        ServiceStatusResult GetServiceStatus() override
        {
            return nextStatus;
        }

        AuthSessionResult RequestAuthentication(
            const std::wstring& windowsAccountSid,
            DWORD,
            const std::wstring& sessionBindingNonce,
            const std::wstring&) override
        {
            lastBoundSid = windowsAccountSid;
            lastBoundNonce = sessionBindingNonce;
            return nextRequestResult;
        }

        AuthSessionResult GetAuthenticationStatus(
            const std::wstring&,
            const std::wstring&,
            DWORD,
            const std::wstring&) override
        {
            return nextPollResult;
        }

        AuthSessionResult CancelAuthentication(
            const std::wstring&,
            const std::wstring&,
            DWORD,
            const std::wstring&,
            const std::wstring&) override
        {
            ++cancelCallCount;
            return nextCancelResult;
        }
    };

    std::wstring ReadFieldString(ICredentialProviderCredential* cred, DWORD fieldId)
    {
        LPWSTR raw = nullptr;
        HRESULT hr = cred->GetStringValue(fieldId, &raw);
        Require(SUCCEEDED(hr) && raw != nullptr, "GetStringValue succeeded");
        std::wstring result(raw);
        CoTaskMemFree(raw);
        return result;
    }
}

int main()
{
    CoInitializeEx(nullptr, COINIT_MULTITHREADED);

    auto mockIpc = std::make_shared<MockIpcTransport>();
    mockIpc->nextStatus.ok = true;
    mockIpc->nextStatus.serviceRunning = true;
    mockIpc->nextStatus.webSocketAuthenticated = true;
    mockIpc->nextStatus.readyForLiveAuth = true;
    mockIpc->nextStatus.primarySmartphoneOnline = true;
    mockIpc->nextStatus.primarySmartphoneId = L"and_s21fe_test";
    mockIpc->nextStatus.primarySmartphoneName = L"Samsung SM-G990B2";

    auto* provider = new PhoneKeyProvider(mockIpc);

    // Test 1: Preservation of normal Windows sign-in methods — NEVER implements ICredentialProviderFilter!
    void* filterPtr = nullptr;
    HRESULT filterHr = provider->QueryInterface(IID_ICredentialProviderFilter, &filterPtr);
    Require(filterHr == E_NOINTERFACE && filterPtr == nullptr,
        "Provider refuses IID_ICredentialProviderFilter so Password/PIN/Hello stay preserved");

    // Test 2: Supported vs unsupported usage scenarios
    Require(provider->SetUsageScenario(CPUS_CHANGE_PASSWORD, 0) == E_NOTIMPL, "Rejects CPUS_CHANGE_PASSWORD");
    Require(provider->SetUsageScenario(CPUS_UNLOCK_WORKSTATION, 0) == S_OK, "Accepts CPUS_UNLOCK_WORKSTATION");

    // Test 3: Field descriptors cover all required UI elements
    DWORD fieldCount = 0;
    Require(SUCCEEDED(provider->GetFieldDescriptorCount(&fieldCount)) && fieldCount == PFI_NUM_FIELDS,
        "Exposes all 8 required prototype fields");

    // Test 4: User SID binding & never hijacking default logon tile
    auto* user = new FakeCredentialProviderUser(L"S-1-5-21-1000-2000-3000-1001", L"rusal");
    auto* userArray = new FakeUserArray({ user });
    Require(SUCCEEDED(provider->SetUserArray(userArray)), "SetUserArray succeeds");

    DWORD credCount = 0, defaultTile = 0;
    BOOL autoLogon = TRUE;
    Require(SUCCEEDED(provider->GetCredentialCount(&credCount, &defaultTile, &autoLogon)), "GetCredentialCount succeeds");
    Require(credCount == 1, "Creates one credential per user");
    Require(defaultTile == CREDENTIAL_PROVIDER_NO_DEFAULT, "Does not hijack default sign-in tile");
    Require(autoLogon == FALSE, "Auto-logon strictly disabled");

    ICredentialProviderCredential* baseCred = nullptr;
    Require(SUCCEEDED(provider->GetCredentialAt(0, &baseCred)) && baseCred != nullptr, "GetCredentialAt(0) succeeds");

    ICredentialProviderCredential2* cred2 = nullptr;
    Require(SUCCEEDED(baseCred->QueryInterface(IID_ICredentialProviderCredential2, reinterpret_cast<void**>(&cred2))),
        "Implements ICredentialProviderCredential2");

    LPWSTR boundSid = nullptr;
    Require(SUCCEEDED(cred2->GetUserSid(&boundSid)) && std::wstring(boundSid) == L"S-1-5-21-1000-2000-3000-1001",
        "GetUserSid returns bound Windows user SID");
    CoTaskMemFree(boundSid);

    // Check branding, connection status, smartphone status fields
    Require(ReadFieldString(baseCred, PFI_BRANDING).find(L"PhoneKey") != std::wstring::npos, "Displays PhoneKey branding");
    Require(ReadFieldString(baseCred, PFI_CONNECTION_STATUS).find(L"Authenticated") != std::wstring::npos, "Displays connection status");
    Require(ReadFieldString(baseCred, PFI_SMARTPHONE_STATUS).find(L"Samsung SM-G990B2") != std::wstring::npos, "Displays paired smartphone");

    // Test 5: Request Fingerprint Authentication -> Signature Verified -> GetSerialization MUST STILL FAIL CLOSED!
    mockIpc->nextRequestResult.ok = true;
    mockIpc->nextRequestResult.requestId = L"ipcreq_test_01";
    mockIpc->nextRequestResult.challengeId = L"ch_test_01";
    mockIpc->nextRequestResult.isInProgress = true;
    mockIpc->nextRequestResult.remainingSeconds = 60;
    mockIpc->nextRequestResult.statusTitle = L"Fingerprint Required";
    mockIpc->nextRequestResult.statusDetail = L"Waiting for S21 FE";

    Require(SUCCEEDED(baseCred->CommandLinkClicked(PFI_REQUEST_LINK)), "Request Fingerprint command link succeeds");
    Require(mockIpc->lastBoundSid == L"S-1-5-21-1000-2000-3000-1001", "IPC request bound to exact user SID");
    Require(mockIpc->lastBoundNonce.size() >= 32, "IPC request bound to high-entropy random nonce");
    Require(ReadFieldString(baseCred, PFI_COUNTDOWN).find(L"60s") != std::wstring::npos, "Displays live countdown");

    mockIpc->nextPollResult.ok = true;
    mockIpc->nextPollResult.requestId = L"ipcreq_test_01";
    mockIpc->nextPollResult.isInProgress = false;
    mockIpc->nextPollResult.isTerminal = true;
    mockIpc->nextPollResult.isSignatureVerified = true;
    mockIpc->nextPollResult.windowsUnlockAuthorized = false;

    auto* concreteCred = static_cast<PhoneKeyCredential*>(cred2);
    concreteCred->PollActiveAuthenticationStatus();

    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE cpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION cpcs = {};
    LPWSTR statusText = nullptr;
    CREDENTIAL_PROVIDER_STATUS_ICON statusIcon = CPSI_SUCCESS;

    Require(SUCCEEDED(baseCred->GetSerialization(&cpgsr, &cpcs, &statusText, &statusIcon)), "GetSerialization succeeds");
    Require(cpgsr == CPGSR_NO_CREDENTIAL_FINISHED,
        "CRITICAL: GetSerialization NEVER returns CPGSR_RETURN_CREDENTIAL_FINISHED on signature alone");
    Require(cpcs.cbSerialization == 0 && cpcs.rgbSerialization == nullptr,
        "CRITICAL: No password, PIN, or forged credential bytes serialized");
    Require(statusIcon == CPSI_WARNING && statusText != nullptr &&
        std::wstring(statusText).find(L"not enabled") != std::wstring::npos,
        "Reports honest non-unlock warning status");
    CoTaskMemFree(statusText);

    // Test 6: Request -> Cancel flow
    Require(SUCCEEDED(baseCred->CommandLinkClicked(PFI_REQUEST_LINK)), "Starts second request for cancel test");
    Require(SUCCEEDED(baseCred->CommandLinkClicked(PFI_CANCEL_LINK)), "Cancel command link succeeds");
    Require(mockIpc->cancelCallCount == 1, "Cancel IPC call sent with session binding");
    Require(ReadFieldString(baseCred, PFI_COUNTDOWN) == L"Cancelled", "Countdown shows Cancelled");

    // Test 7: Service disconnection / unavailable -> fails closed cleanly
    Require(SUCCEEDED(baseCred->CommandLinkClicked(PFI_REQUEST_LINK)), "Starts third request for disconnect test");
    mockIpc->nextPollResult.ok = false;
    mockIpc->nextPollResult.errorMessage = L"PhoneKey Background Service disconnected";
    concreteCred->PollActiveAuthenticationStatus();

    Require(ReadFieldString(baseCred, PFI_COUNTDOWN) == L"Disconnected", "Shows Disconnected on service loss");
    statusText = nullptr;
    Require(SUCCEEDED(baseCred->GetSerialization(&cpgsr, &cpcs, &statusText, &statusIcon)), "GetSerialization after disconnect");
    Require(cpgsr == CPGSR_NO_CREDENTIAL_FINISHED && statusIcon == CPSI_ERROR, "Fails closed with CPSI_ERROR after service loss");
    if (statusText) CoTaskMemFree(statusText);

    // Test 8: Clicking PFI_REQUEST_LINK while prerequisites are NOT ready MUST NOT deadlock (H4 regression)
    mockIpc->nextStatus.readyForLiveAuth = false;
    mockIpc->nextStatus.blockingReason = L"Smartphone offline";
    concreteCred->RefreshServiceStatus();
    Require(SUCCEEDED(baseCred->CommandLinkClicked(PFI_REQUEST_LINK)),
        "Clicking Request Fingerprint while unready completes without mutex deadlock");
    Require(ReadFieldString(baseCred, PFI_AUTH_RESULT).find(L"prerequisites not satisfied") != std::wstring::npos,
        "Reports fail-closed prerequisite message when clicked while unready");

    // Test 9: JSON \uXXXX Unicode escape decoding (M9 regression)
    std::wstring decoded = NamedPipeIpcTransport::ExtractJsonStringForTesting(
        "{\"verificationMessage\":\"PhoneKey authorization verified \\u2014 Windows remains locked \\u2022 OK\"}",
        "verificationMessage");
    Require(decoded == L"PhoneKey authorization verified \u2014 Windows remains locked \u2022 OK",
        "Decodes JSON \\u2014 em-dash and \\u2022 bullet Unicode escapes accurately");

    // Test 10: COM DLL object reference counting tracks PhoneKeyProvider and PhoneKeyCredential lifetimes (M9 regression)
    Require(g_dllRefCount.load() >= 2, "g_dllRefCount tracks active provider and credential COM objects");

    cred2->Release();
    baseCred->Release();
    userArray->Release();
    provider->Release();
    Require(g_dllRefCount.load() == 0, "g_dllRefCount returns cleanly to 0 after all COM objects release");
    CoUninitialize();

    std::cout << "ALL " << g_passed << " NATIVE C++ CREDENTIAL PROVIDER PROTOTYPE ASSERTIONS PASSED!\n";
    return 0;
}
