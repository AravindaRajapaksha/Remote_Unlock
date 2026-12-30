#pragma once

#include <windows.h>
#include <string>

namespace phonekey::cp
{
    constexpr wchar_t kDefaultPipePath[] = L"\\\\.\\pipe\\PhoneKey.AuthService.v1";
    constexpr DWORD kDefaultIpcTimeoutMs = 2500;
    constexpr size_t kMaxIpcResponseBytes = 8192;

    struct ServiceStatusResult
    {
        bool ok = false;
        bool serviceRunning = false;
        bool webSocketAuthenticated = false;
        bool readyForLiveAuth = false;
        bool primarySmartphoneOnline = false;
        bool windowsUnlockImplemented = false;
        std::wstring internetState;
        std::wstring primarySmartphoneId;
        std::wstring primarySmartphoneName;
        std::wstring blockingReason;
        std::wstring errorCode;
        std::wstring errorMessage;
    };

    struct AuthSessionResult
    {
        bool ok = false;
        std::wstring requestId;
        std::wstring challengeId;
        std::wstring targetSmartphoneName;
        std::wstring state;
        std::wstring statusTitle;
        std::wstring statusDetail;
        int remainingSeconds = 0;
        bool isInProgress = false;
        bool isSignatureVerified = false;
        bool isTerminal = false;
        // Security invariant: NEVER treated as Windows logon authority in Phase 07.
        bool windowsUnlockAuthorized = false;
        std::wstring windowsUnlockNotice;
        std::wstring errorCode;
        std::wstring errorMessage;
    };

    class IPhoneKeyIpcTransport
    {
    public:
        virtual ~IPhoneKeyIpcTransport() = default;

        virtual ServiceStatusResult GetServiceStatus() = 0;

        virtual AuthSessionResult RequestAuthentication(
            const std::wstring& windowsAccountSid,
            DWORD windowsSessionId,
            const std::wstring& sessionBindingNonce,
            const std::wstring& targetSmartphoneDeviceId) = 0;

        virtual AuthSessionResult GetAuthenticationStatus(
            const std::wstring& requestId,
            const std::wstring& windowsAccountSid,
            DWORD windowsSessionId,
            const std::wstring& sessionBindingNonce) = 0;

        virtual AuthSessionResult CancelAuthentication(
            const std::wstring& requestId,
            const std::wstring& windowsAccountSid,
            DWORD windowsSessionId,
            const std::wstring& sessionBindingNonce,
            const std::wstring& cancelReason) = 0;
    };

    class NamedPipeIpcTransport final : public IPhoneKeyIpcTransport
    {
    public:
        explicit NamedPipeIpcTransport(std::wstring pipePath = kDefaultPipePath, DWORD timeoutMs = kDefaultIpcTimeoutMs);

        ServiceStatusResult GetServiceStatus() override;

        AuthSessionResult RequestAuthentication(
            const std::wstring& windowsAccountSid,
            DWORD windowsSessionId,
            const std::wstring& sessionBindingNonce,
            const std::wstring& targetSmartphoneDeviceId) override;

        AuthSessionResult GetAuthenticationStatus(
            const std::wstring& requestId,
            const std::wstring& windowsAccountSid,
            DWORD windowsSessionId,
            const std::wstring& sessionBindingNonce) override;

        AuthSessionResult CancelAuthentication(
            const std::wstring& requestId,
            const std::wstring& windowsAccountSid,
            DWORD windowsSessionId,
            const std::wstring& sessionBindingNonce,
            const std::wstring& cancelReason) override;

        static std::wstring GenerateSessionBindingNonceHex();
        static std::wstring ExtractJsonStringForTesting(const std::string& json, const std::string& key);

    private:
        bool SendJsonLine(const std::string& requestJson, std::string& responseJson, std::wstring& errorOut);

        std::wstring _pipePath;
        DWORD _timeoutMs;
    };
}
