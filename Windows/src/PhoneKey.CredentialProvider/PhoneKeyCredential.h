#pragma once

#include "PhoneKeyCredentialProviderGuids.h"
#include "IpcPipeClient.h"

#include <atomic>
#include <memory>
#include <mutex>
#include <string>

namespace phonekey::cp
{
    /// <summary>
    /// Isolated Phase 07 non-production ICredentialProviderCredential2 prototype.
    ///
    /// Security invariants:
    /// - Binds every IPC authentication request to the LogonUI user SID, active Windows session ID,
    ///   and a fresh BCryptGenRandom per-request SessionBindingNonce.
    /// - NEVER stores, retrieves, or replays Windows passwords or PINs.
    /// - NEVER returns CPGSR_RETURN_CREDENTIAL_FINISHED solely because PhoneKey verified a signature;
    ///   always fails closed with an explicit status message until a supported Windows authentication
    ///   package / enterprise identity path is implemented and independently approved.
    /// </summary>
    class PhoneKeyCredential final : public ICredentialProviderCredential2
    {
    public:
        PhoneKeyCredential(
            std::wstring userSid,
            std::wstring userDisplayName,
            DWORD windowsSessionId,
            std::shared_ptr<IPhoneKeyIpcTransport> ipcTransport);

        // IUnknown
        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
        IFACEMETHODIMP_(ULONG) AddRef() override;
        IFACEMETHODIMP_(ULONG) Release() override;

        // ICredentialProviderCredential
        IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) override;
        IFACEMETHODIMP UnAdvise() override;
        IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override;
        IFACEMETHODIMP SetDeselected() override;
        IFACEMETHODIMP GetFieldState(
            DWORD dwFieldID,
            CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
            CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override;
        IFACEMETHODIMP GetStringValue(DWORD dwFieldID, LPWSTR* ppwsz) override;
        IFACEMETHODIMP GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) override;
        IFACEMETHODIMP GetCheckboxValue(DWORD dwFieldID, BOOL* pbChecked, LPWSTR* ppwszLabel) override;
        IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) override;
        IFACEMETHODIMP GetComboBoxValueCount(DWORD dwFieldID, DWORD* pcItems, DWORD* pdwSelectedItem) override;
        IFACEMETHODIMP GetComboBoxValueAt(DWORD dwFieldID, DWORD dwItem, LPWSTR* ppwszItem) override;
        IFACEMETHODIMP SetStringValue(DWORD dwFieldID, LPCWSTR psz) override;
        IFACEMETHODIMP SetCheckboxValue(DWORD dwFieldID, BOOL bChecked) override;
        IFACEMETHODIMP SetComboBoxSelectedValue(DWORD dwFieldID, DWORD dwSelectedItem) override;
        IFACEMETHODIMP CommandLinkClicked(DWORD dwFieldID) override;
        IFACEMETHODIMP GetSerialization(
            CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
            CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
            LPWSTR* ppwszOptionalStatusText,
            CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;
        IFACEMETHODIMP ReportResult(
            NTSTATUS ntsStatus,
            NTSTATUS ntsSubstatus,
            LPWSTR* ppwszOptionalStatusText,
            CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;

        // ICredentialProviderCredential2
        IFACEMETHODIMP GetUserSid(LPWSTR* sid) override;

        // Prototype status polling helper (called by UI timer/worker or unit tests)
        void RefreshServiceStatus();
        void PollActiveAuthenticationStatus();

    private:
        ~PhoneKeyCredential();

        void HandleRequestFingerprintClicked();
        void HandleCancelRequestClicked();
        void NotifyAllFieldsChanged();

        std::atomic<ULONG> _refCount{ 1 };
        std::mutex _mutex;

        std::wstring _userSid;
        std::wstring _userDisplayName;
        DWORD _windowsSessionId = 0;
        std::shared_ptr<IPhoneKeyIpcTransport> _ipc;
        ICredentialProviderCredentialEvents* _events = nullptr;

        // Displayed tile fields
        std::wstring _brandingText = L"PhoneKey — Your Phone. Your Key. (Prototype)";
        std::wstring _connectionStatusText = L"Checking PhoneKey Background Service...";
        std::wstring _smartphoneStatusText = L"Paired smartphone: Checking...";
        std::wstring _countdownText = L"No active challenge";
        std::wstring _authResultText = L"Prototype mode — Windows unlock not implemented (use Password, PIN, or Windows Hello).";

        // Active session-bound request tracking
        bool _readyForLiveAuth = false;
        bool _requestInProgress = false;
        bool _lastSignatureVerified = false;
        std::wstring _primarySmartphoneId;
        std::wstring _activeRequestId;
        std::wstring _activeBindingNonce;
        std::wstring _lastSerializationMessage = L"No completed PhoneKey authentication request.";
    };
}
