#include "PhoneKeyCredential.h"

#include <shlwapi.h>

#pragma comment(lib, "shlwapi.lib")

namespace phonekey::cp
{
    PhoneKeyCredential::PhoneKeyCredential(
        std::wstring userSid,
        std::wstring userDisplayName,
        DWORD windowsSessionId,
        std::shared_ptr<IPhoneKeyIpcTransport> ipcTransport)
        : _userSid(std::move(userSid))
        , _userDisplayName(std::move(userDisplayName))
        , _windowsSessionId(windowsSessionId)
        , _ipc(std::move(ipcTransport))
    {
        ++g_dllRefCount;
        RefreshServiceStatus();
    }

    PhoneKeyCredential::~PhoneKeyCredential()
    {
        if (_events)
        {
            _events->Release();
            _events = nullptr;
        }
        --g_dllRefCount;
    }

    IFACEMETHODIMP PhoneKeyCredential::QueryInterface(REFIID riid, void** ppv)
    {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;

        if (riid == IID_IUnknown ||
            riid == IID_ICredentialProviderCredential ||
            riid == IID_ICredentialProviderCredential2)
        {
            *ppv = static_cast<ICredentialProviderCredential2*>(this);
            AddRef();
            return S_OK;
        }

        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) PhoneKeyCredential::AddRef()
    {
        return ++_refCount;
    }

    IFACEMETHODIMP_(ULONG) PhoneKeyCredential::Release()
    {
        ULONG count = --_refCount;
        if (count == 0)
        {
            delete this;
        }
        return count;
    }

    IFACEMETHODIMP PhoneKeyCredential::Advise(ICredentialProviderCredentialEvents* pcpce)
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_events)
        {
            _events->Release();
            _events = nullptr;
        }
        _events = pcpce;
        if (_events)
        {
            _events->AddRef();
        }
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyCredential::UnAdvise()
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_events)
        {
            _events->Release();
            _events = nullptr;
        }
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyCredential::SetSelected(BOOL* pbAutoLogon)
    {
        if (pbAutoLogon)
        {
            // Never auto-logon; explicit biometric authorization is always required.
            *pbAutoLogon = FALSE;
        }
        RefreshServiceStatus();
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyCredential::SetDeselected()
    {
        // If user switches to Password/PIN/Windows Hello while a request is active, cancel cleanly.
        bool shouldCancel = false;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            shouldCancel = _requestInProgress && !_activeRequestId.empty();
        }
        if (shouldCancel)
        {
            HandleCancelRequestClicked();
        }
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyCredential::GetFieldState(
        DWORD dwFieldID,
        CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
    {
        if (!pcpfs || !pcpfis) return E_POINTER;
        if (dwFieldID >= PFI_NUM_FIELDS) return E_INVALIDARG;

        std::lock_guard<std::mutex> lock(_mutex);
        *pcpfis = CPFIS_NONE;

        switch (dwFieldID)
        {
        case PFI_TILE_IMAGE:
        case PFI_BRANDING:
            *pcpfs = CPFS_DISPLAY_IN_BOTH;
            return S_OK;

        case PFI_CONNECTION_STATUS:
        case PFI_SMARTPHONE_STATUS:
        case PFI_COUNTDOWN:
        case PFI_AUTH_RESULT:
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
            return S_OK;

        case PFI_REQUEST_LINK:
            *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
            *pcpfis = (_readyForLiveAuth && !_requestInProgress) ? CPFIS_NONE : CPFIS_DISABLED;
            return S_OK;

        case PFI_CANCEL_LINK:
            *pcpfs = _requestInProgress ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN;
            *pcpfis = _requestInProgress ? CPFIS_NONE : CPFIS_DISABLED;
            return S_OK;

        default:
            return E_INVALIDARG;
        }
    }

    IFACEMETHODIMP PhoneKeyCredential::GetStringValue(DWORD dwFieldID, LPWSTR* ppwsz)
    {
        if (!ppwsz) return E_POINTER;
        *ppwsz = nullptr;

        std::wstring value;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            switch (dwFieldID)
            {
            case PFI_BRANDING:          value = _brandingText; break;
            case PFI_CONNECTION_STATUS: value = _connectionStatusText; break;
            case PFI_SMARTPHONE_STATUS: value = _smartphoneStatusText; break;
            case PFI_REQUEST_LINK:      value = L"Request Fingerprint Authentication"; break;
            case PFI_COUNTDOWN:         value = _countdownText; break;
            case PFI_CANCEL_LINK:       value = L"Cancel Request"; break;
            case PFI_AUTH_RESULT:       value = _authResultText; break;
            default:
                return E_INVALIDARG;
            }
        }

        return SHStrDupW(value.c_str(), ppwsz);
    }

    IFACEMETHODIMP PhoneKeyCredential::GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp)
    {
        if (!phbmp) return E_POINTER;
        *phbmp = nullptr;
        return (dwFieldID == PFI_TILE_IMAGE) ? E_NOTIMPL : E_INVALIDARG;
    }

    IFACEMETHODIMP PhoneKeyCredential::GetCheckboxValue(DWORD, BOOL*, LPWSTR*)
    {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP PhoneKeyCredential::GetSubmitButtonValue(DWORD, DWORD*)
    {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP PhoneKeyCredential::GetComboBoxValueCount(DWORD, DWORD*, DWORD*)
    {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP PhoneKeyCredential::GetComboBoxValueAt(DWORD, DWORD, LPWSTR*)
    {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP PhoneKeyCredential::SetStringValue(DWORD, LPCWSTR)
    {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP PhoneKeyCredential::SetCheckboxValue(DWORD, BOOL)
    {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP PhoneKeyCredential::SetComboBoxSelectedValue(DWORD, DWORD)
    {
        return E_NOTIMPL;
    }

    IFACEMETHODIMP PhoneKeyCredential::CommandLinkClicked(DWORD dwFieldID)
    {
        if (dwFieldID == PFI_REQUEST_LINK)
        {
            HandleRequestFingerprintClicked();
            return S_OK;
        }

        if (dwFieldID == PFI_CANCEL_LINK)
        {
            HandleCancelRequestClicked();
            return S_OK;
        }

        return E_INVALIDARG;
    }

    IFACEMETHODIMP PhoneKeyCredential::GetSerialization(
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        LPWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
    {
        if (!pcpgsr || !pcpcs) return E_POINTER;

        // Zero output serialization structure unconditionally: NEVER serialize fake credentials,
        // stored Windows passwords, or PINs.
        ZeroMemory(pcpcs, sizeof(*pcpcs));
        pcpcs->clsidCredentialProvider = CLSID_PhoneKeyCredentialProviderPrototype;
        pcpcs->ulAuthenticationPackage = 0;
        pcpcs->cbSerialization = 0;
        pcpcs->rgbSerialization = nullptr;

        // STRICT PHASE 07 FAIL-CLOSED INVARIANT:
        // Never report CPGSR_RETURN_CREDENTIAL_FINISHED solely because PhoneKey verified a signature.
        *pcpgsr = CPGSR_NO_CREDENTIAL_FINISHED;

        std::wstring statusText;
        CREDENTIAL_PROVIDER_STATUS_ICON icon = CPSI_ERROR;

        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (_lastSignatureVerified)
            {
                icon = CPSI_WARNING;
                statusText =
                    L"PhoneKey fingerprint signature verified (Protocol v1). "
                    L"Supported Windows credential serialization is not enabled for this account type — "
                    L"use Windows Hello, PIN, or password to unlock.";
            }
            else
            {
                icon = CPSI_ERROR;
                statusText = _lastSerializationMessage.empty()
                    ? L"PhoneKey authentication was not completed (fail-closed). Use Windows Hello, PIN, or password."
                    : _lastSerializationMessage;
            }
        }

        if (pcpsiOptionalStatusIcon)
        {
            *pcpsiOptionalStatusIcon = icon;
        }

        if (ppwszOptionalStatusText)
        {
            *ppwszOptionalStatusText = nullptr;
            SHStrDupW(statusText.c_str(), ppwszOptionalStatusText);
        }

        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyCredential::ReportResult(
        NTSTATUS,
        NTSTATUS,
        LPWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
    {
        if (ppwszOptionalStatusText)
        {
            *ppwszOptionalStatusText = nullptr;
            SHStrDupW(L"PhoneKey prototype does not submit Windows logon credentials.", ppwszOptionalStatusText);
        }
        if (pcpsiOptionalStatusIcon)
        {
            *pcpsiOptionalStatusIcon = CPSI_WARNING;
        }
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyCredential::GetUserSid(LPWSTR* sid)
    {
        if (!sid) return E_POINTER;
        *sid = nullptr;
        return SHStrDupW(_userSid.c_str(), sid);
    }

    void PhoneKeyCredential::RefreshServiceStatus()
    {
        if (!_ipc)
        {
            std::lock_guard<std::mutex> lock(_mutex);
            _readyForLiveAuth = false;
            _connectionStatusText = L"Connection: IPC transport unavailable (fail-closed)";
            _smartphoneStatusText = L"Paired smartphone: Unavailable";
            _lastSerializationMessage = L"PhoneKey Background Service transport is unavailable.";
            return;
        }

        ServiceStatusResult status = _ipc->GetServiceStatus();
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (!status.ok || !status.serviceRunning)
            {
                _readyForLiveAuth = false;
                _primarySmartphoneId.clear();
                _connectionStatusText = L"Connection: PhoneKey Background Service unavailable";
                _smartphoneStatusText = L"Paired smartphone: Unknown (service offline)";
                _authResultText = status.errorMessage.empty()
                    ? L"Service unavailable — use Windows Hello, PIN, or password."
                    : status.errorMessage;
                _lastSerializationMessage = _authResultText;
            }
            else
            {
                _readyForLiveAuth = status.readyForLiveAuth;
                _primarySmartphoneId = status.primarySmartphoneId;

                _connectionStatusText = status.webSocketAuthenticated
                    ? L"Connection: Service Running • Backend Relay Authenticated"
                    : (L"Connection: Service Running • Relay " + (status.internetState.empty() ? L"Disconnected" : status.internetState));

                if (status.primarySmartphoneName.empty())
                {
                    _smartphoneStatusText = L"Paired smartphone: Not Paired";
                }
                else
                {
                    _smartphoneStatusText = L"Paired smartphone: " + status.primarySmartphoneName +
                        (status.primarySmartphoneOnline ? L" (Online)" : L" (Offline)");
                }

                if (!_requestInProgress && !status.readyForLiveAuth && !status.blockingReason.empty())
                {
                    _authResultText = status.blockingReason;
                }
            }
        }

        NotifyAllFieldsChanged();
    }

    void PhoneKeyCredential::HandleRequestFingerprintClicked()
    {
        std::wstring userSid;
        DWORD sessionId = 0;
        std::wstring targetPhoneId;
        std::wstring nonce = NamedPipeIpcTransport::GenerateSessionBindingNonceHex();

        bool rejectedEarly = false;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (!_ipc || !_readyForLiveAuth || _requestInProgress || nonce.empty())
            {
                _authResultText = L"Cannot start authentication: prerequisites not satisfied (fail-closed).";
                _lastSerializationMessage = _authResultText;
                rejectedEarly = true;
            }
            else
            {
                userSid = _userSid;
                sessionId = _windowsSessionId;
                targetPhoneId = _primarySmartphoneId;
                _lastSignatureVerified = false;
            }
        }

        if (rejectedEarly)
        {
            // Invoke NotifyAllFieldsChanged OUTSIDE _mutex scope to prevent non-recursive mutex deadlock.
            NotifyAllFieldsChanged();
            return;
        }

        AuthSessionResult resp = _ipc->RequestAuthentication(userSid, sessionId, nonce, targetPhoneId);
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (!resp.ok || resp.requestId.empty())
            {
                _requestInProgress = false;
                _activeRequestId.clear();
                _activeBindingNonce.clear();
                _countdownText = L"No active challenge";
                _authResultText = resp.errorMessage.empty()
                    ? L"Authentication request rejected by PhoneKey Background Service."
                    : resp.errorMessage;
                _lastSerializationMessage = _authResultText;
            }
            else
            {
                _requestInProgress = resp.isInProgress;
                _activeRequestId = resp.requestId;
                _activeBindingNonce = nonce;
                _countdownText = std::to_wstring(resp.remainingSeconds) + L"s remaining";
                _authResultText = resp.statusTitle.empty()
                    ? L"Fingerprint required on paired smartphone..."
                    : (resp.statusTitle + L": " + resp.statusDetail);
                _lastSerializationMessage = L"Waiting for smartphone fingerprint signature...";
            }
        }

        NotifyAllFieldsChanged();
    }

    void PhoneKeyCredential::PollActiveAuthenticationStatus()
    {
        std::wstring requestId;
        std::wstring userSid;
        DWORD sessionId = 0;
        std::wstring nonce;

        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (!_ipc || !_requestInProgress || _activeRequestId.empty())
            {
                return;
            }
            requestId = _activeRequestId;
            userSid = _userSid;
            sessionId = _windowsSessionId;
            nonce = _activeBindingNonce;
        }

        AuthSessionResult resp = _ipc->GetAuthenticationStatus(requestId, userSid, sessionId, nonce);
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (!resp.ok)
            {
                // Service disconnect or binding error -> fail closed immediately
                _requestInProgress = false;
                _lastSignatureVerified = false;
                _activeRequestId.clear();
                _activeBindingNonce.clear();
                _countdownText = L"Disconnected";
                _authResultText = resp.errorMessage.empty()
                    ? L"Service connection lost — authentication aborted (fail-closed)."
                    : resp.errorMessage;
                _lastSerializationMessage = _authResultText;
            }
            else if (resp.isInProgress)
            {
                _countdownText = std::to_wstring(resp.remainingSeconds) + L"s remaining";
                _authResultText = resp.statusTitle + L": " + resp.statusDetail;
            }
            else
            {
                _requestInProgress = false;
                _activeRequestId.clear();
                _activeBindingNonce.clear();

                if (resp.isSignatureVerified)
                {
                    _lastSignatureVerified = true;
                    _countdownText = L"Consumed (Single-Use)";
                    _authResultText =
                        L"AUTHORIZATION VERIFIED — WINDOWS UNLOCK NOT IMPLEMENTED. "
                        L"Use Windows Hello, PIN, or password to sign in.";
                    _lastSerializationMessage = _authResultText;
                }
                else
                {
                    _lastSignatureVerified = false;
                    _countdownText = resp.statusTitle.empty() ? L"Ended" : resp.statusTitle;
                    _authResultText = resp.statusTitle + L": " + resp.statusDetail;
                    _lastSerializationMessage = _authResultText;
                }
            }
        }

        NotifyAllFieldsChanged();
    }

    void PhoneKeyCredential::HandleCancelRequestClicked()
    {
        std::wstring requestId;
        std::wstring userSid;
        DWORD sessionId = 0;
        std::wstring nonce;

        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (!_ipc || _activeRequestId.empty())
            {
                _requestInProgress = false;
                _countdownText = L"Cancelled";
                return;
            }
            requestId = _activeRequestId;
            userSid = _userSid;
            sessionId = _windowsSessionId;
            nonce = _activeBindingNonce;
        }

        (void)_ipc->CancelAuthentication(
            requestId,
            userSid,
            sessionId,
            nonce,
            L"Cancelled on PhoneKey Credential Provider prototype");

        {
            std::lock_guard<std::mutex> lock(_mutex);
            _requestInProgress = false;
            _lastSignatureVerified = false;
            _activeRequestId.clear();
            _activeBindingNonce.clear();
            _countdownText = L"Cancelled";
            _authResultText = L"Authentication request cancelled.";
            _lastSerializationMessage = _authResultText;
        }

        NotifyAllFieldsChanged();
    }

    void PhoneKeyCredential::NotifyAllFieldsChanged()
    {
        ICredentialProviderCredentialEvents* eventsCopy = nullptr;
        std::wstring conn, phone, countdown, result;
        bool inProgress = false;
        bool ready = false;
        {
            std::lock_guard<std::mutex> lock(_mutex);
            if (!_events) return;
            eventsCopy = _events;
            eventsCopy->AddRef();
            conn = _connectionStatusText;
            phone = _smartphoneStatusText;
            countdown = _countdownText;
            result = _authResultText;
            inProgress = _requestInProgress;
            ready = _readyForLiveAuth;
        }

        eventsCopy->SetFieldString(this, PFI_CONNECTION_STATUS, conn.c_str());
        eventsCopy->SetFieldString(this, PFI_SMARTPHONE_STATUS, phone.c_str());
        eventsCopy->SetFieldString(this, PFI_COUNTDOWN, countdown.c_str());
        eventsCopy->SetFieldString(this, PFI_AUTH_RESULT, result.c_str());
        eventsCopy->SetFieldInteractiveState(
            this, PFI_REQUEST_LINK, (ready && !inProgress) ? CPFIS_NONE : CPFIS_DISABLED);
        eventsCopy->SetFieldState(
            this, PFI_CANCEL_LINK, inProgress ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN);
        eventsCopy->Release();
    }
}
