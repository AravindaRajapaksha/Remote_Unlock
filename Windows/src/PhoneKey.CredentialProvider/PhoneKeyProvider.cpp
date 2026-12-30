#include <windows.h>
#include <cguid.h>
#include <initguid.h>
#include "PhoneKeyProvider.h"

#include <propkey.h>
#include <shlwapi.h>

#pragma comment(lib, "shlwapi.lib")

namespace phonekey::cp
{
    PhoneKeyProvider::PhoneKeyProvider(std::shared_ptr<IPhoneKeyIpcTransport> ipcTransport)
        : _ipc(ipcTransport ? std::move(ipcTransport) : std::make_shared<NamedPipeIpcTransport>())
    {
        ++g_dllRefCount;
    }

    PhoneKeyProvider::~PhoneKeyProvider()
    {
        std::lock_guard<std::mutex> lock(_mutex);
        ClearCredentialsLocked();
        if (_events)
        {
            _events->Release();
            _events = nullptr;
        }
        --g_dllRefCount;
    }

    void PhoneKeyProvider::ClearCredentialsLocked()
    {
        for (PhoneKeyCredential* cred : _credentials)
        {
            if (cred)
            {
                cred->Release();
            }
        }
        _credentials.clear();
    }

    IFACEMETHODIMP PhoneKeyProvider::QueryInterface(REFIID riid, void** ppv)
    {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;

        if (riid == IID_IUnknown || riid == IID_ICredentialProvider)
        {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }

        if (riid == IID_ICredentialProviderSetUserArray)
        {
            *ppv = static_cast<ICredentialProviderSetUserArray*>(this);
            AddRef();
            return S_OK;
        }

        // Explicitly reject IID_ICredentialProviderFilter so standard Windows sign-in methods
        // (Password, PIN, Windows Hello) are NEVER filtered or suppressed.
        return E_NOINTERFACE;
    }

    IFACEMETHODIMP_(ULONG) PhoneKeyProvider::AddRef()
    {
        return ++_refCount;
    }

    IFACEMETHODIMP_(ULONG) PhoneKeyProvider::Release()
    {
        ULONG count = --_refCount;
        if (count == 0)
        {
            delete this;
        }
        return count;
    }

    IFACEMETHODIMP PhoneKeyProvider::SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD)
    {
        std::lock_guard<std::mutex> lock(_mutex);
        switch (cpus)
        {
        case CPUS_UNLOCK_WORKSTATION:
        case CPUS_LOGON:
            _usageScenario = cpus;
            return S_OK;

        case CPUS_CHANGE_PASSWORD:
        case CPUS_CREDUI:
        case CPUS_PLAP:
        default:
            _usageScenario = CPUS_INVALID;
            return E_NOTIMPL;
        }
    }

    IFACEMETHODIMP PhoneKeyProvider::SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*)
    {
        // External serialization injection is rejected in prototype mode.
        return E_NOTIMPL;
    }

    IFACEMETHODIMP PhoneKeyProvider::Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext)
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_events)
        {
            _events->Release();
            _events = nullptr;
        }
        _events = pcpe;
        _adviseContext = upAdviseContext;
        if (_events)
        {
            _events->AddRef();
        }
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyProvider::UnAdvise()
    {
        std::lock_guard<std::mutex> lock(_mutex);
        if (_events)
        {
            _events->Release();
            _events = nullptr;
        }
        _adviseContext = 0;
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyProvider::GetFieldDescriptorCount(DWORD* pdwCount)
    {
        if (!pdwCount) return E_POINTER;
        *pdwCount = PFI_NUM_FIELDS;
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyProvider::GetFieldDescriptorAt(
        DWORD dwIndex,
        CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd)
    {
        if (!ppcpfd) return E_POINTER;
        *ppcpfd = nullptr;

        if (dwIndex >= PFI_NUM_FIELDS)
        {
            return E_INVALIDARG;
        }

        const auto& spec = kPhoneKeyFields[dwIndex];
        auto* desc = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
            CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!desc)
        {
            return E_OUTOFMEMORY;
        }

        desc->dwFieldID = spec.id;
        desc->cpft = spec.type;
        desc->guidFieldType = spec.fieldTypeGuid;
        desc->pszLabel = nullptr;

        HRESULT hr = SHStrDupW(spec.label, &desc->pszLabel);
        if (FAILED(hr))
        {
            CoTaskMemFree(desc);
            return hr;
        }

        *ppcpfd = desc;
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyProvider::GetCredentialCount(
        DWORD* pdwCount,
        DWORD* pdwDefault,
        BOOL* pbAutoLogonWithDefault)
    {
        if (!pdwCount || !pdwDefault || !pbAutoLogonWithDefault) return E_POINTER;

        std::lock_guard<std::mutex> lock(_mutex);
        *pdwCount = static_cast<DWORD>(_credentials.size());
        // Never hijack default tile or auto-logon — standard Windows Password / PIN / Hello stays default!
        *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = FALSE;
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyProvider::GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc)
    {
        if (!ppcpc) return E_POINTER;
        *ppcpc = nullptr;

        std::lock_guard<std::mutex> lock(_mutex);
        if (dwIndex >= _credentials.size())
        {
            return E_INVALIDARG;
        }

        PhoneKeyCredential* cred = _credentials[dwIndex];
        cred->AddRef();
        *ppcpc = static_cast<ICredentialProviderCredential*>(cred);
        return S_OK;
    }

    IFACEMETHODIMP PhoneKeyProvider::SetUserArray(ICredentialProviderUserArray* users)
    {
        if (!users) return E_INVALIDARG;

        std::lock_guard<std::mutex> lock(_mutex);
        ClearCredentialsLocked();

        if (_usageScenario != CPUS_UNLOCK_WORKSTATION && _usageScenario != CPUS_LOGON)
        {
            return S_OK;
        }

        DWORD count = 0;
        HRESULT hr = users->GetCount(&count);
        if (FAILED(hr))
        {
            return hr;
        }

        DWORD activeSessionId = WTSGetActiveConsoleSessionId();
        if (activeSessionId == 0xFFFFFFFF)
        {
            activeSessionId = 0;
        }

        for (DWORD i = 0; i < count; ++i)
        {
            ICredentialProviderUser* user = nullptr;
            if (FAILED(users->GetAt(i, &user)) || !user)
            {
                continue;
            }

            LPWSTR rawSid = nullptr;
            LPWSTR rawDisplayName = nullptr;
            HRESULT sidHr = user->GetSid(&rawSid);
            (void)user->GetStringValue(PKEY_Identity_DisplayName, &rawDisplayName);

            if (SUCCEEDED(sidHr) && rawSid && rawSid[0] != L'\0')
            {
                std::wstring sidStr(rawSid);
                std::wstring nameStr = (rawDisplayName && rawDisplayName[0] != L'\0') ? rawDisplayName : sidStr;
                auto* cred = new (std::nothrow) PhoneKeyCredential(sidStr, nameStr, activeSessionId, _ipc);
                if (cred)
                {
                    _credentials.push_back(cred);
                }
            }

            if (rawSid) CoTaskMemFree(rawSid);
            if (rawDisplayName) CoTaskMemFree(rawDisplayName);
            user->Release();
        }

        return S_OK;
    }
}
