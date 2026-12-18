#pragma once

#include "PhoneKeyCredentialProviderGuids.h"
#include "PhoneKeyCredential.h"
#include "IpcPipeClient.h"

#include <atomic>
#include <memory>
#include <mutex>
#include <vector>

namespace phonekey::cp
{
    /// <summary>
    /// Isolated Phase 07 native C++ Credential Provider V2 prototype implementing
    /// ICredentialProvider and ICredentialProviderSetUserArray ONLY.
    ///
    /// Explicitly does NOT implement ICredentialProviderFilter so standard Windows
    /// Password, PIN, Windows Hello, Smart Card, and FIDO2 sign-in providers can
    /// never be hidden or disabled.
    /// </summary>
    class PhoneKeyProvider final : public ICredentialProvider, public ICredentialProviderSetUserArray
    {
    public:
        explicit PhoneKeyProvider(std::shared_ptr<IPhoneKeyIpcTransport> ipcTransport = nullptr);

        // IUnknown
        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override;
        IFACEMETHODIMP_(ULONG) AddRef() override;
        IFACEMETHODIMP_(ULONG) Release() override;

        // ICredentialProvider
        IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) override;
        IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) override;
        IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override;
        IFACEMETHODIMP UnAdvise() override;
        IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override;
        IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override;
        IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override;
        IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override;

        // ICredentialProviderSetUserArray
        IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray* users) override;

    private:
        ~PhoneKeyProvider();

        void ClearCredentialsLocked();

        std::atomic<ULONG> _refCount{ 1 };
        std::mutex _mutex;

        CREDENTIAL_PROVIDER_USAGE_SCENARIO _usageScenario = CPUS_INVALID;
        ICredentialProviderEvents* _events = nullptr;
        UINT_PTR _adviseContext = 0;

        std::shared_ptr<IPhoneKeyIpcTransport> _ipc;
        std::vector<PhoneKeyCredential*> _credentials;
    };
}
