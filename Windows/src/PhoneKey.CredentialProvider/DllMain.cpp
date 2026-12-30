#include "PhoneKeyCredentialProviderGuids.h"
#include "PhoneKeyProvider.h"

#include <atomic>
#include <new>

namespace
{
    class PhoneKeyClassFactory final : public IClassFactory
    {
    public:
        PhoneKeyClassFactory()
        {
            ++phonekey::cp::g_dllRefCount;
        }

        IFACEMETHODIMP QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == IID_IUnknown || riid == IID_IClassFactory)
            {
                *ppv = static_cast<IClassFactory*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }

        IFACEMETHODIMP_(ULONG) AddRef() override
        {
            return ++_refCount;
        }

        IFACEMETHODIMP_(ULONG) Release() override
        {
            ULONG c = --_refCount;
            if (c == 0)
            {
                delete this;
            }
            return c;
        }

        IFACEMETHODIMP CreateInstance(IUnknown* pUnkOuter, REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (pUnkOuter != nullptr)
            {
                return CLASS_E_NOAGGREGATION;
            }

            auto* provider = new (std::nothrow) phonekey::cp::PhoneKeyProvider();
            if (!provider)
            {
                return E_OUTOFMEMORY;
            }

            HRESULT hr = provider->QueryInterface(riid, ppv);
            provider->Release();
            return hr;
        }

        IFACEMETHODIMP LockServer(BOOL fLock) override
        {
            if (fLock) ++phonekey::cp::g_dllRefCount;
            else --phonekey::cp::g_dllRefCount;
            return S_OK;
        }

    private:
        ~PhoneKeyClassFactory()
        {
            --phonekey::cp::g_dllRefCount;
        }

        std::atomic<ULONG> _refCount{ 1 };
    };
}

BOOL WINAPI DllMain(HINSTANCE hInstance, DWORD dwReason, LPVOID)
{
    if (dwReason == DLL_PROCESS_ATTACH)
    {
        DisableThreadLibraryCalls(hInstance);
    }
    return TRUE;
}

STDAPI DllCanUnloadNow()
{
    return (phonekey::cp::g_dllRefCount.load() == 0) ? S_OK : S_FALSE;
}

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = nullptr;

    if (rclsid != CLSID_PhoneKeyCredentialProviderPrototype)
    {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    auto* factory = new (std::nothrow) PhoneKeyClassFactory();
    if (!factory)
    {
        return E_OUTOFMEMORY;
    }

    HRESULT hr = factory->QueryInterface(riid, ppv);
    factory->Release();
    return hr;
}

// Intentionally omits DllRegisterServer / DllUnregisterServer so regsvr32 cannot
// accidentally register this experimental prototype on a host machine.
