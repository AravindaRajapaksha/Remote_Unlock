#pragma once

#include <windows.h>
#include <atomic>
#include <cguid.h>
#include <credentialprovider.h>
#include <shlguid.h>

namespace phonekey::cp
{
    // Tracks total live COM objects (ClassFactory, PhoneKeyProvider, PhoneKeyCredential)
    // and LockServer locks so DllCanUnloadNow() never unloads the DLL prematurely.
    inline std::atomic<LONG> g_dllRefCount{ 0 };
}

// =============================================================================
// PhoneKey Phase 07 — Isolated Native C++ Credential Provider V2 Prototype
//
// SAFETY NOTICE:
// - This CLSID is a NON-PRODUCTION prototype.
// - Keep it UNREGISTERED on host computers.
// - NEVER copy this DLL to C:\Windows\System32 without independent security
//   review, a supported Windows authentication mechanism, and an isolated VM
//   with a verified recovery snapshot.
// - NEVER implement ICredentialProviderFilter or hide standard Password / PIN /
//   Windows Hello tiles.
// =============================================================================

// {7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}
static const GUID CLSID_PhoneKeyCredentialProviderPrototype =
{ 0x7e6c5f8b, 0x4b73, 0x4f5a, { 0x8b, 0x72, 0x5c, 0x21, 0xd9, 0xa8, 0xe3, 0x07 } };

enum PHONEKEY_FIELD_ID : DWORD
{
    PFI_TILE_IMAGE = 0,
    PFI_BRANDING = 1,
    PFI_CONNECTION_STATUS = 2,
    PFI_SMARTPHONE_STATUS = 3,
    PFI_REQUEST_LINK = 4,
    PFI_COUNTDOWN = 5,
    PFI_CANCEL_LINK = 6,
    PFI_AUTH_RESULT = 7,
    PFI_NUM_FIELDS = 8
};

struct PhoneKeyFieldSpec
{
    PHONEKEY_FIELD_ID id;
    CREDENTIAL_PROVIDER_FIELD_TYPE type;
    LPCWSTR label;
    GUID fieldTypeGuid;
    CREDENTIAL_PROVIDER_FIELD_STATE initialState;
};

static const PhoneKeyFieldSpec kPhoneKeyFields[PFI_NUM_FIELDS] =
{
    { PFI_TILE_IMAGE,        CPFT_TILE_IMAGE,   L"PhoneKey Tile Image",            CPFG_CREDENTIAL_PROVIDER_LOGO, CPFS_DISPLAY_IN_BOTH },
    { PFI_BRANDING,          CPFT_LARGE_TEXT,   L"PhoneKey — Your Phone. Your Key.", CPFG_CREDENTIAL_PROVIDER_LABEL, CPFS_DISPLAY_IN_BOTH },
    { PFI_CONNECTION_STATUS, CPFT_SMALL_TEXT,   L"Connection Status",              GUID_NULL, CPFS_DISPLAY_IN_SELECTED_TILE },
    { PFI_SMARTPHONE_STATUS, CPFT_SMALL_TEXT,   L"Paired Smartphone",              GUID_NULL, CPFS_DISPLAY_IN_SELECTED_TILE },
    { PFI_REQUEST_LINK,      CPFT_COMMAND_LINK, L"Request Fingerprint Authentication", GUID_NULL, CPFS_DISPLAY_IN_SELECTED_TILE },
    { PFI_COUNTDOWN,         CPFT_SMALL_TEXT,   L"Authentication Countdown",       GUID_NULL, CPFS_DISPLAY_IN_SELECTED_TILE },
    { PFI_CANCEL_LINK,       CPFT_COMMAND_LINK, L"Cancel Request",                 GUID_NULL, CPFS_HIDDEN },
    { PFI_AUTH_RESULT,       CPFT_SMALL_TEXT,   L"Authentication Result",          GUID_NULL, CPFS_DISPLAY_IN_SELECTED_TILE }
};
