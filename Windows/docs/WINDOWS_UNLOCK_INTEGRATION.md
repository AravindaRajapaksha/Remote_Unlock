# PhoneKey Phase 07 — Windows Lock-Screen Authentication Feasibility & Architecture

> **Current Verified Status:** **Windows unlock integration is NOT implemented (`windowsUnlockAuthority: false`).**  
> PhoneKey Phase 06/07 verifies genuine Android Keystore `BIOMETRIC_STRONG` ECDSA P-256 signatures over an authenticated relay and local ACL-hardened IPC, **without** storing/replaying Windows passwords or PINs, modifying LSASS, or bypassing Windows sign-in security.

---

## 1. Stage A — Official Microsoft Documentation Feasibility Findings

### 1.1 Critical Architectural Distinction: Tile UI vs. Windows Logon Acceptance
Microsoft's Windows authentication architecture separates **credential collection UI** from **credential validation and logon token issuance**:

1. **Windows Credential Provider V2 (`ICredentialProvider`, `ICredentialProviderSetUserArray`, `ICredentialProviderCredential2`):**
   - Documented in Microsoft Win32 `credentialprovider.h` / `ICredentialProviderCredential::GetSerialization` (`CPUS_UNLOCK_WORKSTATION`, `CPUS_LOGON`).
   - Runs as an in-process x64 COM DLL inside **`LogonUI.exe`** on the Winlogon secure desktop (`WinSta0\Winlogon`) under `NT AUTHORITY\SYSTEM`.
   - **Displaying a PhoneKey tile** on the Windows 11 lock screen is technically supported via documented V2 COM interfaces.
   - **However, a Credential Provider CANNOT authorize Windows to unlock a session on its own.** Its `GetSerialization` method must return a serialized credential buffer (`CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION`) targeted at a registered **LSA Authentication Package** (`ulAuthenticationPackage`), which `Winlogon` submits to `lsass.exe` via `LsaLogonUser`.

2. **LSA Authentication Packages (`MSV1_0`, `CloudAP`, `Kerberos`):**
   - **Local Windows Accounts (`MSV1_0` — `MSV1_0_INTERACTIVE_UNLOCK_LOGON`):** Requires the user's NT password credential. `MSV1_0` has no native mechanism to verify an external Android ECDSA P-256 signature as a logon factor without supplying the password.
   - **Consumer Microsoft Accounts (`CloudAP` — `cloudap.dll`):** Authenticates via Microsoft account password or TPM-backed Windows Hello NGC (`NgcSet`) / Primary Refresh Token (PRT). Microsoft provides **no public third-party API** for an external ECDSA key or smartphone app to unlock a consumer MSA without a password or Windows Hello PIN.
   - **Windows Hello Companion Device Framework (`Windows.Security.Authentication.Identity.Provider.SecondaryAuthenticationFactorAuthentication`):** Officially **deprecated** by Microsoft starting in Windows 10 version 2004 and Windows 11 (and previously required special Microsoft onboarding approval via `cdfonboard@microsoft.com`). Not viable for new Windows 11 development.
   - **FIDO2 Security Keys (WebAuthn / CTAP2) & Smart Card Logon (`KERB_SMART_CARD_LOGON` / PKINIT):** Microsoft's officially supported passwordless external-device sign-in mechanisms on Windows 11. **Crucial limitation:** Microsoft Learn explicitly restricts native FIDO2 security key sign-in and Smart Card logon to **Microsoft Entra ID joined / hybrid joined** or **Active Directory domain-joined** Windows 11 Pro/Enterprise devices — **NOT standalone local accounts, NOT personal consumer Microsoft Accounts, and NOT Windows 11 Home**.
   - **Custom LSA Authentication Package (`LsaApLogonUserEx2`):** While Win32 documents custom LSA packages (`ntsecpkg.h`), modern Windows 11 enforces **LSA Protection (`RunAsPPL`)** (Protected Process Light on `lsass.exe`). Under `RunAsPPL`, any DLL loaded into `lsass.exe` **must carry a Microsoft-trusted PPL signature**. Unsigned or developer-signed custom LSA packages are blocked by Windows from loading into `lsass.exe`, and custom packages cannot decrypt user DPAPI master keys / CloudAP PRTs cleanly without user secrets.

3. **Session 0 Isolation & Secure Desktop (`Winlogon`):**
   - Windows Services run in **Session 0** (non-interactive); `LogonUI.exe` runs as `NT AUTHORITY\SYSTEM` on `WinSta0\Winlogon` in the locked interactive session (Session 1+).
   - Internet HTTPS/WSS transport inside `PhoneKey.Service` works cleanly in Session 0 even while the desktop is locked, whereas WinRT BLE radio APIs have documented Session 0 restrictions.
   - Communication between `LogonUI.exe` (Credential Provider) and `PhoneKey.Service` MUST cross the session boundary via an **ACL-hardened local Named Pipe (`\\.\pipe\PhoneKey.AuthService.v1`)** with explicit SID allowlisting, remote-client denial, and per-session binding.

---

## 2. Verified Target Host Assessment (`RUSALA_SM02`)

Read-only inspection of the current development laptop confirmed the following OS constraints:

| Property | Verified Value | Impact on Passwordless Windows Unlock |
| :--- | :--- | :--- |
| **OS Edition & Build** | Windows 11 Home (`EditionID: Core`, `25H2`, Build `26200.9974`, x64) | Home edition does not support Active Directory join, Microsoft Entra ID join, Hyper-V, or Windows Sandbox |
| **Join Status** | `DomainJoined: NO`, `AzureAdJoined: NO`, `EnterpriseJoined: NO` | Native FIDO2 / Smart Card Windows sign-in unavailable |
| **Account Type** | Consumer Microsoft Account / Local profile (`rusala_sm02\rusal`, `WamDefaultAuthority: consumers`) | Handled by `CloudAP` / `MSV1_0`; no supported third-party ECDSA unlock API without password/PIN |
| **LSA Protection** | `RunAsPPL = 2` (Enabled) | Blocks unsigned / non-Microsoft-signed custom LSA authentication packages |
| **BIOS Virtualization** | Disabled | No local Hyper-V / VMware / VirtualBox isolated test VM available on this host |
| **Standard Sign-In Providers** | 21 registered Windows providers intact | Preserved untouched; prototype CLSID is **UNREGISTERED** |

---

## 3. Supported vs. Unsupported Architectures

### Supported Architectures (No Password Storage / No Security Bypass)
1. **Current Phase 06/07 Architecture (Verified & Active):**
   - End-to-end biometric-backed ECDSA P-256 remote cryptographic authorization via `PhoneKey.Service` (background worker + ACL-hardened session-bound IPC) and `PhoneKey.App`, plus an **isolated, unregistered** native C++ Credential Provider V2 prototype (`Windows/src/PhoneKey.CredentialProvider/`) that strictly fails closed in `GetSerialization`.
   - Keeps Windows Hello, PIN, and Password as the OS sign-in authority (`windowsUnlockAuthority: false`).
2. **Future Supported Passwordless Windows 11 Unlock Path (Requires Enterprise Infrastructure):**
   - Upgrade target workstation to **Windows 11 Pro or Enterprise**, join **Microsoft Entra ID** (or Active Directory DS with internal PKI), and implement standards-based **FIDO2 / CTAP2** (virtual/BLE FIDO2 authenticator) or **Virtual Smart Card / PIV (`KERB_SMART_CARD_LOGON`)** rather than custom LSA password hooks.

### Explicitly Rejected / Prohibited Approaches
- Storing, encrypting-and-replaying, or retrieving the user's Windows password or PIN inside a Credential Provider or service.
- Simulating keystrokes or injecting credentials onto `WinSta0\Winlogon`.
- Patching `lsass.exe`, disabling `RunAsPPL`, or loading unsigned LSA DLLs.
- Implementing `ICredentialProviderFilter` to hide or disable Windows Password, PIN, or Windows Hello tiles.
- Relying on deprecated Windows Hello Companion Device Framework (`SecondaryAuthenticationFactorAuthentication`).
- Accepting backend relay status or Development Simulator outputs as Windows logon authorization.

---

## 4. Official Microsoft Learn Documentation References
- Credential Providers in Windows 10 / 11 (V2 Architecture): `https://learn.microsoft.com/en-us/windows/win32/secauthn/credential-providers-in-windows`
- `ICredentialProviderCredential::GetSerialization`: `https://learn.microsoft.com/en-us/windows/win32/api/credentialprovider/nf-credentialprovider-icredentialprovidercredential-getserialization`
- `ICredentialProviderCredential2::GetUserSid`: `https://learn.microsoft.com/en-us/windows/win32/api/credentialprovider/nf-credentialprovider-icredentialprovidercredential2-getusersid`
- `CREDENTIAL_PROVIDER_USAGE_SCENARIO` (`CPUS_UNLOCK_WORKSTATION`): `https://learn.microsoft.com/en-us/windows/win32/api/credentialprovider/ne-credentialprovider-credential_provider_usage_scenario`
- `LsaLogonUser` & `MSV1_0_INTERACTIVE_UNLOCK_LOGON`: `https://learn.microsoft.com/en-us/windows/win32/api/ntsecapi/nf-ntsecapi-lsalogonuser`
- Custom Authentication Packages (`LsaApLogonUserEx2`): `https://learn.microsoft.com/en-us/windows/win32/api/ntsecpkg/nc-ntsecpkg-lsa_ap_logon_user_ex2`
- Configuring Additional LSA Protection (`RunAsPPL` / PPL Signing): `https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection`
- Companion Device Framework Deprecation (`SecondaryAuthenticationFactorAuthentication`): `https://learn.microsoft.com/en-us/uwp/api/windows.security.authentication.identity.provider.secondaryauthenticationfactorauthentication`
- Passwordless FIDO2 Security Key Sign-In to Windows (Microsoft Entra ID prerequisite): `https://learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-passwordless-security-key-windows`
- Smart Card Technical Reference (AD / Entra ID): `https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-architecture`
