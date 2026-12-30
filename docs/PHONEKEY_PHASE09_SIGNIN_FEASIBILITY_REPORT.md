# PhoneKey — Phase 09: Windows Sign-In Integration Feasibility Report

**Product:** PhoneKey — *Your Phone. Your Key.*  
**Developer:** Nuranova Solutions  
**Report Date:** 2026-12-27 19:28 +05:30 (`2026-12-27T13:58Z`)  
**Phase:** **Phase 09 — Windows Sign-In Integration Feasibility and Architecture (Complete Investigation — Read-Only Host Audit)**  
**Target Workstation:** Lenovo V14 (`RUSALA_SM02`), Microsoft Windows 11 Home 25H2 x64 (Build `26200.9974`)  
**Target Smartphone:** Samsung Galaxy S21 FE (`SM-G990B2`, Android User 0, `com.nuranova.phonekey`)  
**Phase 08B Baseline:** **FORMALLY CLOSED & VERIFIED PASSED** (`16/16` physical tests + post-Option-A consent unlocked & locked physical verification + `254/254` active automated checks)  
**Security Invariants Preserved:** `windowsUnlockAuthority=false` · `WindowsUnlockImplemented=false` · `CP_Registered=False` · `CLSID_Registered=False` · `System32_Dll=False`

---

## 1. Executive Summary

### Final Phase 09 Decision

| Scope | Verdict | Summary Rationale |
| :--- | :---: | :--- |
| **Native passwordless Windows lock-screen unlock / logon on this exact host** (`Windows 11 Home 25H2`, consumer `MicrosoftAccount` via `CloudAP`, `RunAsPPL=2`, no password/PIN storage or replay) | **NO-GO** | **No Microsoft-supported trust mechanism exists** to submit an external Android ECDSA P-256 signature to `CloudAP` or `LSASS` on Windows 11 Home without storing/replaying Windows passwords/PINs or weakening LSA Protection (both strictly prohibited). |
| **Standards-based passwordless Windows sign-in on an upgraded identity platform** (`Windows 11 Pro/Enterprise` + `Microsoft Entra ID Join` + FIDO2/CTAP2 or Web Sign-in) | **CONDITIONAL GO** | Supported by Microsoft only when upgrading OS edition from Home to Pro/Enterprise, joining Microsoft Entra ID, and adopting Microsoft-supported FIDO2/CTAP2 or Entra Web Sign-in (not PhoneKey's custom local-Wi-Fi ECDSA protocol), tested in an isolated VM/hardware lab first. |
| **Hardened Session 0 Windows Service (`NT SERVICE\PhoneKeyBackgroundService`) + PhoneKey Cryptographic Authorization Platform** (`windowsUnlockAuthority=false`) | **GO** | Fully supported on Windows 11 Home 25H2 with zero weakening of Windows security; upgrades `PhoneKey.Service` to run cleanly before user logon without Microsoft Account password dependency. |

### Core Technical Conclusion

Phase 08B proved that PhoneKey reliably performs end-to-end, biometric-backed ECDSA P-256 challenge-response verification over SPKI-pinned Local Wi-Fi HTTPS/WSS even while Windows is locked (`Win + L`). However, **cryptographic verification inside `PhoneKey.Service` does NOT confer Windows logon or workstation unlock authority**.

Windows enforces a strict separation between:
1. **Credential Collection / UI (`LogonUI.exe` + `ICredentialProvider` V2)** — displays tiles and serializes credential bytes, and
2. **Authentication Authority (`LSASS.exe` + LSA Authentication Packages: `CloudAP`, `MSV1_0`, `Kerberos`)** — validates credentials and mints the Windows logon token or unlocks the Winlogon desktop.

On `RUSALA_SM02`, four independent platform constraints combine to block native passwordless unlock under PhoneKey's non-negotiable security rules:
1. **Active account is a consumer Microsoft Account (`PrincipalSource=MicrosoftAccount`, `AuthType=CloudAP`)** — `CloudAP` has no documented public API to accept an external third-party ECDSA signature for logon or unlock.
2. **OS edition is Windows 11 Home (`EditionID=Core`, `SKU=101`)** — natively excluded from Active Directory Domain Join, Microsoft Entra Join, Entra FIDO2 desktop sign-in policies, Entra Web Sign-in, and Smart Card PKINIT/CBA.
3. **LSA Protection is enforced (`RunAsPPL=2`, `RunAsPPLBoot=2`)** — `LSASS.exe` runs as Protected Process Light and **refuses to load any custom LSA Authentication Package or `MSV1_0` Subauthentication DLL** that is not signed by Microsoft (WHQL or Microsoft LSA File Signing Service + SDL compliance).
4. **Companion Device Framework (`SecondaryAuthenticationFactor`) is deprecated** since Windows 10 version 2004, gated behind restricted Microsoft onboarding, and its provider (`{48B4E58D-...}`) is explicitly `Disabled=1` on this host.

---

## 2. Verified Windows Environment (Read-Only Host Diagnostics)

Collected directly on `RUSALA_SM02` via non-destructive read-only PowerShell/registry/WMI/`dsregcmd` queries (zero passwords, PINs, or secrets inspected or modified):

| Property | Confirmed Live Value | Security / Architectural Impact |
| :--- | :--- | :--- |
| **OS Caption / Version** | `Microsoft Windows 11 Home` (`10.0.26200`, `25H2`, Build `26200.9974`, x64) | Consumer client OS (`Core`). |
| **EditionID / SKU** | `Core` / `OperatingSystemSKU = 101` (`PRODUCT_CORE`) | **Cannot** join Active Directory or Microsoft Entra ID; no Group Policy / Entra MDM sign-in policies. |
| **Active Interactive User** | `RUSALA_SM02\rusal` (`SID S-1-5-21-3910481959-1123660918-2427202263-1001`) | Only enabled interactive account on host (`Administrator`, `Guest`, `DefaultAccount`, `WDAGUtilityAccount`, `WsiAccount` are all `Enabled=False`). |
| **Account Source / Auth Type** | `PrincipalSource = MicrosoftAccount`, **`AuthType = CloudAP`** | Authenticated by Microsoft `CloudAP` (`WLIDCredentialProvider` / `NGC Credential Provider`), NOT local SAM `MSV1_0`. |
| **Domain / Entra Join (`dsregcmd`)** | `AzureAdJoined: NO`, `EnterpriseJoined: NO`, `DomainJoined: NO`, `WorkplaceJoined: NO`, `Workgroup: WORKGROUP` | Standalone consumer workgroup machine; `WamDefaultSet: YES`, `NgcSet: NO`. |
| **LSA Protection (`HKLM\...\Lsa`)** | **`RunAsPPL = 2`, `RunAsPPLBoot = 2`** | LSASS runs as Protected Process Light (no UEFI lock). **Hard-blocks unsigned and commercial-Authenticode LSA DLLs.** |
| **LSA Packages Configured** | `AuthenticationPackages = msv1_0` (plus built-in `CloudAP`/`Kerberos`/`Negotiate`), `NotificationPackages = scecli` | Standard unmodified Windows configuration. |
| **Virtualization / Device Guard** | `VirtualizationBasedSecurityStatus = 0`, BIOS hardware virtualization disabled | No local Hyper-V / isolated Windows test VM available on this laptop. |
| **Bluetooth Hardware** | `BluetoothReady = False` (`Bluetooth unavailable`) | BLE-dependent protocols (e.g., CTAP2 hybrid BLE passkey, Dynamic Lock) cannot operate on this laptop without adding BLE hardware. |
| **Registered Credential Providers** | **21 built-in Microsoft providers** (`PasswordProvider`, `NGC Credential Provider`, `WLIDCredentialProvider`, `FIDO Credential Provider`, `FaceCredentialProvider`, `WinBio`, `Smartcard*`, `Cloud Experience`, `TrustedSignal`, `Secondary Authentication Factor [Disabled=1]`, etc.) + `GenericFilter` | All standard Windows sign-in methods intact. |
| **PhoneKey Prototype Status** | **`CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`** | Prototype `{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}` completely unregistered and isolated. |
| **PhoneKey Phase 08B Closure Baseline** | Backend `HTTP 200` (`windowsUnlockAuthority=false`), `PhoneKey.Service` `Owner=True`, `WSAuth=True`, `Paired=3`, `Primary=and_0be7f02b9ca2f68f`, schema v3 explicit Option A consent recorded (`2026-12-27T13:19:13Z`), `Trusted Store HMAC: VERIFIED` | **Phase 08B FORMALLY CLOSED:** 16/16 physical tests + post-consent unlocked (`chk_bb37...`) & 2x locked (`chk_2a03...`, `chk_1acd...`) verifications + Wi-Fi toggle reconnection (zero `adb reverse`) + **254/254** active automated checks (`110/110` Windows xUnit, `28/28` Backend Vitest, `63/63` active Android JUnit, `37/37` Native C++, `16/16` PowerShell). |

---

## 3. Current PhoneKey Windows Architecture Inventory

Inspection of `Windows/src/` confirms substantial high-quality reusable infrastructure alongside the exact missing OS trust boundary:

### Reusable Components (Verified Production-Grade)
1. **`PhoneKey.Core` (`AuthenticationEngine`, `ChallengeManager`, `EcdsaP256SignatureVerifier`, `ChallengePayloadCodec`, `AuthenticationPrerequisiteEvaluator`):**
   - Cryptographically secure 32-byte nonces, canonical challenge binding (`laptopDeviceId`, `smartphoneDeviceId`, `protocolVersion`, `purpose`, `expiresAtUtc`), RFC 3279 DER ECDSA P-256 verification, strict single-use consumption, replay prevention, cooldown throttling, and strict simulator isolation.
2. **`PhoneKey.Infrastructure` (`InternetConnectionManager`, `PhoneKeyWebSocketClient`, `LocalTlsPinningPolicy`, `InternetPairingService`, `IntegrityProtectedTrustedDeviceStore`):**
   - Exclusive cross-process relay ownership (`ConnectionOwnershipCoordinator`), ECDSA P-256 Proof-of-Possession registration & 15-minute session rotation, SPKI-pinned Local Wi-Fi HTTPS/WSS, and HMAC-SHA256 tamper-evident local trust store (`trusted-devices.json`).
3. **`WindowsSessionStateMonitor.cs` (Phase 08B UAC-Safe):**
   - Combines `WTSGetActiveConsoleSessionId` + `WTSQuerySessionInformationW(WTSSessionInfoEx)` with native Win32 `WTSRegisterSessionNotification` (`WM_WTSSESSION_CHANGE` on hidden `HWND_MESSAGE` thread) in Console mode and `ServiceBase.OnSessionChange` in Session 0 Service mode; avoids `OpenInputDesktop` so UAC Secure Desktop prompts are never misclassified as `LOCKED`.
4. **ACL-Hardened Named Pipe IPC (`SecureNamedPipeIpcServer.cs`, `IpcCallerAuthorizer.cs`, `BackgroundAuthenticationCoordinator.cs`, `DesktopServiceBridge.cs`):**
   - Denies `NETWORK` and `ANONYMOUS LOGON`; restricts access to `LocalSystem`, `BUILTIN\Administrators`, and the authorized owner SID; extracts true client SID via `RunAsClient` + `GetNamedPipeClientProcessId`; enforces session-bound `SessionAuthenticationBinding` (`WindowsAccountSid`, `WindowsSessionId`, 24-byte `SessionBindingNonce`, `Purpose`); strictly restricts pairing commands to `IsAuthorizedOwner` (denying `LocalSystem`/LogonUI).
5. **Isolated Native C++ Credential Provider V2 Prototype (`Windows/src/PhoneKey.CredentialProvider/`):**
   - Implements `ICredentialProvider`, `ICredentialProviderSetUserArray`, and `ICredentialProviderCredential2` without implementing `ICredentialProviderFilter` (never hides Password/PIN/Hello) and without setting default tile/auto-logon (`CREDENTIAL_PROVIDER_NO_DEFAULT`, `pbAutoLogon=FALSE`).
   - `GetSerialization()` strictly fails closed (`CPGSR_NO_CREDENTIAL_FINISHED`, zeroed `rgbSerialization`, `ulAuthenticationPackage=0`). Passes 37/37 isolated C++ unit assertions.

### Architectural Gaps Identified During Phase 09 Audit
1. **Missing OS Authentication Authority (Fundamental OS Boundary):** No supported `ulAuthenticationPackage` + `rgbSerialization` target exists on Windows 11 Home 25H2 for an Android ECDSA signature without password replay or Microsoft-signed LSA binaries.
2. **Session 0 Service Identity Gap (`scripts/install-phonekey-service.ps1`, `WindowsDeviceIdentityStore.cs`, `AppDataPaths.cs`, `SecureNamedPipeIpcServer.cs`):**
   - `install-phonekey-service.ps1` currently targets the interactive user account (`$env:USERDOMAIN\$env:USERNAME`), which is a **Microsoft Account (`CloudAP`)** — incompatible with passwordless Windows Hello service logon and requiring SCM to store the user's MSA password.
   - `WindowsDeviceIdentityStore.cs`, `DpapiSessionTokenStore.cs`, and `IntegrityProtectedTrustedDeviceStore.cs` currently use `CurrentUser` CNG/DPAPI and `%LOCALAPPDATA%`.
   - `SecureNamedPipeIpcServer.cs` line 46 defaults `_authorizedOwnerSid` to `WindowsIdentity.GetCurrent().User`, which under a virtual service account (`NT SERVICE\PhoneKeyBackgroundService`) would be `S-1-5-80-...` instead of the interactive human owner's SID unless explicitly configured!

---

## 4A. Workstation Unlocking vs. Initial Sign-In vs. Sign-In After Reboot

Understanding the three interactive Windows logon scenarios defined by `CREDENTIAL_PROVIDER_USAGE_SCENARIO` is critical to evaluating any remote smartphone sign-in architecture:

| Dimension | Workstation Unlock (`Win + L`, `CPUS_UNLOCK_WORKSTATION` / Combined `CPUS_LOGON`) | Initial User Sign-In (Active OS, No User Session Yet, `CPUS_LOGON`) | Sign-In After Reboot (Cold Boot, `CPUS_LOGON`) |
| :--- | :--- | :--- | :--- |
| **Windows Session State** | Interactive user session (e.g., Session 1) already exists and is locked on Winlogon Secure Desktop. | No interactive session exists yet for target user; `LogonUI.exe` enumerates all enabled accounts. | Fresh OS boot; only Session 0 system services are running (`%LOCALAPPDATA%` user profile is not loaded). |
| **Credential Provider Usage Scenario** | Since Windows 10/11, Windows often invokes combined `CPUS_LOGON` even when locked (falling back to `CPUS_UNLOCK_WORKSTATION` when Fast User Switching is hidden or on specific console/policy states); providers must handle both cleanly. | Always `CPUS_LOGON`. | Always `CPUS_LOGON`. |
| **Network & Local Wi-Fi Availability** | Existing Wi-Fi association remains up; Console-mode `PhoneKey.Service` (Session 1) stays connected. | Wi-Fi connects before sign-in only for machine-scoped profiles; Console-mode user processes are NOT running. | Wi-Fi may not be associated yet; **only a Session 0 Windows Service (`NT SERVICE\...`) with Machine-scoped storage/CNG keys** can run pre-logon. |
| **Windows Authentication Authority (`LSASS`)** | Must validate against the locked user's real OS identity (`CloudAP` / `NGC` for MSA, `MSV1_0` for Local Account, `Kerberos` for Domain) so Winlogon can switch desktops and release the existing logon token. | Must mint a brand-new Windows primary access token, load the user profile/DPAPI master key, and start `explorer.exe`. | Same as initial sign-in, PLUS TPM/BitLocker/NGC initialization and cold `CloudAP` Primary Refresh Token (PRT) / cached verifier checks. |
| **Can Custom PhoneKey ECDSA Unlock It on Win 11 Home?** | **NO** — `CloudAP` / `MSV1_0` reject external ECDSA proofs without password/PIN replay or Microsoft-signed LSA binaries. | **NO** — same OS trust boundary + user-profile console service is not yet started. | **NO** — same OS trust boundary + requires Session 0 service + cold-boot credential trust. |

---

## 4. Official Microsoft Documentation References

All architectural findings in this report are grounded in current Microsoft Learn documentation:

1. **Windows Credential Providers V2 (`ICredentialProvider`, `ICredentialProviderCredential::GetSerialization`, `CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION`):**
   - Microsoft Learn — *Credential Providers in Windows* (`learn.microsoft.com/en-us/windows/win32/secauthn/credential-providers-in-windows`)
   - Microsoft Learn — *ICredentialProviderCredential::GetSerialization* (`learn.microsoft.com/en-us/windows/win32/api/credentialprovider/nf-credentialprovider-icredentialprovidercredential-getserialization`)
   - Confirms `GetSerialization` must produce a binary payload matching a registered LSA authentication package (`MSV1_0`, `Kerberos`, `CloudAP`) via `LsaLookupAuthenticationPackage`.
2. **LSA Protection (`RunAsPPL`) & LSA Plug-In Signing Requirements:**
   - Microsoft Learn — *Configuring Additional LSA Protection* (`learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection`)
   - Confirms that when `RunAsPPL` is enabled (`1` or `2`), **every plug-in, authentication package, and subauthentication package loaded into `LSASS.exe` must carry a Microsoft digital signature** (WHQL for drivers, or Microsoft LSA File Signing Service + SDL compliance for LSA plug-ins). Unsigned or commercial third-party Authenticode binaries fail to load.
3. **Windows Hello, CloudAP, and Next Generation Credentials (NGC):**
   - Microsoft Learn — *Windows Hello for Business Overview / Authentication* (`learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/`)
   - Confirms `CloudAP` + `NGC` bind unlock keys to the local TPM/Windows Hello gesture to mint Microsoft Account / Entra ID tokens (PRTs). Third-party Credential Providers cannot replace `CloudAP` or inject external ECDSA proofs into `NGC`.
4. **FIDO2 Security Keys, Passkeys, and Web Sign-In on Windows 11:**
   - Microsoft Learn — *Passwordless security key sign-in to Windows devices* (`learn.microsoft.com/en-us/entra/identity/authentication/howto-authentication-passwordless-security-key-windows`)
   - Microsoft Learn — *Web sign-in for Windows* (`learn.microsoft.com/en-us/windows/security/identity-protection/web-sign-in/`)
   - Microsoft Learn — *Support for passkeys in Windows* (`learn.microsoft.com/en-us/windows/security/identity-protection/passkeys/`)
   - Confirms native Windows desktop logon/unlock via FIDO2 security key or Web Sign-in requires **Windows 11 Pro / Enterprise / Education + Microsoft Entra join (or hybrid join)**. Consumer Microsoft Account cross-device hybrid passkeys (QR + BLE + internet) target web/app sign-in, not standalone Home lock-screen unlock.
5. **Windows 11 Edition Capabilities (Home vs. Pro):**
   - Microsoft Learn — *Compare Windows 11 editions / Microsoft Entra joined devices*
   - Confirms Windows 11 Home (`Core`) cannot natively join Active Directory or Microsoft Entra ID.
6. **Smart Card Logon Requirements:**
   - Microsoft Learn — *Windows Smart Card Technical Reference* (`learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-windows-logon`)
   - Confirms Smart Card interactive logon is **unsupported** for Local Accounts, Workgroups, and consumer Microsoft Accounts; requires Active Directory (AD DS + AD CS PKI) or Microsoft Entra ID (CBA).
7. **Windows Hello Companion Device Framework (`SecondaryAuthenticationFactor`):**
   - Microsoft Learn — *Windows Hello companion device framework* (`learn.microsoft.com/en-us/windows/uwp/security/companion-device-unlock`)
   - Confirms the API is **deprecated starting in Windows 10, version 2004** and restricted via gated Microsoft approval (`cdfonboard@microsoft.com`).
8. **Windows Services, Session 0 Isolation, and Virtual Service Accounts (`NT SERVICE`):**
   - Microsoft Learn — *Service Accounts Step-by-Step Guide / Virtual Accounts* (`learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd548356(v=ws.10)`) and *Windows Services & Session 0 Isolation*.
   - Confirms `NT SERVICE\<ServiceName>` generates a unique `S-1-5-80-...` SID requiring no user password and supports `SERVICE_SID_TYPE_RESTRICTED` least-privilege isolation.

---

## 5. Architecture Options Evaluation Matrix (All 10 Feasibility Dimensions)

| # | Integration Method | Technical Feasibility | Win 11 Edition Compat | Account Type Compat | Required Components | Security Implications | Admin Requirements | Actual Windows Unlock? | Implementation Complexity | Recovery & Rollback Procedures | Known Limitations |
| :---: | :--- | :---: | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- | :--- |
| **A** | **Custom Credential Provider V2 Alone** (PhoneKey ECDSA → `CloudAP`/`MSV1_0`) | **UNSUPPORTED** | None (all editions reject raw ECDSA) | None | Native C++ COM DLL (`ICredentialProvider`) | High lockout risk if misregistered; cannot mint OS token | Local Admin (HKLM + System32) | **No** | Low (UI tile only) | WinRE registry delete + DLL removal | `GetSerialization` only serializes for an existing LSA package; none accepts PhoneKey ECDSA. |
| **B** | **Credential Provider V2 + Custom LSA Auth Package / `MSV1_0` Subauth DLL** | **UNSUPPORTED** on `RunAsPPL=2` | Blocked by `RunAsPPL` unless Microsoft-signed | Local SAM only (`MSV1_0`); excludes `CloudAP` MSA | C++ CP V2 + C++ LSA DLL + Microsoft LSA File Signing Service + SDL audit | Loading custom code in `LSASS` is critical TCB surface; disabling `RunAsPPL` is prohibited | Local Admin + Microsoft LSA signing onboarding | **No** (blocked on host) | Very High | Isolated VM snapshot + WinRE HKLM `Lsa` restore | Hard-blocked by `RunAsPPL=2` on `RUSALA_SM02`; does not support consumer Microsoft Accounts. |
| **C** | **Windows Hello Companion Device Framework (`SecondaryAuthenticationFactor`)** | **UNSUPPORTED** (Deprecated) | Deprecated since Win 10 2004; disabled on Win 11 25H2 | Historically MSA/Local unlock only | Gated Microsoft onboarding (`cdfonboard@microsoft.com`) + UWP background task + BLE/USB | Deprecated security model; provider `{48B4E58D-...}` is `Disabled=1` | Microsoft partner approval + Admin | **No** (Deprecated) | Medium-High | Uninstall UWP companion app | Deprecated API; unlock-only (never cold boot); gated by Microsoft; host lacks BLE. |
| **D1** | **Microsoft Entra Web Sign-In (Standards-Based Phone Approval / Passkey)** | **CONDITIONALLY SUPPORTED** *(UNSUPPORTED on Home)* | **Windows 11 Pro / Enterprise / Education** | **Microsoft Entra ID** (not consumer MSA / Local) | Win 11 Pro+ + Entra ID Join + Intune/CSP `ConfigureWebSignInAllowedUrls` + Microsoft Authenticator / passkey on S21 FE + internet | High security: Microsoft-native `CloudAP` + Entra MFA/passkey; zero password replay; `RunAsPPL=2` preserved | OS Pro license + Entra Tenant Admin + Intune/MDM | **Yes** (unlock, initial logon, after reboot on Pro+Entra) | Medium (configuration, zero custom LSA code) | Built-in Windows Hello PIN / Entra password fallback | Requires Pro/Enterprise + Entra ID Join + internet access (no offline LAN-only unlock); uses Entra Web Sign-in rather than PhoneKey's custom local-Wi-Fi protocol. |
| **D2** | **Native Windows FIDO2 / CTAP2 Security Key (`FIDO Credential Provider`)** | **CONDITIONALLY SUPPORTED** *(UNSUPPORTED on Home)* | **Windows 11 Pro / Enterprise / Education** | **Microsoft Entra ID** (Hybrid/Cloud joined) | Win 11 Pro+ + Entra ID Join + Entra FIDO2 policy + USB/NFC/BLE CTAP2 roaming authenticator (S21 FE requires USB/NFC/BLE CTAP2 bridge; Lenovo V14 lacks BLE) | Hardware-backed WebAuthn/CTAP2 asymmetric crypto; `RunAsPPL=2` preserved; zero password storage | OS Pro license + Entra Admin + hardware dongle (if BLE/NFC needed) | **Yes** (unlock, initial logon, after reboot on Pro+Entra) | High (standards CTAP2 authenticator + Entra setup) | Built-in Windows Hello PIN / Entra password fallback | Excluded from Windows 11 Home & consumer MSA desktop unlock; Lenovo V14 has no Bluetooth hardware. |
| **E** | **Smart Card / Virtual Smart Card / Entra CBA** | **CONDITIONALLY SUPPORTED** *(UNSUPPORTED on Home)* | **Windows 11 Pro / Enterprise / Education** | **Active Directory (AD DS + AD CS)** or **Entra ID CBA** (explicitly unsupported on Local/Workgroup/MSA) | Win 11 Pro+ + PKI/CA + X.509 logon certs + WHQL-signed Smart Card Minidriver (or physical smart card) | Strong PKI mutual auth; requires secure CA & CRL/OCSP ops | OS Pro license + Domain/Entra Admin + WHQL driver signing | **Yes** (on AD/Entra Pro+) | Very High | Disable smart card enforcement; fallback to PIN/password | Completely unsupported on Windows 11 Home, Workgroups, Local accounts, and consumer MSAs. |
| **F** | **Consumer MSA Cross-Device Hybrid Passkey (`caBLE` QR + BLE)** | **UNSUPPORTED** for OS lock screen | Web/App auth only on Win 11 Home | Consumer MSA (browsers/apps only) | PC Bluetooth LE radio + internet + QR scan | Strong WebAuthn phishing resistance for web/apps | Standard user | **No** (web/apps only) | Low (OS built-in) | Standard MSA recovery options | Does NOT unlock Windows 11 Home desktop lock screen; also requires BLE (unavailable on `RUSALA_SM02`). |
| **G** | **Password/PIN Vault or Credential Replay Provider / Keystroke Injection** | **REJECTED (POLICY VIOLATION)** | Abused by insecure 3P tools | Any | Stored Windows password/PIN or Winlogon input injection | **Critical vulnerability:** breaks Windows Hello TPM binding and turns PhoneKey into a password-replay surface | Local Admin | **PROHIBITED** | Low (insecure shortcut) | N/A — strictly forbidden | Violates non-negotiable PhoneKey security boundaries (`AGENTS.md` §5). |
| **H** | **Phase 09A: Hardened Session 0 Service (`NT SERVICE\PhoneKeyBackgroundService`) + PhoneKey Authorization Platform** | **SUPPORTED (`GO`)** | **Windows 11 Home 25H2** (and Pro/Enterprise) | **Consumer MSA & Local Accounts** (virtual service SID requires zero user password) | `PhoneKey.Service` (`NT SERVICE`), ACL-hardened `ProgramData`, Machine CNG key with service-SID DACL, explicit Owner SID IPC config | High security: preserves `RunAsPPL=2`, zero Credential Provider registration, zero password storage, least-privilege Session 0 isolation | One-time Admin install via `install-phonekey-service.ps1` | **No** (`windowsUnlockAuthority=false`; Windows remains locked) | Low-Medium | `uninstall-phonekey-service.ps1` instant rollback; `%LOCALAPPDATA%` preserved read-only | Provides pre-logon/post-reboot PhoneKey cryptographic authorization (not OS lock-screen unlock). |

---

## 5A. Supported Architecture Required to Actually Unlock Lenovo V14 Using Samsung Galaxy S21 FE Fingerprint

To directly answer the primary Phase 09 objective (**"unlock my Lenovo V14 using fingerprint authentication on my Samsung Galaxy S21 FE"**):

1. **Exact Blocker on Current Host (`RUSALA_SM02`):**
   - No officially supported Microsoft mechanism allows a third-party app on **Windows 11 Home 25H2** with a **consumer Microsoft Account (`CloudAP`)** and **`RunAsPPL=2`** to legitimately unlock Windows using an Android ECDSA signature without storing/replaying passwords or weakening LSA Protection.
2. **Exact Requirements That Must Change to Achieve Legitimate Native Windows Unlock:**
   - **Recommended Native Unlock Architecture (Option D1 — Microsoft Entra Web Sign-In, Zero Bluetooth Required):**
     1. Upgrade the workstation OS from **Windows 11 Home (`Core`)** to **Windows 11 Pro** (or Enterprise).
     2. Join the workstation to a **Microsoft Entra ID** tenant and sign in with an Entra ID account (replacing consumer MSA workgroup login).
     3. Enable **Entra Web Sign-In** via Intune/MDM policy and enroll the **Samsung Galaxy S21 FE** as a passwordless **Microsoft Authenticator / FIDO2 Passkey** credential for that Entra ID account.
     4. *Why D1 fits Lenovo V14 better than D2:* `RUSALA_SM02` has **`Bluetooth unavailable`**; Entra Web Sign-In works over standard Wi-Fi/internet without requiring a Bluetooth adapter or USB FIDO2 dongle, and supports **unlock (`Win + L`), initial sign-in, and cold-boot sign-in after reboot** with full `RunAsPPL=2` protection intact.
   - **Alternative Native Unlock Architecture (Option D2 — CTAP2/FIDO2 Roaming Authenticator):**
     - Same **Windows 11 Pro + Microsoft Entra ID Join** prerequisite, PLUS adding a USB/NFC/BLE CTAP2 hardware path (e.g., USB Bluetooth 5.x adapter or NFC reader) so the phone or security key authenticates directly to Microsoft's built-in `FIDO Credential Provider`.
   - **Mandatory Pre-Deployment Gate:** Any Credential Provider or Windows sign-in experimentation **must first be executed inside an isolated Windows 11 Pro virtual machine** (requires enabling BIOS virtualization on the host or using a secondary lab machine/cloud VM) with a pre-change VM snapshot and verified WinRE rollback before touching a physical laptop.
3. **Recommended Immediate Next Implementation Phase on Current Hardware (`Phase 09A — GO`):**
   - While staying on **Windows 11 Home 25H2** (zero paid OS upgrades, zero security weakening), implement **Phase 09A: Hardened Session 0 `NT SERVICE\PhoneKeyBackgroundService`** so PhoneKey operates reliably before interactive logon, across reboots, and across locked sessions with `windowsUnlockAuthority=false` intact.

---

## 6. Windows 11 Home 25H2 Compatibility Matrix (`RUSALA_SM02`)

| Windows Capability | Supported on `RUSALA_SM02` (Home 25H2, MSA, `RunAsPPL=2`, No BLE)? | Notes |
| :--- | :---: | :--- |
| PhoneKey Local Wi-Fi HTTPS/WSS + Locked-Session Verification | **YES** | Verified end-to-end in Phase 08B (`windowsUnlockAuthority=false`). |
| Session 0 Windows Service via `NT SERVICE\PhoneKeyBackgroundService` | **YES** | Requires migration from `%LOCALAPPDATA%`/`CurrentUser` CNG to ACL-hardened `ProgramData` + Machine CNG key with explicit service-SID ACL. |
| Session 0 Windows Service via Consumer Microsoft Account (`rusal`) | **NO / FRAGILE** | Fails or requires caching MSA password in SCM LSA Secrets; incompatible with passwordless Hello. |
| Active Directory Domain Join / AD CS Smart Card Logon | **NO** | Blocked by Windows 11 Home (`Core`) edition. |
| Microsoft Entra ID Join / Entra FIDO2 Lock-Screen Unlock / Web Sign-In | **NO** | Blocked by Windows 11 Home (`Core`) edition. |
| Custom LSA Authentication Package / `MSV1_0` Subauth DLL | **NO** | Blocked by `RunAsPPL=2` (Microsoft signing required) + `CloudAP` MSA account type. |
| Windows Hello Companion Device Framework | **NO** | Deprecated since Windows 10 2004; provider disabled (`Disabled=1`). |
| Hybrid BLE Cross-Device Passkey (`caBLE`) | **NO** | Web/app sign-in only (not desktop unlock) + `Bluetooth unavailable` on `RUSALA_SM02`. |
| Unregistered Isolated C++ Credential Provider V2 Prototype (Test Harness Only) | **YES (Unregistered)** | Safe for unit testing only; **must remain unregistered on host**. |

---

## 7. Remaining Technical Blockers & Required Prerequisites

### Blockers Preventing Native Windows Unlock on `RUSALA_SM02`
1. **No OS-Trusted Verification Path for External ECDSA Signatures on Windows 11 Home + MSA:** `CloudAP` and `NGC` are closed Microsoft-signed components; `MSV1_0` does not govern Microsoft Accounts; `RunAsPPL=2` blocks custom LSA packages.
2. **Windows Edition Restriction:** `Windows 11 Home (Core)` prohibits Microsoft Entra Join, Active Directory Join, and Group Policy/MDM enterprise sign-in configuration.
3. **No Isolated Virtualization Environment on Host:** BIOS hardware virtualization is disabled, preventing safe local Hyper-V VM testing of any Winlogon/Credential Provider changes.

### Prerequisites If the User Ever Chooses an Enterprise Sign-In Path (Conditional Go)
1. Upgrade target Windows machine (or dedicated test VM/machine) to **Windows 11 Pro or Enterprise**.
2. Join the target workstation to **Microsoft Entra ID** (or Active Directory DS + AD CS PKI).
3. Adopt a Microsoft-supported credential mechanism (**Entra FIDO2/CTAP2 roaming authenticator** or **Entra Web Sign-in** or **Entra CBA**), acknowledging that custom PhoneKey local-Wi-Fi ECDSA signatures still cannot bypass `CloudAP` directly.
4. Establish a dedicated isolated test VM or secondary test PC with full snapshot/System Restore recovery before ever registering any Credential Provider DLL.

---

## 8. Security Threat Assessment

| Threat | Impact if Unmitigated | PhoneKey Phase 09 Mitigation / Verdict |
| :--- | :--- | :--- |
| **Credential Replay / Cached Password Credential Provider** | Full account compromise if local vault or phone channel is breached; bypasses Windows Hello TPM binding. | **Strictly rejected.** PhoneKey never stores, caches, or replays Windows passwords or PINs. |
| **Disabling LSA Protection (`RunAsPPL=0`)** | Exposes `LSASS.exe` memory to credential dumping and unsigned DLL injection. | **Strictly rejected.** `RunAsPPL=2` remains untouched. |
| **Host Lockout from Registering Prototype Credential Provider** | Broken `LogonUI.exe` crash loop preventing user sign-in on primary laptop (no isolated VM on host). | Prototype remains strictly unregistered (`CP_Registered=False`); never registers `ICredentialProviderFilter` or replaces default tile. |
| **Unauthorized Local Process Impersonating LogonUI / Desktop over IPC** | Privilege confusion or unsolicited auth/pairing actions. | Named Pipe DACL denies `NETWORK`/`ANONYMOUS`; `IpcCallerAuthorizer` restricts pairing to `IsAuthorizedOwner` and binds auth to `WindowsAccountSid` + `WindowsSessionId` + 24-byte `SessionBindingNonce`. |
| **Session 0 Service Storage Accessible to Unprivileged Users** | Tampering with `trusted-devices.json` or stealing session tokens if stored in world-writable `ProgramData`. | Planned Session 0 migration enforces strict NTFS DACL (`NT SERVICE\PhoneKeyBackgroundService`, `SYSTEM`, `Administrators` only) + Machine CNG key ACL restricted strictly to the virtual service SID. |
| **Misrepresentation of Authorization State** | User believes PC unlocked or relies on unverified trust boundary. | Enforce `windowsUnlockAuthority=false`, `WindowsUnlockImplemented=false`, and explicit status `"PhoneKey authorization verified — Windows remains locked."` |

---

## 9. Proposed Implementation Milestones (Awaiting Explicit Approval)

Because native Windows 11 Home passwordless unlock is **NO-GO**, the recommended, fully supported engineering path is **Phase 09A — Hardened Session 0 Service Architecture** (detailed in [`docs/PHONEKEY_WINDOWS_AUTHENTICATION_ARCHITECTURE.md`](./PHONEKEY_WINDOWS_AUTHENTICATION_ARCHITECTURE.md)):

- **Milestone 9A.1 — Virtual Service Account & Storage Hardening (`NT SERVICE\PhoneKeyBackgroundService`):**
  - Refactor `AppDataPaths` + `WindowsDeviceIdentityStore` + `DpapiSessionTokenStore` + `IntegrityProtectedTrustedDeviceStore` to support ACL-hardened `C:\ProgramData\NuranovaSolutions\PhoneKey` and Machine-scoped CNG key with explicit service-SID DACL (`NCRYPT_SECURITY_DESCR_PROPERTY`).
- **Milestone 9A.2 — Explicit Owner SID Configuration for Cross-Session IPC:**
  - Persist authorized interactive user SID in service-owned config so `SecureNamedPipeIpcServer` authorizes `PhoneKey.App` cleanly even when `PhoneKey.Service` runs under `NT SERVICE\PhoneKeyBackgroundService` in Session 0.
- **Milestone 9A.3 — Safe Migration, Rollback & Automated Tests:**
  - Atomic read-only copy/migration from `%LOCALAPPDATA%` preserving all 3 paired smartphones (`and_f6e33af6715646d0`, `and_10eb3df890f30213`, `and_0be7f02b9ca2f68f`), automated xUnit ACL/Session-0 tests, and reversible `install-phonekey-service.ps1` / `uninstall-phonekey-service.ps1` updates.
- **Milestone 9A.4 — Live Pre-Logon & Reboot Verification (Only After User Approval):**
  - Verify service starts before interactive sign-in, survives `Win + L`, and coordinates cleanly with `PhoneKey.App` across user sessions while keeping `windowsUnlockAuthority=false`.

*(If instead you wish to pursue actual OS sign-in via **Track 9B — Enterprise Platform Pivot**, the prerequisite is first provisioning a Windows 11 Pro/Enterprise + Microsoft Entra ID test machine/VM.)*

---

## 10. Safe Testing and Rollback Strategy

1. **Zero Risk to Windows Sign-In:** Never register `PhoneKey.CredentialProvider.dll` on the primary host; keep all 21 built-in Microsoft Credential Providers, `RunAsPPL=2`, and `Windows Hello` completely unmodified.
2. **Reversible Session 0 Service Rollback (When Authorized in Future Phase 09A):**
   - Preserve original `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey` untouched as a read-only backup during any migration to `C:\ProgramData\NuranovaSolutions\PhoneKey`.
   - `scripts/uninstall-phonekey-service.ps1` cleanly stops and removes `PhoneKeyBackgroundService`, allowing instant fallback to verified Phase 08B Console Mode (`scripts/start-phonekey-wifi.ps1`).
3. **Pre-Flight Recovery Checklist (Mandatory Before Any Future Credential Provider Test on an Isolated VM):**
   - Full VM snapshot + Windows Recovery Environment (WinRE) command-line rollback commands documented in `Windows/docs/PHASE07_RECOVERY_AND_SAFETY_PLAN.md`.

---

## 11. Final GO / CONDITIONAL GO / NO-GO Summary

- **Native Windows 11 Home 25H2 Passwordless Unlock (`RUSALA_SM02`, Microsoft Account, `RunAsPPL=2`):** **`NO-GO`** — Honestly and conclusively unsupported by Microsoft without violating PhoneKey's security boundaries.
- **Windows 11 Pro/Enterprise + Microsoft Entra ID Native FIDO2/Web Sign-In Pivot:** **`CONDITIONAL GO`** — Requires OS edition upgrade, Entra ID join, standards-based FIDO2/Web Sign-in adoption, and an isolated test VM/device.
- **Hardened Session 0 `NT SERVICE\PhoneKeyBackgroundService` Architecture (`windowsUnlockAuthority=false`):** **`GO`** — Fully supported on `RUSALA_SM02`, directly strengthens PhoneKey's pre-logon background reliability, and requires zero security compromises.

---

## 12. Windows 11 Pro (`SHEHAN`) Lock-Screen Unlock Feasibility Reassessment (2026-12-28)

Following workspace synchronization to the personal Lenovo V14 laptop (`SHEHAN`), which runs **Microsoft Windows 11 Pro**, actual Windows lock-screen unlock feasibility was reassessed specifically for Windows 11 Pro under our strict requirements: **unlocking Windows using fingerprint authentication through our own PhoneKey Android application without paid subscriptions, organizational cloud dependencies, stored/replayed Windows passwords, or weakening OS security**.

### A. Verified Live Read-Only Host Profile (`SHEHAN`)

| Property | Confirmed Live Value on `SHEHAN` | Delta vs. Office PC (`RUSALA_SM02`) |
| :--- | :--- | :--- |
| **OS Edition / Build** | `Microsoft Windows 11 Pro` (`EditionID=Professional`, `24H2`, Build `26100.9168`, x64) | Upgraded from Windows 11 Home (`Core`) to **Pro** (`Professional`) |
| **Active Account** | `SHEHAN\wwwar`, `PrincipalSource=MicrosoftAccount`, `AzureAdJoined=NO`, `DomainJoined=NO`, `WorkplaceJoined=NO` | Same standalone consumer Microsoft Account (`CloudAP`) model |
| **LSA & Kernel Security** | **`RunAsPPL=2`, `RunAsPPLBoot=2`**, **`VBS=2`**, **`KMCI/HVCI=2`**, **`UMCI=2`** | **Stricter:** VBS + HVCI Memory Integrity + Smart App Control (`VerifiedAndReputablePolicyState=1`) are all active |
| **Virtualization & Pro Controls** | `HypervisorPresent=True`, Hyper-V registry present, `ConfigCI` / `App Control for Business` (`SmartAppControl.xml`) available | **New on Pro:** Supports **Hyper-V isolated test VMs** and **App Control for Business (WDAC)** policies |
| **Bluetooth Hardware** | `ActiveDevices=31` (Bluetooth radio present) | **New on `SHEHAN`:** Optional BLE available (unavailable on `RUSALA_SM02`) |
| **Credential Providers** | `21` standard Microsoft providers; Companion Device provider (`{48B4E58D-...}`) not present; PhoneKey prototype **`CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`** | Identical security invariants preserved |

### B. Reassessment Matrix — Windows 11 Pro Without Paid Subscriptions, Org Cloud, or Password Storage

| Candidate Unlock Mechanism on Windows 11 Pro (`SHEHAN`) | Free & No Org Cloud? | Accepts Custom PhoneKey Android ECDSA? | Unlocks Win 11 Pro Lock Screen? | Official Microsoft Learn Technical Verdict |
| :--- | :---: | :---: | :---: | :--- |
| **Custom Credential Provider V2 + Custom LSA Auth Package / `MSV1_0` Subauth** (even if switching to a Local SAM account on Pro) | Yes (Local SAM) | Only with Microsoft-signed LSA DLL | **NO** | `RunAsPPL=2` + `VBS=2` + `HVCI=2` remain enforced on Windows 11 Pro. Microsoft Learn (*Configuring Additional LSA Protection*) confirms `LSASS.exe` refuses any custom LSA DLL not signed by Microsoft (Microsoft LSA File Signing Service + SDL). Disabling `RunAsPPL` is strictly prohibited. |
| **Smart Card / Virtual Smart Card (`Smartcard*` Providers)** | **NO** (Requires AD DS + AD CS PKI or Entra ID CBA) | **NO** (Requires X.509 PKI + WHQL minidriver) | **NO** on Workgroup/Local/MSA | Microsoft Learn (*Windows Smart Card Technical Reference*) explicitly states: *"Smart cards can only be used to sign in to domain accounts or Microsoft Entra ID accounts. Smart cards can't be used with local accounts."* |
| **Native Windows FIDO2 / CTAP2 Security Key Sign-In** | **NO** (Requires Microsoft Entra ID Join / Hybrid Join) | **NO** (Requires CTAP2/FIDO2 authenticator, not custom ECDSA) | **NO** on Workgroup/MSA | Microsoft Learn (*Passwordless security key sign-in to Windows devices*) requires Microsoft Entra ID (Cloud or Hybrid joined) — not standalone workgroup or consumer MSA accounts. |
| **Microsoft Entra Web Sign-In** | **NO** (Requires Microsoft Entra ID Join + cloud/MDM) | **NO** (Uses Microsoft Entra / Authenticator, not custom PhoneKey ECDSA) | **NO** on Workgroup/MSA | Microsoft Learn (*Web sign-in for Windows*) requires Microsoft Entra ID join (`WsiAccount` cloud broker) and internet connectivity. |
| **Windows 11 Third-Party Passkey Plugin (`IPluginAuthenticator`)** | Yes | Could bridge web/app passkeys only | **NO** (Web/Apps ONLY) | Serves WebAuthn in browsers/apps only; does **not** participate in Windows OS lock-screen logon/unlock even on Windows 11 Pro. |
| **Windows Biometric Framework (`WBDI` Virtual Sensor Driver)** | **NO** (Requires paid EV Hardware Dev Center WHQL/Attestation signing) | **NO** (WBDI biometric pipeline, not remote ECDSA) | **NO** without disabling Secure Boot / Test Signing | `HVCI=2` + Secure Boot block unsigned/test-signed drivers; EV WHQL signing requires commercial organization vetting and is intended strictly for local physical sensors. |
| **Consumer MSA Cross-Device Hybrid Passkey (`caBLE` via BLE)** | Yes (BLE present on `SHEHAN`) | **NO** | **NO** (Web/Apps ONLY) | Even with Bluetooth present on `SHEHAN`, consumer hybrid passkeys target browser/app sign-in, not standalone desktop lock-screen unlock. |
| **Password/PIN Vault or Credential Replay Provider** | N/A | N/A | **PROHIBITED** | Violates non-negotiable security policy (`AGENTS.md` §5). |
| **Phase 09A Hardened Session 0 Service (`NT SERVICE\PhoneKeyBackgroundService`)** | **Yes** | **Yes** (Real Keystore ECDSA P-256) | **NO** (`windowsUnlockAuthority=false`) | Fully supported on Windows 11 Pro once Smart App Control execution policy is resolved cleanly (e.g., App Control for Business policy or official toggle). |

### C. Windows 11 Pro Reassessment Verdict (`SHEHAN`)

- **Actual Native Windows 11 Pro Lock-Screen Unlock via Custom PhoneKey Android App (Free, Zero Org Cloud, Zero Password Storage, `RunAsPPL=2` Preserved):** **`NO-GO`** — Upgrading from Windows 11 Home to Windows 11 Pro does **not** remove Microsoft's core `LSASS` / `RunAsPPL=2` / `CloudAP` / directory-trust boundaries. No supported Microsoft mechanism allows a standalone consumer/workgroup Windows 11 Pro machine to accept a custom third-party Android ECDSA P-256 signature to mint a Windows logon/unlock token.
- **Concrete Advantages Gained on Windows 11 Pro (`SHEHAN`):**
  1. **Zero-Cost OS Eligibility for Future Standards Pivot:** If you later choose to test Microsoft-managed **Entra Web Sign-In** or **FIDO2** against an Entra ID tenant, `SHEHAN` already holds a Windows 11 Pro license.
  2. **Built-In App Control for Business (WDAC):** Allows keeping enforced User-Mode Code Integrity (`UMCI=2`) while explicitly authorizing signed local PhoneKey developer builds (resolving Smart App Control friction cleanly).
  3. **Built-In Hyper-V Virtualization (`HypervisorPresent=True`, `VBS=2`):** Enables safe, snapshot-reversible **isolated Windows 11 Pro VM testing** for any future native C++ Credential Provider V2 UI prototyping without ever touching the physical laptop's `LogonUI.exe` or registry.
  4. **Bluetooth Hardware Available:** Enables optional local BLE diagnostics/proximity experiments on `SHEHAN` while keeping Local Wi-Fi HTTPS/WSS as the universal primary transport across both computers.
- **Preserved Invariants:** All `RUSALA_SM02` findings remain valid; on both computers `windowsUnlockAuthority=false`, `WindowsUnlockImplemented=false`, `CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`.
