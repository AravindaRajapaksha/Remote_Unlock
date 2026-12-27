# PhoneKey — Phase 09: Windows Sign-In Integration Feasibility Report

**Product:** PhoneKey — *Your Phone. Your Key.*  
**Developer:** Nuranova Solutions  
**Report Date:** 2026-12-27 17:00 +05:30 (`2026-12-27T11:30Z`)  
**Phase:** **Phase 09 — Windows Sign-In Integration Feasibility and Architecture (Investigation Only)**  
**Target Workstation:** Lenovo V14 (`RUSALA_SM02`), Microsoft Windows 11 Home 25H2 x64 (Build `26200.9974`)  
**Target Smartphone:** Samsung Galaxy S21 FE (`SM-G990B2`, Android User 0, `com.nuranova.phonekey`)  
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
| **PhoneKey Prototype Status** | **`CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`** | Prototype `{A7E3C481-6E8B-49D2-9F52-7D3B9A140B7E}` completely unregistered and isolated. |
| **PhoneKey Phase 08B Live Baseline** | Backend `HTTP 200` (`activeWS=2`, `windowsUnlockAuthority=false`), `PhoneKey.Service` `Owner=True`, `WSAuth=True`, `Paired=3`, `Online=1`, `Primary=and_0be7f02b9ca2f68f` | 16/16 physical tests + 250/250 active automated checks verified passing. |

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

## 5. Architecture Options Evaluation Matrix

| # | Architecture Option | Classification | Win 11 Home Compat | Legitimate Android Biometrics? | Workstation Unlock | Initial Logon | Required Trust Mechanism / Hardware | Key Blockers & Security Risks |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| **A** | **Custom Credential Provider V2 Alone** (submit PhoneKey ECDSA signature directly to `CloudAP`/`MSV1_0`) | **UNSUPPORTED** | No | Verified by PhoneKey, rejected by OS | No | No | None exists — `CloudAP` & `MSV1_0` reject non-native blobs | Credential Provider is UI/serialization only; no OS package accepts PhoneKey's ECDSA response. |
| **B** | **Credential Provider V2 + Custom LSA Authentication Package / `MSV1_0` Subauthentication DLL** | **UNSUPPORTED** | No | N/A (blocked at OS load) | No | No | Microsoft LSA File Signing Service + SDL + Local SAM (for `MSV1_0` subauth) | Hard-blocked by **`RunAsPPL=2`** (non-Microsoft DLLs refused by LSASS); `MSV1_0` subauth doesn't cover `CloudAP` MSA; disabling `RunAsPPL` is prohibited. |
| **C** | **Windows Hello Companion Device Framework (`SecondaryAuthenticationFactor`)** | **UNSUPPORTED** | No (Deprecated & Disabled) | Historically yes (BLE/USB) | Deprecated | No (Unlock only) | Gated Microsoft partner capability approval (`cdfonboard@microsoft.com`) | Deprecated since Win 10 2004; `{48B4E58D-...}` is `Disabled=1` on host; unsuitable for new production software. |
| **D** | **Windows 11 Native FIDO2 Security Key / Entra Web Sign-In** | **CONDITIONALLY SUPPORTED** *(UNSUPPORTED on Win 11 Home)* | **No** (Requires Pro/Enterprise) | Yes — via Entra Web Sign-in (Authenticator) or CTAP2 FIDO2 authenticator | Yes (on Pro+Entra) | Yes (on Pro+Entra) | **Win 11 Pro/Enterprise + Entra ID Join** + internet (Web Sign-in) or USB/NFC/BLE FIDO2 authenticator | Incompatible with current Windows 11 Home + consumer MSA + LAN-only/no-Bluetooth host. |
| **E** | **Smart Card / Virtual Smart Card / Entra CBA** | **CONDITIONALLY SUPPORTED** *(UNSUPPORTED on Win 11 Home)* | **No** (Requires Pro/Enterprise) | Only indirectly via custom PKI/minidriver (high complexity) | Yes (on AD/Entra) | Yes (on AD/Entra) | **Win 11 Pro/Enterprise + AD DS/AD CS or Entra CBA** + X.509 logon certificate + WHQL minidriver | Explicitly unsupported on Local Accounts, Workgroups, and consumer MSAs. |
| **F** | **Consumer MSA Cross-Device Hybrid Passkey (CTAP2 caBLE over QR + BLE)** | **UNSUPPORTED** *(for OS lock-screen unlock)* | Web/Apps only | Yes (for web/app auth) | **No** (Web/app only) | **No** | BLE radio on PC + internet + QR scan per login | Does not unlock Windows 11 Home desktop lock screen; also requires BLE (unavailable on `RUSALA_SM02`). |
| **G** | **Password/PIN Vault or Replay Credential Provider / Keystroke Injection** | **UNSUPPORTED (REJECTED — POLICY)** | Technically abused by some 3P tools | Misrepresented as OS credential | Rejected | Rejected | Cached Windows password/PIN or Winlogon input injection | **Explicitly prohibited.** Converts PhoneKey into a password-replay attack surface and violates core security guarantees. |
| **H** | **Hardened Session 0 Service (`NT SERVICE\PhoneKeyBackgroundService`) + Remote Cryptographic Authorization Platform** (`windowsUnlockAuthority=false`) | **SUPPORTED** | **Yes** (Win 11 Home 25H2) | **Yes** (Real Keystore ECDSA P-256) | **No** (Authorization verified; Windows stays locked) | **No** | Existing Lenovo V14 + S21 FE + Local Wi-Fi (no new hardware/paid services) | Zero security compromise; enables genuine pre-logon Session 0 uptime and PhoneKey-native app/vault/workflow authorization. |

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
