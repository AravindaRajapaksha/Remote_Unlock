# PhoneKey — Windows Authentication & Session 0 Service Architecture

**Product:** PhoneKey — *Your Phone. Your Key.*  
**Developer:** Nuranova Solutions  
**Date:** 2026-12-27 17:00 +05:30 (`2026-12-27T11:30Z`)  
**Companion Report:** [`docs/PHONEKEY_PHASE09_SIGNIN_FEASIBILITY_REPORT.md`](./PHONEKEY_PHASE09_SIGNIN_FEASIBILITY_REPORT.md)  
**Target OS:** Microsoft Windows 11 Home 25H2 x64 (`RUSALA_SM02`, `EditionID=Core`, `AuthType=CloudAP`, `RunAsPPL=2`)  
**Unlock Invariants:** `windowsUnlockAuthority=false` · `WindowsUnlockImplemented=false` · `CP_Registered=False`

---

## 1. Windows Interactive Authentication Pipeline vs. PhoneKey Trust Boundary

Understanding where PhoneKey's cryptographic verification sits relative to Windows' logon trust boundary explains why Phase 08B verification succeeds while native Windows unlock remains unsupported on Windows 11 Home 25H2:

```mermaid
flowchart TD
    subgraph Phone["Samsung Galaxy S21 FE (Android)"]
        A1["Android Keystore ECDSA P-256 (BIOMETRIC_STRONG)"]
        A2["PhoneKey App (SPKI-Pinned Local Wi-Fi WSS)"]
    end

    subgraph Relay["Local Wi-Fi Relay (Node.js + SQLite)"]
        R1["HTTPS/WSS Relay (windowsUnlockAuthority=false)"]
    end

    subgraph WinUser["Windows User / Service Boundary (PhoneKey)"]
        S1["PhoneKey.Service (Exclusive WSS Owner + ECDSA P-256 Verifier)"]
        D1["PhoneKey.App (WPF UI via ACL-Hardened Named Pipe IPC)"]
        CP["PhoneKey.CredentialProvider (UNREGISTERED C++ Prototype)"]
    end

    subgraph WinOS["Windows OS Authentication Boundary (Protected)"]
        LUI["LogonUI.exe (Winlogon Secure Desktop)"]
        LSASS["LSASS.exe (RunAsPPL=2 — Microsoft Signatures ONLY)"]
        CAP["CloudAP / NGC (Consumer MSA + Windows Hello)"]
        MSV["MSV1_0 (Local SAM Password / Subauth)"]
    end

    A1 -->|"Signed Single-Use Challenge"| A2
    A2 <-->|"TLS 1.3 + SPKI Pin"| R1
    R1 <-->|"Authenticated WSS"| S1
    D1 <-->|"Named Pipe IPC (Owner SID)"| S1
    CP -.->|"Unregistered Prototype Only (Fail-Closed)"| S1
    LUI -->|"Serialized Credential Buffer"| LSASS
    LSASS --> CAP
    LSASS --> MSV
    S1 -.->|"NO SUPPORTED TRUST PATH TO CLOUDAP / LSASS ON WIN 11 HOME"| LSASS
```

### Exact Boundary Facts
1. **What PhoneKey Proves Cryptographically:** `PhoneKey.Service` independently verifies that the locally HMAC-pinned Android Keystore `BIOMETRIC_STRONG` private key on `and_0be7f02b9ca2f68f` signed a fresh, single-use, session-bound challenge (`laptopDeviceId`, `smartphoneDeviceId`, `protocolVersion=1`, `purpose`, `expiresAtUtc`).
2. **What `LogonUI.exe` Requires:** When a user selects a Credential Provider tile, `LogonUI.exe` calls `ICredentialProviderCredential::GetSerialization()`, which must return `(ulAuthenticationPackage, rgbSerialization)` accepted by `LsaLogonUser()`.
3. **Why `LSASS.exe` Rejects Custom Mechanisms on `RUSALA_SM02`:**
   - `rusal` is a **Microsoft Account (`CloudAP`)** — `CloudAP` accepts only Microsoft-authenticated credentials (Windows Hello TPM/NGC proof, MSA password, or Entra/MSA cloud tokens). It exposes no third-party ECDSA unlock hook.
   - `LSASS.exe` enforces **`RunAsPPL = 2`** — any custom LSA Authentication Package or `MSV1_0` Subauthentication DLL not digitally signed by Microsoft is refused at kernel code-integrity load time.
   - Windows 11 Home (`Core`) cannot join Microsoft Entra ID or Active Directory, blocking Entra FIDO2 desktop sign-in, Entra Web Sign-in, and Smart Card PKINIT/CBA.

---

## 2. Reusable Phase 08B Architecture vs. Missing Capabilities

| Layer | Current Phase 08B Component | Status | Reusability for Phase 09A (Session 0 Service) | Reusability for Conditional Enterprise Sign-In |
| :--- | :--- | :---: | :--- | :--- |
| **Cryptographic Core** | `AuthenticationEngine`, `ChallengeManager`, `EcdsaP256SignatureVerifier`, `ChallengePayloadCodec` | Verified | **100% Reusable** | Reusable for companion audit/2FA; OS primary logon must use FIDO2/CTAP2 or PKINIT. |
| **Relay & Pinning** | `InternetConnectionManager`, `PhoneKeyWebSocketClient`, `LocalTlsPinningPolicy`, `InternetPairingService` | Verified | **100% Reusable** | Reusable for remote session orchestration. |
| **Session Lock Detection** | `WindowsSessionStateMonitor` (`WTSRegisterSessionNotification` + `OnSessionChange` + `WTSSessionInfoEx`, UAC-safe) | Verified | **100% Reusable** (`OnSessionChange` native in Session 0!) | Reusable for lock-state telemetry. |
| **IPC & Authorization** | `SecureNamedPipeIpcServer`, `IpcCallerAuthorizer`, `BackgroundAuthenticationCoordinator`, `DesktopServiceBridge` | Verified | **Reusable with 1 update:** pass explicit owner SID config instead of `WindowsIdentity.GetCurrent().User` | Reusable for LogonUI (`LocalSystem`) status & session-bound requests. |
| **Device Identity & Storage** | `AppDataPaths`, `WindowsDeviceIdentityStore`, `DpapiSessionTokenStore`, `IntegrityProtectedTrustedDeviceStore` | Verified (User-scoped) | **Requires Session 0 storage refactor** (Virtual Service Account + `ProgramData` ACL + Machine CNG key with explicit service-SID DACL) | Same Session 0 hardening required. |
| **Credential Provider V2** | `Windows/src/PhoneKey.CredentialProvider/` (C++ COM DLL, 37/37 unit assertions) | Isolated & Unregistered | **Keep Unregistered** (not needed for Session 0 authorization service) | UI shell reusable ONLY if paired with a Microsoft-supported credential package on Win 11 Pro/Enterprise. |

---

## 3. Session 0 Windows Service Feasibility & Hardened Architecture Plan

> **Important:** This section is an **implementation architecture plan only**. No Windows Service has been installed or registered during Phase 09 (`WinService: Not Installed (Console mode)`).

### A. Why the Existing Phase 08B `install-phonekey-service.ps1` Account Model Needs Upgrading

Inspecting `scripts/install-phonekey-service.ps1` against the verified host account (`RUSALA_SM02\rusal`, `PrincipalSource=MicrosoftAccount`, `AuthType=CloudAP`) revealed a critical Session 0 deployment flaw:
- The existing script defaults `-ServiceAccount` to `$env:USERDOMAIN\$env:USERNAME` (the interactive user's Microsoft Account).
- On Windows 11 Home with a consumer Microsoft Account (especially with passwordless Windows Hello), configuring SCM to run a service under an MSA requires supplying and caching the user's Microsoft Account password in LSA Secrets, often fails `SeServiceLogonRight` / `CloudAP` logon checks, and breaks when the MSA password changes.

### B. Recommended Least-Privilege Session 0 Identity: Virtual Service Account

Use Windows' built-in **Virtual Service Account** (`NT SERVICE\PhoneKeyBackgroundService`):
- **Unique SID:** Automatically derived by Windows (`S-1-5-80-<SHA1-of-service-name>`).
- **Zero User Passwords:** Managed entirely by the Windows Service Control Manager (SCM); never prompts for or stores the user's Microsoft Account password.
- **Pre-Logon Startup:** Starts automatically in **Session 0** during boot (`Start=Automatic (Delayed)` or `Automatic`), before any interactive user signs in, and stays running across `Win + L`, user switch, and logoff.
- **Hardened Token (`SERVICE_SID_TYPE_RESTRICTED` + Minimum Privileges):**
  - Strip unnecessary privileges via `sc.exe privs PhoneKeyBackgroundService SeChangeNotifyPrivilege` (only traversal privilege needed — zero `SeDebugPrivilege`, zero `SeTcbPrivilege`, zero `SeImpersonatePrivilege` beyond standard named-pipe client impersonation if required; verify `ImpersonateNamedPipeClient` behavior with `SeImpersonatePrivilege` vs. SID lookup via `GetNamedPipeClientProcessId` + process token query during Phase 09A testing!).
  - **Note on `ImpersonateNamedPipeClient` under Restricted Virtual Service Account:** A least-privilege `NT SERVICE` account without `SeImpersonatePrivilege` can still call `ImpersonateNamedPipeClient` at `SecurityIdentification` level to read `WindowsIdentity.GetCurrent().User` (client SID) — must be verified explicitly in Phase 09A automated/integration tests.

### C. Session 0 Storage, Configuration & Cryptographic Key Isolation

```mermaid
flowchart LR
    subgraph Session0["Session 0 — NT SERVICE\\PhoneKeyBackgroundService (S-1-5-80-...)"]
        SVC["PhoneKey.Service.exe"]
        CNG["Machine CNG KSP Key\n(ACL: ONLY NT SERVICE\\PhoneKeyBackgroundService + SYSTEM)"]
        DATA["C:\\ProgramData\\NuranovaSolutions\\PhoneKey\\\n- service-config.json (authorizedOwnerSid)\n- settings.json\n- trusted-devices.json (HMAC-SHA256)\n- store-integrity.key.dpapi (Service-ACL protected)\n- internet-session.dpapi (Service-ACL protected)\n- activity-history.json"]
        PIPE["Named Pipe: \\\\.\\pipe\\PhoneKey.AuthService.v1\nDACL: DENY NETWORK/ANONYMOUS\nALLOW: Service SID, Owner SID, LocalSystem, Admins"]
    end

    subgraph Session1["Session 1 — Interactive User (RUSALA_SM02\\rusal)"]
        APP["PhoneKey.App (WPF Presentation & Control Client)"]
    end

    SVC <--> CNG
    SVC <--> DATA
    SVC <--> PIPE
    APP <-->|"IPC Only (No Direct File Write / No Competing WS)"| PIPE
```

#### Specific Component Changes Required for Phase 09A (Plan Only)
1. **Service-Scoped Data Directory (`AppDataPaths.cs`):**
   - Support `--service-storage` / `C:\ProgramData\NuranovaSolutions\PhoneKey` with an explicit NTFS DACL set at install time:
     - `NT SERVICE\PhoneKeyBackgroundService`: `FullControl` (inherited)
     - `NT AUTHORITY\SYSTEM`: `FullControl`
     - `BUILTIN\Administrators`: `FullControl`
     - `BUILTIN\Users` / `Everyone`: **No access** (prevents other local accounts or untrusted user processes from reading session tokens or tampering with `trusted-devices.json`).
2. **Cryptographic Key Storage (`WindowsDeviceIdentityStore.cs`, `DpapiSessionTokenStore.cs`, `IntegrityProtectedTrustedDeviceStore.cs`):**
   - **Windows Device ECDSA P-256 Identity Key:** Create/open using `CngProvider.MicrosoftSoftwareKeyStorageProvider` with `CngKeyCreationOptions.MachineKey`, `CngExportPolicies.None` (non-exportable), AND immediately apply an explicit Win32 security descriptor (`NCRYPT_SECURITY_DESCR_PROPERTY`) restricting private-key access strictly to `NT SERVICE\PhoneKeyBackgroundService` and `SYSTEM` (so non-admin user processes cannot sign using the machine CNG key!).
   - **HMAC Store Key & Short-Lived Session Token:** Under `NT SERVICE\PhoneKeyBackgroundService`, validate whether `DataProtectionScope.CurrentUser` persists cleanly across reboots for virtual service accounts (Windows creates a dedicated service profile hive under `C:\Windows\ServiceProfiles\` or uses machine-scoped DPAPI with service-only NTFS ACL + per-service entropy); prefer service-profile `CurrentUser` DPAPI if verified persistent, or ACL-locked Machine DPAPI + service-only NTFS DACL.
3. **Cross-Session IPC Owner Binding (`SecureNamedPipeIpcServer.cs` & `IpcCallerAuthorizer.cs`):**
   - Fix the constructor default `_authorizedOwnerSid = authorizedOwnerSid ?? WindowsIdentity.GetCurrent().User` by loading an explicit `AuthorizedOwnerSid` (e.g., `S-1-5-21-3910481959-1123660918-2427202263-1001`) from `service-config.json` (written during elevated installation).
   - Ensure `PhoneKey.Service` grants `PipeAccessRights.ReadWrite` to that explicit owner SID so `PhoneKey.App` (running in Session 1 as `rusal`) connects seamlessly, while other local users remain denied.
   - Ensure `IpcCallerAuthorizer` continues restricting pairing commands (`CREATE_PAIRING`, `APPROVE_PAIRING`, `REJECT_PAIRING`, `CANCEL_PAIRING`) strictly to `caller.IsAuthorizedOwner` (`rusal`), never `LocalSystem` or other local accounts.
4. **Session 0 Event Handling & Recovery (`PhoneKeyWindowsServiceLifetime.cs` & `WindowsSessionStateMonitor.cs`):**
   - In Session 0, `PhoneKeyWindowsServiceLifetime.OnSessionChange` receives OS-native `SessionLock` / `SessionUnlock` / `ConsoleConnect` / `ConsoleDisconnect` directly from SCM (`CanHandleSessionChangeEvent = true`), and `WTSQuerySessionInformationW(WTSSessionInfoEx)` provides reconciliation.
   - Configure SCM recovery actions (`sc.exe failure PhoneKeyBackgroundService reset= 86400 actions= restart/5000/restart/15000/restart/30000`) and verify single-instance mutual exclusion (`SingleInstanceServiceGuard` + `ConnectionOwnershipCoordinator` lock under `ProgramData` / `Global\` namespace).
5. **Local Wi-Fi Backend Dependency:**
   - Because `PhoneKey.Service` in Session 0 starts before user logon, decide in Phase 09A whether the self-hosted Local Wi-Fi Node.js relay (`Server/scripts/start-local-wifi.mjs`) should also be managed as a sibling least-privilege service or remain user-started (with `PhoneKey.Service` retrying cleanly with bounded backoff until the relay comes online).
6. **Separation Between Interactive Desktop UI and Service:**
   - `PhoneKey.Service` (Session 0) owns the relay WebSocket, cryptographic verification, trusted-device HMAC store writes, and activity log writes.
   - `PhoneKey.App` (Session 1) never writes directly to `ProgramData` and never opens a competing WebSocket; it operates purely as a presentation and explicit-approval control client over `\\.\pipe\PhoneKey.AuthService.v1` (adding read-only IPC endpoints for `GET_DEVICES` and `GET_ACTIVITY` so the Desktop UI needs zero direct `ProgramData` filesystem permissions!).

---

## 4. Conditional Enterprise Architecture Reference (Windows 11 Pro/Enterprise Only)

If PhoneKey is later targeted at **Windows 11 Pro or Enterprise** with **Microsoft Entra ID**, the only Microsoft-supported passwordless Windows sign-in architectures are:

1. **Standards-Based FIDO2 / CTAP2 Roaming Authenticator (USB / NFC / Hybrid BLE):**
   - Uses Windows' native `FIDO Credential Provider` (`{F8A1793B-7873-4046-B2A7-1F318747F427}`) → `CloudAP` → Microsoft Entra ID Passkey (FIDO2) policy.
   - Supports both initial logon and workstation unlock without custom LSA binaries or password caching.
   - Requires Windows 11 Pro/Enterprise + Entra ID Join + FIDO2/CTAP2 authenticator protocol (not PhoneKey's custom LAN WebSocket protocol).
2. **Microsoft Entra Web Sign-In:**
   - Uses Windows' native Web Sign-in Credential Provider + Entra ID tenant policy (requires Windows 11 Pro/Enterprise 22H2+/24H2+, Entra Join, and active internet).
3. **Enterprise Smart Card / Entra Certificate-Based Authentication (CBA):**
   - Uses Windows' native Smart Card Credential Provider + Kerberos PKINIT (AD DS) or Entra CBA (Entra ID) with X.509 logon certificates issued by an enterprise CA.

---

## 5. Summary of Strict Architectural Non-Negotiables

Regardless of future phase direction, PhoneKey **must continue enforcing**:
- `windowsUnlockAuthority = false` and `WindowsUnlockImplemented = false` unless and until a genuinely Microsoft-supported OS authentication mechanism is verified end-to-end.
- Zero storage, caching, or replay of Windows passwords or PINs.
- Zero keyboard/input injection on the Winlogon Secure Desktop.
- Zero modifications to `LSASS.exe`, `RunAsPPL`, Windows Hello, or Winlogon registry keys.
- Experimental `PhoneKey.CredentialProvider.dll` kept unregistered (`CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`) on the primary host.
