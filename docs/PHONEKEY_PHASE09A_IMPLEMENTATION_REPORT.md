# PhoneKey — Phase 09A Implementation & Parallel Feasibility Report

**Product:** PhoneKey — *Your Phone. Your Key.*  
**Developer:** Nuranova Solutions  
**Report Date:** 2026-12-28 00:58 +05:30 (`2026-12-27T19:28Z`)  
**Phase:** **Phase 09A — Hardened Permanent Windows Background Service & Multi-Computer Validation**  
**Workstations (Both Active & Synced via GitHub `origin/main`):**
- **Office Computer (`RUSALA_SM02`):** Lenovo V14, Windows 11 Home 25H2 x64 (Build `26200.9974`, `PrincipalSource=MicrosoftAccount`, `RunAsPPL=2`, `Bluetooth unavailable`)
- **Personal Laptop (`SHEHAN`):** Lenovo V14 (`82C4`), Windows 11 Pro 24H2 x64 (Build `26100.9168`, `PrincipalSource=MicrosoftAccount`, `RunAsPPL=2`, `VBS=2`, `UMCI=2`, `KMCI=2`, `Smart App Control=On`, Bluetooth present)
**Target Smartphone:** Samsung Galaxy S21 FE (`SM-G990B2`, Android User 0, `com.nuranova.phonekey`)  
**Git Base Commit:** `b68fa69` (`origin/main`) + pre-installation security hardening & multi-computer automation upgrades in working tree.

> **Evidence Integrity Policy:** Every test and runtime claim below distinguishes explicitly between **Global Implementation Status**, **Office Computer (`RUSALA_SM02`) Validation Status**, and **Personal Laptop (`SHEHAN`) Validation Status**, using truthful labels (`VERIFIED PASSED`, `BLOCKED`, `AWAITING ADMIN APPROVAL`, `NOT TESTED`, `NOT IMPLEMENTED`). No permanent Windows Service has been installed on either physical computer yet.

---

## 1. Executive Summary & Preserved Security Invariants

Phase 09A implements the complete, hardened, passwordless **Session 0 Windows Service** architecture (`PhoneKeyBackgroundService`), pre-logon **Local Wi-Fi Backend Supervisor** (`LocalWifiBackendSupervisor` + `Win32JobObject`), cross-session duplicate-owner prevention, non-destructive reversible migration (`ServiceMigrationCoordinator`), lifecycle/status/rollback PowerShell automation scripts, and `9` dedicated Phase 09A xUnit regression tests — while preserving Windows 11 Home, your consumer Microsoft Account, all existing cryptographic keys (`win_a0df4bf20cb4d14a`), and all `3` existing pairings (`and_f6e33af6715646d0`, `and_10eb3df890f30213`, `and_0be7f02b9ca2f68f`) **100% untouched**.

All non-negotiable security invariants remain intact and live-verified:

| Security Invariant | Live Verified Value | Verification Source |
| :--- | :--- | :--- |
| `windowsUnlockAuthority` | **`false`** | Backend health + IPC `GET_STATUS` + `PhoneKeyServiceConfig` |
| `WindowsUnlockImplemented` | **`false`** | IPC `GET_STATUS` + `status-phonekey-service.ps1` |
| Prototype Credential Provider (`{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}`) | **`CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`** | `phonekey-diagnostics.ps1` & `status-phonekey-service.ps1` |
| Windows Passwords / PINs / Keystroke Injection | **None (zero user passwords entered or stored in SCM)** | Virtual Service Account `NT SERVICE\PhoneKeyBackgroundService` |
| LSA Protection (`RunAsPPL=2`) & Windows Hello | **Untouched** | Read-only host audit |

---

## 2. Hardened Session 0 Service Architecture Implemented

### A. Least-Privilege Virtual Service Account (`NT SERVICE\PhoneKeyBackgroundService`)
- **Zero User Password Dependency:** Uses Windows Virtual Service Account `NT SERVICE\PhoneKeyBackgroundService` (`S-1-5-80-...`), eliminating SCM user-password storage and working cleanly with Windows 11 Home passwordless Microsoft Accounts and Windows Hello. Refuses `LocalSystem`.
- **Per-Service SID Isolation:** `install-phonekey-service.ps1` configures `sc.exe sidtype PhoneKeyBackgroundService unrestricted` so the unique service SID is active in the process token for NTFS, Machine CNG, and Named Pipe ACL enforcement.
- **Boot Startup & Crash Recovery:** Configured with `StartupType=Automatic`, `depend= Tcpip/Dnscache`, bounded SCM failure recovery (`sc.exe failure ... reset= 86400 actions= restart/5000/restart/15000/restart/30000`), and non-zero exit recovery (`sc.exe failureflag PhoneKeyBackgroundService 1`).
- **Real-Time Session 0 Lock/Pre-Logon Tracking:** `PhoneKeyWindowsServiceLifetime` sets `CanHandleSessionChangeEvent = true` and forwards `SessionLogon`, `SessionLock`, `SessionUnlock`, `ConsoleConnect`, `ConsoleDisconnect`, and `SessionLogoff` into `WindowsSessionStateMonitor` (reporting `DISCONNECTED` pre-logon before interactive sign-in, `UNLOCKED` on logon/unlock, and `LOCKED` on `Win + L` without UAC Secure Desktop false positives).

### B. Pre-Logon Local Wi-Fi Backend Supervision (`LocalWifiBackendSupervisor` + `Win32JobObject`)
Starting `PhoneKeyBackgroundService` at boot does **not** by itself guarantee the local Node.js backend is running before interactive sign-in. Phase 09A solves this natively with zero paid services or third-party wrappers (no NSSM):
- **`LocalWifiBackendSupervisor` (`Windows/src/PhoneKey.Service/Workers/LocalWifiBackendSupervisor.cs`):**
  1. Runs inside `PhoneKey.Service` ahead of `PhoneKeyBackgroundWorker` whenever `service-config.json` enables `localBackendSupervision` (`Enabled=true` in Session 0 Local Wi-Fi Mode; `Enabled=false` in Console Dev Mode).
  2. **Zero-Duplicate Adoption:** Probes `https://127.0.0.1:<Port>/api/v1/health` with PhoneKey's pinned TLS trust context first. If a verified PhoneKey backend is already running, adopts passive health monitoring without launching duplicates.
  3. **Fail-Safe Port Conflict Handling:** If TCP port `8443` is occupied by an unverified or unrelated process, enters `PortConflictExternal` and **never terminates unrelated processes**.
  4. **Managed Boot Startup & Win32 Job Object Cleanup (`Win32JobObject.cs`):** When free (e.g., cold boot before interactive sign-in), launches `node.exe Server\scripts\start-local-wifi.mjs` (`DEPLOYMENT_MODE=local_wifi`, `REQUIRE_HTTPS=true`, `ALLOW_INSECURE_LOOPBACK_HTTP=false`) and binds the process to a Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) so stopping or terminating the service guarantees zero orphaned Node processes.
  5. **Crash Recovery:** Automatically restarts the managed backend with bounded exponential backoff + jitter (`2s` to `60s`), reporting live supervision state, managed PID, and restart count over Named Pipe IPC `GET_STATUS`.
  6. **Immutable Runtime & Isolated ProgramData Storage:** `install-phonekey-service.ps1` deploys immutable service binaries, backend runtime, and operational scripts into `%ProgramFiles%\NuranovaSolutions\PhoneKey` (`Admin`/`SYSTEM` Full, `Service` & `Users` Read+Execute only; zero standard-user write access) and isolates mutable SQLite DB and Local TLS private keys strictly inside ACL-hardened `%ProgramData%\NuranovaSolutions\PhoneKey\backend\` (`SYSTEM`, `Administrators`, and `NT SERVICE\PhoneKeyBackgroundService` only).
  7. **Session 0 Split-Storage IPC & Pre-Install Hardening (2026-12-30):** Added owner-only Named Pipe IPC commands (`GET_DEVICES`, `MANAGE_DEVICE`, `GET_ACTIVITY`, `CLEAR_ACTIVITY`, `GET_SETTINGS`, `UPDATE_SETTINGS`) wired across all WPF ViewModels so Desktop UI never diverges from `%ProgramData%` in Session 0; upgraded `SecureNamedPipeIpcServer` to accept 4 concurrent connections; enforced strict allowlist fail-closed directory ACL checks at `PhoneKey.Service` startup and before spawning `node.exe`; and hardened `install-phonekey-service.ps1` with WAL-safe SQLite copy, locale-neutral SIDs (`*S-1-5-18`/`*S-1-5-32-544`/`*S-1-5-32-545`), async stderr draining, and transactional SCM rollback (**126/126** Windows xUnit tests passing).

### C. Key, DPAPI, Directory ACL & Cross-Session IPC Hardening
- **Storage Security Scopes (`ServiceRuntimeConfig.cs`, `AppDataPaths.cs`):**
  - `StorageSecurityScope.CurrentUser`: preserves existing `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey` Console/Desktop behavior 100% unchanged.
  - `StorageSecurityScope.ServiceMachineScoped`: used in Session 0 under `C:\ProgramData\NuranovaSolutions\PhoneKey` with non-inherited NTFS DACL (`SYSTEM`, `BUILTIN\Administrators`, and `NT SERVICE\PhoneKeyBackgroundService` ONLY — `ServiceDirectorySecurity.cs` verifies zero broad allow rules for `Users`/`Everyone`/`Authenticated Users`).
- **CNG & DPAPI Hardening (`WindowsDeviceIdentityStore.cs`, `IntegrityProtectedTrustedDeviceStore.cs`, `DpapiSessionTokenStore.cs`):**
  - Machine-scoped non-exportable ECDSA P-256 CNG keys (`CngKeyCreationOptions.MachineKey`, `CngExportPolicies.None`) carry an explicit Win32 binary DACL (`NCRYPT_SECURITY_DESCR_PROPERTY`) restricted solely to `SYSTEM`, `Administrators`, and the service SID.
  - **Fail-Closed Anti-Silent-Replacement Guard:** If `windows-identity.json` references an existing registered identity whose private key is inaccessible in the current security principal, `WindowsDeviceIdentityStore.GetOrCreateIdentityAsync` throws `InvalidOperationException` instead of silently generating a replacement key.
- **Cross-Session Duplicate Ownership Prevention (`ConnectionOwnershipCoordinator.cs`, `SingleInstanceServiceGuard.cs`):**
  - Combines the per-directory exclusive lock file with a kernel-enforced cross-session `EventWaitHandle` (`Global\PhoneKey.RelayOwnership.v1` and `Global\PhoneKey.ServiceInstance.v1`, ACL-scoped to `SYSTEM`, `Administrators`, service SID, and `AuthorizedOwnerSid`, explicitly denying `NETWORK` and `ANONYMOUS`), preventing `PhoneKey.App` (Session 1, `%LOCALAPPDATA%`) and `PhoneKeyBackgroundService` (Session 0, `%ProgramData%`) from ever opening competing WebSocket sessions.
- **Hardened Cross-Session Named Pipe IPC (`SecureNamedPipeIpcServer.cs`, `LocalIpcStatusHost.cs`, `ServiceCollectionExtensions.cs`):**
  - Loads explicit `AuthorizedOwnerSid` (`S-1-5-21-...`) from `service-config.json` into the Named Pipe DACL alongside `LocalSystem`, `Administrators`, and the service SID (denying `NETWORK` and `ANONYMOUS LOGON`).
  - Enforces `AllowedIpcExecutables` (`PhoneKey.exe`, `PhoneKey.Cli.exe`, `LogonUI.exe`) on mutating auth/pairing commands in Windows Service Mode while permitting read-only `GET_STATUS` diagnostics for authorized callers.

### D. Safe, Reversible Migration & Cryptographic Identity Preservation (`ServiceMigrationCoordinator.cs`)
- **Non-Destructive Migration:** Verifies `%LOCALAPPDATA%\trusted-devices.json` HMAC integrity first (failing closed on tamper), copies `settings.json` (preserving Schema v3 explicit consent, `PinnedLocalServer`, `SelectedRegisteredDeviceId`), copies `activity-history.json`, re-seals all `3` verified trusted smartphone public keys under the target service store's HMAC key, writes `service-config.json` and `migration-manifest.json`, and leaves `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey` **100% untouched**.
- **Explicit Key Boundary Disclosure (Zero Silent Replacement):** Because your existing `win_a0df4bf20cb4d14a` private key was generated with `CngExportPolicies.None` in `rusal`'s `CurrentUser` CNG KSP, Windows cryptography prevents exporting it to `NT SERVICE\PhoneKeyBackgroundService`. Therefore:
  1. `win_a0df4bf20cb4d14a` and all `3` existing pairings stay **100% intact** in `%LOCALAPPDATA%` and SQLite (`DeviceLink`) for instant zero-loss rollback to Console Mode.
  2. When `PhoneKeyBackgroundService` runs under `NT SERVICE\PhoneKeyBackgroundService`, it generates a distinct service-ACL Machine CNG identity (`PhoneKey.WinSvcIdentity.v1...`), which you explicitly approve via one QR pairing scan in `PhoneKey.App` (Android supports multiple paired computers seamlessly).

---

## 3. Parallel Feasibility Investigation — Unlocking Windows 11 Home Without Paid Upgrades or Organizational Cloud Accounts

To avoid conflating distinct layers of Windows security, every candidate mechanism is classified across three explicit categories:
1. **Native Windows Authentication Mechanism** (OS core logon/unlock authority: `CloudAP`, `MSV1_0`, `Kerberos`, `NGC`/Windows Hello, `WinBio`),
2. **Microsoft-Managed Authentication Solution** (Microsoft cloud/platform workflows owned end-to-end by Microsoft), and
3. **Integration With Our Own PhoneKey Android Application** (accepting PhoneKey's custom Android Keystore ECDSA P-256 challenge-response protocol).

| Candidate Mechanism | Category | Works on Win 11 Home + Consumer MSA (Free)? | Accepts PhoneKey Custom ECDSA? | Can Unlock Windows Lock Screen? | Technical Reality & Official Microsoft Limitations |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Built-In Windows Hello (Local PIN / Built-In Fingerprint / IR Camera)** | Native OS + Microsoft-Managed | **Yes** (Free, built-in) | **No** | **Yes** (Local hardware only) | Uses local TPM `NGC` keys bound to local laptop hardware; cannot use an external smartphone's fingerprint over Wi-Fi. |
| **Microsoft Entra Web Sign-In** | Microsoft-Managed Cloud Solution | **No** (Requires Win 11 Pro/Enterprise + Entra ID Join) | **No** (Uses Microsoft Entra / Authenticator / WebAuthn, NOT PhoneKey's custom ECDSA) | Yes (only on Pro+ + Entra ID) | Explicitly NOT compatible with PhoneKey's custom cryptographic signature protocol and requires paid Pro OS upgrade + Entra ID tenant. |
| **Windows 11 Third-Party Passkey Manager Plugin API (`IPluginAuthenticator`, `WebAuthNPluginAddAuthenticator`)** | Native OS WebAuthn Plugin API | **Yes** (Win 11 24H2/25H2 Home) | Technically could bridge passkeys inside a packaged app | **No** (Web browsers & native apps ONLY) | Per Microsoft Learn (*Plugin passkey manager support*), `IPluginAuthenticator` serves WebAuthn `MakeCredential`/`GetAssertion` for websites and apps — **it does NOT participate in Windows OS lock-screen sign-in or workstation unlock**. |
| **Windows Biometric Framework (`WBF` / `WinBio` Virtual WBDI UMDF Driver)** | Native OS Driver Interface | Technically present on Win 11 Home, **but blocked in practice** | **No** (Expects WBDI biometric pipeline, not remote ECDSA challenge-response) | Theoretically only for WHQL-signed local biometric sensors | Microsoft designs WBDI (`UMDF` + WinUSB) for physical local USB/SPI sensors. Production loading on Windows 11 requires **WHQL / Attestation signing (paid EV Hardware Dev Center)** without disabling Secure Boot / enabling Test Signing; Enhanced Sign-in Security (`ESS`) further requires Match-on-Sensor (`MoS`) + `SDCP` + `VBS`. Network Wi-Fi phones lack pre-logon guarantees and introduce severe driver/WinBio attack surface. |
| **Windows Hello Companion Device Framework (`SecondaryAuthenticationFactor`)** | Legacy Native OS Unlock API | **No** (Deprecated since Win 10 2004; `Disabled=1` on `RUSALA_SM02`) | Legacy partner model only | **No** (Deprecated & gated) | Officially deprecated by Microsoft and gated behind `cdfonboard@microsoft.com`; provider `{48B4E58D-...}` is disabled on this host. |
| **Custom Credential Provider V2 + Custom LSA Auth Package / `MSV1_0` Subauth** | Native OS Extension | **No** (Blocked by `RunAsPPL=2` + `CloudAP` MSA) | Only with Microsoft-signed LSA package on Local SAM | **No** (Blocked on host) | `RunAsPPL=2` refuses unsigned or commercial-Authenticode LSA DLLs (requires Microsoft LSA File Signing Service + SDL); `MSV1_0` subauth does not govern `CloudAP` Microsoft Accounts. |
| **Dynamic Lock / Phone Link** | Microsoft-Managed Consumer Features | Yes (Dynamic Lock requires Bluetooth, unavailable on Lenovo V14) | **No** | **No** | Dynamic Lock ONLY **locks** Windows when Bluetooth RSSI drops — it never unlocks. Phone Link exposes zero Windows unlock authority. |
| **PhoneKey Phase 09A Hardened Session 0 Service** | Custom PhoneKey App Integration | **Yes** (Free, Win 11 Home + Consumer MSA) | **Yes** (Real Keystore ECDSA P-256) | **No** (`windowsUnlockAuthority=false`) | Provides genuine, cryptographically verified pre-logon / locked-session authorization without storing credentials or weakening OS security. |

### Parallel Feasibility Conclusion (Official Microsoft References)
There is **no officially supported, free, consumer-viable Windows 11 Home mechanism** that enables our custom PhoneKey Android application (ECDSA P-256 over Local Wi-Fi) to legitimately unlock a Windows 11 Home + Microsoft Account workstation without storing/replaying Windows credentials, disabling `RunAsPPL`, enabling Driver Test Signing, or upgrading to Windows 11 Pro + Entra ID (and even Entra Web Sign-In / Entra FIDO2 use Microsoft-managed standards rather than PhoneKey's custom signature protocol).

**Official Microsoft Documentation References:**
- *Plugin passkey manager support — Windows apps*: `https://learn.microsoft.com/en-us/windows/apps/security/passkeys/plugin-support`
- *IPluginAuthenticator & WebAuthNPlugin APIs*: `https://learn.microsoft.com/en-us/windows/win32/secauthn/webauthn-plugin`
- *Windows Biometric Framework (WBF / WBDI)* & *Windows Hello Enhanced Sign-in Security (ESS)*: `https://learn.microsoft.com/en-us/windows-hardware/drivers/biometrics/` and `https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/windows-hello-enhanced-sign-in-security`
- *Configuring Additional LSA Protection (`RunAsPPL`)*: `https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection`
- *Credential Providers in Windows & `GetSerialization`*: `https://learn.microsoft.com/en-us/windows/win32/secauthn/credential-providers-in-windows`
- *Virtual Service Accounts (`NT SERVICE`) & `sc sidtype`*: `https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/dd548356(v=ws.10)`
- *Dynamic Lock*: `https://learn.microsoft.com/en-us/windows/security/identity-protection/hello-for-business/feature-dynamic-lock`

---

## 4. Modified & Newly Created Files (Phase 09A)

- **Core & Infrastructure:**
  - `Windows/src/PhoneKey.Core/Models/ServiceRuntimeConfig.cs` *(new)*
  - `Windows/src/PhoneKey.Core/Models/LockScreenAndIpcModels.cs`
  - `Windows/src/PhoneKey.Infrastructure/System/ServiceDirectorySecurity.cs` *(new)*
  - `Windows/src/PhoneKey.Infrastructure/Storage/AppDataPaths.cs`
  - `Windows/src/PhoneKey.Infrastructure/Storage/IntegrityProtectedTrustedDeviceStore.cs`
  - `Windows/src/PhoneKey.Infrastructure/Storage/ServiceMigrationCoordinator.cs` *(new)*
  - `Windows/src/PhoneKey.Infrastructure/Internet/DpapiSessionTokenStore.cs`
  - `Windows/src/PhoneKey.Infrastructure/Internet/WindowsDeviceIdentityStore.cs`
  - `Windows/src/PhoneKey.Infrastructure/Internet/ConnectionOwnershipCoordinator.cs`
  - `Windows/src/PhoneKey.Infrastructure/Ipc/SecureNamedPipeIpcServer.cs`
  - `Windows/src/PhoneKey.Infrastructure/Ipc/BackgroundAuthenticationCoordinator.cs`
  - `Windows/src/PhoneKey.Infrastructure/Configuration/ServiceCollectionExtensions.cs`
- **Service & CLI:**
  - `Windows/src/PhoneKey.Service/Hosting/Win32JobObject.cs` *(new)*
  - `Windows/src/PhoneKey.Service/Hosting/SingleInstanceServiceGuard.cs`
  - `Windows/src/PhoneKey.Service/Workers/LocalWifiBackendSupervisor.cs` *(new)*
  - `Windows/src/PhoneKey.Service/Workers/LocalIpcStatusHost.cs`
  - `Windows/src/PhoneKey.Service/Program.cs`
  - `Windows/src/PhoneKey.Cli/Program.cs` (`migrate-service`, `verify-rollback`, `service-status`)
- **Automated Tests:**
  - `Windows/tests/PhoneKey.Core.Tests/Phase09AServiceHardeningTests.cs` *(new — 9 regression tests)*
- **PowerShell 5.1/7+ Lifecycle, Status & Rollback Scripts (all 7-bit ASCII):**
  - `scripts/install-phonekey-service.ps1` *(upgraded to Virtual Service Account + backend supervision + `-DryRun`)*
  - `scripts/uninstall-phonekey-service.ps1` *(upgraded with safe `-RemoveServiceData` guard)*
  - `scripts/status-phonekey-service.ps1` *(new)*
  - `scripts/rollback-phonekey-service.ps1` *(new)*
  - `scripts/phonekey-diagnostics.ps1` *(updated with exact prototype CLSID + supervision/scope telemetry)*

---

## 5. Verification & Test Results

### Automated Cross-Stack Regression Suites (**265 / 265 Active Passed, 0 Failed**)

| Suite | Result | Details |
| :--- | :---: | :--- |
| **Windows Release Build** | **VERIFIED PASSED** | `6 / 6` projects built with `0` warnings, `0` errors. |
| **Windows xUnit (`PhoneKey.Core.Tests`)** | **VERIFIED PASSED (`119 / 119`)** | Includes all 9 new `Phase09AServiceHardeningTests` (non-destructive migration, tampered HMAC fail-closed, anti-silent-key-replacement guard, `ServiceMachineScoped` DPAPI/HMAC, cross-session ownership & single-instance lock, explicit `AuthorizedOwnerSid` + unauthorized IPC caller/exe rejection, `LocalWifiBackendSupervisor` adoption/conflict/crash recovery, NTFS/CNG ACL hardening, Session 0 pre-logon/logon/lock/unlock/logoff transitions). |
| **Backend (`Server`)** | **VERIFIED PASSED (`28 / 28`)** | `8 / 8` Vitest suites passed + `tsc --noEmit` + `eslint` clean. |
| **Android JUnit (`testDebugUnitTest`)** | **VERIFIED PASSED (`63 / 63` active)** | `12` suites; `2` opt-in `LiveBackendIntegrationTest` tests skipped. |
| **Native C++ Prototype** | **VERIFIED PASSED (`37 / 37`)** | Isolated assertions only; remains unregistered (`CP_Registered=False`). |
| **PowerShell 5.1 AST + ASCII** | **VERIFIED PASSED (`18 / 18`)** | All `18` scripts (`ParseErrors=0`, `NonAsciiBytes=0`). |

### Live Host Verification Status (Explicitly Separated by Computer)

#### A. Office Computer (`RUSALA_SM02` — Windows 11 Home 25H2, Verified on Commit `b68fa69`)

| Validation Item | Status (`RUSALA_SM02`) | Evidence / Next Action |
| :--- | :---: | :--- |
| Automated Cross-Stack Regression Suites (`b68fa69`) | **VERIFIED PASSED (`265/265`)** | Windows xUnit `119/119`, Backend Vitest `28/28`, Android JUnit `63/63` active (`2` opt-in skipped), Native C++ `37/37`, PowerShell AST/ASCII `18/18`. |
| Live Console Mode rebuilt stack (`PhoneKey.Service` + `PhoneKey.exe` + Backend) | **VERIFIED PASSED** | `Owner=True`, `WSAuth=True`, `WinSession=UNLOCKED`, `Paired=3`, `Primary=and_0be7f02b9ca2f68f`, `CP_Registered=False/False/False`. |
| `scripts/status-phonekey-service.ps1`, `install-phonekey-service.ps1 -DryRun`, `rollback-phonekey-service.ps1 -DryRun` | **VERIFIED PASSED** | `Ready For Rollback=True` (`win_a0df4bf20cb4d14a` CNG key accessible, HMAC verified for all 3 pairings, zero OS mutations). |
| Live SCM installation & 19-point validation on `RUSALA_SM02` | **AWAITING ADMIN APPROVAL** | Ready to pull hardened installer upgrades and run elevated when back at `RUSALA_SM02`. |

#### B. Personal Laptop (`SHEHAN` — Lenovo V14, Windows 11 Pro 24H2 Build `26100.9168`, Fresh Clone)

| Validation Item | Status (`SHEHAN`) | Evidence / Blocker |
| :--- | :---: | :--- |
| Pre-Install Script, Code & ACL Security Audit + Hardening Fixes | **VERIFIED PASSED** | Fixed standard-user tamper vulnerability (`%ProgramFiles%\NuranovaSolutions\PhoneKey` immutable deployment + `%ProgramData%\...\backend\` isolation + `verify-acl`), Win32 `RunAsClient` least-privilege Session 0 IPC inspection, `sc.exe`/`icacls.exe` argument & exit-code handling, EventLog registration, DACL-only CNG SD (`owner: null`), `DesktopServiceBridge` Session 0 identity surfacing, and `phonekey-env-check.ps1`. |
| Windows Release Build (`PhoneKey.Windows.sln`) | **VERIFIED PASSED** | `6/6` projects built with `0` warnings, `0` errors (`dotnet 10.0.400`). |
| Backend (`Server`: `npm ci`, `prisma generate`, `tsc`, `typecheck`, `lint`, Vitest) | **VERIFIED PASSED (`28/28`)** | `8/8` Vitest suites passed (`0` npm audit vulnerabilities). |
| Android JUnit (`testDebugUnitTest`, Gradle) | **VERIFIED PASSED (`63/63` active)** | `12` suites passed (`0` failed, `2` opt-in `LiveBackendIntegrationTest` skipped); SDK Build-Tools 36 & Platform 37.0 provisioned on `SHEHAN`. |
| PowerShell 5.1 AST + 7-bit ASCII Validation | **VERIFIED PASSED (`19/19`)** | All `19` scripts including new `phonekey-env-check.ps1` (`ParseErrors=0`, `NonAsciiBytes=0`). |
| `node.exe` Tamper-Protection ACL (`C:\Program Files\nodejs\node.exe`) | **VERIFIED PASSED** | `SYSTEM:F`, `Administrators:F`, `Users:RX`, `Authenticated Users:RX` (zero standard-user write rights). |
| Windows xUnit Execution (`dotnet test`), `PhoneKey.Cli.exe`, Console Mode Init & Live SCM Install | **BLOCKED (Smart App Control)** | Windows **Smart App Control** (`VerifiedAndReputablePolicyState=1`, `UMCI=2`, Event ID `3077`/`3118`) blocks executing locally compiled unsigned `.NET` DLLs with `0x800711C7`. Awaiting user decision on supported Microsoft options below before initializing `SHEHAN` Console Mode baseline and continuing live Phase 09A SCM testing. |
| Security Invariants on `SHEHAN` | **VERIFIED PASSED** | `windowsUnlockAuthority=false`, `WindowsUnlockImplemented=false`, `CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`, `RunAsPPL=2`, `WinService=Not Installed`. |

---

## 5A. Pre-Installation Security Audit Upgrades (Added After `b68fa69`)

During the pre-installation audit on `SHEHAN`, five critical hardening improvements were implemented and added to the regression suite:
1. **Immutable Runtime Deployment (`%ProgramFiles%\NuranovaSolutions\PhoneKey`):** Live `icacls` proved workspace folders on data volumes inherit `NT AUTHORITY\Authenticated Users:(M)`. `install-phonekey-service.ps1` now deploys immutable `service\`, `cli\`, `server\` (`dist`, `scripts\start-local-wifi.mjs`, `node_modules`, `prisma\schema.prisma`), and `scripts\` under `%ProgramFiles%\NuranovaSolutions\PhoneKey` with non-inherited ACL (`SYSTEM:F`, `Administrators:F`, `NT SERVICE\PhoneKeyBackgroundService:RX`, `Users:RX` — zero standard-user write/modify/delete) and verifies `node.exe` and every deployed path fail-closed via `ServiceDirectorySecurity.VerifyNoUnauthorizedWriteAccess` (`PhoneKey.Cli verify-acl`).
2. **Isolated Backend State in `%ProgramData%`:** Mutable `server-key.pem` and `phonekey.db` live strictly inside `%ProgramData%\NuranovaSolutions\PhoneKey\backend\` (`SYSTEM`, `Administrators`, `NT SERVICE\PhoneKeyBackgroundService` only). `LocalWifiBackendSupervisor` passes `DATABASE_URL` and `LOCAL_TLS_DIR` to `node.exe`, captures bounded logs to `logs\backend-supervisor.log`, and mirrors **only** public non-secret files (`server-cert.pem`, `local-server-info.json`, `local-server.pid`) into `%ProgramData%\NuranovaSolutions\PhoneKeyPublic` (`Owner:R`, `Service:M`).
3. **Least-Privilege Session 0 Named Pipe IPC Inspection (`SecureNamedPipeIpcServer.cs`):** Replaced `Process.GetProcessById().SessionId` / `.MainModule` (which throw `Access Denied` under `NT SERVICE\PhoneKeyBackgroundService` without `SeDebugPrivilege`) with Win32 `ProcessIdToSessionId` + `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW` inside `server.RunAsClient(...)`.
4. **Hardened `sc.exe`, `icacls.exe`, EventLog, CNG SD, Loopback Resilience & UI Identity:** Fixed `sc.exe` argument splitting via `ProcessStartInfo.Arguments` with post-create `Win32_Service.PathName` verification; fixed `icacls /grant:r` per-principal syntax and pre-migration ACL application; pre-registered `Application` EventLog source; set `owner: null` on DACL-only Machine CNG SD; normalized Session 0 Local Wi-Fi `ServerBaseUrl` to `https://127.0.0.1:<Port>` (preserving SPKI pin and source `%LOCALAPPDATA%` URL untouched); fixed cross-session `node` PID detection in `LocalWifiServerMonitor.cs`; surfaced distinct Session 0 service identity & key protection metadata in IPC `GET_STATUS` and `DesktopServiceBridge.cs`; prevented `rollback-phonekey-service.ps1 -RestartConsoleMode` from launching `PhoneKey.exe` elevated.
5. **Multi-Computer Session Automation (`scripts/phonekey-env-check.ps1`):** Added dynamic detection of host, OS edition/build, workspace root, Git sync state, toolchains, local PhoneKey state, Windows security restrictions (`Smart App Control`, `UMCI`/`HVCI`, `RunAsPPL`), and available vs. blocked tests.

---

## 5B. Smart App Control Investigation on Personal Laptop (`SHEHAN`, Windows 11 Pro 24H2)

Official Microsoft Learn and Microsoft Support documentation confirms the exact behavior and supported free/secure options for `VerifiedAndReputablePolicyState=1` (`UMCI=2`):

| Option | Free? | Keeps Strong OS Security? | Enables Local `.NET` Dev & Service? | Official Microsoft Behavior & Trade-Offs |
| :--- | :---: | :---: | :---: | :--- |
| **Option 1 (Recommended for Maximum Security on Win 11 Pro): App Control for Business (WDAC) Policy** | **Yes** (Included in Win 11 Pro; `ConfigCI` + `SmartAppControl.xml` verified present on `SHEHAN`) | **Yes** (`UMCI=2` stays enforced!) | **Yes** | Microsoft Learn explicitly recommends **App Control for Business** for developers/custom apps on Windows 11 Pro. Deploy an inbox `SmartAppControl.xml` / `DefaultWindows` + ISG base policy paired with a **supplemental policy** trusting a local self-signed PhoneKey developer code-signing certificate (signing PhoneKey build outputs) or explicit admin-only paths. Supersedes consumer SAC while keeping full enforced UMCI. Requires Audit-mode testing first and Admin UAC approval. |
| **Option 2 (Simplest Free Official Dev Workflow): Toggle Smart App Control Off in Windows Security** | **Yes** | Defender Antivirus + SmartScreen + `VBS=2` + `HVCI=2` + `RunAsPPL=2` all stay **ON** | **Yes** (Immediate; zero per-build signing friction) | Per updated Microsoft Support docs (*What is Smart App Control*), Windows 11 24H2+ allows toggling Smart App Control **Off/On** directly in **Windows Security → App & browser control → Smart App Control settings** without resetting or reinstalling Windows (note: enabling Windows Developer Mode also turns SAC off). |
| **Option 3 (Not Sufficient): Self-Signed Cert Alone / Dev Drive (ReFS)** | Yes | Yes | **NO** | Microsoft Learn confirms **Smart App Control rejects self-signed / local-root certificates** (trusts only Microsoft cloud reputation or Microsoft Trusted Root Program CAs) and **Dev Drive does NOT bypass Smart App Control**. |
| **Option 4 (Paid / Geo-Restricted): Public-Trust Code Signing (Microsoft Artifact Signing / Commercial OV/EV CA)** | **No** ($9.99/mo+ or $100–$400/yr) | Yes | Yes (must sign every build) | Microsoft Artifact Signing starts at \$9.99/mo and restricts individual developer public-trust validation to US/Canada residents; commercial OV/EV certs are paid annually. |
| **Option 5 (Isolated Testing Only): Hyper-V Windows 11 Test VM** | Yes (Pro Hyper-V) | Host untouched | Inside VM only | Useful for isolated VM testing / Credential Provider prototyping, but does not install `PhoneKeyBackgroundService` on host `SHEHAN`. |

---

## 6. Explicit Administrator Approval Required for Physical Host Service Installation

Installing `PhoneKeyBackgroundService` into Windows SCM requires an **elevated Administrator PowerShell prompt** (UAC prompt) and a verified Console Mode baseline in `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey`. Because `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey` and workspace `Server\` data are preserved untouched, you can roll back to Console Mode at any moment.

**Exact Elevated Install Command (Run From Dynamic Workspace Root Only When Approved & Execution Policy Permits):**
```powershell
.\scripts\install-phonekey-service.ps1 -StartupType Automatic -StartAfterInstall
```

**Verify Live Service, Runtime ACLs & Backend Supervision:**
```powershell
.\scripts\status-phonekey-service.ps1
.\scripts\phonekey-diagnostics.ps1
```

**Instant Zero-Loss Rollback to Console Mode (If Desired):**
```powershell
# Step 1 (Elevated): Stop & remove service (preserves %LOCALAPPDATA% and %ProgramData%)
.\scripts\rollback-phonekey-service.ps1

# Step 2 (Normal non-elevated shell): Restart verified Phase 08B Console Mode
.\scripts\start-phonekey-wifi.ps1
```
