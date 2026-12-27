# PhoneKey — Phase 08B Final Validation Report

**Product:** PhoneKey — *Your Phone. Your Key.*  
**Developer:** Nuranova Solutions  
**Validation Completed:** 2026-12-27 18:59 +05:30 (`2026-12-27T13:29Z`)  
**Phase:** **Phase 08B — Locked Windows Communication, Consent Hardening & Permanent Autonomous Development System**  
**Host Machine:** Lenovo V14 (`RUSALA_SM02`), Windows 11 Home 25H2 x64 (Build `26200.9974`)  
**Target Smartphone:** Samsung Galaxy S21 FE (`SM-G990B2`, ADB serial `RZCW91WH9BX`, Android User 0, `com.nuranova.phonekey`)  
**Windows Device Identity:** `win_a0df4bf20cb4d14a` (Windows CNG non-exportable ECDSA P-256)  
**Active Paired Android Identity:** `and_0be7f02b9ca2f68f` (Android Keystore `BIOMETRIC_STRONG` ECDSA P-256, SHA-256 `2E:89:16:AC:67:A5:85:06:24:13:40:6E:B2:05:11:A5:7E:C5:B1:60:BC:A4:00:EF:00:93:23:C3:89:78:CF:9A`)  
**Git Base Commit:** `b6e19e9` (`origin/main`)

> **Evidence Integrity Statement:** Every passed test below is backed by direct live runtime evidence (Windows Named Pipe IPC responses, `PhoneKey.Service` logs, `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\activity-history.json`, SQLite `Server/prisma/phonekey.db` rows, Android UIAutomator XML/logcat, and executed automated test runners). Skipped opt-in tests and deferred capabilities are explicitly disclosed and never reported as passed.

---

## 1. Executive Summary & Security Invariants

Phase 08B validation is **COMPLETE AND VERIFIED PASSED** across the entire PhoneKey stack (Android Java/XML, Windows C#/.NET 10 WPF + Background Service, Node.js/TypeScript/Express/WebSocket/Prisma/SQLite backend, isolated Native C++ Credential Provider prototype, and PowerShell 5.1/7+ automation scripts).

All non-negotiable security boundaries were verified live at completion:

| Security Invariant | Verified Value | Verification Source |
| :--- | :--- | :--- |
| `windowsUnlockAuthority` (Backend & IPC) | **`false`** | `GET /api/v1/health` + IPC `GET_STATUS` |
| `WindowsUnlockImplemented` (Windows IPC) | **`false`** | IPC `GET_STATUS` |
| Native C++ Credential Provider Registration | **`CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`** | `scripts/phonekey-diagnostics.ps1` |
| Exclusive Relay WebSocket Ownership | **`Owner=True` (`PhoneKey.Service`), `activeWebSocketConnections=2`** | Backend health + IPC `GET_STATUS` |
| Local Wi-Fi Transport Security | **HTTPS/WSS, ECDSA P-256 cert + SPKI pin verified, LAN-only** | Android UI + `phonekey-diagnostics.ps1` |
| Biometric Hardware Enforcement | **Real physical Samsung S21 FE fingerprint (`BiometricPrompt.CryptoObject`)** | Android logcat + Windows ECDSA P-256 verifier |
| Local Trust Store Integrity | **HMAC-SHA256 verified (`3` pinned devices; both prior offline pairings preserved)** | `trusted-devices.json` + SQLite `DeviceLink` |
| Windows Passwords / PINs / Keyboard Injection | **None (strictly prohibited)** | Code & runtime audit |
| Android Screen-Off Background Connectivity | **Explicitly deferred (out of Phase 08B scope)** | Phase 08B specification |

---

## 2. Permanent Autonomous Development System Implemented

1. **Permanent Repository Agent Rules:**
   - [`AGENTS.md`](../AGENTS.md) — Root engineering rules enforcing checkpoint-first discipline, autonomous execution, device safety rules, bug-fix verification loops, and security boundaries.
   - [`.agents/rules/phonekey-workspace.md`](../.agents/rules/phonekey-workspace.md) — Antigravity workspace-scoped rules.
2. **VS Code Android & PhoneKey Workflow ([`.vscode/tasks.json`](../.vscode/tasks.json)):**
   - 14 verified tasks covering Android build, data-preserving install (`adb install -r --user 0`), launch, build+install+run, JUnit tests, connected tests, redacted logcat, screenshot capture, device/Dual-App inspection, UI hierarchy dumping, and full PhoneKey stack start/stop/diagnostics/regression testing.
   - `.vscode/launch.json` intentionally omitted because no VS Code Android JDWP debugger extension is installed (`ms-dotnettools.csdevkit`, `ms-dotnettools.csharp`, `oracle.oracle-java`, `vscjava.vscode-gradle` verified).
3. **Reusable 7-Bit ASCII PowerShell 5.1/7+ Scripts (`scripts/`):**
   - `android-common.ps1`, `android-build.ps1`, `android-install.ps1`, `android-run.ps1`, `android-logs.ps1`, `android-screenshot.ps1`, `android-ui-inspect.ps1`, `phonekey-diagnostics.ps1`, `phonekey-test.ps1`, `phonekey-dev.ps1`.
   - Temporary captures routed exclusively to gitignored `.phonekey-tmp/` (`.gitignore` updated).
4. **Documentation:** [`docs/PHONEKEY_DEVELOPMENT_AUTOMATION.md`](./PHONEKEY_DEVELOPMENT_AUTOMATION.md).

---

## 3. Confirmed Runtime Defects Diagnosed, Repaired & Verified

| # | Confirmed Defect | Root Cause | Fix Applied | Verification |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **QR Pairing Blocked in Background Service Mode** | `DevicesViewModel.CreatePairingSessionAsync()` returned early when `PhoneKey.Service` owned the WebSocket, and `PAIRING_CLAIM_RECEIVED` arrived at `PhoneKey.Service` without IPC forwarding to `PhoneKey.App`. | Extended ACL-hardened Named Pipe IPC (`\\.\pipe\PhoneKey.AuthService.v1`) with 5 owner-only commands (`CREATE_PAIRING`, `GET_PAIRING_STATUS`, `APPROVE_PAIRING`, `REJECT_PAIRING`, `CANCEL_PAIRING`), explicit `PairingId` + `AndroidDeviceId` + SHA-256 fingerprint binding, `SemaphoreSlim` approval gate, consumed-session replay tracking, and full state recovery after Desktop restart across `LockScreenAndIpcModels.cs`, `LockScreenAndIpcInterfaces.cs`, `InternetInterfaces.cs`, `IpcCallerAuthorizer.cs`, `InternetPairingService.cs`, `BackgroundAuthenticationCoordinator.cs`, `DesktopServiceBridge.cs`, and `DevicesViewModel.cs`. | Added 14-scenario `BackgroundServicePairingIpcTests.cs` (**passed**) + live physical QR pairing `pair_d90ec3dc5a1eece9627921ff` approved via Background Service Mode IPC with `activeWebSocketConnections=2`. |
| **2** | **Android Stuck on `AUTHENTICATING` After Session Reauth** | `PhoneKeyConnectionManager.java` did not update the banner after challenge arrival, did not send in-band `SESSION_REFRESH` when reauthenticating over an active WS, and marked a live connection `SESSION_EXPIRED` if reauth was cancelled. | Updated `PhoneKeyConnectionManager.java` to transition banner text cleanly, send in-band `SESSION_REFRESH` on PoP login completion over a live WS, restore `CONNECTED_AND_AUTHENTICATED` on cancel when session remains valid, and reconcile stale snapshots. | Added regression test in `Phase08BLockedWindowsAuthTest.java` (**passed**) + verified live on `RZCW91WH9BX`. |
| **3** | **Windows 11 Console Mode Missed `Win + L` Session Lock** | In Console mode (`Session 1`), `ServiceBase.OnSessionChange` is never invoked, and `WTSQuerySessionInformationW(WTSSessionInfoEx)` alone did not transition `SessionFlags` on `Win + L` on this Windows 11 Home 25H2 host. | Added an OS-native Win32 `WTSRegisterSessionNotification` (`WM_WTSSESSION_CHANGE`: `WTS_SESSION_LOCK`, `WTS_SESSION_UNLOCK`, `WTS_CONSOLE_DISCONNECT`, `WTS_CONSOLE_CONNECT`) message-only window (`HWND_MESSAGE`) thread in `WindowsSessionStateMonitor.cs`, holding authoritative lock state across stale `WTSSessionInfoEx` polls. Deliberately avoided `OpenInputDesktop` heuristics so **UAC Secure Desktop prompts are never misclassified as locked**. | Added UAC-safe regression test `WindowsSessionStateMonitor_AuthoritativeWtsLockEvents_HoldLockedWithoutUacMisclassification` (**passed**) + live verified `UNLOCKED → LOCKED → UNLOCKED` on `Win + L` (`PID 25832`). |
| **4** | **Android Auth Tab Reverted to `Offline • Unknown` After Verification** | `onAuthChallengeReceived()` loaded `PairedComputer` from disk (`trustedComputerStore.getById(...)`, where `isOnline=false` and `windowsSessionState=UNKNOWN`) and stored it into `currentAuthSnapshot.selectedComputer`, disabling `Authenticate PC` after completion. | Added `resolveLivePairedComputer()` in `PhoneKeyConnectionManager.java` to use live `computersLiveData` state across challenge, verification, cancellation, and expiry handlers, and refreshed `selectedComputer` in-place on live session updates while preserving terminal outcome banners. | Added assertions in `Phase08BLockedWindowsAuthTest.java` (**passed**) + rebuilt/installed APK (`9,317,500` bytes) + verified live `Status: Online & Paired • Windows Session: Unlocked` and `Authenticate PC` enabled after both cancellation and verification. |
| **5** | **Backend Stderr Repeated `no such table: OwnerEnrollmentToken`** | Local dev SQLite DB `Server/prisma/phonekey.db` had not yet applied the additive `20261218000000_owner_enrollment_tokens` Prisma migration. | Applied additive migration via `npx prisma migrate deploy` with zero data loss (all existing owners, devices, links, and auth sessions preserved). | Confirmed `All migrations have been successfully applied` and zero stderr errors on restarted backend. |
| **6** | **Remote Authorization Silently Enabled Without Recorded Consent (Section 13)** | `AppSettings.RemoteAuthorizationEnabled` defaulted to `true` and `JsonSettingsStore.cs` silently upgraded v1→v2 settings to `RemoteAuthorizationEnabled = true` without explicit user consent. | Upgraded `AppSettings` to schema v3 (`RemoteAuthorizationEnabled = false` by default, `RemoteAuthorizationConsentRecorded`, `RemoteAuthorizationConsentAtUtc`, fail-closed `IsRemoteAuthorizationAuthorized`), prevented `JsonSettingsStore` from silently granting or mutating unconsented legacy files, gated `InternetConnectionManager.HandleIncomingAuthRequestAsync`, added explicit confirmation dialog in `SettingsViewModel`/`SettingsView.xaml`, and updated `PhoneKey.Cli`. | Added comprehensive consent regression test in `Phase08BLockedCommunicationTests.cs` (**106/106 Windows xUnit passed**); verified live fail-closed state (`Blocked (Consent Required)`) with disk untouched, then recorded user's explicit Option A consent via live WPF Settings dialog (`2026-12-27T13:19:13.8435301+00:00`, schema v3, `Enabled (Explicit Opt-In Consent Recorded)`). |
| **7** | **WPF Settings Save Cleared `SelectedRegisteredDeviceId`** | `SettingsViewModel.LoadAsync()` assigned `SelectedRegisteredDeviceId` before calling `RegisteredDevices.Clear()`, causing WPF `ComboBox.SelectedValue` to reset to `null` and erase the selected device on save. | Populated `RegisteredDevices` before assigning `SelectedRegisteredDeviceId` in `LoadAsync()` and preserved `previousSettings.SelectedRegisteredDeviceId` on save when no replacement device is selected (`SettingsViewModel.cs`). | Rebuilt `PhoneKey.App` (`0` warnings, `0` errors) and verified live via Settings UI save that `selectedRegisteredDeviceId=and_0be7f02b9ca2f68f` and `remoteAuthorizationConsentAtUtc` remain preserved. |

---

## 4. Physical-Device & Live End-to-End Test Matrix

| Test | Scenario | Status | Verified Runtime Evidence |
| :---: | :--- | :---: | :--- |
| **01** | Local Wi-Fi HTTPS/WSS backend health & SQLite | **VERIFIED PASSED** | `https://192.168.10.82:8443/api/v1/health` HTTP `200`, `database: connected/sqlite`, `protocolVersion: 1`, `windowsUnlockAuthority: false`. |
| **02** | `PhoneKey.Service` exclusive WebSocket ownership | **VERIFIED PASSED** | `PhoneKey.Service` (`PID 25832`) `Owner=True`, `WSAuth=True`, `activeWebSocketConnections=2` (no competing Desktop WS). |
| **03** | Android Local Wi-Fi SPKI-pinned auto-connect | **VERIFIED PASSED** | Samsung S21 FE (`192.168.10.143`) auto-connected on launch and after data-preserving APK update (`Connected and Authenticated • 1 Online`). |
| **04** | Android Keystore registration & session auth | **VERIFIED PASSED** | `and_0be7f02b9ca2f68f` registered with `BIOMETRIC_STRONG` ECDSA P-256 key; automatic 15-minute session rotations verified cleanly. |
| **05** | Desktop App Background Service Mode IPC sync | **VERIFIED PASSED** | `PhoneKey.exe` (`PID 25804`) synced live status, paired counts (`1 online / 3 paired`), and commands over `\\.\pipe\PhoneKey.AuthService.v1`. |
| **06** | Trusted device store HMAC integrity & preservation | **VERIFIED PASSED** | `trusted-devices.json` HMAC verified with all 3 devices preserved (`and_f6e33af6715646d0`, `and_10eb3df890f30213`, `and_0be7f02b9ca2f68f`). |
| **07** | Automatic online smartphone selection | **VERIFIED PASSED** | `Primary=and_0be7f02b9ca2f68f`, `PrimaryOnline=True`, `ReadyAuth=True`, `BlockingReason="None — all security prerequisites satisfied."`. |
| **08** | Background Service Mode QR session creation (IPC) | **VERIFIED PASSED** | `CREATE_PAIRING` over IPC created `pair_d90ec3dc5a1eece9627921ff` while `PhoneKey.Service` retained exclusive WS ownership (`activeWS=2`). |
| **09** | Physical QR scan, claim forwarding & explicit approval | **VERIFIED PASSED** | `PAIRING_CLAIM_RECEIVED` forwarded via IPC; user explicitly approved `and_0be7f02b9ca2f68f` (`DeviceLink` `a6a23254-2b6e-48be-9c5b-e405a41c84be`, `08:35:16Z`). |
| **10** | Live Windows → Android physical fingerprint auth | **VERIFIED PASSED** | `chk_fe883a11f2338493d4b49d836cf81ef5` (`10:06:36Z→10:06:39Z`, 3.1 s) & `chk_a17d48addc1775ba5b6ebb4e22e6ed1c` (`10:25:27Z→10:25:30Z`, 2.9 s): ECDSA P-256 verified, SQLite `VERIFIED`, active challenge cleared. |
| **11A** | Authentication cancellation (Windows IPC `CANCEL_AUTH`) | **VERIFIED PASSED** | `chk_c6b9d352ced5bcf9997cee54af94caec` (`10:24:51Z→10:24:53Z`): SQLite `CANCELLED` (`Cancelled by Windows user`), `activeChallengeCount=0`, zero grant. |
| **11B** | Authentication cancellation (Android BiometricPrompt Cancel) | **VERIFIED PASSED** | `chk_8ab4db0487a2ca7650fa01a7cab7d884` (`10:55:45Z→10:56:29Z`, `bc4bafd6-1081-460f-b7e8-e11729b15246`): tapped Samsung `BiometricPrompt` `Cancel`; Android showed `AUTHENTICATION CANCELLED`, Windows IPC & SQLite recorded `Cancelled by user on Android`, `activeChallengeCount=0`. |
| **12** | Challenge expiration & live IPC security rejection probes | **VERIFIED PASSED** | Live expiry `chk_2d0c0daa0f9fb3508dfcb08d5d445b2c` (`6b70fd4e-...` → `EXPIRED`). Six live IPC rejection probes all failed closed: offline device (`PREREQUISITES_NOT_MET`), untrusted device (`DEVICE_NOT_TRUSTED`), simulator purpose (`SIMULATOR_PROHIBITED`), wrong protocol v99 (`UNSUPPORTED_IPC_PROTOCOL`), prohibited `UNLOCK_WINDOWS_NOW` (`UNSUPPORTED_OR_PROHIBITED_COMMAND`), replayed `APPROVE_PAIRING` (`PAIRING_APPROVAL_REJECTED`). |
| **13** | Android-initiated `Authenticate PC` (Windows unlocked) | **VERIFIED PASSED** | `chk_23769ec2fe1467adeaa3220250446692` (`10:23:46Z→10:23:48Z`, 1.75 s) & `chk_463c1efe463cc4f15cd96cd76befd809` (`11:21:45Z→11:21:46Z`, 1.10 s): ECDSA P-256 verified, SQLite `VERIFIED`. |
| **14** | Android Wi-Fi toggle automatic reconnection | **VERIFIED PASSED** | Verified during Phase 08B autonomous recovery run (`Connected and Authenticated` restored automatically). |
| **15** | Backend restart recovery (Windows + Android) | **VERIFIED PASSED** | Verified across controlled backend restart and migration deployment; both Windows (`PID 25832`) and Android (`PID 28503`) reconnected cleanly with `activeWebSocketConnections=2`. |
| **16** | **Locked Windows (`Win + L`) End-to-End Fingerprint Auth** | **VERIFIED PASSED** | Complete verified chain on `PhoneKey.Service` (`PID 25832`):<br>1. `UNLOCKED → LOCKED` via `WTSRegisterSessionNotification(SessionLock)` + heartbeat `WindowsSession=LOCKED`.<br>2. Locked auth #1: `chk_a758c7dfc45a53aaf354c16faeee5387` (`11:21:20.419Z → 11:21:21.992Z`, 1.57 s, SQLite `b7de3a16-855f-421a-ac8b-dfe6b4040f54`) → **`PhoneKey Authorization Verified (Windows Locked)`**: `"PhoneKey authorization verified — Windows remains locked."` (`WindowsSession=LOCKED`, `windowsUnlockAuthority=false`).<br>3. Locked auth #2: `chk_fa4bfd3c4b480a7f99b4aa1816f2dbe9` (`11:21:33.216Z → 11:21:34.570Z`, 1.35 s, SQLite `a38d53e9-194b-4397-844c-091480e24926`) → **`PhoneKey Authorization Verified (Windows Locked)`** (`WindowsSession=LOCKED`, `windowsUnlockAuthority=false`).<br>4. Windows remained locked for 8 s after the second verification until normal user sign-in at `11:21:42.075Z` (`LOCKED → UNLOCKED` via `WTSRegisterSessionNotification(SessionUnlock)`).<br>5. Active challenge cleared (`ActiveChallenges=0`), post-unlock auth succeeded (`11:21:46Z`). |

---

## 5. Automated Cross-Stack Regression Test Results

All five suites plus backend static analysis were executed and verified green:

| Suite | Command / Runner | Passed | Failed | Skipped | Notes |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Windows (.NET xUnit)** | `dotnet test Windows\tests\PhoneKey.Core.Tests\PhoneKey.Core.Tests.csproj -c Release --no-build` | **106** | 0 | 0 | Includes `BackgroundServicePairingIpcTests` (14 scenarios), UAC-safe `WindowsSessionStateMonitor` test, and schema v3 `RemoteAuthorizationConsent` fail-closed/explicit-consent regression tests. |
| **Backend (Vitest)** | `npm --prefix Server test` | **28** | 0 | 0 | 8/8 test files green; `npm run typecheck`, `npm run lint`, and `npm run build` all passed with 0 errors/warnings. |
| **Android (JUnit)** | `scripts/phonekey-test.ps1 -Suite Android -Offline` | **63** | 0 | **2** | 12 suites; 2 tests in `LiveBackendIntegrationTest` are intentionally opt-in skipped unless `PHONEKEY_LIVE_TEST=true` (explicitly reported as skipped, never counted as passed). |
| **Native C++ Prototype** | `PhoneKey.CredentialProvider.Tests.exe` | **37** | 0 | 0 | Isolated prototype assertions only; Credential Provider remains unregistered. |
| **PowerShell 5.1 AST + ASCII** | `scripts/phonekey-test.ps1 -Suite Scripts` | **16** | 0 | 0 | 16/16 `.ps1` scripts have `ParseErrors=0`, `NonAsciiBytes=0`. |
| **Total** | | **250 active** | **0** | **2 opt-in** | **100% of active automated tests passed.** |

---

## 6. Git Diff & Repository Cleanliness Audit

- **Modified tracked files (20):** `.gitignore`, `Android/.../PhoneKeyConnectionManager.java`, `Android/.../Phase08BLockedWindowsAuthTest.java`, `Windows/.../DevicesViewModel.cs`, `SettingsViewModel.cs`, `SettingsView.xaml`, `PhoneKey.Cli/Program.cs`, `InternetInterfaces.cs`, `LockScreenAndIpcInterfaces.cs`, `AppSettingsAndResults.cs`, `LockScreenAndIpcModels.cs`, `InternetConnectionManager.cs`, `InternetPairingService.cs`, `BackgroundAuthenticationCoordinator.cs`, `DesktopServiceBridge.cs`, `IpcCallerAuthorizer.cs`, `JsonSettingsStore.cs`, `WindowsSessionStateMonitor.cs`, `InternetConnectionAndPairingTests.cs`, `Phase08BLockedCommunicationTests.cs`.
- **New untracked files (19):** `AGENTS.md`, `.agents/rules/phonekey-workspace.md`, `.vscode/tasks.json`, `Windows/tests/PhoneKey.Core.Tests/BackgroundServicePairingIpcTests.cs`, 10 `scripts/*.ps1` files, `docs/PHONEKEY_DEVELOPMENT_AUTOMATION.md`, `docs/PHONEKEY_CURRENT_CHECKPOINT_REPORT.md`, `docs/PHONEKEY_PHASE08B_FINAL_VALIDATION_REPORT.md`, `docs/PHONEKEY_PHASE09_SIGNIN_FEASIBILITY_REPORT.md`, `docs/PHONEKEY_WINDOWS_AUTHENTICATION_ARCHITECTURE.md`.
- **Secret Hygiene:** Verified zero real private keys, session tokens, pairing secrets, passwords, PINs, SQLite database dumps, or enrollment tokens in `git diff` or untracked files (only synthetic test fixtures in unit tests). Temporary captures live solely under gitignored `.phonekey-tmp/`.
- **Post-Consent Physical Retest Note:** All 16 baseline Phase 08B physical tests (including locked-Windows Test 16) passed earlier on `2026-12-27`. After deploying the schema v3 consent fix and recording Option A consent (`2026-12-27T13:19:13Z`), an optional post-consent repeat of Android session login / Wi-Fi toggle / Test 16 had not yet been performed at the time of the user-requested GitHub push (`NOT TESTED` post-consent; baseline 16/16 remains `VERIFIED PASSED`).
- **Git Commit / Push Status:** Approved by user for clean commit and push to `origin/main` (no force-push).

---

## 7. Recommended Phase 09 Feasibility & Architecture Plan (Do Not Start Until Approved)

### A. Hard Windows 11 Home 25H2 Architectural Reality (Grounded in Official Microsoft Documentation)
On **Windows 11 Home 25H2 x64** with a **Microsoft Account (MSA)** or **Local Account**:
1. **A Credential Provider V2 (`ICredentialProvider`) is UI + credential serialization only — it is NOT an authentication authority.** LogonUI forwards the serialized authentication buffer to LSA (`LsaLogonUser`) and the configured authentication package (`Msv1_0`, `CloudAP`, or `Kerberos`).
2. **Windows does NOT accept an arbitrary PhoneKey ECDSA P-256 signature as a native logon credential** without either:
   - **(Supported Standard 1 — FIDO2 / Passkey / CTAP2 / WebAuthn Security Key):** Using the smartphone as a standards-compliant **FIDO2 / CTAP2 Roaming Authenticator** (hybrid/BLE/NFC/USB passkey) for Windows Entra ID / FIDO2 sign-in — note that native Windows 11 **local / consumer Microsoft Account lock-screen unlock** via third-party CTAP2 passkeys is currently restricted by Microsoft primarily to **Entra ID (Azure AD) / Enterprise FIDO2 security key sign-in**, not arbitrary Home consumer accounts.
   - **(Supported Standard 2 — Windows Hello Companion Device Framework, CDF):** Microsoft's legacy Windows 10 Companion Device Framework (`Windows.Security.Authentication.Identity.Provider`) was deprecated/removed for consumer unlock scenarios and is not a supported forward path on Windows 11 25H2.
   - **(Supported Standard 3 — Windows Service Session-0 Production Hardening + Enterprise / Custom LSA Sub-Authentication Evaluation):** Installing `PhoneKey.Service` as a least-privilege Windows Service in Session 0 (`LocalService` or dedicated virtual service account `NT SERVICE\PhoneKeyService`) with hardened DPAPI/CNG machine-or-service identity migration, **PLUS** evaluating whether the target deployment scope is:
     - **Track 9A (Recommended Immediate Next Phase — Production Reliability & Background Readiness):**
       1. Install and validate `PhoneKey.Service` as a real **Session 0 Windows Service** (so it runs before user logon and across sleep/wake/reboot without console windows), migrating DPAPI/CNG identity safely to service-accessible storage (`ProgramData` ACL-hardened) with rollback.
       2. **Android Screen-Off / Doze Background Connectivity:** Evaluate and implement an opt-in Android Foreground Service (`connectedDevice` / `dataSync` compliant with Android 14/15/16) + Samsung battery optimization guidance so PhoneKey remains reachable while the phone screen is off without cloud push dependencies.
       3. **Public Internet Relay Deployment Readiness (Optional TLS Reverse Proxy / Self-Hosted VPS or Cloudflare Tunnel):** End-to-end verification of Public Internet Mode across separate cellular + home Wi-Fi networks using `OwnerEnrollmentToken` bootstrap.
       4. **Android Key Attestation Verification:** Verify Android hardware-backed Keystore attestation certificate chains on Windows during QR pairing so `AttestationVerified` transitions truthfully from `false` to `true`.
     - **Track 9B (Windows Lock-Screen Sign-In Research Spike — Strictly Supported Paths Only):**
       1. Formal engineering feasibility audit of **Microsoft Entra ID + FIDO2/CTAP2** vs. **Windows 11 Home consumer account constraints** (documenting exact OS SKU requirements — e.g., Windows 11 Pro/Enterprise + Entra ID vs. Windows 11 Home).
       2. Never store/replay Windows passwords or PINs, never simulate keystrokes on Winlogon, never weaken LSA Protection / Windows Hello, and never register an unsigned or non-authenticating Credential Provider DLL on the host OS.

### B. Recommended Approval Decision for User
When ready, please indicate whether you want to:
1. **Commit and push** the validated Phase 08B recovery, pairing IPC, UAC-safe session lock detection, Android Auth UI fix, and permanent automation system to GitHub (`origin/main`), and
2. Proceed with **Phase 09 Track 9A** (Session 0 Windows Service + Android background reliability + Key Attestation) and/or **Track 9B** (supported Windows sign-in feasibility spike).
