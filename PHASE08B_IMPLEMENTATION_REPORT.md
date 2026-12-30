> **Superseded Historical Draft Notice:** This pre-validation Phase 08B implementation draft is superseded by the formal Phase 08B closure report at [`docs/PHONEKEY_PHASE08B_FINAL_VALIDATION_REPORT.md`](docs/PHONEKEY_PHASE08B_FINAL_VALIDATION_REPORT.md) and the active checkpoint at [`docs/PHONEKEY_CURRENT_CHECKPOINT_REPORT.md`](docs/PHONEKEY_CURRENT_CHECKPOINT_REPORT.md) (which reflect Schema v3 explicit consent, Virtual Service Account `NT SERVICE\PhoneKeyBackgroundService`, and immutable `%ProgramFiles%` deployment).

# PhoneKey — Phase 08B Implementation Report: Locked Windows Communication

**Product:** PhoneKey — *Your Phone. Your Key.*  
**Developer:** Nuranova Solutions  
**Phase:** Phase 08B — Locked Windows Communication  
**Target Environment:** Windows 11 Home 25H2 x64 · Samsung Galaxy S21 FE · Self-Hosted Local Wi-Fi (HTTPS/WSS + TLS SPKI Pinning)

---

## 1. Executive Summary

Phase 08B extends PhoneKey to support secure, phone-initiated fingerprint authorization while the Windows computer is **locked (`Win + L`) and awake**, without requiring the WPF desktop application to remain open and without weakening or bypassing Windows sign-in security.

### Key Verified Capabilities
- **Windows Session Lock-State Detection:** Native Win32 WTS monitoring (`WTSGetActiveConsoleSessionId` + `WTSQuerySessionInformationW(WTSSessionInfoEx)`) combined with Service Control Manager (`OnSessionChange`) event forwarding accurately distinguishes `Locked`, `Unlocked`, `Disconnected`, and `Unknown` states.
- **Native Windows Service Hosting & Duplicate Prevention:** `PhoneKey.Service` supports both least-privilege native Windows Service hosting (`PhoneKeyBackgroundService`, running under the owner Windows user account with `--data-dir` to preserve existing CNG/DPAPI keys) and console mode (`scripts/start-phonekey-wifi.ps1`), protected against duplicate instances by an OS-enforced lock file (`SingleInstanceServiceGuard`) and exclusive WebSocket ownership (`ConnectionOwnershipCoordinator`).
- **Authenticated Backend Session-State & Locked-Auth Relay:** The Node.js/TypeScript backend relays `WINDOWS_SESSION_STATE` exclusively from authenticated Windows devices to their actively paired Android peers, exposes live `windowsSessionState` on `GET /api/v1/devices`, rejects Android spoofing (`WINDOWS_DEVICE_REQUIRED`), enforces pairing (`DEVICES_NOT_PAIRED`), and prevents conflicting phone-initiated sessions (`CONFLICTING_AUTH_SESSION`).
- **Independent Windows Verification While Locked:** The Windows service independently validates trusted Android identity, pairing integrity (HMAC-protected store), ECDSA P-256 signature, single-use challenge nonce, expiration, target Windows device, authentication purpose, and replay protection. Verified locked requests record and return the exact status:
  > **PhoneKey authorization verified — Windows remains locked.**
- **Android Paired Computers UI & `Authenticate PC`:** The Android Dashboard, Computers, and Authentication screens display paired computer name, online/offline state, live Windows session state, connection security status (TLS SPKI pin), last communication time, and an **Authenticate PC** trigger that runs native `BiometricPrompt` with Android Keystore per-operation signing and displays the exact locked result returned by Windows.

### Security & Verification Disclaimers
- **Windows Unlock Status:** `windowsUnlockAuthority = false`, `WindowsUnlockImplemented = false`. Actual Windows unlocking is **not** implemented, and the experimental native C++ Credential Provider prototype remains completely isolated and unregistered (`CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`).
- **Manual Physical-Device Testing:** All automated tests and builds have passed (**229/229 active automated tests/assertions passing**), while end-to-end physical Samsung Galaxy S21 FE testing against a locked (`Win + L`) Windows laptop is **pending manual execution** using the checklist in Section 7.

---

## 2. Architecture Overview

```text
Samsung Galaxy S21 FE (Android Java + XML)
   │  1. Paired Computers UI shows: Online · Windows Locked · Local Wi-Fi HTTPS/WSS (SPKI Pin Verified)
   │  2. User taps "Authenticate PC" -> WSS AUTH_SESSION_REQUEST
   ▼
Self-Hosted Local Wi-Fi Backend (Node.js + Express + ws + SQLite, TLS 1.3 + SPKI Pin)
   │  - Validates device session, pairing, rate limits, and conflicting-session lock
   │  - Relays WINDOWS_SESSION_STATE (Windows -> paired Android only)
   │  - Relay ONLY: windowsUnlockAuthority = false
   ▼
PhoneKey.Service (Least-Privilege Windows Service OR Console Mode — no WPF desktop required)
   │  - WindowsSessionStateMonitor detects Win+L via WTS + SCM OnSessionChange
   │  - Generates fresh single-use cryptographic challenge bound to PC, phone, purpose, expiry
   │  - Sends AUTH_CHALLENGE -> Android BiometricPrompt + Android Keystore ECDSA P-256 sign
   │  - Independently verifies signature, nonce, expiry, replay, target PC, and trusted store HMAC
   │  - Consumes challenge once & records:
   │      "PhoneKey authorization verified — Windows remains locked."
   │  - Syncs AUTH_VERIFICATION_RESULT back to Android & exposes state over ACL-hardened Named Pipe IPC
```

### Key Architectural Details
1. **Least-Privilege Service Account & Key Preservation:** Existing Windows identity keys (`WindowsDeviceIdentityStore`), DPAPI session tokens (`DpapiSessionTokenStore`), and HMAC-protected trusted device records (`IntegrityProtectedTrustedDeviceStore`) are user-scoped under `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey`. `scripts/install-phonekey-service.ps1` refuses `LocalSystem` and installs `PhoneKeyBackgroundService` under the owner's Windows user account with `--data-dir`, preserving every existing key, registration, and pairing without re-enrollment.
2. **Empirically Verified Windows 11 25H2 x64 `WTSINFOEXW` Layout:** `WindowsSessionStateMonitor` decodes `WTSQuerySessionInformationW(WTSSessionInfoEx)` using the verified 64-bit struct offsets (`Level=0`, padding `4`, `SessionId=8`, `SessionState=12`, `SessionFlags=16` where `0=Locked`, `1=Unlocked`, `-1=Unknown`) alongside SCM `OnSessionChange` events (`SessionLock`, `SessionUnlock`, `ConsoleDisconnect`, `ConsoleConnect`, `SessionLogoff`, `SessionLogon`) and a 1.5-second reconciliation poll.
3. **Safe Settings Migration (v1 → v2):** Pre-Phase 08B `settings.json` files defaulted `RemoteAuthorizationEnabled` to `false`. `JsonSettingsStore` performs a one-time v1 → v2 migration setting `RemoteAuthorizationEnabled = true` so locked phone-initiated authentication works cleanly with existing registrations, while strictly honoring any explicit `false` opt-out saved under schema v2+.

---

## 3. Complete Inventory of Modified and Newly Created Files

All paths are relative to the repository root (`Remote unlock/`).

### Windows (`Windows/`)
**Newly Created (4 files):**
- `Windows/src/PhoneKey.Infrastructure/System/WindowsSessionStateMonitor.cs`
- `Windows/src/PhoneKey.Service/Hosting/PhoneKeyWindowsServiceLifetime.cs`
- `Windows/src/PhoneKey.Service/Hosting/SingleInstanceServiceGuard.cs`
- `Windows/tests/PhoneKey.Core.Tests/Phase08BLockedCommunicationTests.cs`

**Modified (13 files):**
- `Windows/src/PhoneKey.Core/Interfaces/InternetInterfaces.cs`
- `Windows/src/PhoneKey.Core/Interfaces/LockScreenAndIpcInterfaces.cs`
- `Windows/src/PhoneKey.Core/Models/AppSettingsAndResults.cs`
- `Windows/src/PhoneKey.Core/Models/LockScreenAndIpcModels.cs`
- `Windows/src/PhoneKey.Core/Protocol/WebSocketProtocolModels.cs`
- `Windows/src/PhoneKey.Infrastructure/Configuration/ServiceCollectionExtensions.cs`
- `Windows/src/PhoneKey.Infrastructure/Internet/InternetConnectionManager.cs`
- `Windows/src/PhoneKey.Infrastructure/Internet/PhoneKeyWebSocketClient.cs`
- `Windows/src/PhoneKey.Infrastructure/Ipc/BackgroundAuthenticationCoordinator.cs`
- `Windows/src/PhoneKey.Infrastructure/Storage/AppDataPaths.cs`
- `Windows/src/PhoneKey.Infrastructure/Storage/JsonSettingsStore.cs`
- `Windows/src/PhoneKey.Service/Program.cs`
- `Windows/src/PhoneKey.Service/Workers/PhoneKeyBackgroundWorker.cs`

### Backend (`Server/`)
**Newly Created (1 file):**
- `Server/tests/phase08bLockedCommunication.test.ts`

**Modified (7 files):**
- `Server/src/app.ts`
- `Server/src/authentication/authRelayService.ts`
- `Server/src/controllers/apiControllers.ts`
- `Server/src/devices/deviceService.ts`
- `Server/src/models/protocol.ts`
- `Server/src/validation/schemas.ts`
- `Server/src/websocket/wsHub.ts`

### Android (`Android/`)
**Newly Created (2 files):**
- `Android/app/src/main/java/com/nuranova/phonekey/model/WindowsSessionState.java`
- `Android/app/src/test/java/com/nuranova/phonekey/network/Phase08BLockedWindowsAuthTest.java`

**Modified (11 files):**
- `Android/app/src/main/java/com/nuranova/phonekey/model/PairedComputer.java`
- `Android/app/src/main/java/com/nuranova/phonekey/network/PhoneKeyApiClient.java`
- `Android/app/src/main/java/com/nuranova/phonekey/network/PhoneKeyConnectionManager.java`
- `Android/app/src/main/java/com/nuranova/phonekey/network/PhoneKeyWebSocketClient.java`
- `Android/app/src/main/java/com/nuranova/phonekey/protocol/ProtocolConstants.java`
- `Android/app/src/main/java/com/nuranova/phonekey/ui/AuthenticationFragment.java`
- `Android/app/src/main/java/com/nuranova/phonekey/ui/ComputersFragment.java`
- `Android/app/src/main/java/com/nuranova/phonekey/ui/DashboardFragment.java`
- `Android/app/src/main/res/layout/fragment_authentication.xml`
- `Android/app/src/main/res/layout/fragment_dashboard.xml`
- `Android/app/src/main/res/layout/item_computer_card.xml`

### PowerShell Scripts & Documentation (`scripts/`, root)
**Newly Created (5 files):**
- `scripts/install-phonekey-service.ps1`
- `scripts/start-phonekey-service.ps1`
- `scripts/stop-phonekey-service.ps1`
- `scripts/uninstall-phonekey-service.ps1`
- `PHASE08B_IMPLEMENTATION_REPORT.md`

**Modified (2 files):**
- `scripts/start-phonekey-wifi.ps1`
- `scripts/stop-phonekey.ps1`

---

## 4. Built Artifacts

All updated components compiled cleanly with zero errors:

| Component | Artifact Relative Path | Size | Build Status |
| :--- | :--- | ---: | :--- |
| Android Debug APK | `Android/app/build/outputs/apk/debug/app-debug.apk` | 9,243,261 bytes | Passed (`assembleDebug`) |
| Windows Desktop App (Release) | `Windows/src/PhoneKey.App/bin/Release/net10.0-windows10.0.19041.0/PhoneKey.exe` | 175,616 bytes | Passed (0 warnings, 0 errors) |
| Windows Service (Release) | `Windows/src/PhoneKey.Service/bin/Release/net10.0-windows10.0.19041.0/PhoneKey.Service.exe` | 162,816 bytes | Passed (0 warnings, 0 errors) |
| Backend Server (`dist/`) | `Server/dist/server.js` | 789 bytes (entry) | Passed (`typecheck`, `build`, `lint`) |

---

## 5. Automated Test & Validation Results

### Summary Across All Stacks

| Suite | Command Executed | Result |
| :--- | :--- | :--- |
| **Windows (.NET 10 xUnit)** | `dotnet test Windows\tests\PhoneKey.Core.Tests\PhoneKey.Core.Tests.csproj -c Release --no-build --nologo` | **102 / 102 Passed** (0 failed, 0 skipped; +7 new Phase 08B tests) |
| **Backend (Vitest)** | `npm --prefix Server test` | **28 / 28 Passed** across 8 test files (0 failed; +1 new Phase 08B E2E suite) |
| **Backend Static Checks** | `npm --prefix Server run typecheck`, `build`, `lint` | **Passed** (0 errors, 0 lint warnings) |
| **Android (JUnit)** | `.\Android\gradlew.bat -p Android testDebugUnitTest assembleDebug --no-daemon --offline` | **62 / 62 Active Passed** (0 failed, 2 opt-in live-server tests skipped; 12 test suites) |
| **Native C++ Prototype** | `.\Windows\src\PhoneKey.CredentialProvider\build\x64\PhoneKey.CredentialProvider.Tests.exe` | **37 / 37 Passed** |
| **PowerShell 5.1 AST + ASCII** | `[System.Management.Automation.Language.Parser]::ParseFile(...)` on all 6 `.ps1` scripts | **6 / 6 Clean** (0 parse errors, 0 non-ASCII bytes) |
| **Safety Invariants Check** | Registry & System32 inspection | `CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False` |
| **Total Active Tests/Assertions** | All suites combined | **229 / 229 Passed (0 Failed)** |

### Requirement-to-Test Traceability Matrix (All 10 Required Scenarios)

| # | Required Phase 08B Test Scenario | Automated Test Coverage | Status |
| :---: | :--- | :--- | :--- |
| 1 | Windows session-state detection (`Locked`, `Unlocked`, `Disconnected`, `Unknown`) | `Phase08BLockedCommunicationTests.WindowsSessionStateMonitor_DetectsLockedUnlockedDisconnectedUnknownAndForwardsEvents`; `phase08bLockedCommunication.test.ts`; `Phase08BLockedWindowsAuthTest.receivesLiveWindowsSessionStatesAndCompletesPhoneInitiatedLockedAuth` | Passed |
| 2 | Phone-initiated authentication | `Phase08BLockedCommunicationTests.PhoneInitiatedLockedAuth_ValidSignatureAccepted_RecordsLockedNotice`; `phase08bLockedCommunication.test.ts`; `Phase08BLockedWindowsAuthTest.receivesLiveWindowsSessionStatesAndCompletesPhoneInitiatedLockedAuth` | Passed |
| 3 | Valid signature acceptance (`PhoneKey authorization verified — Windows remains locked.`) | `Phase08BLockedCommunicationTests.PhoneInitiatedLockedAuth_ValidSignatureAccepted_RecordsLockedNotice`; `Phase08BLockedWindowsAuthTest.receivesLiveWindowsSessionStatesAndCompletesPhoneInitiatedLockedAuth` | Passed |
| 4 | Invalid signature rejection | `Phase08BLockedCommunicationTests.PhoneInitiatedLockedAuth_RejectsInvalidSignatureUnpairedExpiredAndReplay` (plus `AuthenticationEngineTests`) | Passed |
| 5 | Unpaired device rejection | `Phase08BLockedCommunicationTests.PhoneInitiatedLockedAuth_RejectsInvalidSignatureUnpairedExpiredAndReplay`; `phase08bLockedCommunication.test.ts` (`DEVICES_NOT_PAIRED`); `Phase08BLockedWindowsAuthTest.rejectsUnpairedComputerAndHandlesCancellationAndBackendRestartSessionRecovery` | Passed |
| 6 | Expired challenge rejection | `Phase08BLockedCommunicationTests.PhoneInitiatedLockedAuth_RejectsInvalidSignatureUnpairedExpiredAndReplay` (plus `Phase06SecurityRegressionTests`) | Passed |
| 7 | Replay attack rejection | `Phase08BLockedCommunicationTests.PhoneInitiatedLockedAuth_RejectsInvalidSignatureUnpairedExpiredAndReplay`; `websocketRelay.test.ts` | Passed |
| 8 | Authentication cancellation | `Phase08BLockedCommunicationTests.PhoneInitiatedLockedAuth_CancellationClearsActiveChallengeAndRecordsActivity`; `Phase08BLockedWindowsAuthTest.rejectsUnpairedComputerAndHandlesCancellationAndBackendRestartSessionRecovery` | Passed |
| 9 | Backend restart recovery | `Phase08BLockedCommunicationTests.BackendRestartRecovery_ReconnectsAndRepublishesWindowsSessionState`; `Phase08BLockedWindowsAuthTest.rejectsUnpairedComputerAndHandlesCancellationAndBackendRestartSessionRecovery` | Passed |
| 10 | Service operation independent of desktop app & duplicate prevention | `Phase08BLockedCommunicationTests.BackgroundService_OperatesWithoutDesktopApp_PublishesLockedState_AndBlocksDuplicates` (`SingleInstanceServiceGuard` + `PhoneKeyBackgroundWorker` + `BackgroundAuthenticationCoordinator`) | Passed |

---

## 6. Installation, Service Management, and Execution Commands

Run all commands from the `Remote unlock` repository root in Windows PowerShell 5.1 or PowerShell 7+.

### A. Update Android App on Samsung Galaxy S21 FE (Preserves Existing Keys, Pairings, and TLS Pin)
Connect USB briefly only to install the updated APK (`-r` preserves existing Android Keystore keys and pairings), then disconnect USB:

```powershell
adb install -r Android\app\build\outputs\apk\debug\app-debug.apk
```

### B. Standard Local Wi-Fi Startup (Console Background Service + Backend + Desktop UI)
Works without Administrator elevation; if `PhoneKeyBackgroundService` is installed, automatically avoids launching a duplicate console service:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start-phonekey-wifi.ps1
```

Stop the local stack safely:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\stop-phonekey.ps1
```

### C. Optional Native Windows Service Mode (Least-Privilege `PhoneKeyBackgroundService`)
Install the native Windows Service under your own least-privilege Windows user account (run from an **elevated Administrator PowerShell** prompt; prompts securely via `Get-Credential` for Windows SCM service logon):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\install-phonekey-service.ps1 -StartupType Manual -StartAfterInstall
```

Start or stop the installed Windows Service:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start-phonekey-service.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\stop-phonekey-service.ps1
```

Uninstall the Windows Service (preserves all keys, pairings, settings, and SQLite data):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall-phonekey-service.ps1
```

### D. Optional Headless Startup (Without Opening Desktop WPF Window)
Start backend + background service only (or use installed Windows Service + backend):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\start-phonekey-wifi.ps1 -NoDesktop
```

---

## 7. Manual End-to-End Testing Checklist (Pending Physical Verification)

> **Status:** Pending manual execution on your Lenovo V14 (Windows 11 Home 25H2 x64) and physical Samsung Galaxy S21 FE.

1. **Install the updated Android APK** (`adb install -r Android\app\build\outputs\apk\debug\app-debug.apk`), then **disconnect the USB cable**.
2. **Start the PhoneKey system** on Windows using `scripts\start-phonekey-wifi.ps1` (or with `PhoneKeyBackgroundService` running via `scripts\start-phonekey-service.ps1` plus the local Wi-Fi backend). Optionally close the WPF desktop window to verify headless service operation.
3. **Connect Android through local Wi-Fi:** Open PhoneKey on the Samsung Galaxy S21 FE and confirm automatic connection reaches `Connected & Authenticated` over `Local Wi-Fi HTTPS/WSS (SPKI Pin Verified)`, and the **Paired Computers** card shows your computer as **Online** and **Unlocked**.
4. **Lock Windows:** Press `Win + L` on the laptop (leave the laptop awake on the Windows lock screen).
5. **Observe locked status on Android:** On the Samsung Galaxy S21 FE, confirm the paired computer card updates its Windows session badge to **Windows Locked** while remaining **Online**.
6. **Select the paired computer** in PhoneKey (Dashboard **Paired Computers** card, **Computers** tab, or **Auth** tab).
7. **Press `Authenticate PC`.** Confirm the native Android `BiometricPrompt` appears displaying your target PC name, `Locked` session state, and `WORKSTATION_UNLOCK` purpose.
8. **Complete fingerprint verification** on the Samsung Galaxy S21 FE.
9. **Confirm verified locked result:** Confirm Android displays **`PhoneKey authorization verified — Windows remains locked.`** and confirm **Windows remains locked** on the lock screen (no bypass or automatic sign-in occurs).
10. **Sign in normally and inspect logs:** Unlock Windows using your normal Windows Hello PIN/password, open PhoneKey Desktop (or inspect `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\activity-history.json` and `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\Logs\`), and verify the timestamped entry: `PhoneKey authorization verified — Windows remains locked.`

---

## 8. Supported Windows Authentication Integration Options for a Standalone Windows 11 Home Computer Using a Microsoft Account

Because this target machine is a **standalone (non-domain-joined, non-Entra-joined) Windows 11 Home 25H2 x64 computer using a consumer Microsoft Account (MSA)**, it is critical to distinguish Microsoft-supported authentication mechanisms from unsupported or prohibited approaches.

### A. Technically Feasible & Microsoft-Supported Options

| Option | Compatibility with Windows 11 Home + Consumer MSA | Security Posture | Notes / Practical Implications |
| :--- | :--- | :--- | :--- |
| **1. Windows Hello (Local Biometric / PIN)** | **Fully Supported** (Built-in) | TPM 2.0-backed asymmetric credentials (`CloudAP` + `NGC`) | Primary Microsoft-supported passwordless sign-in on Windows 11 Home. Cannot be programmatically triggered by third-party remote apps. |
| **2. External FIDO2 / WebAuthn Security Key (CTAP2 over USB / NFC / BLE)** | **Supported for Microsoft Account web/passkey flows**; *native Windows desktop lock-screen FIDO2 sign-in requires Microsoft Entra ID (Azure AD) + Windows 11 Pro/Enterprise* | Hardware-backed public-key challenge-response; phishing-resistant | Microsoft documents FIDO2 security key *Windows sign-in* exclusively for **Microsoft Entra ID** joined/hybrid devices (Pro/Enterprise), **not** standalone consumer Windows 11 Home MSA lock screens. |
| **3. PhoneKey Cryptographic Authorization Service (Current Phase 08B Architecture)** | **Fully Supported** on Windows 11 Home | Independent ECDSA P-256 + Android Keystore biometric signing; `windowsUnlockAuthority=false` | Provides genuine remote biometric-backed cryptographic authorization, audit logging, and ACL-hardened IPC while Windows is locked, without tampering with Windows sign-in security. Suitable for secondary authorization approvals, session telemetry, or enterprise upgrade migration. |
| **4. Upgrade Path: Windows 11 Pro/Enterprise + Microsoft Entra ID or On-Premises Active Directory** | Requires OS upgrade + Identity Provider | Fully supported Microsoft enterprise credential architecture | Unlocks Microsoft-supported lock-screen mechanisms: **FIDO2 Security Key Windows Sign-In**, **Web Sign-In / Temporary Access Pass**, and **Certificate/Smart-Card (PKINIT/Kerberos) Credential Provider V2** flows. |

### B. Unsupported, Deprecated, or Strictly Prohibited Approaches

| Approach | Status on Standalone Windows 11 Home + Consumer MSA | Why Unsupported / Prohibited |
| :--- | :--- | :--- |
| **Custom Passwordless Credential Provider V2 (without stored password/PIN)** | **Unsupported** | A Windows Credential Provider V2 (`ICredentialProvider` / `ICredentialProviderCredential2`) is only a **LogonUI presentation & serialization layer**; it must serialize a credential (`KERB_INTERACTIVE_UNLOCK_LOGON` or `CloudAP` buffer) accepted by an underlying Windows authentication package. Consumer `CloudAP` on standalone Windows 11 Home does **not** accept arbitrary third-party asymmetric signatures or custom tokens to unlock an MSA session. |
| **Windows Hello Companion Device Framework (CDF)** | **Deprecated & Removed** | Microsoft deprecated and removed the Windows 10 Companion Device Framework (`Windows.Security.Authentication.Identity.Provider`) in modern Windows 10/11 builds. |
| **Credential Provider Storing/Replaying User Password or PIN** | **Strictly Prohibited** | Storing or caching a Windows password/PIN (even encrypted) so a background service or Credential Provider can replay it turns a remote factor into a password vault and violates PhoneKey's zero-password-storage security model. |
| **Simulating Keyboard Input / UI Automation on Winlogon Secure Desktop** | **Strictly Prohibited & Blocked** | Winlogon runs on an isolated Secure Desktop specifically to block synthetic input (`SendInput`); attempting to bypass it compromises OS security. |
| **Custom LSA Authentication Package / Modifying LSASS / Disabling LSA Protection (PPL) or Windows Hello** | **Strictly Prohibited** | Weakens Windows kernel/LSA integrity protections, breaks Microsoft account `CloudAP` trust guarantees, and introduces severe host privilege-escalation risks. |

### Architectural Conclusion
On a **standalone Windows 11 Home computer using a consumer Microsoft Account**, Microsoft provides **no supported API** for a third-party mobile app to cryptographically unlock the Windows lock screen without storing/replaying a Windows password or PIN. Keeping PhoneKey's native C++ Credential Provider prototype unregistered and recording verified authorizations as **`PhoneKey authorization verified — Windows remains locked.`** is the only honest, secure, and Microsoft-compliant design for this OS/account combination.

---

## 9. Known Limitations

1. **No Actual Windows Unlocking:** By design and OS security policy (`windowsUnlockAuthority=false`, `WindowsUnlockImplemented=false`), Windows remains locked after PhoneKey verifies a smartphone fingerprint signature.
2. **Android Screen-Off Background Connectivity Deferred:** As explicitly scoped for Phase 08B, Android screen-off / Doze / Samsung sleeping-app background connectivity improvements are deferred. Open PhoneKey on Android before pressing `Authenticate PC`.
3. **Local Backend Process Lifecycle:** The self-hosted Node.js local Wi-Fi backend (`Server/dist/server.js`) currently runs as a background process launched by `scripts/start-phonekey-wifi.ps1`. It remains active while the PC is locked and awake, but if the PC enters sleep/hibernation or reboots, the local stack must be started again (the backend and Android/Windows clients recover automatically if the backend restarts).
4. **Windows Service Account Credential Rotation:** If you opt into native Windows Service hosting (`scripts/install-phonekey-service.ps1`) and later change your Windows account password, re-run `scripts/install-phonekey-service.ps1` (or update the service logon password in `services.msc`) so Windows SCM can start `PhoneKeyBackgroundService`.
5. **Remote Desktop / Fast User Switching:** `WindowsSessionStateMonitor` monitors the active physical console session (`WTSGetActiveConsoleSessionId`). When no physical console session is active, it reports `Disconnected`.

---

## 10. Rollback Instructions

All rollback steps preserve your existing Windows CNG keys, Android Keystore keys, trusted pairings, TLS certificate pins, and SQLite database.

### 1. Remove Native Windows Service (If Installed)
Run from an elevated Administrator PowerShell prompt:
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\uninstall-phonekey-service.ps1
```

### 2. Stop Running PhoneKey Stack
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\stop-phonekey.ps1
```

### 3. Revert Phase 08B Source Changes (Optional, If Rolling Back to Phase 08A.1)
If Phase 08B changes have not yet been committed, you can restore the repository working tree to the prior Phase 08A.1 commit (`ecf8039`) without touching `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey` or `Server\prisma\dev.db`:
```powershell
git checkout -- Android Server Windows scripts
Remove-Item -Force -ErrorAction SilentlyContinue scripts\install-phonekey-service.ps1, scripts\start-phonekey-service.ps1, scripts\stop-phonekey-service.ps1, scripts\uninstall-phonekey-service.ps1
```
Then rebuild Windows (`dotnet build Windows\PhoneKey.Windows.sln -c Release`), Backend (`npm --prefix Server run build`), and Android (`.\Android\gradlew.bat -p Android assembleDebug`), and reinstall the APK with `adb install -r`.
