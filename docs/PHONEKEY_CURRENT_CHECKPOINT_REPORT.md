# PhoneKey — Current Development Checkpoint Report

**Product:** PhoneKey — *Your Phone. Your Key.*  
**Developer:** Nuranova Solutions  
**Checkpoint Timestamp:** 2026-12-28 01:02 +05:30 (`2026-12-27T19:32Z`)  
**Shared Source of Truth:** GitHub `origin/main` (`https://github.com/AravindaRajapaksha/Remote_Unlock.git`), Base Commit `b68fa69` + Phase 09A pre-install hardening & multi-computer automation updates in working tree.  
**Active Development Workstations (Both Legitimate; Neither Replaces the Other):**
- **Office Computer (`RUSALA_SM02`):** Windows 11 Home 25H2 x64 (Build `26200.9974`, `PrincipalSource=MicrosoftAccount`, `RunAsPPL=2`, `Bluetooth unavailable`)
- **Personal Laptop (`SHEHAN`):** Lenovo V14 (`82C4`), Windows 11 Pro 24H2 x64 (Build `26100.9168`, `PrincipalSource=MicrosoftAccount`, `RunAsPPL=2`, `VBS=2`, `UMCI=2`, `KMCI/HVCI=2`, `Smart App Control=On`, Bluetooth present)
**Connected Smartphone:** Samsung Galaxy S21 FE (`SM-G990B2`, Android User 0, `com.nuranova.phonekey`)

> **Evidence Integrity & Multi-Computer Policy:** Always start every session by running `.\scripts\phonekey-env-check.ps1` dynamically (never assume `RUSALA_SM02`, never hardcode usernames, drive letters, paths, or IPs). **Global Implementation Status** is tracked strictly separately from **Office Computer (`RUSALA_SM02`)** and **Personal Laptop (`SHEHAN`)** validation statuses. No private keys, TLS private keys, session tokens, SQLite databases, or machine-specific secrets are ever committed or copied between computers.

---

## 1. Global Implementation Status (Shared via GitHub `origin/main`)

| Phase / Track | Global Status | Key Artifacts & Invariants |
| :--- | :---: | :--- |
| **Phase 08B (Locked Windows Communication, Consent Hardening & Autonomous Dev System)** | **FORMALLY CLOSED** (`df06db4`) | [`docs/PHONEKEY_PHASE08B_FINAL_VALIDATION_REPORT.md`](./PHONEKEY_PHASE08B_FINAL_VALIDATION_REPORT.md) |
| **Phase 09 Feasibility (Windows 11 Home & Windows 11 Pro Sign-In Reassessment)** | **COMPLETE** | [`docs/PHONEKEY_PHASE09_SIGNIN_FEASIBILITY_REPORT.md`](./PHONEKEY_PHASE09_SIGNIN_FEASIBILITY_REPORT.md) (§12 adds Windows 11 Pro `SHEHAN` reassessment), [`docs/PHONEKEY_WINDOWS_AUTHENTICATION_ARCHITECTURE.md`](./PHONEKEY_WINDOWS_AUTHENTICATION_ARCHITECTURE.md). Native custom-ECDSA unlock without paid/org cloud or password storage remains **`NO-GO`** on both Home and Pro (`RunAsPPL=2`, `CloudAP`, AD/Entra boundaries). Pro adds Hyper-V isolated VM prototyping and App Control for Business (WDAC). |
| **Phase 09A (Hardened Permanent Windows Background Service — `NT SERVICE\PhoneKeyBackgroundService`)** | **CODE, PRE-INSTALL HARDENING & MULTI-COMPUTER AUTOMATION COMPLETE — LIVE SCM VALIDATION PENDING** | [`docs/PHONEKEY_PHASE09A_IMPLEMENTATION_REPORT.md`](./PHONEKEY_PHASE09A_IMPLEMENTATION_REPORT.md). Added immutable `%ProgramFiles%\NuranovaSolutions\PhoneKey` deployment, `%ProgramData%\...\backend\` DB/TLS isolation, Win32 `RunAsClient` least-privilege Session 0 IPC inspection, hardened `sc.exe`/`icacls.exe`, `PhoneKey.Cli verify-acl`, loopback `127.0.0.1` resilience, `scripts/phonekey-env-check.ps1`, and updated `.gitignore`/`AGENTS.md`/`PHONEKEY_DEVELOPMENT_AUTOMATION.md`. |
| **Non-Negotiable Security Invariants** | **CONFIRMED INTACT ON BOTH HOSTS** | `windowsUnlockAuthority=false` · `WindowsUnlockImplemented=false` · `CP_Registered=False` · `CLSID_Registered=False` · `System32_Dll=False` (`{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}`) · `RunAsPPL=2` untouched · Zero password/PIN storage or replay. |

---

## 2. Office Computer Validation Status (`RUSALA_SM02` — Windows 11 Home 25H2)

*(Preserved verified results from commit `b68fa69` — NOT invalidated by `SHEHAN` work)*

- **Local Identity & Pairings (Local-Only):** `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey` active with `win_a0df4bf20cb4d14a` (User CNG key accessible) and `3` HMAC-verified smartphone pairings (`and_f6e33af6715646d0`, `and_10eb3df890f30213`, `and_0be7f02b9ca2f68f`).
- **Live Console Mode Stack:** **VERIFIED PASSED** (`Owner=True`, `WSAuth=True`, `WinSession=UNLOCKED`, Backend `HTTP 200`, `Ready For Rollback=True`).
- **Automated Regression Suites (`b68fa69`):** **VERIFIED PASSED (`265/265` active)** — Windows xUnit `119/119`, Backend Vitest `28/28`, Android JUnit `63/63` active (`2` opt-in skipped), Native C++ `37/37`, PowerShell AST/ASCII `18/18`.
- **Dry-Run Pre-Flight (`install-phonekey-service.ps1 -DryRun`, `rollback-phonekey-service.ps1 -DryRun`, `status-phonekey-service.ps1`):** **VERIFIED PASSED**.
- **Live Phase 09A SCM Installation & 19-Point Validation:** **AWAITING ADMIN APPROVAL** on `RUSALA_SM02` (after pulling the new pre-install hardening upgrades from `origin/main`).

---

## 3. Personal Laptop Validation Status (`SHEHAN` — Lenovo V14, Windows 11 Pro 24H2)

- **Host Profile (Dynamic Detection via `phonekey-env-check.ps1`):** `LENOVO 82C4`, `Windows 11 Pro 24H2` (`Build 26100.9168`), `SHEHAN\wwwar` (`MicrosoftAccount`), `RunAsPPL=2`, `VBS=2`, `UMCI=2`, `KMCI/HVCI=2`, **`Smart App Control = On / Enforced (1)`**, `HypervisorPresent=True`, `ConfigCI/SmartAppControl.xml=True`, `BluetoothDevices=31`, `WinService=Not Installed`.
- **Fresh Host State (Local-Only):** No `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey`, no `Server\prisma\phonekey.db`, no `Server\data\local-tls\` yet (treated cleanly as a separate fresh PhoneKey installation; never copying `RUSALA_SM02`'s private cryptographic identity).
- **Connected Android Device:** Samsung Galaxy S21 FE (`SM-G990B2`, ADB `RZCW91WH9BX`) connected via USB with `com.nuranova.phonekey` installed; Private Wi-Fi active (`10.50.118.113`).
- **Verification Results on `SHEHAN`:**
  - **Windows Release Build (`PhoneKey.Windows.sln`):** **VERIFIED PASSED** (`6/6` projects, `0` warnings, `0` errors).
  - **Backend (`Server` — `npm ci`, `prisma generate`, `tsc`, `typecheck`, `lint`, Vitest):** **VERIFIED PASSED (`28/28`)**.
  - **Android JUnit (`testDebugUnitTest`):** **VERIFIED PASSED (`63/63` active, `2` opt-in skipped, `0` failed)**.
  - **PowerShell 5.1 AST + 7-bit ASCII (`scripts/*.ps1`):** **VERIFIED PASSED (`19/19`)**.
  - **Native C++ Prototype Tests:** **UNAVAILABLE** (MSVC `cl.exe` not on default PATH; binary not built on `SHEHAN`).
  - **Windows xUnit (`dotnet test`), `PhoneKey.Cli.exe`, Console Mode Initialization, and Phase 09A Live SCM Validation (Items 1–19):** **BLOCKED BY WINDOWS SMART APP CONTROL (`0x800711C7`, Event ID `3077`/`3118`)** — unsigned locally compiled `.NET` DLLs cannot execute on `SHEHAN` until the user selects a supported Microsoft policy path below.

---

## 4. Pending User Decisions & Next Actions

1. **Smart App Control Execution Decision on `SHEHAN` (Required to Unblock Local `.NET` Execution, Console Mode Init & Phase 09A Live Testing):**
   - **Option 1 (Maximum Security, Free on Windows 11 Pro):** Deploy an official **App Control for Business (WDAC)** policy (`SmartAppControl.xml` / `DefaultWindows` base + supplemental policy trusting a local PhoneKey dev signing cert or admin-only path) so `UMCI=2` remains enforced while authorizing PhoneKey builds (requires Audit-mode test + Admin UAC approval).
   - **Option 2 (Simplest Official Free Dev Workflow):** User toggles Smart App Control **Off** in **Windows Security → App & browser control → Smart App Control settings** (reversible on updated Windows 11 24H2+ without reinstalling Windows; Defender AV, SmartScreen, `VBS=2`, `HVCI=2`, and `RunAsPPL=2` all remain enabled).
2. **Git Commit & Push Decision:** Working tree on `SHEHAN` holds verified Phase 09A pre-install security hardening fixes (`%ProgramFiles%` immutable runtime, `%ProgramData%` backend isolation, Win32 `RunAsClient` IPC, `sc.exe`/`icacls` fixes, regression tests) + permanent multi-computer workflow (`phonekey-env-check.ps1`, `.gitignore`, `AGENTS.md`, docs). Awaiting approval to commit/push now (so `RUSALA_SM02` can also pull these fixes) or hold until live Phase 09A 19-point validation completes.
3. **Live Phase 09A Execution Sequence Once `SHEHAN` Unblocks:** Initialize fresh Console Mode baseline on `SHEHAN` (new CNG identity, SQLite DB, Local TLS cert, QR pairing preserving existing Android pairings, fingerprint + locked-Windows verification) → run elevated UAC `install-phonekey-service.ps1` → execute all 19 Phase 09A validation checks (requesting explicit approval before reboot) → run full regression suite → commit & push.
