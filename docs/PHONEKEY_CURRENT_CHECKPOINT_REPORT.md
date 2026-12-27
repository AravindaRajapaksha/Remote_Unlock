# PhoneKey — Current Development Checkpoint Report

**Product:** PhoneKey — *Your Phone. Your Key.*  
**Developer:** Nuranova Solutions  
**Checkpoint Timestamp:** 2026-12-28 03:22 +05:30 (`2026-12-27T21:52Z`)  
**Shared Source of Truth:** GitHub `origin/main` (`https://github.com/AravindaRajapaksha/Remote_Unlock.git`), Branch `main` (includes `f889baf` + `SHEHAN` disk-space audit, Smart App Control build verification, App Control/Hyper-V proposal, and dynamic `vswhere` C++ discovery).  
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

- **Host Profile (Dynamic Detection via `phonekey-env-check.ps1` & Read-Only Audit):** `LENOVO 82C4`, `Windows 11 Pro 24H2` (`Build 26100.9168`, `KB5121003` Oct 2026, `Microsoft.SecHealthUI 1000.29700.1004.0`), `SHEHAN\wwwar` (`MicrosoftAccount`), `19.8 GB` RAM, Disk Free: **`C:`=`4.16 GB` / `237.34 GB`**, **`E:`=`91.76 GB` / `650.00 GB`** (`Workspace=0.50 GB`, `E:\pagefile.sys=6.5 GB`), `RunAsPPL=2`, `VBS=2`, `UMCI=2`, `KMCI/HVCI=2`, **`Smart App Control = On / Enforced (1)`** (`SAC_PreviousState=2`, `AllowTelemetry=3`, Defender AV/RTP/TamperProtection all `True`), `hvhost=Running`, `Hyper-V` feature not enabled (`0` cmdlets), `ConfigCI/SmartAppControl.xml/CiTool.exe` present, `BluetoothDevices=31`, `MSVC cl.exe=Not Installed`, `WinService=Not Installed`.
- **Read-Only Disk-Space Recovery Audit (Zero Cleanup Performed):** Identified `~16.2 GB` of strictly safe re-downloadable dev/temp caches on `C:` (`npm-cache` `3.67 GB`, `uv\cache` `3.28 GB`, `.gradle\caches` `3.05 GB`, `VS Code CachedExtensionVSIXs/Cache/CachedData` `2.48 GB`, `pip\cache` `0.98 GB`, `SquirrelTemp` `0.72 GB`, `%TEMP%` `0.53 GB`, `CrashDumps` `0.32 GB`, `.nuget\packages` `0.28 GB`, Recycle Bin `0.07 GB`), plus optional non-personal items (`Android API 34 AVDs + system-images` `16.26 GB`, `hiberfil.sys` `7.92 GB`).
- **Smart App Control Re-Enablement Verification (`Build 26100.9168`):** Microsoft removed the clean-install requirement in 2026 cumulative updates (`KB507xxxx+`); `SHEHAN` meets all official prerequisites (`Build 26100.9168` / `KB5121003`, `SecHealthUI 1000.29700.1004.0`, `AllowTelemetry=3`, non-S-Mode, non-enterprise-managed). Final confirmation is a 1-second read-only UI check in **Windows Security → App & browser control → Smart App Control settings**.
- **Supported Dev Environment & App Control Proposal:** Full Hyper-V VM + scoped App Control for Business (WDAC) technical proposal, security implications, 5-gate VM test plan, online/`WinRE` recovery procedures, MSVC plan, and concise Requirements-Change Matrix documented in [`docs/PHONEKEY_SHEHAN_DEV_ENV_AND_APPCONTROL_PROPOSAL.md`](./PHONEKEY_SHEHAN_DEV_ENV_AND_APPCONTROL_PROPOSAL.md) (zero OS policies modified on physical laptop).
- **Fresh Host State (Local-Only):** No `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey`, no `Server\prisma\phonekey.db`, no `Server\data\local-tls\` yet (treated cleanly as a separate fresh PhoneKey installation; never copying `RUSALA_SM02`'s private cryptographic identity).
- **Connected Android Device:** Samsung Galaxy S21 FE (`SM-G990B2`, ADB `RZCW91WH9BX`) connected via USB with `com.nuranova.phonekey` installed; Private Wi-Fi active (`10.50.118.113`).
- **Verification Results on `SHEHAN`:**
  - **Windows Release Build (`PhoneKey.Windows.sln`):** **VERIFIED PASSED** (`6/6` projects, `0` warnings, `0` errors).
  - **Backend (`Server` — `npm ci`, `prisma generate`, `tsc`, `typecheck`, `lint`, Vitest):** **VERIFIED PASSED (`28/28`)**.
  - **Android JUnit (`testDebugUnitTest`):** **VERIFIED PASSED (`63/63` active, `2` opt-in skipped, `0` failed)**.
  - **PowerShell 5.1 AST + 7-bit ASCII (`scripts/*.ps1` + `build-prototype.ps1`):** **VERIFIED PASSED (`20/20`)**.
  - **Native C++ Prototype Tests:** **BLOCKED / UNAVAILABLE** (`0` MSVC `cl.exe` installs on `SHEHAN`; requires Visual Studio 2022 Build Tools + Windows 11 SDK and non-blocked execution environment).
  - **Windows xUnit (`dotnet test`), `PhoneKey.Cli.exe`, Console Mode Initialization (Steps 1–10), and Phase 09A Live SCM Validation (Items 1–19):** **BLOCKED BY WINDOWS SMART APP CONTROL (`0x800711C7`, Event ID `3077`/`3118`)** — host security kept 100% unchanged awaiting user decision on execution method.

---

## 4. Architectural Distinction & Pending User Decisions

### Three Strictly Separated Layers
1. **PhoneKey Cryptographic Authorization (`IMPLEMENTED & VERIFIED` in Phase 08B):** Real Android Keystore ECDSA P-256 fingerprint signing over SPKI-pinned Local Wi-Fi HTTPS/WSS (`windowsUnlockAuthority=false` — *"PhoneKey authorization verified — Windows remains locked"*).
2. **Permanent Background Service Operation (`PHASE 09A — CODE/HARDENING COMPLETE, LIVE VALIDATION PENDING/BLOCKED`):** Session 0 `NT SERVICE\PhoneKeyBackgroundService`, pre-logon Local Wi-Fi backend supervision, immutable `%ProgramFiles%` runtime, `%ProgramData%` isolation, and zero-loss Console Mode rollback.
3. **Actual Native Windows Authentication (`UNSUPPORTED UNDER CURRENT ZERO-CLOUD/CUSTOM-ECDSA CONSTRAINTS`):** Requires relaxing specific OS/identity constraints (see concise Requirements-Change Matrix in [`PHONEKEY_SHEHAN_DEV_ENV_AND_APPCONTROL_PROPOSAL.md §5`](./PHONEKEY_SHEHAN_DEV_ENV_AND_APPCONTROL_PROPOSAL.md#5-concise-requirements-change-matrix-for-actual-native-windows-unlocking)); `CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`, `RunAsPPL=2` untouched.

### Pending User Decisions on `SHEHAN`
1. **Execution Method for Locally Compiled PhoneKey Binaries:** Choose between (A) toggling Smart App Control **Off** directly in Windows Security (simplest free supported method; Defender AV/SmartScreen/VBS/HVCI/`RunAsPPL=2` stay ON; reversible on Build `26100.9168` once verified in UI), (B) testing a scoped App Control for Business (WDAC) policy inside an isolated Hyper-V VM first, or (C) running in an isolated Hyper-V VM without modifying host SAC.
2. **Optional Safe `C:` Disk Cleanup:** Approve clearing specific safe dev/temp caches (`npm-cache`, `uv\cache`, `VS Code CachedExtensionVSIXs`, `pip\cache`, `SquirrelTemp`, `%TEMP%`, `CrashDumps`, or relocating `.gradle`/`.nuget` to `E:`) if desired.
3. **Once Execution Unblocks on `SHEHAN`:** Run Windows xUnit tests → initialize fresh independent `SHEHAN` Console Mode identity, SQLite DB, Local TLS cert, and QR pairing (preserving all `RUSALA_SM02` and Android pairings) → validate unlocked & locked wireless fingerprint auth → continue Phase 09A permanent service validation.
