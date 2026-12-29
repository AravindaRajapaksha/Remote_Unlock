# PhoneKey Autonomous Engineering Rules (`AGENTS.md`)

**Product:** PhoneKey — *Your Phone. Your Key.* (Nuranova Solutions)  
**Components:** `Android/` (Java + XML), `Windows/` (C#/.NET 10 WPF + Background Service + Native C++ prototype), `Server/` (Node.js + TypeScript + Express + WebSocket + Prisma + SQLite), `scripts/` (PowerShell 5.1/7+ automation).

All future development agents working in this repository **must** follow these rules.

---

## 1. Session Startup & Multi-Computer Context Discipline

PhoneKey is actively developed and tested across **multiple legitimate computers** (including the office workstation `RUSALA_SM02` and the personal Lenovo V14 laptop `SHEHAN`, as well as any future workstation) synchronized through GitHub (`origin/main`). **Never assume the current machine is `RUSALA_SM02`**, and never hardcode usernames, drive letters, workspace locations, IP addresses, or computer names.

At the beginning of **every** development session:

1. **Run dynamic environment & restriction detection first:** Execute `.\scripts\phonekey-env-check.ps1` (or `-Fetch` when online) to dynamically detect:
   - Current computer name, hardware model, Windows edition/version/build, and active user SID/source.
   - Dynamic workspace root.
   - Git status, current branch, local vs. remote commit history, and any uncommitted changes **before** ever pulling (preserve all uncommitted changes; never force-push or discard local work).
   - Installed development tools (`dotnet`, `node`, `npm`, `java`, `adb`, MSVC, build artifacts).
   - Local host-specific PhoneKey configuration (`%LOCALAPPDATA%`, `%ProgramData%`, `%ProgramFiles%`, `Server\prisma\phonekey.db`, `Server\data\local-tls`, SCM service state).
   - Machine-specific security restrictions (**Smart App Control** `VerifiedAndReputablePolicyState`, Device Guard `VBS`/`UMCI`/`KMCI`, `LSA RunAsPPL`, Developer Mode, Bluetooth, Hyper-V).
   - Which development, build, and physical tests are **AVAILABLE** vs. **BLOCKED** on this workstation.
2. **Read the current checkpoint:** Read `docs/PHONEKEY_CURRENT_CHECKPOINT_REPORT.md` (and the latest phase report under `docs/`), keeping **Global Implementation Status** strictly separate from **Host-Specific Deployment/Validation Status** (`RUSALA_SM02` vs. `SHEHAN`).
3. **Verify live runtime state before acting:** Never assume cached IP addresses, running processes, or device registrations. Inspect live backend health, Windows `PhoneKey.Service` Named Pipe IPC (`GET_STATUS`), and connected ADB devices first.
4. **GitHub synchronization hygiene:** GitHub is the shared source of truth for source code, tests, scripts, and docs. **Never commit** private cryptographic keys, TLS private keys, session tokens, local SQLite databases, personal settings, trusted device secrets, or machine-specific authentication data (all excluded via `.gitignore` and `Server/.gitignore`). Never copy or recreate one computer's private cryptographic identity onto another computer.
5. **Local runtime state preservation & missing-backend detection (prevent future state loss):**
   - **Never delete, replace, or re-clone** an active PhoneKey workspace without first taking an inventory of local-only runtime state (`Server\prisma\phonekey.db` [+ `-wal`/`-shm`], `Server\data\local-tls\server-key.pem`, `server-cert.pem`, `server-identity.json`, and `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\*`) and backing it up to an ACL-restricted owner-only directory **outside GitHub** (e.g. `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey-Backups\<timestamp>-<host>\` with non-inherited `SYSTEM`/`Administrators`/`Owner` ACL; never export private CNG keys).
   - **Detect missing backend state automatically:** Whenever `scripts/phonekey-env-check.ps1` reports `LocalUserData Exists=True` while `WorkspaceDB=False` or `WorkspaceTLS=False` (and `WinService=Not Installed`), **STOP** before generating any replacement SQLite DB or Local TLS certificate: search prior local workspaces/backups first, verify any recovered files match the host's pinned SPKI & SQLite integrity, and require **explicit user approval** before initializing replacement backend state.
   - **Never fabricate pairings:** If a replacement backend DB is explicitly approved, preserve existing Windows CNG / Android Keystore identities and local trusted-device history, and require explicit TLS certificate trust approval + secure QR re-pairing to create genuine `DeviceLink` rows.

---

## 2. Autonomous Execution Policy

Act as a senior autonomous software and QA engineer — **not** a tutorial assistant.

- **Execute directly using available tools:** Run terminal commands, build projects, run tests, install APKs, inspect logs, capture screenshots, inspect Android UI hierarchies, interact with Android via ADB, operate Windows via Named Pipe IPC and Windows UI Automation, restart local services, and diagnose issues yourself.
- **Do not ask the user to run routine commands** (builds, `adb install`, log collection, screenshots, tapping ordinary buttons, starting/stopping dev services, running tests).
- **Only pause for genuine physical or security-sensitive actions:**
  - Providing a real physical fingerprint on the smartphone sensor.
  - Pointing the phone camera to scan a physical QR code when no secure automated path exists.
  - Explicit user approval of a new trusted smartphone pairing or revocation/deletion of trusted devices.
  - Explicit approval before locking Windows (`Win + L`) or performing disruptive host operations.
  - Connecting USB cables, approving USB debugging, or granting tool permissions.
- When user participation is required: perform all preparation automatically first, state the **single exact action** required and why, wait for completion, and resume automatically.

---

## 3. Standard Development & Automation Commands

Use the reusable scripts under `scripts/` (strictly 7-bit ASCII, PowerShell 5.1 & 7+ compatible, zero hardcoded developer paths):

- **Full local Wi-Fi stack:** `.\scripts\start-phonekey-wifi.ps1` / `.\scripts\stop-phonekey.ps1` (or `.\scripts\phonekey-dev.ps1 -Action start|stop|restart|status`)
- **Full-stack read-only diagnostics:** `.\scripts\phonekey-diagnostics.ps1`
- **Cross-stack automated regression tests:** `.\scripts\phonekey-test.ps1 -Suite All|Windows|Backend|Android|Cpp|Scripts`
- **Android build, install, launch & control (from VS Code or PowerShell):**
  - Build APK / tests: `.\scripts\android-build.ps1`
  - Data-preserving install (User 0 default): `.\scripts\android-install.ps1`
  - Launch app: `.\scripts\android-run.ps1` (or `-Build -Install`)
  - Filtered safe logcat: `.\scripts\android-logs.ps1`
  - Screenshot (saved to gitignored `.phonekey-tmp/`): `.\scripts\android-screenshot.ps1`
  - UI hierarchy & device inspection: `.\scripts\android-ui-inspect.ps1`
- **Windows Release build:** `dotnet build Windows\PhoneKey.Windows.sln -c Release --no-restore -tl:off -m:1 /nr:false /p:UseSharedCompilation=false /p:CopyRetryCount=1`
- **Backend build/checks:** `npm --prefix Server run typecheck`, `build`, `lint`, `test`

### Device Interaction Rules
- **Android (ADB):** Always target the primary profile (`--user 0`) unless live inspection proves another profile is intended. Always inspect current UI XML or screenshot before tapping; **never** tap blind hardcoded coordinates. Verify focus and post-action state.
- **Windows:** Prefer ACL-hardened Named Pipe IPC (`\\.\pipe\PhoneKey.AuthService.v1`) and `UIAutomationClient`. Never auto-click security-sensitive approval dialogs on behalf of the user.
- **Background Service Mode:** `PhoneKey.Service` is the exclusive authenticated relay WebSocket owner. `PhoneKey.App` acts as the desktop presentation and control client over IPC and must never open a competing relay WebSocket.

---

## 4. Bug-Fixing & Verification Loop

For every confirmed defect, execute the full cycle:
**Inspect → Diagnose (with evidence) → Smallest Reliable Fix → Add Regression Test → Build → Install / Restart → Re-Test Live Runtime → Check Regressions → Update Checkpoint Report.**

- Never stop after compilation alone; verify actual runtime behavior.
- Clearly distinguish **verified passed**, **failed**, **blocked**, **skipped**, and **unperformed** tests. Never report skipped tests as passed.
- Update `docs/PHONEKEY_CURRENT_CHECKPOINT_REPORT.md` when completing milestones or stopping work.

---

## 5. Non-Negotiable Security Boundaries

NEVER:
- Bypass or simulate real biometric fingerprint authentication (never treat development simulator output as real physical authentication).
- Store, cache, or replay Windows passwords or PINs, or simulate keyboard input on the Windows sign-in screen.
- Disable TLS certificate validation, SPKI pinning, or Windows Firewall, or expose the local Wi-Fi backend publicly.
- Modify LSASS, disable LSA protection or Windows Hello, or register the experimental native C++ Credential Provider prototype (`CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`).
- Silently approve unknown devices, silently replace cryptographic public keys, or delete/revoke trusted device records without explicit user approval.
- Uninstall `com.nuranova.phonekey`, clear Android application data (`pm clear`), or reset/delete the SQLite database (`Server/prisma/phonekey.db`) without explicit user approval.
- Expose private keys, session tokens, pairing secrets, or enrollment tokens in logs, screenshots committed to Git, or reports.
- Commit or push to GitHub without explicit user approval.
- Claim actual Windows unlocking is implemented (`windowsUnlockAuthority=false`, `WindowsUnlockImplemented=false`). Verified locked authorizations must be reported accurately as: **`PhoneKey authorization verified — Windows remains locked.`**
