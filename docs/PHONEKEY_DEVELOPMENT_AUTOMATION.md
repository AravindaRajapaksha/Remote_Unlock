# PhoneKey Development Automation & Multi-Computer Workflow

**Product:** PhoneKey — *Your Phone. Your Key.* (Nuranova Solutions)  
**Supported Dev Hosts:** Multiple legitimate Windows 11 x64 workstations synchronized via GitHub (`origin/main`) — currently **Office Computer (`RUSALA_SM02`, Windows 11 Home 25H2)** and **Personal Laptop (`SHEHAN`, Lenovo V14, Windows 11 Pro 24H2)**, plus any future workstation.  
**Supported Shells:** Windows PowerShell 5.1 & PowerShell 7+ (all scripts strictly 7-bit ASCII, dynamic path discovery).  
**Target Smartphone:** Samsung Galaxy S21 FE (`SM-G990B2`, `com.nuranova.phonekey`, User 0; supports multiple paired Windows computers concurrently).

---

## 1. Permanent Multi-Computer Development Workflow

PhoneKey is developed and tested across multiple computers using **GitHub** (`origin/main`) as the shared source of truth for code, tests, scripts, and documentation. **Neither workstation replaces the other**, and **no script or workflow may ever assume the current host is `RUSALA_SM02`** or hardcode computer names, usernames, drive letters, workspace locations, or LAN IP addresses.

### Mandatory Session Startup Checklist (Every Computer, Every Session)

Run the dynamic session startup detector first:

```powershell
.\scripts\phonekey-env-check.ps1          # Read-only local + Git + security check
.\scripts\phonekey-env-check.ps1 -Fetch   # Also fetches remote refs (non-destructive)
```

Every session automatically verifies and reports:
1. **Current computer & hardware identity:** Computer name, hardware model, Windows edition (`Home` vs. `Pro`), version/build, active user SID, and principal source (`MicrosoftAccount` vs. `Local`).
2. **Dynamic workspace root:** Resolved automatically from script/repository root (`Get-PhoneKeyRepoRoot`).
3. **Git state & remote synchronization:** Current branch, `HEAD` commit, remote tracking (`ahead`/`behind` vs. `origin/main`), and dirty working-tree guard **before** pulling.
4. **Installed toolchains & build artifacts:** `dotnet`, `node`, `npm`, `java`, `adb` (auto-discovered across `ANDROID_HOME`, `ANDROID_SDK_ROOT`, `Android/local.properties`, `%LOCALAPPDATA%\Android\Sdk`, `PATH`), MSVC `cl.exe`, compiled `Windows` Release binaries, `Server/node_modules`, `Server/dist/server.js`, and Native C++ test binary.
5. **Local host-specific PhoneKey runtime state:** `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey`, `%ProgramData%\NuranovaSolutions\PhoneKey`, `%ProgramFiles%\NuranovaSolutions\PhoneKey`, `Server\prisma\phonekey.db`, `Server\data\local-tls`, Windows Service `PhoneKeyBackgroundService` status, Windows Firewall rules, LAN IPv4 adapters, and connected Android ADB device.
6. **Machine-specific OS security restrictions:**
   - **Smart App Control** (`HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy\VerifiedAndReputablePolicyState`: `0=Off`, `1=On/Enforced`, `2=Evaluation`) — immediately flags if unsigned locally compiled `.NET` binaries will be blocked (`0x800711C7`).
   - **Device Guard / VBS / UMCI / KMCI (HVCI)** (`Win32_DeviceGuard`).
   - **LSA Protection** (`RunAsPPL`, `RunAsPPLBoot`).
   - **Developer Mode**, **Hyper-V / Virtualization**, **App Control for Business (`ConfigCI`)**, and **Bluetooth** hardware availability.
   - **Non-negotiable invariants:** `CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`, `windowsUnlockAuthority=false`, `WindowsUnlockImplemented=false`.
7. **Capability matrix:** Explicitly lists which builds, unit tests, live services, and physical device tests are **AVAILABLE** vs. **BLOCKED** on the current computer.

---

## 2. GitHub Synchronization & Local Data Isolation Rules

| Category | Shared via GitHub (`origin/main`)? | Local-Only (Strictly Gitignored)? | Rules |
| :--- | :---: | :---: | :--- |
| Source code (`Android/`, `Windows/`, `Server/src/`), automated tests, PowerShell scripts (`scripts/`), and docs (`docs/`, `AGENTS.md`) | **YES** | No | Always inspect `git status --short` before pulling. Preserve uncommitted changes; never force-push (`--force`) or discard local work. Commit/push only when explicitly approved. |
| Private cryptographic keys (`*.key`, `*.pem`, `*.pfx`, `*.p12`, `*.jks`, `*.keystore`, Windows CNG keys) | **NEVER** | **YES** | Each Windows workstation generates and protects its own distinct non-exportable CNG identity. **Never copy or recreate one computer's private cryptographic identity onto another computer.** |
| Local TLS private keys & cert state (`Server/data/local-tls/`, `%ProgramData%\...\backend\local-tls\`) | **NEVER** | **YES** | Each workstation generates its own self-signed ECDSA P-256 LAN TLS identity and SPKI pin. |
| Session tokens & DPAPI blobs (`*.dpapi`, `*.secret`, `.env*`) | **NEVER** | **YES** | Excluded globally in root `.gitignore` and `Server/.gitignore`. |
| Local SQLite databases (`*.db`, `*.db-wal`, `*.db-shm`, `*.db-journal`, `*.sqlite*`) | **NEVER** | **YES** | Each computer maintains its own local SQLite database (`Server/prisma/phonekey.db` for Console Mode; `%ProgramData%\...\backend\prisma\phonekey.db` for Session 0 Service Mode). |
| Personal settings, trusted device stores & machine auth metadata (`settings.json`, `windows-identity.json`, `trusted-devices.json`, `service-config.json`, `migration-manifest.json`, `activity-history.json`, `laptop-id.txt`) | **NEVER** | **YES** | Stored outside the repo in `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey` or ACL-hardened `%ProgramData%\NuranovaSolutions\PhoneKey` (and also gitignored if ever copied). |
| Global progress vs. per-host validation status | **YES** (in `docs/`) | N/A | Always track **Global Implementation Status** separately from **Office Computer (`RUSALA_SM02`) Validation Status** and **Personal Laptop (`SHEHAN`) Validation Status** so verifying on one machine never invalidates verified results on another. |

### Local Runtime State Protection & Recovery Policy (Preventing Backend State Loss)

GitHub synchronization (`git pull` / re-cloning) tracks **source code only** — it never stores `Server/prisma/phonekey.db`, `Server/data/local-tls/`, or `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey`. Deleting or replacing a local workspace folder without preserving those gitignored files destroys that workstation's SQLite `DeviceLink` table and Local TLS private key/SPKI identity.

1. **Mandatory Pre-Replacement Inventory & Secure Local Backup (Outside GitHub):**
   - Before deleting, moving, or re-cloning a workspace, stop PhoneKey (`.\scripts\stop-phonekey.ps1`) and copy local runtime state into an ACL-restricted backup folder **outside any Git repository**:
     - Target root: `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey-Backups\<YYYY-MM-DD-reason-HOST>\`
     - Harden ACL (`icacls <backupRoot> /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" /grant:r "*S-1-5-32-544:(OI)(CI)F" /grant:r "*<ownerSid>:(OI)(CI)F"`).
     - Inventory & copy: `Server\prisma\phonekey.db` (plus `-wal`/`-shm` if present), `Server\data\local-tls\server-key.pem`, `server-cert.pem`, `server-identity.json`, and `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\*` (plus a non-secret `backup-manifest.json` recording original `ServerId` and `PinnedSpkiSha256`; **never** export non-exportable Windows CNG private keys).
2. **Missing Backend State Detection (`phonekey-env-check.ps1`):**
   - If `phonekey-env-check.ps1` reports `LocalUserData Exists=True` (existing identity & pinned SPKI) while `WorkspaceDB=False` or `WorkspaceTLS=False` (and `WinService=Not Installed`), treat this as **missing local backend state** rather than a fresh workstation.
   - Search prior local workspace folders and `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey-Backups\` first. If found, verify the recovered `server-cert.pem` SPKI matches `%LOCALAPPDATA%\settings.json` and run SQLite `PRAGMA integrity_check` before restoring cleanly.
3. **Explicit Recovery Approval & Pairing Consistency:**
   - If original backend files cannot be recovered locally, **stop and request explicit user approval** before running `db:init` or `cert:local` to generate replacement state.
   - On approved replacement: back up `%LOCALAPPDATA%` first, preserve Windows CNG & Android Keystore keys and historical trusted-device records, never fabricate SQLite `DeviceLink` rows, require explicit user approval for the replacement TLS SPKI pin on Windows & Android, and complete explicit secure QR re-pairing.

### Fresh Workstation Initialization Sequence (When Onboarding a New PC)
1. Clone from GitHub and run `.\scripts\phonekey-env-check.ps1`.
2. Confirm no OS execution policy (such as Smart App Control in Enforcement mode without an App Control for Business policy / trusted signing) blocks local `.NET` binaries.
3. Install dependencies and compile:
   - `npm --prefix Server ci && npm --prefix Server run prisma:generate && npm --prefix Server run build`
   - `dotnet build Windows\PhoneKey.Windows.sln -c Release -tl:off -m:1 /nr:false /p:UseSharedCompilation=false /p:CopyRetryCount=1`
4. Start Console Mode (`.\scripts\start-phonekey-wifi.ps1`) to initialize a **new distinct Windows CNG identity**, local SQLite database (`Server/prisma/phonekey.db`), and local ECDSA P-256 TLS certificate + SPKI pin.
5. Enroll Local Wi-Fi QR and pair with the Android phone via explicit physical QR scan + user approval (preserving all existing pairings to other computers on the Android phone).
6. Validate unlocked fingerprint authentication and locked-Windows (`Win + L`) communication in Console Mode before installing `PhoneKeyBackgroundService` (so zero-loss rollback to Console Mode is established first).

---

## 3. Permanent Agent Configuration

Future Antigravity / AI engineering sessions automatically discover and follow:

- **[`AGENTS.md`](../AGENTS.md)** (repository root — automatically loaded hierarchically by Antigravity)
- **[`.agents/rules/phonekey-workspace.md`](../.agents/rules/phonekey-workspace.md)** (workspace-scoped rules)

These files enforce running `scripts/phonekey-env-check.ps1` and reading `docs/PHONEKEY_CURRENT_CHECKPOINT_REPORT.md` first, checking Git state before pulling/editing, preserving uncommitted working code and cryptographic keys, automating builds/installs/diagnostics/tests, and interrupting the user only for genuine physical actions, administrator UAC approvals, or unresolved security policy decisions.

---

## 4. VS Code Tasks (`.vscode/tasks.json`)

Open **Terminal → Run Task...** (`Ctrl+Shift+P` → `Tasks: Run Task`) in VS Code to run any of the 15 configured workflows without touching Android Studio's Run button:

| VS Code Task Label | Underlying Script / Command | Purpose |
| :--- | :--- | :--- |
| `PhoneKey: Session Environment Check` | `scripts/phonekey-env-check.ps1` | Dynamically detects host, OS, Git sync, tools, local PhoneKey state, security restrictions (Smart App Control / RunAsPPL), and available tests |
| `Android: Build Debug APK` | `scripts/android-build.ps1 -Task assembleDebug` | Builds Debug APK via Gradle wrapper |
| `Android: Install Debug APK` | `scripts/android-install.ps1 -UserId 0` | Installs APK preserving app data & Android Keystore keys (`adb install -r --user 0`) |
| `Android: Launch PhoneKey` | `scripts/android-run.ps1 -UserId 0` | Wakes device and launches `com.nuranova.phonekey/.MainActivity` |
| `Android: Build, Install and Run` | `scripts/android-run.ps1 -Build -Install -UserId 0` | Full build → data-preserving install → launch cycle |
| `Android: Run Unit Tests` | `scripts/android-build.ps1 -Task testDebugUnitTest` | Runs all Android JVM unit tests |
| `Android: Run Connected Tests` | `scripts/android-build.ps1 -Task connectedDebugAndroidTest` | Runs instrumented tests on connected device |
| `Android: View Logcat` | `scripts/android-logs.ps1 -Lines 200` | Prints PID-scoped redacted logcat |
| `Android: Capture Screenshot` | `scripts/android-screenshot.ps1` | Captures binary PNG into gitignored `.phonekey-tmp/screenshots/` |
| `Android: Inspect Device` | `scripts/android-ui-inspect.ps1 -InspectDevice` | Lists users, Samsung Dual App check, package version, PID, Wi-Fi IP |
| `Android: Inspect UI Hierarchy` | `scripts/android-ui-inspect.ps1` | Dumps UI XML into `.phonekey-tmp/ui/` and prints controls with bounds |
| `PhoneKey: Start Full Development Stack` | `scripts/phonekey-dev.ps1 -Action start` | Starts Local Wi-Fi backend + single `PhoneKey.Service` + `PhoneKey.exe` |
| `PhoneKey: Stop Development Stack` | `scripts/phonekey-dev.ps1 -Action stop` | Safely stops Desktop, Service, and verified PhoneKey backend |
| `PhoneKey: Run Diagnostics` | `scripts/phonekey-diagnostics.ps1` | Non-destructive diagnostics across LAN, HTTPS health, Windows IPC, and ADB |
| `PhoneKey: Run Regression Tests` | `scripts/phonekey-test.ps1 -Suite All` | Runs Windows, Backend, Android, Native C++, and PowerShell 5.1 AST suites |

### VS Code Android Debugger Status (Honest Verification)
- **Android Interactive JDWP Debugger Extension:** Not configured in `.vscode/launch.json`. Build, install, launch, unit testing, redacted logcat, screenshot capture, and UI inspection all work directly from VS Code; use Android Studio if interactive Java JDWP breakpoint step-debugging on the phone is needed.

---

## 5. Reusable Automation Scripts (`scripts/`)

All scripts are strictly 7-bit ASCII, compatible with Windows PowerShell 5.1 and PowerShell 7+, discover the repository root and Android SDK/ADB automatically, and save temporary captures strictly under gitignored `.phonekey-tmp/`:

- `scripts/phonekey-env-check.ps1` — Multi-computer session startup detector (host/OS/workspace/Git/tools/local PhoneKey config/security restrictions/capability matrix).
- `scripts/android-common.ps1` — Shared SDK, ADB, serial discovery, and log secret redaction helpers.
- `scripts/android-build.ps1` — Gradle wrapper build and test runner.
- `scripts/android-install.ps1` — Data-preserving APK installer (`-r --user 0`; never uninstalls or clears data).
- `scripts/android-run.ps1` — Launches `com.nuranova.phonekey/.MainActivity` with optional `-Build -Install -ForceRestart`.
- `scripts/android-logs.ps1` — Redacted PID-scoped logcat viewer (`-Lines`, `-Follow`, `-Save`).
- `scripts/android-screenshot.ps1` — Binary PNG screenshot capture (`adb shell screencap` + `adb pull`).
- `scripts/android-ui-inspect.ps1` — Device profile inspection (`-InspectDevice`) and live UI XML control parser (`-Filter`, `-ShowAll`).
- `scripts/phonekey-diagnostics.ps1` — Full-stack read-only health check (LAN IP, pinned HTTPS health via workspace or `%ProgramData%\NuranovaSolutions\PhoneKeyPublic`, Windows processes/service, Named Pipe IPC `GET_STATUS`, Credential Provider safety check, ADB state).
- `scripts/phonekey-test.ps1` — Cross-stack test orchestrator (`-Suite All|Windows|Backend|Android|Cpp|Scripts`).
- `scripts/phonekey-dev.ps1` — Unified stack controller delegating to `start-phonekey-wifi.ps1`, `stop-phonekey.ps1`, `phonekey-diagnostics.ps1`, and `android-run.ps1`.
- **Phase 09A Hardened Session 0 Service Lifecycle Scripts:**
  - `scripts/install-phonekey-service.ps1` — Deploys an immutable administrator-owned runtime copy into `%ProgramFiles%\NuranovaSolutions\PhoneKey` (`SYSTEM:F`, `Administrators:F`, `NT SERVICE\PhoneKeyBackgroundService:RX`, `Users:RX` — zero standard-user write access), audits `node.exe` and runtime tamper-protection ACLs fail-closed, registers `PhoneKeyBackgroundService` under passwordless Virtual Service Account `NT SERVICE\PhoneKeyBackgroundService` (`Automatic`, `depend= Tcpip/Dnscache`, `sc failure` + `failureflag 1`), isolates mutable backend SQLite DB & `server-key.pem` inside ACL-hardened `%ProgramData%\NuranovaSolutions\PhoneKey\backend\`, mirrors only public non-secret files (`server-cert.pem`, `local-server-info.json`, `local-server.pid`) into `%ProgramData%\NuranovaSolutions\PhoneKeyPublic`, and preserves `%LOCALAPPDATA%` + workspace `Server\` untouched (`-DryRun` supported).
  - `scripts/status-phonekey-service.ps1` — Read-only SCM, `service-config.json`, `migration-manifest.json`, Program Files / `node.exe` tamper-protection ACL audit, Named Pipe IPC `service-status`, `%LOCALAPPDATA%` rollback readiness, and Credential Provider invariant audit.
  - `scripts/rollback-phonekey-service.ps1` — Verifies `%LOCALAPPDATA%` identity/CNG key/HMAC integrity first, removes Windows Service cleanly, preserves `%ProgramData%` and `%LOCALAPPDATA%` intact, and guards against launching Console Mode UI elevated (`-DryRun`, `-RestartConsoleMode`).
  - `scripts/start-phonekey-service.ps1` / `scripts/stop-phonekey-service.ps1` / `scripts/uninstall-phonekey-service.ps1` — Safe SCM start, stop, and uninstall preserving keys, pairings, and SQLite DB.
  - `PhoneKey.Cli` Phase 09A subcommands: `migrate-service`, `verify-rollback`, `service-status`, and `verify-acl`.
- Retained Local Wi-Fi Console Mode scripts: `start-phonekey-wifi.ps1`, `stop-phonekey.ps1`.
