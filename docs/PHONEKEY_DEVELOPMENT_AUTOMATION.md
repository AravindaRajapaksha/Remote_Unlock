# PhoneKey Development Automation & VS Code Android Workflow

**Product:** PhoneKey — *Your Phone. Your Key.* (Nuranova Solutions)  
**Target OS:** Windows 11 Home 25H2 x64 · PowerShell 5.1 & PowerShell 7+  
**Target Smartphone:** Samsung Galaxy S21 FE (`SM-G990B2`, `com.nuranova.phonekey`, User 0)

---

## 1. Permanent Agent Configuration

Future Antigravity / AI engineering sessions automatically discover and follow:

- **[`AGENTS.md`](../AGENTS.md)** (repository root — automatically loaded hierarchically by Antigravity)
- **[`.agents/rules/phonekey-workspace.md`](../.agents/rules/phonekey-workspace.md)** (workspace-scoped rules)

These files enforce reading `docs/PHONEKEY_CURRENT_CHECKPOINT_REPORT.md` first, inspecting `git status`, preserving uncommitted working code and cryptographic keys, automating builds/installs/diagnostics/tests, and interrupting the user only for genuine physical or security-sensitive approvals.

---

## 2. VS Code Tasks (`.vscode/tasks.json`)

Open **Terminal → Run Task...** (`Ctrl+Shift+P` → `Tasks: Run Task`) in VS Code to run any of the 14 configured workflows without touching Android Studio's Run button (Android Studio may remain open solely for Device Mirroring):

| VS Code Task Label | Underlying Script / Command | Purpose |
| :--- | :--- | :--- |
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
- **Installed VS Code Extensions Verified:** `ms-dotnettools.csdevkit`, `ms-dotnettools.csharp`, `oracle.oracle-java`, `vscjava.vscode-gradle`.
- **Android Interactive JDWP Debugger Extension:** **Not installed** in VS Code. Therefore `.vscode/launch.json` was intentionally **not** populated with an unverified Android debugger configuration. Build, install, launch, unit testing, redacted logcat, screenshot capture, and UI inspection all work directly from VS Code; use Android Studio if interactive Java JDWP breakpoint step-debugging on the phone is needed.

---

## 3. Reusable Automation Scripts (`scripts/`)

All scripts are strictly 7-bit ASCII, compatible with Windows PowerShell 5.1 and PowerShell 7+, discover the repository root and Android SDK/ADB automatically (via `ANDROID_HOME`, `ANDROID_SDK_ROOT`, `Android/local.properties`, `%LOCALAPPDATA%\Android\Sdk`, and `PATH`), and save temporary captures strictly under gitignored `.phonekey-tmp/`:

- `scripts/android-common.ps1` — Shared SDK, ADB, serial discovery, and log secret redaction helpers.
- `scripts/android-build.ps1` — Gradle wrapper build and test runner.
- `scripts/android-install.ps1` — Data-preserving APK installer (`-r --user 0`; never uninstalls or clears data).
- `scripts/android-run.ps1` — Launches `com.nuranova.phonekey/.MainActivity` with optional `-Build -Install -ForceRestart`.
- `scripts/android-logs.ps1` — Redacted PID-scoped logcat viewer (`-Lines`, `-Follow`, `-Save`).
- `scripts/android-screenshot.ps1` — Binary PNG screenshot capture (`adb shell screencap` + `adb pull`).
- `scripts/android-ui-inspect.ps1` — Device profile inspection (`-InspectDevice`) and live UI XML control parser (`-Filter`, `-ShowAll`).
- `scripts/phonekey-diagnostics.ps1` — Full-stack read-only health check (LAN IP, pinned HTTPS health, Windows processes/service, Named Pipe IPC `GET_STATUS`, Credential Provider safety check, ADB state).
- `scripts/phonekey-test.ps1` — Cross-stack test orchestrator (`-Suite All|Windows|Backend|Android|Cpp|Scripts`).
- `scripts/phonekey-dev.ps1` — Unified stack controller delegating to `start-phonekey-wifi.ps1`, `stop-phonekey.ps1`, `phonekey-diagnostics.ps1`, and `android-run.ps1`.
- **Phase 09A Hardened Session 0 Service Lifecycle Scripts:**
  - `scripts/install-phonekey-service.ps1` — Installs `PhoneKeyBackgroundService` under passwordless Virtual Service Account `NT SERVICE\PhoneKeyBackgroundService` (`Automatic`, `depend= Tcpip/Dnscache`, `sc failure` + `failureflag 1`, strict NTFS ACLs on `%ProgramData%`, pre-logon Local Wi-Fi backend supervision, non-destructive HMAC-verified migration, `-DryRun` supported).
  - `scripts/status-phonekey-service.ps1` — Read-only SCM, `service-config.json`, `migration-manifest.json`, Named Pipe IPC `service-status`, `%LOCALAPPDATA%` rollback readiness, and Credential Provider invariant audit.
  - `scripts/rollback-phonekey-service.ps1` — Verifies `%LOCALAPPDATA%` identity/CNG key/HMAC integrity first, removes Windows Service cleanly, preserves user data, and optionally restarts Console Mode (`-DryRun`, `-RestartConsoleMode`).
  - `scripts/start-phonekey-service.ps1` / `scripts/stop-phonekey-service.ps1` / `scripts/uninstall-phonekey-service.ps1` — Safe SCM start, stop, and uninstall preserving keys, pairings, and SQLite DB.
  - `PhoneKey.Cli` Phase 09A subcommands: `migrate-service`, `verify-rollback`, and `service-status`.
- Retained Local Wi-Fi Console Mode scripts: `start-phonekey-wifi.ps1`, `stop-phonekey.ps1`.
