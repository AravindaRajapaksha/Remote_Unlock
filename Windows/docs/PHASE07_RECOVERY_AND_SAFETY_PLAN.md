# PhoneKey Phase 07 — Controlled Installation, Uninstallation & Emergency Recovery Plan

> **CRITICAL SAFETY WARNING:**  
> **DO NOT** register or install `PhoneKey.CredentialProvider.dll` on your primary physical laptop (`RUSALA_SM02`).  
> A malfunctioning or mismatched Credential Provider runs inside `LogonUI.exe` and can prevent interactive logon if untested.  
> On `RUSALA_SM02`, hardware virtualization is disabled in BIOS and the OS is Windows 11 Home (no Hyper-V / Windows Sandbox), so **installation MUST remain blocked until an isolated Windows 11 Pro/Enterprise x64 VM test environment with snapshot rollback is prepared**.

---

## 1. Mandatory Pre-Installation Checklist (Isolated Test VM ONLY)

Before ever registering the Phase 07 prototype inside a **dedicated isolated test VM**:

1. **Isolated Test VM:** Use a Windows 11 Pro or Enterprise x64 virtual machine (Hyper-V, VMware, or VirtualBox on a virtualization-capable host).
2. **Pre-Change VM Snapshot:** Create a full powered-off VM checkpoint/snapshot named `Before-PhoneKey-CP-Prototype`.
3. **Verify Standard Sign-In Preserved:** Ensure a local Administrator password (and/or Windows Hello PIN) works cleanly at both sign-in and `Win+L` lock screen.
4. **Verify Prototype Non-Filtering:** Confirm `PhoneKeyProvider::QueryInterface(IID_ICredentialProviderFilter)` returns `E_NOINTERFACE` (verified by `PhoneKey.CredentialProvider.Tests.exe`) so Password/PIN/Hello tiles are never hidden.
5. **Back Up Registry Keys First (Inside Test VM, Elevated PowerShell):**
   ```powershell
   New-Item -ItemType Directory -Force -Path "C:\PhoneKeyRecoveryBackup" | Out-Null
   reg export "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers" "C:\PhoneKeyRecoveryBackup\CredentialProviders.reg" /y
   reg export "HKLM\SOFTWARE\Classes\CLSID" "C:\PhoneKeyRecoveryBackup\CLSID_Before.reg" /y
   ```

---

## 2. Controlled Prototype Installation Steps (Test VM ONLY — NOT Executed on Host)

Prototype CLSID: `{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}`  
Built binary (isolated): `Windows\src\PhoneKey.CredentialProvider\build\x64\PhoneKey.CredentialProvider.dll`

1. **Run `PhoneKey.Service` with least privilege** (or under dedicated non-admin service account with explicit ACLs on `%ProgramData%\NuranovaSolutions\PhoneKey` and Named Pipe `\\.\pipe\PhoneKey.AuthService.v1`).
2. **Copy x64 DLL to Test VM `System32` (Test VM ONLY):**
   ```powershell
   Copy-Item ".\PhoneKey.CredentialProvider.dll" "C:\Windows\System32\PhoneKey.CredentialProvider.dll"
   ```
3. **Register Prototype CLSID (Explicit Manual Registry Keys — `DllRegisterServer` is intentionally omitted):**
   ```powershell
   $clsid = "{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}"
   reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$clsid" /ve /d "PhoneKeyCredentialProviderPrototype" /f
   reg add "HKLM\SOFTWARE\Classes\CLSID\$clsid" /ve /d "PhoneKeyCredentialProviderPrototype" /f
   reg add "HKLM\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" /ve /d "PhoneKey.CredentialProvider.dll" /f
   reg add "HKLM\SOFTWARE\Classes\CLSID\$clsid\InprocServer32" /v "ThreadingModel" /d "Apartment" /f
   ```
4. **Expected Safe Behavior in Test VM:**
   - Press `Win+L` -> Click **Sign-in options** -> Select **PhoneKey — Your Phone. Your Key. (Prototype)**.
   - Standard Password / PIN / Windows Hello sign-in options remain visible and functional.
   - Clicking **Request Fingerprint Authentication** triggers session-bound IPC -> `PhoneKey.Service` -> Relay -> Android BiometricPrompt.
   - Upon signature verification, `GetSerialization` **intentionally fails closed** (`CPGSR_NO_CREDENTIAL_FINISHED`) with a warning explaining that supported Windows credential serialization is not enabled, and the user unlocks normally using Password/PIN/Hello.

---

## 3. Clean Uninstallation Steps (Test VM)

Run from an elevated PowerShell window inside the test VM:

```powershell
$clsid = "{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}"

# 1. Remove Credential Provider registration & COM CLSID
reg delete "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$clsid" /f
reg delete "HKLM\SOFTWARE\Classes\CLSID\$clsid" /f

# 2. Stop PhoneKey background service if installed as a Windows Service
sc.exe stop PhoneKeyBackgroundService
sc.exe delete PhoneKeyBackgroundService

# 3. Remove DLL after reboot (or immediately if LogonUI has unloaded it)
Remove-Item "C:\Windows\System32\PhoneKey.CredentialProvider.dll" -Force -ErrorAction SilentlyContinue
```

---

## 4. Emergency Recovery Procedure (If `LogonUI.exe` Fails in Test VM)

If a test-VM Credential Provider ever crashes `LogonUI.exe`:

### Option A — Instant VM Snapshot Revert (Fastest)
Revert the VM to checkpoint `Before-PhoneKey-CP-Prototype`.

### Option B — Windows Recovery Environment (WinRE) Offline Registry Removal
1. Boot into **WinRE** (`Shift + Restart` -> **Troubleshoot** -> **Advanced options** -> **Command Prompt**).
2. Identify the OS volume (usually `C:` or `D:` via `dir C:\Windows`).
3. Load the offline `SOFTWARE` hive, delete ONLY the PhoneKey prototype keys, and unload:
   ```cmd
   reg load HKLM\OfflineSoft C:\Windows\System32\config\SOFTWARE
   reg delete "HKLM\OfflineSoft\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}" /f
   reg delete "HKLM\OfflineSoft\Classes\CLSID\{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}" /f
   reg unload HKLM\OfflineSoft
   del /f C:\Windows\System32\PhoneKey.CredentialProvider.dll
   wpeutil reboot
   ```
4. All standard Windows Password, PIN, and Windows Hello providers remain completely intact because PhoneKey never modifies or filters default providers.
