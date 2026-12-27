# PhoneKey — `SHEHAN` (Windows 11 Pro) Supported Development Environment & App Control for Business Technical Proposal

**Product:** PhoneKey — *Your Phone. Your Key.* (Nuranova Solutions)  
**Target Workstation:** Personal Laptop `SHEHAN` (`LENOVO 82C4` / Lenovo V14, Windows 11 Pro 24H2 x64 Build `26100.9168`)  
**Proposal Date:** 2026-12-28 (`2026-12-27T19:38Z`)  
**Status:** **TECHNICAL PROPOSAL ONLY — ZERO OS POLICIES, HYPER-V FEATURES, OR TOOLCHAINS MODIFIED ON PHYSICAL LAPTOP**  
**Security Invariants Preserved:** `windowsUnlockAuthority=false` · `WindowsUnlockImplemented=false` · `CP_Registered=False` · `CLSID_Registered=False` · `System32_Dll=False` · `Smart App Control=On (1)` · `RunAsPPL=2` · `VBS=2` · `UMCI=2` · `KMCI/HVCI=2`

---

## 1. Live Read-Only Host Readiness Audit (`SHEHAN`)

Collected directly on `SHEHAN` without modifying any OS setting:

| Resource / Capability | Verified Live Value on `SHEHAN` | Engineering Implication |
| :--- | :--- | :--- |
| **OS & Edition** | `Microsoft Windows 11 Pro` (`EditionID=Professional`, `24H2`, Build `26100.9168`) | Officially includes **Hyper-V** and **App Control for Business (WDAC)** at zero extra cost. |
| **Memory (RAM)** | **`19.8 GB` total** (`~3.5 GB` free under active IDE load) | Sufficient for a `4–6 GB` isolated Windows 11 Pro Hyper-V VM when closing heavy background apps. |
| **Disk Space (CRITICAL)** | **`C:` = `4.2 GB` free** / `237.3 GB` · `D:` = `4.6 GB` free · **`E:` = `91.8 GB` free** / `650.0 GB` · `F:` = `12.7 GB` free | **DO NOT store VM VHDX files or large Visual Studio caches on `C:`!** All Hyper-V VM storage (`E:\PhoneKey-VM\`) and MSVC installation cache MUST target **`E:`** (or free `>= 15 GB` on `C:` first). |
| **Hypervisor & VM Engines** | `hvhost` = `Running` (VBS/HVCI active); `vmcompute` = `Stopped/Manual`; `Hyper-V` PS module = **not yet enabled** (`0` cmdlets); VirtualBox `VBoxManage.exe` = present (existing unrelated VM `SEPSim`) | Native **Hyper-V** is strongly preferred over VirtualBox because `VBS=2` / `hvhost` is already running (native Hyper-V runs at full hardware speed with vTPM + Secure Boot + instant checkpoints, whereas VirtualBox falls back to slower NEM paravirtualization). Enabling `Microsoft-Hyper-V` requires one Admin UAC prompt + one approved reboot. |
| **App Control Tooling** | `ConfigCI` PowerShell module (`New-CIPolicy`) = **Present** · `%WINDIR%\schemas\CodeIntegrity\ExamplePolicies\SmartAppControl.xml` = **Present** · `CiTool.exe` = **Present** (`C:\WINDOWS\system32\CiTool.exe`, requires elevation) | All native Microsoft App Control for Business authoring and management tools are already built into Windows 11 Pro. |
| **MSVC C++ Toolchain** | `vswhere.exe` present; **`cl.exe` = 0 matches** (`vcvars64.bat` absent); `winget` present (`g++` in `C:\msys64\ucrt64` cannot build MSVC `/guard:cf` + Windows SDK `credentialprovider.h` COM prototype) | Requires installing free **Visual Studio 2022 Build Tools (`VCTools` + Windows 11 SDK)** via `winget` / Visual Studio Installer (with installation/cache path directed away from low-space `C:` or after freeing space on `C:`). |
| **Existing Host Security** | `Smart App Control = On (1)`, `UMCI=2`, `KMCI/HVCI=2`, `VBS=2`, `RunAsPPL=2`, `RunAsPPLBoot=2` | **100% untouched.** Unsigned locally compiled `.NET` and native `.exe`/`.dll` binaries remain blocked (`0x800711C7`) on the physical host until a supported execution path is explicitly approved. |

---

## 2. Option A — Isolated Hyper-V Windows 11 Pro Development & Policy-Test VM

An isolated Generation 2 Hyper-V VM on **`E:\PhoneKey-VM\`** serves two immediate purposes without changing any security setting on your physical laptop:
1. **Mandatory Safe Sandbox for App Control for Business Testing:** Test the custom `SmartAppControl.xml` base policy + PhoneKey supplemental policy in Audit Mode, Enforced Mode, negative unsigned-binary blocking, `CiTool` removal, and offline WinRE rollback with instant Hyper-V Checkpoints before ever touching physical host `SHEHAN`.
2. **Full Isolated Windows 11 Pro Testbed:** Run Windows xUnit tests, MSVC C++ prototype builds/tests, Console Mode, Session 0 `PhoneKeyBackgroundService` (`NT SERVICE`), crash recovery, reboot recovery, and safe isolated Credential Provider UI experiments without risking host lockout.

### Proposed Hyper-V VM Specification (`PhoneKey-Win11Pro-Lab`)
- **Storage Location (Strict):** `E:\PhoneKey-VM\PhoneKey-Win11Pro-Lab\` (NEVER `C:`)
- **Generation:** Generation 2 (`UEFI`, **Secure Boot ON**, **vTPM Enabled** via `Set-VMKeyProtector` + `Enable-VMTPM` so Machine CNG, DPAPI, VBS, and App Control mirror physical Windows 11 Pro accurately)
- **Compute:** `4 vCPU`, `4096–6144 MB` RAM (Dynamic Memory enabled with `2048 MB` min)
- **Virtual Disk:** `50 GB` dynamically expanding `.vhdx` on `E:\PhoneKey-VM\`
- **Guest OS Media:** Official free Microsoft Windows 11 Pro / Enterprise Evaluation ISO (`microsoft.com/en-us/evalcenter`) or your licensed Windows 11 Pro media
- **Networking:** Hyper-V `Default Switch` (NAT for internet/GitHub) + optional External Wi-Fi Virtual Switch or port proxy when testing live Android phone Wi-Fi pairing against the VM
- **Mandatory Checkpoints:**
  1. `01-Clean-Win11Pro-Baseline` (right after OS install + `dotnet`/`node`/`git`/MSVC setup)
  2. `02-Pre-AppControl-Policy` (before deploying any WDAC `.cip` policy)
  3. `03-Pre-Phase09A-Service` (before installing `PhoneKeyBackgroundService` in VM)

### Required User Approvals to Provision Hyper-V on `SHEHAN`
1. **Free Space Verification / Storage Path Approval:** Confirm `E:\PhoneKey-VM\` for all VM disks and ISO storage (`C:` remains untouched).
2. **One Elevated UAC Operation + One Approved Reboot:** Enable Windows 11 Pro Hyper-V (`Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All -NoRestart`), then reboot only after explicit user approval.

---

## 3. Option B — Scoped App Control for Business (WDAC) Policy Technical Proposal

> **STRICT SAFETY RULE:** Do **NOT** deploy, stage, or enforce any App Control for Business policy on physical laptop `SHEHAN` until **all 5 VM validation gates** pass inside the isolated Hyper-V VM and you explicitly approve host deployment.

### 3.1 Policy Architecture (Preserving Enforced `UMCI=2` + Intelligent Security Graph)

Windows 11 Pro ships with Microsoft's official Smart App Control template at `%WINDIR%\schemas\CodeIntegrity\ExamplePolicies\SmartAppControl.xml`. Our proposed policy replaces rigid consumer Smart App Control with an **equivalent enforced App Control for Business Base Policy + a strictly scoped PhoneKey Developer Supplemental Policy**:

1. **Base Policy (`PhoneKey-Base-ISG.xml` — derived from Microsoft `SmartAppControl.xml`):**
   - **Retained Security Rules (identical protection to Smart App Control):**
     - `Enabled:UMCI` (User-Mode Code Integrity enforced)
     - `Enabled:Intelligent Security Graph Authorization` (Microsoft cloud reputation trust)
     - `Enabled:Allow Supplemental Policies` (Option `17` — allows additive PhoneKey supplemental policy)
     - `Enabled:Update Policy No Reboot` (clean online update & `CiTool` removal)
     - `Enabled:Revoked Expired As Unsigned`
     - `Enabled:Advanced Boot Options Menu` (preserves WinRE / F8 recovery)
     - `Disabled:Script Enforcement` (matches inbox `SmartAppControl.xml` so PowerShell dev scripts & npm work normally)
     - All inbox Microsoft Product Roots, Windows Store EKU, Azure Code Signing (`WellKnown 16`), and Microsoft Trusted Root Program (`AuthRoot WellKnown 14`).
   - **Required Microsoft-Documented Template Adjustment:**
     - **Remove** `<Option>Enabled:Conditional Windows Lockdown Policy</Option>` (Microsoft Learn explicitly requires removing this consumer-only SAC flag before deploying `SmartAppControl.xml` as an App Control for Business base policy).
   - **Important Multi-Base-Policy Interaction Disclosure:**
     - Per Microsoft Learn, multiple active Base Policies enforce **AND (intersection)** logic. Consumer Smart App Control (`{0283ac0f-fff1-49ae-ada1-8a933130cad6}`) is a Windows-managed Base Policy that rejects unsigned custom supplemental policies. Therefore, once the VM proves `PhoneKey-Base-ISG` + `PhoneKey-Dev-Supplemental` enforces identical `UMCI=2` + ISG protection while allowing signed PhoneKey binaries, migrating the physical host requires transitioning consumer Smart App Control Off **at the same time** `PhoneKey-Base-ISG` is enforced (net security posture: `UMCI=2` + ISG + Microsoft Trusted Root remains **ON**).

2. **Scoped Supplemental Policy (`PhoneKey-Dev-Supplemental.xml` — Signer-Based, Least-Privilege):**
   - **Dedicated Local Developer Code-Signing Certificate (`CN=PhoneKey Local Dev Signer (SHEHAN)`):**
     - Generated locally via CNG (RSA-3072 or ECDSA P-256, `EnhancedKeyUsage = 1.3.6.1.5.5.7.3.3` **Code Signing ONLY** — strictly **User-Mode (`SigningScenario 12`) ONLY**, NEVER Kernel-Mode `SigningScenario 131`!).
     - Private key stored strictly outside the repository (password-protected CNG/PFX in an admin/owner-ACL folder, never committed to Git).
   - **Supplemental Policy Binding:**
     - Linked explicitly to `PhoneKey-Base-ISG`'s `PolicyID` via `Set-CIPolicyIdInfo -BasePolicyToSupplementPath ...`.
     - Trusts **ONLY** binaries validly Authenticode-signed by the dedicated `PhoneKey Local Dev Signer` leaf/root certificate in **User Mode (`SigningScenario 12`)**.
     - **ZERO broad writable folder exclusions** (NO `E:\*`, NO `%TEMP%\*`, NO `Users\*` path allow rules — prevents malware dropped into user-writable folders from executing!).
   - **Local Build Integration (Opt-In Dev Script):**
     - A helper script signs ONLY PhoneKey's own compiled `.exe`/`.dll` outputs (`PhoneKey.Service`, `PhoneKey.Cli`, `PhoneKey.App`, `PhoneKey.Core`, `PhoneKey.Infrastructure`, `PhoneKey.Core.Tests`, and C++ prototype DLL/test exe) with the local dev cert right after `dotnet build` / `build-prototype.ps1`.

### 3.2 Security Implications & Threat Model Analysis

| Security Dimension | Analysis & Mitigation |
| :--- | :--- |
| **Kernel Integrity (`KMCI/HVCI=2`, `VBS=2`, `RunAsPPL=2`)** | **Zero weakening.** The supplemental policy authorizes **User-Mode (`Value=12`) ONLY**; kernel drivers (`Value=131`), LSASS (`RunAsPPL=2`), and HVCI remain 100% locked to Microsoft/WHQL trust. |
| **Private Dev Signing Key Compromise Risk** | If malware obtained the local dev signing private key, it could sign user-mode binaries trusted on `SHEHAN` (and only `SHEHAN`). **Mitigations:** (1) Protect private key with strong CNG/PFX passphrase or require interactive prompt on signing; (2) Never commit key to Git; (3) Restrict supplemental policy to User Mode only; (4) Keep Defender Antivirus + SmartScreen + HVCI active; (5) Revoke instantly by removing the supplemental policy GUID via `CiTool.exe -rp`. |
| **Unsigned vs. Signed App Control Policies** | During VM testing and personal developer use, keeping `Enabled:Unsigned System Integrity Policy` allows immediate, reliable admin rollback via `CiTool.exe -rp` without locking out recovery. (Signed CI policies resist local-admin tampering but increase lockout complexity if EFI/Secure Boot recovery is needed.) |
| **Misconfigured Base Policy Boot/App Lockout Risk** | **Strictly mitigated by mandatory VM testing + Audit Mode (`Enabled:Audit Mode`, Option `3`) first.** Zero policy reaches Enforced Mode before proving zero unexpected `CodeIntegrity/Operational` Event ID `3076` audit events across full boot, sign-in, IDE, Node.js, Git, .NET, and PhoneKey workflows. |
| **Credential Provider & Unlock Invariants** | Unchanged: `windowsUnlockAuthority=false`, `WindowsUnlockImplemented=false`, `CP_Registered=False`, `CLSID_Registered=False`, `System32_Dll=False`. |

### 3.3 Mandatory 5-Gate Isolated Hyper-V VM Validation Plan

1. **Gate 1 — Clean VM Baseline & Checkpoint:** Create checkpoint `02-Pre-AppControl-Policy` in `PhoneKey-Win11Pro-Lab`. Verify baseline `CiTool.exe -lp -json` lists only inbox system policies (`IsSystemPolicy: true`).
2. **Gate 2 — Audit Mode Validation:** Deploy `PhoneKey-Base-ISG` (with `Enabled:Audit Mode`) + `PhoneKey-Dev-Supplemental` via `CiTool.exe --update-policy`. Reboot VM. Sign PhoneKey `.NET` + C++ outputs with the VM dev cert and run full `dotnet test`, `PhoneKey.Cli`, `PhoneKey.Service`, `PhoneKey.App`, `node.exe`, and `Server` Vitest. Inspect `Microsoft-Windows-CodeIntegrity/Operational` Event ID `3076` — confirm **zero unexpected audit blocks** for OS, tools, or signed PhoneKey binaries.
3. **Gate 3 — Enforced Mode + Positive & Negative Security Controls:** Remove `Enabled:Audit Mode` from `PhoneKey-Base-ISG`, redeploy, and reboot VM. Verify:
   - **Positive Control:** Signed `PhoneKey.Core.Tests.dll`, `PhoneKey.Cli.exe`, `PhoneKey.Service.exe`, `PhoneKey.exe`, and `PhoneKey.CredentialProvider.Tests.exe` all **execute and pass 100%**.
   - **Negative Control:** A freshly compiled **unsigned** dummy `.exe`/`.dll` placed in the same directory is **BLOCKED with `0x800711C7` (Event ID `3077`)** — proving enforced User-Mode Code Integrity is genuinely active!
4. **Gate 4 — Online & Offline WinRE Rollback Drill:**
   - Remove both policies online via `CiTool.exe --remove-policy "{BaseGuid}"` and `CiTool.exe --remove-policy "{SuppGuid}"`, reboot, and verify `CiTool.exe -lp -json` shows clean removal.
   - Re-apply policy, boot the VM into **WinRE Command Prompt**, delete the two custom `.cip` files from `S:\EFI\Microsoft\Boot\CiPolicies\Active\` and `C:\Windows\System32\CodeIntegrity\CiPolicies\Active\`, reboot, and confirm clean recovery.
5. **Gate 5 — Explicit Physical Host Review:** Deliver complete VM logs, policy XMLs, and positive/negative/rollback evidence for explicit user approval before ever touching `SHEHAN`.

### 3.4 Documented Recovery & Rollback Procedures (Official Microsoft Learn Steps)

#### Pre-Deployment Mandatory Backup (Before Any Future Host Policy)
1. Record your **BitLocker Recovery Key** (if `C:` is BitLocker-encrypted) and store offline.
2. Record the exact **Policy GUIDs** of `PhoneKey-Base-ISG` and `PhoneKey-Dev-Supplemental` (and save output of elevated `CiTool.exe -lp -json` before deployment so inbox `IsSystemPolicy: true` GUIDs are clearly distinguished).
3. Create a Windows System Restore Point.

#### Procedure 1 — Online Rollback (Normal Elevated PowerShell)
```powershell
# 1. Inspect active policies and confirm ONLY non-system custom GUIDs (IsSystemPolicy = false)
CiTool.exe -lp -json

# 2. Remove custom supplemental and base policies by exact GUID
CiTool.exe --remove-policy "{PHONEKEY-SUPP-POLICY-GUID}"
CiTool.exe --remove-policy "{PHONEKEY-BASE-POLICY-GUID}"

# 3. Reboot to fully clear active kernel CI state
```
*(Never remove policies where `IsSystemPolicy` is `true`.)*

#### Procedure 2 — Offline Recovery via Windows Recovery Environment (WinRE)
If a misconfigured policy ever blocks normal Windows sign-in or shell execution:
1. Boot into **WinRE** (`Shift + Restart` → **Troubleshoot → Advanced options → Command Prompt**; supply BitLocker Recovery Key if prompted).
2. Mount the EFI System Partition:
   ```cmd
   mountvol S: /s
   ```
3. Inspect and delete **ONLY** your recorded custom `{Policy-GUID}.cip` files from **both** locations (never touch inbox system policies):
   ```cmd
   dir S:\EFI\Microsoft\Boot\CiPolicies\Active\
   dir C:\Windows\System32\CodeIntegrity\CiPolicies\Active\
   del S:\EFI\Microsoft\Boot\CiPolicies\Active\{PHONEKEY-BASE-POLICY-GUID}.cip
   del S:\EFI\Microsoft\Boot\CiPolicies\Active\{PHONEKEY-SUPP-POLICY-GUID}.cip
   del C:\Windows\System32\CodeIntegrity\CiPolicies\Active\{PHONEKEY-BASE-POLICY-GUID}.cip
   del C:\Windows\System32\CodeIntegrity\CiPolicies\Active\{PHONEKEY-SUPP-POLICY-GUID}.cip
   ```
4. Reboot normally (if Secure Boot was temporarily toggled for offline recovery, re-enable it immediately after verifying boot).

---

## 4. MSVC C++ Build Tools Plan on `SHEHAN`

`Windows/src/PhoneKey.CredentialProvider/build-prototype.ps1` requires MSVC `cl.exe` (`vcvars64.bat`) and the Windows 11 SDK (`credentialprovider.h`, `ole32.lib`, `shlwapi.lib`, `bcrypt.lib`, `uuid.lib`). Currently `0` MSVC installations exist on `SHEHAN`.

- **Free Official Installer (Requires Explicit Admin UAC Approval & Disk Space Planning):**
  - Because `C:` currently has only **`4.2 GB` free**, either free `>= 10 GB` on `C:` first OR pass `--installPath E:\BuildTools` / `--cachePath E:\BuildToolsCache` to Visual Studio 2022 Build Tools:
    ```powershell
    winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--wait --norestart --installPath E:\BuildTools --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    ```
  - *(Note: `build-prototype.ps1` currently searches `C:\Program Files\Microsoft Visual Studio` and `C:\Program Files (x86)\Microsoft Visual Studio`; if installed to `E:\BuildTools`, we will extend `build-prototype.ps1` dynamically using `vswhere.exe` so it works on any drive with zero hardcoded paths!)*

---

## 5. Concise Requirements-Change Matrix for Actual Native Windows Unlocking

Without repeating prior feasibility analysis, our objective (**unlocking Windows using the Samsung Galaxy S21 FE fingerprint through our own PhoneKey application**) is blocked by Microsoft's OS trust boundary under the current combined constraints (**free + no organizational cloud + custom PhoneKey Android app/ECDSA + zero stored Windows passwords + `RunAsPPL=2` preserved**).

Below is the **exact minimum set of requirement changes** that would make actual supported Windows unlocking possible — each row shows **which current requirement(s) must change** and the trade-off:

| Supported Unlock Path | Exact Requirement(s) That Must Change | Trade-Off / Result |
| :--- | :--- | :--- |
| **Path 1 — Microsoft Entra Web Sign-In (Recommended Native Path on Win 11 Pro)** | **Change 2 requirements:** (1) Allow an **organizational/cloud identity directory** (Microsoft Entra ID tenant + Entra-joined `SHEHAN` account instead of consumer MSA), AND (2) Replace our custom PhoneKey ECDSA lock-screen protocol with **Microsoft Authenticator / Entra passkey** for the OS unlock gesture (PhoneKey can remain a companion app). | Works on `SHEHAN` (already Win 11 Pro, zero OS upgrade cost); works over Wi-Fi/internet with `RunAsPPL=2` intact; supports unlock, initial sign-in, and cold boot. *(Entra ID Free tier exists for basic tenant sign-in, though Intune/MDM CSP policy configuration typically requires a paid license or local MDM/CSP provisioning.)* |
| **Path 2 — Native Windows FIDO2 / CTAP2 Roaming Authenticator** | **Change 2 requirements:** (1) Allow **Microsoft Entra ID Join** (organizational cloud directory), AND (2) Use a **standards-compliant CTAP2/FIDO2 authenticator** (USB/NFC/BLE FIDO2 security key or compliant CTAP2 bridge instead of PhoneKey's custom ECDSA relay). | Hardware-backed asymmetric unlock with `RunAsPPL=2` intact; `SHEHAN` has Bluetooth + Windows 11 Pro. |
| **Path 3 — Active Directory Smart Card / Virtual Smart Card (PKINIT)** | **Change 2 requirements:** (1) Allow **Active Directory Domain Services + AD CS PKI** (or Entra CBA) instead of standalone workgroup/MSA, AND (2) Use **X.509 Smart Card / WHQL-signed Minidriver** (commercial EV signing) instead of custom PhoneKey ECDSA. | Full enterprise PKI unlock; heavy infrastructure and driver-signing overhead. |
| **Path 4 — Custom Credential Provider V2 + Custom LSA Package (Custom PhoneKey Android App End-to-End)** | **Change 3 requirements:** (1) Switch account to **Local SAM** (excludes consumer MSA `CloudAP`), AND (2) Enroll as a commercial organization in **Microsoft's LSA File Signing Service + SDL security audit** (paid/gated Microsoft approval) — *or* disable `RunAsPPL=2` (**strictly rejected** under PhoneKey security policy). | The **only** way `LSASS` directly validates a custom PhoneKey ECDSA proof; impractical/inaccessible for an independent free project while preserving `RunAsPPL=2`. |
| **Path 5 — Keep ALL Current Requirements Unchanged (Current Phase 09A Track)** | **Change 1 objective:** Accept `windowsUnlockAuthority=false` (**cryptographically verified Session 0 authorization platform** — *"PhoneKey authorization verified — Windows remains locked"* — paired with Windows Hello PIN/biometric for actual OS unlock). | **100% free, zero cloud dependencies, uses our own PhoneKey Android app + ECDSA P-256, preserves `RunAsPPL=2` and zero password storage.** |
