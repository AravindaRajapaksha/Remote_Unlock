# Future Windows Unlock & Credential Provider Integration Architecture

> **Current Status:** **Windows unlock integration is not implemented.**  
> PhoneKey strictly prohibits storing/replaying Windows passwords, simulating keystrokes on Winlogon, disabling existing Credential Providers, or modifying Windows authentication policies.

## 1. Fundamental Architectural Constraint

**A Windows Credential Provider alone does NOT make a PhoneKey ECDSA P-256 digital signature an accepted Windows logon credential.**

- A Windows **Credential Provider (ICredentialProviderV2)** is a native C++ COM DLL loaded inside `LogonUI.exe` that collects credential UI inputs and serializes them into a credential buffer (such as `KERB_INTERACTIVE_UNLOCK_LOGON` or a custom package buffer) for **LSA (`lsass.exe`)**.
- **LSA / Authentication Packages** (e.g., MSV1_0, Kerberos, or a custom **LSA Authentication Package** / **FIDO2 / WebAuthn / Virtual Smart Card / Windows Hello** integration) are what Windows actually trusts to verify credentials and unlock a workstation session.

## 2. Supported Future Integration Paths to Evaluate

1. **Standards-Based Virtual Smart Card / FIDO2-Style Hardware Token Path (Recommended for Enterprise/Local Safety):**
   - Investigate Microsoft's supported **Companion Device Framework (CDF)** / **Windows Hello Companion Device** or smart-card / certificate-based logon (`PKINIT` / CNG Key Storage Provider) rather than handling plaintext passwords.
2. **Native C++ Credential Provider + Custom/Supported Authentication Architecture:**
   - **Native C++ COM Credential Provider (`ICredentialProviderV2`):** Renders the PhoneKey unlock tile on the Windows 11 lock screen without hiding standard Password/PIN/Windows Hello tiles.
   - **Authenticated Local IPC Bridge:** Communicates over an ACL-hardened named pipe or RPC channel with the PhoneKey service, validating caller integrity and service identity.
   - **Session 0 vs Lock Screen:** Verify BLE Central access under the secure desktop (`WinSta0\Winlogon`) vs Session 0 service account, as WinRT Bluetooth APIs have known session constraints.

## 3. Mandatory Safety & Recovery Requirements Before Any Future Unlock Phase

- Standard Windows Password, PIN, Windows Hello, and Safe Mode recovery **must** always remain enabled and immediately accessible.
- All Credential Provider code must undergo independent code review, crash-isolation testing (a buggy `LogonUI` provider can block logon), and clean uninstall/Safe-Mode rollback procedures before installation on a primary machine.
- Development simulator results (`IsSimulationOnly = true`) must be architecturally unreachable from any future unlock bridge.
