# PhoneKey Windows — Phase 08 Verification & Testing Guide

This document covers automated regression tests and manual verification procedures for PhoneKey Windows (`PhoneKey.App`, `PhoneKey.Service`, `PhoneKey.Infrastructure`, `PhoneKey.Core`) over public HTTPS/WSS.

---

## 1. Automated Verification Commands (PowerShell)

Run from the workspace root (`Remote Unlock/`):

```powershell
# 1. Build entire Windows solution in Release (0 warnings, 0 errors)
dotnet build .\Windows\PhoneKey.Windows.sln -c Release

# 2. Run all Windows xUnit automated tests (Core, Infrastructure, Service, IPC, TLS, Cancellation)
dotnet test .\Windows\PhoneKey.Windows.sln -c Release --no-build --logger "console;verbosity=normal"

# 3. Verify isolated native C++ Credential Provider prototype unit tests (remains UNREGISTERED)
& ".\Windows\src\PhoneKey.CredentialProvider\build\x64\PhoneKey.CredentialProvider.Tests.exe"
```

### Phase 08 Automated Regression Coverage (`Phase08ProductionAndCancellationTests.cs`)
- **Phase 07C Cancellation Classification Fix:**
  - Android `AUTH_CANCEL` (`"Cancelled by user on Android"`) produces `AuthenticationState.AuthenticationCancelled` and `VerificationStatus.Cancelled` (never `MalformedResponse`).
  - Clears active challenge (`CurrentChallenge == null`, `HasActiveRemoteAuthentication == false`).
  - Rejects late valid signatures for the cancelled challenge (`VerificationStatus.Cancelled`, zero false verification emitted).
  - Logs accurate `Authentication Cancelled` entry in Activity History.
  - Allows immediately initiating a brand-new challenge.
  - Background Service Mode IPC (`DesktopServiceBridge` + `BackgroundAuthenticationCoordinator`) maps cancelled terminal payloads to `VerificationStatus.Cancelled` even when legacy `VerificationStatus` is omitted.
- **Production TLS & Certificate Validation:**
  - Real local TLS server with an **untrusted self-signed, expired, hostname-mismatched certificate** (`CN=wrong-host.invalid`): `PhoneKeyBackendApiClient` rejects the connection with `HttpRequestException` -> `AuthenticationException` (strict OS trust + TLS 1.2/1.3 + online revocation check).
  - `ServerUrlPolicy` blocks non-loopback `http://` and blocks loopback `http://` under strict production TLS policy.
  - Minimal production `/api/v1/health` JSON parses cleanly with `WindowsUnlockAuthority == false`.
- **Cross-Server Session Isolation & Migration:**
  - `RotateSessionAsync` refuses to send a `127.0.0.1` session token to `https://relay.example.com` and clears the stale token.
  - `PrepareServerMigrationAsync` disconnects cleanly, clears stale session tokens, and preserves existing Windows CNG identity key & locally pinned smartphones.
  - `X-PhoneKey-Enrollment-Token` is sent strictly in HTTP headers, never in URLs.

---

## 2. Host Safety Verification (Must Always Stay Safe)

```powershell
# Confirm experimental Credential Provider prototype is NOT registered on host
$clsid = "{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}"
@{
  CP_Registered    = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$clsid"
  CLSID_Registered = Test-Path "HKLM:\SOFTWARE\Classes\CLSID\$clsid"
  System32_Dll     = Test-Path "$env:SystemRoot\System32\PhoneKey.CredentialProvider.dll"
} | Format-Table -AutoSize
```
Expected: all three values **`False`**.

---

## 3. Manual Public-Internet Testing Checklist (Windows + Android on Different Networks)

> Complete these tests ONLY after deploying the backend to a public HTTPS domain with a valid TLS certificate.

### Prerequisites
- Windows laptop connected via **Wi-Fi** (or Ethernet).
- Android phone (`Samsung Galaxy S21 FE`) connected via **4G/5G Mobile Data** (Wi-Fi OFF on phone).
- **USB cable disconnected** from the phone and `adb reverse --remove-all` executed.
- Public relay live at `https://relay.yourdomain.com`.

### Test Cases
1. **Background Service Production Startup:**
   - Start `Windows\src\PhoneKey.Service\bin\Release\net10.0-windows10.0.19041.0\PhoneKey.Service.exe`.
   - Confirm logs report `Owner=True`, `HttpServerReachable=True`, `WebSocketAuthenticated=True`, and `wss://relay.yourdomain.com/ws`.
2. **Desktop App Background Service Mode (Zero Competing WebSockets):**
   - Launch `Windows\src\PhoneKey.App\bin\Release\net10.0-windows10.0.19041.0\PhoneKey.exe`.
   - Verify Dashboard shows **Background Service Mode**, all 6 pipeline indicators healthy, and paired S21 FE **Online**.
   - Check authenticated server diagnostics (`GET https://relay.yourdomain.com/api/v1/health/details` with `X-PhoneKey-Diagnostics-Token`): confirm `activeWebSocketConnections == 2` (Service + Android; Desktop opened 0 competing sockets) and `windowsUnlockAuthority == false`.
3. **Real Fingerprint Authorization over Public Internet:**
   - Open **Authentication**, verify all prerequisites show **Yes**, click **Request Fingerprint Authentication**.
   - Approve with your real fingerprint on the S21 FE over Mobile Data.
   - Verify Windows displays **`AUTHORIZATION VERIFIED — WINDOWS UNLOCK NOT IMPLEMENTED`** and clears the active challenge cleanly.
4. **Real Fingerprint Cancellation Classification:**
   - Click **Request Fingerprint Authentication**, tap **Cancel** on Android BiometricPrompt.
   - Verify Windows displays:
     - **Authentication State:** `Cancelled`
     - **Last Verification Result:** `Cancelled: Cancelled by user on Android` *(NOT `MalformedResponse`!)*
     - **Active Challenge:** `No`
   - Click **Request Fingerprint Authentication** again to confirm a fresh challenge works immediately.
5. **Network Interruption & Recovery:**
   - Toggle Windows Wi-Fi off for 10 seconds, then back on -> confirm `PhoneKey.Service` automatically reconnects with exponential backoff/jitter and Desktop IPC state returns to `Connected via Background Service`.
6. **Desktop Mode Fallback:**
   - Stop `PhoneKey.Service.exe` -> confirm Desktop transitions automatically to **Desktop Mode**, allows direct `Connect` to `https://relay.yourdomain.com`, and supports live fingerprint auth.
7. **Relay Restart Recovery:**
   - Run `sudo systemctl restart phonekey-server` on the Linux host -> confirm both Windows (`PhoneKey.Service`) and Android reconnect automatically within ~10–30 seconds and resume fingerprint authentication without re-pairing.
