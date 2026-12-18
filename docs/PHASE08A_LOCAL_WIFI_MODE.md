# PhoneKey — Phase 08A: Secure Self-Hosted Local Wi-Fi Mode

**Product:** PhoneKey — *Your Phone. Your Key.*  
**Developer:** Nuranova Solutions

---

## 1. Local Network Architecture

Phase 08A extends PhoneKey with **Self-Hosted Local Wi-Fi Mode** so your Samsung Galaxy S21 FE and Windows 11 PC can perform end-to-end biometric ECDSA P-256 challenge-response authorization over your home/office private Wi-Fi network without:

- Purchased domains or DNS providers
- Cloud hosting or external relay servers
- USB cables or `adb reverse`
- Bluetooth hardware
- Third-party VPNs or paid services
- UPnP or router port forwarding
- Firebase or external push notification services

All Phase 08 **Public Internet Mode** security hardening and **USB Development Mode** workflows remain 100% preserved.

```mermaid
flowchart LR
    subgraph WindowsPC["Windows 11 PC (Private LAN: e.g. 192.168.1.42)"]
        SRV["PhoneKey Backend (Node.js + SQLite)<br/>HTTPS :8443 · WSS /ws<br/>ECDSA P-256 Local Cert<br/>LAN-Only RFC 1918 Filter<br/>mDNS + UDP :45843 Hints"]
        BG["PhoneKey.Service.exe<br/>Exclusive Relay WSS Owner<br/>Pinned Local SPKI Validator"]
        UI["PhoneKey.exe (WPF Desktop)<br/>Secure Named Pipe IPC<br/>Local Connection QR Display"]
        BG <-->|"Pinned WSS (TLS 1.2/1.3)"| SRV
        UI <-->|"Authenticated ACL Named Pipe"| BG
    end

    subgraph Phone["Samsung Galaxy S21 FE (Same Wi-Fi · USB Unplugged)"]
        APP["PhoneKey Android (Java + XML)<br/>Pinned Local SPKI Validator<br/>Android Keystore Class 3 Biometric Key"]
    end

    APP -.->|"Unauthenticated Discovery Hint<br/>(mDNS / UDP :45843)"| SRV
    APP <-->|"Pinned HTTPS & WSS (TLS 1.2/1.3)<br/>ECDSA P-256 PoP + Biometric Challenge-Response"| SRV
```

### Three Explicit Connection Modes

| Mode | Server Setting (`DEPLOYMENT_MODE`) | Transport & TLS Policy | Use Case |
| :--- | :--- | :--- | :--- |
| **USB Development Mode** | `usb_development` | Loopback `http://127.0.0.1:8443` + `adb reverse tcp:8443 tcp:8443` (Debug opt-in only) | Local USB debugging |
| **Local Wi-Fi Mode** | `local_wifi` | Mandatory `https://<private-lan-ip>:8443` + `wss://<private-lan-ip>:8443/ws` with **explicitly pinned local ECDSA P-256 SPKI** + strict RFC 1918 source-IP filter | Wireless self-hosted LAN authorization (no internet/cloud required) |
| **Public Internet Mode** | `public_internet` | Mandatory `https://` + `wss://` with **standard OS CA validation only** (pinned self-signed certs strictly rejected) | Public cross-network deployment behind reverse proxy/TLS |

### Security Invariants Maintained

- `windowsUnlockAuthority = false` (backend remains a relay only)
- `WindowsUnlockImplemented = false` (remote cryptographic authorization only)
- Experimental native C++ Credential Provider prototype remains **unregistered** on the host PC
- Existing Windows password, PIN, Windows Hello, and LSA protections remain untouched
- **No trust-all TLS managers** and **no disabled hostname verification** on Windows or Android
- **No silent certificate replacement:** replacing a pinned local server identity requires explicit user approval after inspecting the SHA-256 fingerprint
- **Discovery is NEVER trust:** mDNS (`_phonekey._tcp.local`) and UDP (`45843`) broadcast strictly non-secret hints; clients reject public/mismatched-sender advertisements and enforce full pinned TLS verification before transmitting any session token or authentication frame

---

## 2. Exact Startup & Shutdown Commands

Run from the repository root (`Remote Unlock/`):

### Start Local Wi-Fi Mode (Backend + 1 Background Service + Desktop UI)

```powershell
.\scripts\start-phonekey-wifi.ps1
```

Optional parameters:
- `-Port 8443` — custom TCP port (default `8443`)
- `-BindAddress 192.168.1.42` — bind to a specific private LAN IP (default `0.0.0.0`, still enforced LAN-only)
- `-Configuration Release` (default) or `-Configuration Debug`
- `-StopExistingDevBackend` — safely stop a verified PhoneKey USB Development Mode backend (`npm run dev` / `tsx watch`) on the target port before starting Local Wi-Fi Mode (never touches unrelated Node.js apps)
- `-NoDesktop` — launch only the Local Wi-Fi backend + `PhoneKey.Service.exe`

What the launcher guarantees:
1. Detects any already-running Local Wi-Fi backend PID (`Server/data/local-tls/local-server.pid`) and prevents duplicates.
2. Starts the backend in `DEPLOYMENT_MODE=local_wifi` (auto-generating/reusing the persistent ECDSA P-256 TLS certificate in `Server/data/local-tls/`).
3. Waits for backend readiness and prints your **Local HTTPS URL**, **Network Adapter**, **Cert SHA-256**, and **SPKI Pin SHA-256**.
4. Starts **exactly one** `PhoneKey.Service.exe` (exclusive relay WebSocket owner) if not already running.
5. Opens `PhoneKey.exe` (Desktop UI) if not already running.
6. Never installs permanent Windows services and never modifies Windows Firewall rules automatically.

### Safe Shutdown

```powershell
.\scripts\stop-phonekey.ps1
```

Gracefully stops `PhoneKey.exe`, `PhoneKey.Service.exe`, and **only** the verified PhoneKey Node.js backend PID recorded in `Server/data/local-tls/local-server.pid` (never touches unrelated `node` processes).

### Manual Certificate Generation / Inspection (Optional)

```powershell
npm --prefix Server run cert:local
```

---

## 3. Windows Firewall Configuration (Manual, Narrowly Scoped)

PhoneKey never modifies Windows Firewall automatically. If your Samsung Galaxy S21 FE cannot reach `https://<PC-LAN-IP>:8443` over Wi-Fi, inspect your Wi-Fi network profile first (ensure your home Wi-Fi is marked **Private**, not Public, in Windows Settings -> Network & internet -> Wi-Fi), then run these narrowly scoped rules in an **Administrator PowerShell**:

```powershell
# 1. Allow PhoneKey Local Wi-Fi HTTPS/WSS strictly on Private LAN subnet (TCP 8443)
New-NetFirewallRule `
  -DisplayName "PhoneKey Local Wi-Fi HTTPS (Private LAN Only)" `
  -Direction Inbound `
  -Protocol TCP `
  -LocalPort 8443 `
  -Profile Private `
  -RemoteAddress LocalSubnet `
  -Action Allow

# 2. Optional: Allow PhoneKey LAN Discovery UDP probe strictly on Private LAN subnet (UDP 45843)
New-NetFirewallRule `
  -DisplayName "PhoneKey Local Wi-Fi Discovery (Private LAN Only)" `
  -Direction Inbound `
  -Protocol UDP `
  -LocalPort 45843 `
  -Profile Private `
  -RemoteAddress LocalSubnet `
  -Action Allow
```

To remove these firewall rules later:

```powershell
Remove-NetFirewallRule -DisplayName "PhoneKey Local Wi-Fi HTTPS (Private LAN Only)" -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName "PhoneKey Local Wi-Fi Discovery (Private LAN Only)" -ErrorAction SilentlyContinue
```

> **Note:** Do **not** open these ports on the `Public` firewall profile, and do **not** configure router port forwarding or UPnP.

---

## 4. Certificate Enrollment & USB -> Local Wi-Fi Migration

Because USB Development Mode and Local Wi-Fi Mode on the same Windows PC share `Server/prisma/phonekey.db`, your existing Windows CNG identity key, Android Keystore biometric key, and paired device records are **preserved automatically**:

### Step A — Windows Enrollment (First Time)
1. Stop any running USB Development Mode server (`Ctrl+C` or `.\scripts\stop-phonekey.ps1`).
2. Start Local Wi-Fi Mode:
   ```powershell
   .\scripts\start-phonekey-wifi.ps1
   ```
3. Open **PhoneKey Desktop -> Connections**.
4. In the **Self-Hosted Local Wi-Fi Mode** panel, verify your **Local IP Address**, **Network Adapter**, **Cert SHA-256**, and **SPKI Pin SHA-256**.
5. Click **Enroll & Switch to Local Wi-Fi** and confirm the dialog.
6. Restart `PhoneKey.Service.exe` cleanly so the background service reconnects over the pinned Local Wi-Fi WSS endpoint:
   ```powershell
   .\scripts\stop-phonekey.ps1 -KeepBackend -KeepDesktop
   .\scripts\start-phonekey-wifi.ps1
   ```
7. Confirm Dashboard / Connections reports **Connected via Background Service** (`Local Wi-Fi Mode`).

### Step B — Update PhoneKey Android (Preserving Existing App Data & Biometric Keys)
Do **not** uninstall PhoneKey from your Samsung Galaxy S21 FE (uninstalling deletes Android Keystore keys and paired computer records). Instead, perform an in-place update using the same signing keystore:

```powershell
# In-place Debug APK update preserving ALL existing app data, Keystore keys, and pairings:
adb install -r .\Android\app\build\outputs\apk\debug\app-debug.apk
```

*(If updating from Android Studio, simply press **Run** while the phone is temporarily attached over USB — Android Studio performs an in-place update automatically. Afterward, unplug the USB cable completely!)*

### Step C — Enroll Local Wi-Fi Server Trust on Android (USB Unplugged)
1. Unplug the USB cable from your Samsung Galaxy S21 FE and confirm the phone is on the **same Private Wi-Fi network** as your Windows PC.
2. Open **PhoneKey Android -> Connections**.
3. Tap **Scan Local Wi-Fi QR** and scan the **LOCAL CONNECTION QR** displayed on PhoneKey Windows -> Connections.
4. Verify the **Computer Name**, **Local HTTPS URL**, **Cert SHA-256**, and **SPKI Pin SHA-256** match your Windows screen, then tap **Trust & Connect**.
5. Tap **Register Device (Keystore PoP)** or **Connect**: because the shared SQLite database already holds your phone's registered ECDSA P-256 public key and pairing link, PhoneKey proves key possession via Proof-of-Possession and reconnects with your existing paired PC intact!

### DHCP IP Address Changes
If your Wi-Fi router later assigns your Windows PC a different private IP (e.g., `192.168.1.42` -> `192.168.1.99`):
- On startup, the PhoneKey Server keeps `Server/data/local-tls/server-key.pem` unchanged (so `spkiPinSha256` stays identical) and automatically re-signs only the leaf X.509 certificate with the new IP SAN.
- On Android -> **Connections**, tap **Discover PCs on Wi-Fi** (or enter the new `https://<new-ip>:8443` manually in Settings). Android identifies the pinned `serverId`, prompts you to confirm the updated LAN IP, and strictly verifies the unchanged ECDSA P-256 **SPKI pin** during TLS handshake before sending any credentials.

---

## 5. Manual Wireless Testing Checklist (Physical Samsung Galaxy S21 FE, USB Disconnected)

Perform these checks on your physical phone with the USB cable **unplugged** and `adb reverse --remove-all` executed:

- [ ] **No USB / No ADB Reverse:** Disconnect USB cable; verify Wi-Fi icon is active on both PC and S21 FE.
- [ ] **Local Server Readiness:** Run `.\scripts\start-phonekey-wifi.ps1` and verify only **1** `node`, **1** `PhoneKey.Service.exe`, and **1** `PhoneKey.exe` run.
- [ ] **Windows Pinned Local TLS:** Confirm Windows Dashboard displays **Background Service Mode · Connected via Background Service**.
- [ ] **QR Trust Enrollment:** Scan Windows **LOCAL CONNECTION QR** from Android Connections; verify fingerprint prompt appears and confirms enrollment.
- [ ] **Dual Live WSS Connections:** Confirm backend reports `activeWebSocketConnections = 2` (Background Service + S21 FE) with **no** competing Desktop WebSocket.
- [ ] **LAN Discovery Check:** Tap **Discover PCs on Wi-Fi** on Android; verify your PC appears marked **PINNED & TRUSTED**.
- [ ] **Live Wireless Fingerprint Authorization:** On Windows -> **Authentication**, click **Request Fingerprint Authentication**; confirm the native fingerprint prompt appears on your S21 FE over Wi-Fi, approve with fingerprint, and verify Windows displays `AUTHORIZATION VERIFIED — WINDOWS UNLOCK NOT IMPLEMENTED` and clears the active challenge.
- [ ] **Live Cancellation Check:** Request authentication again and tap **Cancel** on S21 FE; verify Windows classifies it as **Cancelled** (not MalformedResponse) and clears the active challenge.
- [ ] **Background Notification Check:** Minimize PhoneKey on S21 FE, request authentication from Windows, verify notification arrives (if Foreground Relay Service is enabled in Android Settings), tap notification, and complete fingerprint authorization.
- [ ] **Untrusted Server Rejection Check:** Clear pinned cert on Android Settings -> attempt **Test Server Connection** -> verify Android blocks the connection cleanly (never silently accepts self-signed certs).

---

## 6. Rollback Procedure (Return to USB Development Mode)

Your existing USB Development Mode setup and SQLite database remain completely untouched. To roll back at any time:

1. Stop the Local Wi-Fi stack:
   ```powershell
   .\scripts\stop-phonekey.ps1
   ```
2. On **PhoneKey Windows -> Connections**, click **USB Loopback** (or in **Settings**, select `UsbDevelopment`, set `http://127.0.0.1:8443`, enable local loopback HTTP, and Save).
3. Start the server in USB Development Mode:
   ```powershell
   npm --prefix Server run dev
   ```
4. Re-connect USB cable and re-enable ADB reverse:
   ```powershell
   adb reverse tcp:8443 tcp:8443
   ```
5. On **PhoneKey Android -> Settings**, select **USB Development Mode**, tap **Use http://127.0.0.1:8443 (USB ADB Reverse)**, and tap **Save Settings**.

*(Optional)* Remove the Windows Firewall rules using the `Remove-NetFirewallRule` commands in Section 3.

---

## 7. Known Limitations

1. **Same Wi-Fi / LAN Required in Local Wi-Fi Mode:** Local Wi-Fi Mode intentionally blocks non-RFC-1918 public IPs. Cross-network access (e.g., mobile data to home Ethernet) requires **Public Internet Mode** (Phase 08).
2. **Router AP / Client Isolation:** Guest Wi-Fi networks or corporate networks with AP/client isolation block direct phone-to-PC LAN packets (`TCP 8443`, `UDP 45843`, mDNS `UDP 5353`). Use a normal Private home Wi-Fi network.
3. **Android OS Background Suspension (Doze / Force-Stop):** Because Local Wi-Fi Mode intentionally uses zero external push services (no Firebase/FCM), Android may suspend background sockets if the app is force-stopped or aggressive battery optimization kills the process. Enabling **Keep encrypted WSS relay active in background** in Android Settings uses an Android-compliant user-visible foreground `dataSync` service notification.
4. **Remote Authorization Only (No Windows Lock-Screen Bypass):** `windowsUnlockAuthority` remains `false`, `WindowsUnlockImplemented` remains `false`, and the isolated native C++ Credential Provider prototype remains unregistered.
