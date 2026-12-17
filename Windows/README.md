# PhoneKey — Windows 11 Desktop Application & Internet Integration

> **Your Phone. Your Key.**  
> Developed by **Nuranova Solutions**

PhoneKey is a native Windows 11 desktop application, background worker service, and cryptographic authentication engine built in **C# / .NET 10 LTS** and **WPF**. In **Phase 04**, PhoneKey has been upgraded to support secure **Internet-based communication** with the PhoneKey Relay Backend (`Server/`) over HTTPS/REST and authenticated WebSockets (`wss://` / local dev `ws://`), without requiring Bluetooth hardware, while keeping Bluetooth Low Energy as an optional secondary transport.

> **Current Phase 04 Status:**
> - **Completed:** Internet REST API client (`/api/v1`), authenticated real-time WebSocket client (`/ws`), persistent Windows device identity backed by non-exportable **Windows CNG** ECDSA P-256 keys (with DPAPI fallback), DPAPI-encrypted session token storage, Proof-of-Possession (PoP) registration and session login/rotation, short-lived QR-code pairing UI (`QRCoder`) with explicit Windows approval and silent key-substitution protection, upgraded **Connections** page (Internet primary + optional Bluetooth), Internet-first **Dashboard** clearly distinguishing all 6 connection/trust states, single-owner cross-process coordination between `PhoneKey.App` and `PhoneKey.Service`, updated diagnostic CLI (`server-health`, `register`, `connect`), and **45/45 passing xUnit automated tests**.
> - **Pending Android Phase 05 Integration:** The existing Android Phase 01 APK currently performs local AndroidX `BiometricPrompt` verification only. Android Internet/WebSocket connectivity, Keystore EC P-256 signing (`CryptoObject`), QR code scanning/claiming, and remote challenge signing must be implemented in Phase 05 before real smartphone-to-laptop authentication can operate.
> - **Windows Unlock Not Implemented:** Real Windows sign-in / workstation unlocking is intentionally deferred until Android Phase 05 and a supported, independently audited Windows authentication integration are complete. The backend `windowsUnlockAuthority` remains `false`, and verified authorization reports: `AUTHORIZATION VERIFIED — WINDOWS UNLOCK NOT IMPLEMENTED`.

---

## Technology Stack

- **Runtime & SDK:** .NET 10.0 LTS (`net10.0` for Core, `net10.0-windows10.0.19041.0` for Windows components)
- **Desktop UI:** Native WPF + XAML + MVVM (`PhoneKey.App`), dark cybersecurity palette, `QRCoder` offline QR rendering, native Windows system tray (`NotifyIcon`)
- **Internet Transport:** `System.Net.Http.HttpClient` + `System.Net.WebSockets.ClientWebSocket` (TLS enforced for remote hosts, in-band `DEVICE_AUTH`, heartbeats, bounded exponential backoff with jitter)
- **Optional Bluetooth Low Energy:** Native WinRT `Windows.Devices.Bluetooth`, `Windows.Devices.Bluetooth.Advertisement`, `Windows.Devices.Radios` (not required in Internet mode)
- **Cryptography:** `System.Security.Cryptography` (`CngKey` / `ECDsaCng` NIST P-256, `RandomNumberGenerator`, `SHA256`, RFC 3279 ASN.1 DER signatures, X.509 `SubjectPublicKeyInfo` public keys)
- **Local Protection:** Windows CNG (`MicrosoftSoftwareKeyStorageProvider`, `CngExportPolicies.None`), per-user Windows DPAPI (`DataProtectionScope.CurrentUser`) for session tokens, and DPAPI-keyed `HMAC-SHA256` tamper detection for locally pinned smartphone public keys
- **Background Worker & IPC:** .NET Generic Host (`BackgroundService`), OS exclusive lock-file single-owner coordination, and ACL-restricted local Named Pipe IPC (`\\.\pipe\PhoneKey.LocalStatus.v1`)
- **Testing:** xUnit (`PhoneKey.Core.Tests`)

---

## Internet Connection Architecture

PhoneKey uses a **central relay server** so the Windows laptop and Android smartphone never need Bluetooth, a shared Wi-Fi network, port forwarding, or public IP addresses:

```text
+---------------------------+        HTTPS / WSS         +---------------------------+
|   PhoneKey Windows App    | <========================> |  PhoneKey Relay Backend   |
|  (CNG ECDSA P-256 Identity|   /api/v1/*  &  /ws        |  (Node.js + SQLite/Prisma)|
|   + Local HMAC Key Store) |   In-Band DEVICE_AUTH      |  windowsUnlockAuthority:  |
+---------------------------+                            |          false            |
                                                         +-------------+-------------+
                                                                       ^
                                                                       | HTTPS / WSS (Phase 05)
                                                                       v
                                                         +---------------------------+
                                                         |   PhoneKey Android App    |
                                                         | (BiometricPrompt+Keystore)|
                                                         +---------------------------+
```

### Single-Owner Process Coordination & IPC
To prevent `PhoneKey.App` and `PhoneKey.Service` from competing for the same active WebSocket session:
- Both processes coordinate through `ConnectionOwnershipCoordinator` using an OS-enforced exclusive lock (`%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\connection-owner.lock`, `FileShare.None`, auto-released on exit).
- By default (`PreferBackgroundServiceConnection = false`), `PhoneKey.App` owns the active WebSocket connection while `PhoneKey.Service` performs periodic health/integrity monitoring.
- When `PreferBackgroundServiceConnection = true`, `PhoneKey.Service` acquires exclusive connection ownership and exposes non-sensitive live status over the current-user-ACL-protected Named Pipe `\\.\pipe\PhoneKey.LocalStatus.v1` (zero unauthenticated network listeners).

---

## Project Structure

```text
Windows/
├── PhoneKey.Windows.sln
├── Directory.Build.props
├── .gitignore
├── README.md
├── src/
│   ├── PhoneKey.Core/
│   │   ├── Authentication/        # AuthenticationEngine, ChallengeManager, DeviceRegistrationService, Simulator
│   │   ├── Cryptography/          # DevicePublicKeyValidator, EcdsaP256SignatureVerifier, SecureNonceGenerator
│   │   ├── Interfaces/            # Authentication, Bluetooth, Storage, and Phase 04 Internet interfaces
│   │   ├── Models/                # 14 InternetConnectionStates, InternetModels, AppSettings, RegisteredDevice
│   │   └── Protocol/              # ChallengePayloadCodec, ProofOfPossessionCodec, ServerUrlPolicy, WebSocketProtocolModels, ReconnectBackoffPolicy
│   ├── PhoneKey.Infrastructure/
│   │   ├── Bluetooth/             # Optional WinRT BLE scanner & discovery service
│   │   ├── Configuration/         # Shared DI registration (ServiceCollectionExtensions)
│   │   ├── Internet/              # WindowsDeviceIdentityStore, DpapiSessionTokenStore, PhoneKeyBackendApiClient, PhoneKeyWebSocketClient, InternetConnectionManager, InternetPairingService, ConnectionOwnershipCoordinator
│   │   ├── Logging/               # Daily file logger + non-sensitive DiagnosticsExporter
│   │   ├── Storage/               # AppDataPaths, DPAPI+HMAC TrustedDeviceStore, JSON settings & history
│   │   └── System/                # Dynamic Windows host info + opt-in startup registration
│   ├── PhoneKey.App/              # Native WPF desktop app (Dashboard, Devices & QR Pairing, Connections, Authentication, Activity History, Settings, About)
│   ├── PhoneKey.Service/          # Background Worker Service + ACL-protected local Named Pipe IPC
│   └── PhoneKey.Cli/              # Diagnostic CLI (status, server-health, register, connect, devices, scan, test-auth, diagnostics)
├── tests/
│   └── PhoneKey.Core.Tests/       # 45 automated unit tests (crypto, replay, URL policy, CNG/DPAPI identity, WS parsing, state transitions, QR pairing)
├── docs/                          # Protocol, Cryptography, BLE design, Threat Model, Windows Unlock specs
└── scripts/                       # build.ps1, test.ps1, publish-win-x64.ps1
```

---

## Prerequisites

- **OS:** Windows 10 (Build 19041+) or Windows 11 (recommended)
- **SDK:** .NET 10.0 SDK (`dotnet --list-sdks`)
- **Backend Server:** Node.js 20+ (SQLite backend — **no Docker, WSL, or PostgreSQL required**)
- **Bluetooth:** Optional — systems without Bluetooth hardware work seamlessly in Internet mode (`Bluetooth unavailable — Internet connection supported.`).

---

## Server Startup Instructions (Docker-Free SQLite)

From the `Server/` directory of `Remote Unlock`:

```powershell
cd ..\Server
npm install
npx prisma generate
npx prisma migrate deploy
npm run build
node dist/server.js
```

Verify the live health endpoint:

```powershell
Invoke-RestMethod http://127.0.0.1:8443/api/v1/health
```

Expected response fields: `status: "ok"`, `database: "connected"`, `databaseProvider: "sqlite"`, `protocolVersion: 1`, `windowsUnlockAuthority: false`.

---

## Windows Build, Test & Run Instructions

Run all commands from inside the `Windows/` directory:

### 1. Restore, Build & Test

```powershell
dotnet restore
dotnet build -c Debug
dotnet build -c Release
dotnet test
```

### 2. Launch the WPF Desktop Application

```powershell
dotnet run --project .\src\PhoneKey.App\PhoneKey.App.csproj
```

Optional flag to start minimized to the Windows system tray:

```powershell
dotnet run --project .\src\PhoneKey.App\PhoneKey.App.csproj -- --minimized
```

### 3. Run the Background Worker Service (Development Console Mode)

```powershell
dotnet run --project .\src\PhoneKey.Service\PhoneKey.Service.csproj
```

> The service is **not** automatically installed as a Windows Service. Press `Ctrl+C` to stop cleanly.

### 4. Diagnostic CLI (`PhoneKey.Cli`)

```powershell
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- status
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- server-health
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- register
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- connect --seconds 10
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- devices
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- test-auth
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- diagnostics --export
```

### 5. Publish for Windows x64 Distribution

```powershell
dotnet publish .\src\PhoneKey.App\PhoneKey.App.csproj -c Release -r win-x64 --self-contained false -o .\publish\PhoneKey-App-win-x64
dotnet publish .\src\PhoneKey.Service\PhoneKey.Service.csproj -c Release -r win-x64 --self-contained false -o .\publish\PhoneKey-Service-win-x64
dotnet publish .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -c Release -r win-x64 --self-contained false -o .\publish\PhoneKey-Cli-win-x64
```

---

## Device Registration & Session Workflow

1. **Persistent Identity Creation:** On first registration, `WindowsDeviceIdentityStore` generates a unique Windows Device ID (`win_<16-hex>`) and creates a **non-exportable ECDSA P-256 key pair** in Windows CNG (`MicrosoftSoftwareKeyStorageProvider`).
2. **Proof-of-Possession Registration (`POST /api/v1/devices/register`):** Windows builds a deterministic binary PoP payload (`PHONEKEY-DEVICE-REGISTER-V1`) binding `ownerKey`, `deviceId`, `"WINDOWS"`, SHA-256 public-key fingerprint, UTC timestamp, and a 32-byte CSPRNG nonce, signs it with its CNG private key (RFC 3279 DER), and submits ONLY the X.509 SPKI public key and signature.
3. **Short-Lived Session Management:** The server returns a short-lived session token encrypted at rest by `DpapiSessionTokenStore` (`internet-session.dpapi`). Subsequent logins use `POST /api/v1/auth/session/challenge` + `POST /api/v1/auth/session/verify` (`PHONEKEY-SESSION-LOGIN-V1`), proactive rotation via `POST /api/v1/auth/session/rotate`, and `Authorization: Bearer` headers (never query parameters).
4. **Authenticated WebSocket Verification (`/ws`):**
   - Connects to `ws://127.0.0.1:8443/ws` (dev) or `wss://<host>/ws` (prod).
   - Receives `DEVICE_CONNECT`, sends in-band `DEVICE_AUTH`, and transitions to `ConnectedAndAuthenticated` **only** after `DEVICE_AUTH_ACK`.
   - While connected, `GET /api/v1/health` reflects `activeWebSocketConnections: 1` (assuming no other clients). Disconnecting decrements it cleanly to `0`.

---

## Secure QR-Code Pairing Workflow

1. Navigate to **Devices** and click **Create QR Pairing Session** (`POST /api/v1/pairing/sessions`).
2. Windows renders a short-lived, single-use QR code containing `protocolVersion`, `pairingId`, temporary `pairingSecret`, `windowsDeviceId`, `windowsDisplayName`, `windowsPublicKeyFingerprint`, and `expiresAtUtc` — **never** private keys or long-lived session tokens.
3. Once an Android Phase 05 client scans and claims the session with its own PoP signature, the server relays `PAIRING_CLAIM_RECEIVED` over WebSocket.
4. Windows independently verifies the Android SPKI key bytes and SHA-256 fingerprint, displays the requesting smartphone's identity and fingerprint, and requires **explicit user approval**.
5. Upon approval, Windows signs `PHONEKEY-PAIRING-CONFIRM-V1` with its CNG key (`POST /api/v1/pairing/sessions/:pairingId/confirm`) and pins the approved Android public key inside its local HMAC-protected trusted store. **Silent public-key replacement for an existing paired device ID is blocked.**

---

## Server Connection Settings & Dev vs. Production Security

Configurable in **Settings → Internet Backend Connection** (`%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\settings.json`):

| Setting | Default | Security Behavior |
|---|---|---|
| `ServerBaseUrl` | `http://127.0.0.1:8443` | Centralized backend URL; normalized & policy-validated |
| `AllowInsecureLoopbackHttp` | `true` (dev loopback only) | Permits HTTP/WS **strictly** for `127.0.0.1`, `localhost`, `::1`; non-loopback hosts **always** require HTTPS/WSS |
| `ConnectionMode` | `Internet` | `Internet`, `Auto`, or `Bluetooth` |
| `OwnerKey` | `owner_<windows-user>` | Shared owner scope required between paired Windows & Android devices |
| `RemoteAuthorizationEnabled` | `false` | **Disabled by default.** Incoming `AUTH_SESSION_REQUEST` messages are rejected unless explicitly opted in |
| `InternetAutoReconnectEnabled` | `true` | Bounded exponential backoff (1s–60s) with ±25% jitter |

### Development vs. Production Security Differences
- **Development (Local Loopback):** HTTP/WS is allowed solely for loopback hosts (`127.0.0.1`, `localhost`, `::1`) when `AllowInsecureLoopbackHttp = true`.
- **Production (Remote Internet Server):** `ServerUrlPolicy` strictly requires `https://` and `wss://` with standard Windows OS certificate validation. Certificate validation is **never** disabled globally, and the client **never** falls back from HTTPS/WSS to HTTP/WS.

---

## Secure Key Storage Design

| Asset | Storage Mechanism | Protection |
|---|---|---|
| Windows Device Identity Private Key | Windows CNG (`MicrosoftSoftwareKeyStorageProvider`) | Non-exportable (`CngExportPolicies.None`); DPAPI `CurrentUser` encrypted PKCS#8 fallback only if CNG creation is restricted |
| Backend Session Token | `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\internet-session.dpapi` | Encrypted via Windows DPAPI (`DataProtectionScope.CurrentUser`); zeroed from memory after use |
| Paired Smartphone Public Keys | `trusted-devices.json` + `store-integrity.key.dpapi` | Public keys only; wrapped in DPAPI-keyed `HMAC-SHA256` envelope checked in constant time (fail-closed on tampering) |
| Private Keys / Biometrics / Windows Passwords | **Never stored** | Android private keys remain in Android Keystore; Windows passwords/PINs are never collected |

---

## Troubleshooting

- **`Server Unavailable` on Connect:** Confirm the SQLite backend is running (`node dist/server.js` inside `Server/`) and `http://127.0.0.1:8443/api/v1/health` returns `200 OK`.
- **`Policy Blocked: Unencrypted HTTP is strictly prohibited for non-loopback host`:** Remote servers must use `https://` with a valid TLS certificate.
- **`Another PhoneKey process currently owns the active backend WebSocket connection`:** Stop `PhoneKey.Service` or adjust `PreferBackgroundServiceConnection` in Settings so only one process owns the active relay connection.
- **`Device Revoked`:** The Windows device was revoked on the server. All sessions are cleared and reconnection stops automatically until re-provisioned.
- **No Bluetooth Hardware:** Expected on desktops/laptops without Bluetooth adapters. Connections displays `Bluetooth unavailable — Internet connection supported.` and Internet mode continues normally.

---

## Known Limitations & Remaining Android Integration Tasks

### Known Limitations
- **Windows Unlock Not Implemented:** Verified authorizations produce `AUTHORIZATION VERIFIED — WINDOWS UNLOCK NOT IMPLEMENTED`. No Credential Provider, password storage, keystroke injection, or Windows security policy edits exist in this phase.
- **Server Is Relay-Only:** The backend cannot forge a valid ECDSA P-256 smartphone signature and has `windowsUnlockAuthority: false`.
- **Relay / Proximity Limitations:** Internet reachability does not prove physical proximity between smartphone and laptop; remote authorization therefore stays disabled by default and requires explicit user opt-in plus cryptographic verification.

### Remaining Android Integration Requirements (Phase 05)
1. Implement Android Keystore EC P-256 non-exportable key generation (`BIOMETRIC_STRONG` + `BiometricPrompt.CryptoObject`).
2. Add HTTPS REST client + authenticated WSS WebSocket client (`OkHttp`) targeting the PhoneKey backend.
3. Implement Android device registration (`POST /api/v1/devices/register` with `PHONEKEY-DEVICE-REGISTER-V1` PoP).
4. Implement QR code scanner + pairing claim (`POST /api/v1/pairing/sessions/:pairingId/claim`) and Windows public-key fingerprint display.
5. Implement remote `AUTH_SESSION_REQUEST` initiation, `AUTH_CHALLENGE` canonical binary signing (`PHONEKEY-AUTH-CHALLENGE-V1`), and `AUTH_RESPONSE` submission.
6. Handle Android background execution limits (and optional push notifications for wake-up).

---

## Technical Documentation

- [Android-to-Windows Communication Protocol](docs/ANDROID_WINDOWS_PROTOCOL.md)
- [Cryptography & Deterministic Payload Encoding](docs/CRYPTOGRAPHY_AND_ENCODING.md)
- [BLE GATT Service & Characteristic Design (Optional Local Transport)](docs/BLE_GATT_DESIGN.md)
- [Security Threat Model & Known Limitations](docs/SECURITY_THREAT_MODEL.md)
- [Future Windows Unlock & Credential Provider Integration](docs/WINDOWS_UNLOCK_INTEGRATION.md)
