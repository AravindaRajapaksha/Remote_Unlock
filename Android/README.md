# PhoneKey — Android Application

**Tagline:** *Your Phone. Your Key.*  
**Developer:** Nuranova Solutions  
**Package:** `com.nuranova.phonekey`  
**Language & UI:** Native Java + XML Layouts (Material 3, ViewBinding, AndroidX — no Kotlin, no Jetpack Compose, no WebViews)  
**SDK Targets:** `minSdk 23` (Android 6.0) · `targetSdk 36` · `compileSdk 37`  
**Target Device:** Samsung Galaxy S21 FE

---

## 1. Overview & Architecture

PhoneKey for Android is the smartphone authentication companion for the PhoneKey cross-platform system (`Android/`, `Windows/`, `Server/`). It combines:

- **Phase 01 (Preserved):** Native `AndroidX BiometricPrompt` strong-biometric verification, device hardware inspection, and local fingerprint self-test.
- **Phases 05–09A (Internet, SPKI-Pinned Local Wi-Fi, Auto-Reconnect & Locked Windows Auth):** Direct HTTPS REST + authenticated WebSocket (`wss://`) communication with the PhoneKey backend server, SPKI-pinned self-hosted Local Wi-Fi TLS (`PinnedLocalTlsSupport`, `LocalWifiQrParser`, `LanDiscoveryManager`), foreground relay service (`PhoneKeyRelayService`), Android Keystore ECDSA P-256 cryptographic identity & per-operation biometric `CryptoObject` signing, offline CameraX + ZXing QR-code pairing, pinned trusted-computer management, and real-time remote challenge-response authorization (**76/76 active JUnit tests**, `2` opt-in live tests skipped).

> **Important Scope Notice:**  
> Successful remote verification proves cryptographic fingerprint authorization to the Windows application (`"Fingerprint authorization verified."`). **Windows unlock integration is not implemented.** Neither this app nor the backend (`windowsUnlockAuthority: false`) bypasses or modifies the Windows lock screen.

### Package Architecture

```text
Android/app/src/main/java/com/nuranova/phonekey/
├── PhoneKeyApplication.java           # App-scoped singleton lifecycle & connection manager host
├── MainActivity.java                  # Single-activity shell: TopBar, Drawer (6 items), BottomNav (5 items)
├── auth/                              # Phase 01 + CryptoObject BiometricPrompt layer
│   ├── AuthState.java
│   ├── BiometricAuthCallback.java
│   ├── BiometricAuthManager.java      # BIOMETRIC_STRONG + authenticateWithCryptoObject(...)
│   ├── BiometricAuthResult.java
│   └── BiometricAvailability.java
├── model/                             # Strongly typed domain, wire, state (14 conn / 19 auth) & settings models
├── protocol/                          # Pure-Java cross-platform codecs (100% JVM-testable)
│   ├── ProtocolConstants.java         # Exact wire constants shared with Server & Windows
│   ├── ChallengePayloadCodec.java     # Byte-for-byte PHONEKEY-AUTH-CHALLENGE-V1 encoder
│   ├── ProofOfPossessionCodec.java    # REGISTER, SESSION_LOGIN, PAIRING_CLAIM PoP encoders
│   ├── PublicKeyUtils.java            # EC P-256 SPKI validator, AA:BB:... fingerprint, DER <-> P1363
│   ├── PairingQrParser.java           # Strict QR JSON validation, expiry & credential-leak refusal
│   ├── ServerUrlPolicy.java           # Production HTTPS/WSS enforcement & debug loopback policy
│   ├── WebSocketEnvelopeCodec.java    # 8 KB bounded envelope parser/serializer (Protocol v1)
│   ├── ReconnectBackoffPolicy.java    # Bounded exponential backoff with jitter
│   ├── IsoTimestampParser.java        # API 23+ ISO-8601 UTC parser (.NET & Node.js compatible)
│   └── Base64Compat.java              # Pure-Java RFC 4648 Base64 codec
├── security/                          # Android Keystore & device identity layer
│   ├── AndroidKeystoreKeyManager.java # Keystore EC P-256 + per-use BIOMETRIC_STRONG + honest KeyInfo check
│   ├── AndroidBiometricCryptoProvider.java # Strict BiometricPrompt.CryptoObject Signature provider
│   ├── DeviceIdentityManager.java     # Persistent and_<16-hex> identity & explicit key reset
│   └── EncryptedSessionStore.java     # Keystore AES-256-GCM encrypted session token persistence
├── network/                           # Background networking & connection state machine
│   ├── PhoneKeyApiClient.java         # OkHttp /api/v1/* REST client (Bearer headers, 256 KB cap)
│   ├── PhoneKeyWebSocketClient.java   # OkHttp /ws client (in-band DEVICE_AUTH, 25s heartbeat, single-flight)
│   └── PhoneKeyConnectionManager.java # Central state coordinator, session rotation, QR & auth workflows
├── storage/                           # Local persistence (never stores private keys or secrets)
│   ├── SettingsRepository.java        # Server URL, owner key, timeout, auto-reconnect, notification prefs
│   ├── TrustedComputerStore.java      # Locally pinned Windows public keys (blocks silent substitution)
│   └── ActivityHistoryRepository.java # Bounded (300-entry) redacted security audit log
├── notifications/
│   └── PhoneKeyNotificationHelper.java # Foreground-tap notification when challenge arrives in background
├── ui/                                # 6-screen XML + Fragment UI & CameraX QR scanner
│   ├── DashboardFragment.java         # System overview + clearly separated Local Fingerprint Self-Test
│   ├── ComputersFragment.java         # Paired Windows list, online/offline status, rename/revoke, QR trigger
│   ├── ConnectionsFragment.java       # Server health, DB provider, PoP register, WS connect/disconnect
│   ├── AuthenticationFragment.java    # Live challenge countdown, 19-state tracker, CryptoObject signing
│   ├── ActivityFragment.java          # Redacted audit log viewer & clear action
│   ├── SettingsFragment.java          # Server URL, owner key, Keystore inspection, confirmed key reset
│   ├── QrScannerActivity.java         # CameraX + ZXing Core offline QR scanner
│   └── MainViewModel.java             # Phase 01 biometric test ViewModel
└── utils/
    └── DeviceUtils.java               # Hardware & app version helpers
```

---

## 2. Dependencies Added

All dependencies are Java-compatible, actively maintained, and compatible with `minSdk 23` without requiring Google Play Services or Kotlin source code:

| Dependency | Version | Purpose |
|---|---|---|
| `com.squareup.okhttp3:okhttp` | `4.12.0` | HTTPS REST & authenticated WebSocket (`wss://`) client using standard Android OS TLS certificate validation |
| `androidx.camera:camera-{core,camera2,lifecycle,view}` | `1.4.2` | Camera preview and `ImageAnalysis` pipeline for QR-code pairing (`minSdk 21+`) |
| `com.google.zxing:core` | `3.5.3` | Pure-Java offline QR-code decoding (`minSdk 23`-safe; avoids `zxing-android-embedded`'s `minSdk 24` conflict) |
| `androidx.fragment:fragment` | `1.8.6` | 6-destination Fragment navigation |
| `androidx.recyclerview:recyclerview` | `1.4.0` | Paired computers list & security activity log |
| `androidx.drawerlayout:drawerlayout` | `1.2.0` | Navigation drawer exposing all 6 screens cleanly alongside the 5-item bottom bar |
| `org.json:json` (test) | `20240303` | Standard `org.json` implementation for JVM unit tests |
| `com.squareup.okhttp3:mockwebserver` (test) | `4.12.0` | Real HTTP + WebSocket handshake verification in JVM unit tests |

---

## 3. Server Configuration & Transport Security

Configure the server address in **Settings** (or via **Connections**):

- **Production / Release Builds:**
  - Strictly require `https://` (REST) and `wss://` (WebSocket).
  - `app/src/main/res/xml/network_security_config.xml` sets `cleartextTrafficPermitted="false"` and trusts only system certificate authorities.
  - `ServerUrlPolicy` rejects `http://`, `ws://`, embedded credentials (`user:pass@host`), and query strings (`?token=...`).
  - TLS certificate validation is **never** disabled and no trust-all `TrustManager` exists.
- **Debug Builds Only (Local Development with `adb reverse`):**
  - `app/src/debug/res/xml/network_security_config.xml` overrides cleartext **exclusively** for `127.0.0.1` and `localhost` (remote cleartext IPs such as `http://192.168.x.x` remain blocked).
  - Enabling **"Allow debug loopback HTTP (`adb reverse`)"** in Settings allows `http://127.0.0.1:8443` in `debug` builds only. Release builds ignore and reject this flag unconditionally.

---

## 4. Android Keystore & Cryptographic Design

PhoneKey uses **Android Keystore (`AndroidKeyStore`)** and **never** exports private keys or stores them in `SharedPreferences` or files.

### Keystore Key Separation

1. **`phonekey.android.biometric.ecp256.v1` (`ALIAS_BIOMETRIC_AUTH`):**
   - Algorithm: ECDSA on curve `secp256r1` (NIST P-256), `SHA256withECDSA`.
   - Public key export: X.509 `SubjectPublicKeyInfo` (DER, Base64), fingerprinted as uppercase colon-delimited SHA-256 (`AA:BB:...`).
   - Biometric enforcement:
     - **API 30+ (Android 11+, including Samsung Galaxy S21 FE):** `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)` — every single `Signature.sign()` call requires a fresh strong biometric authentication bound through `BiometricPrompt.CryptoObject`.
     - **API 24–29:** `setUserAuthenticationRequired(true)` with `setUserAuthenticationValidityDurationSeconds(-1)` (per-use auth) and `setInvalidatedByBiometricEnrollment(true)`.
     - **API 23:** `setUserAuthenticationRequired(true)` with per-use auth.
2. **`phonekey.android.identity.ecp256.v1` (`ALIAS_DEVICE_IDENTITY`):**
   - Non-exportable EC P-256 device identity key stored in `AndroidKeyStore`.
   - If the user enrolls or changes fingerprints in Android Settings, Android Keystore automatically invalidates the key (`KeyPermanentlyInvalidatedException`), and PhoneKey prompts explicit re-enrollment rather than falling back to an unprotected key.
   - **Honest hardware-backing reporting:** `AndroidKeystoreKeyManager.inspectSecurityLevel()` inspects `KeyInfo.getSecurityLevel()` (API 31+) or `KeyInfo.isInsideSecurityHardware()` (API 23–30) and reports `StrongBox`, `TEE`, `Software`, or `Unknown` honestly — never claiming hardware backing unless verified.

2. **`phonekey_device_identity_ec_p256` (`ALIAS_DEVICE_IDENTITY`):**
   - Separate non-biometric EC P-256 Keystore key provisioned for future dual-key Protocol v2 backend support (transport identity vs. biometric signing separation).
   - **Never** used to sign `AUTH_CHALLENGE` payloads.

3. **`phonekey_session_aes256_gcm` (`ALIAS_SESSION_AES`):**
   - Android Keystore AES-256-GCM key used by `EncryptedSessionStore` to encrypt persisted session tokens (`IV + ciphertext + 128-bit GCM auth tag`) at rest in app-private storage.

### Current Single-Key Backend Compatibility Note

The current PhoneKey backend (`Server/prisma/schema.prisma`, Protocol v1) stores a single `publicKeySpkiBase64` per device, used both for server PoP checks and pinned by Windows to verify biometric-signed `AUTH_RESPONSE` challenges. To remain 100% compatible with the unmodified `Server/` and `Windows/` components without weakening biometric signing:

- Android registers `ALIAS_BIOMETRIC_AUTH`'s public key with the backend so Windows pins and verifies the exact fingerprint-protected Keystore key.
- Routine WebSocket `HEARTBEAT` frames and proactive `POST /api/v1/auth/session/rotate` calls authenticate with the encrypted Bearer session token — **zero fingerprint prompts** occur during normal connected operation.
- Only interactive registration, QR pairing claim, full login after session expiration, and `AUTH_CHALLENGE` signing invoke `BiometricPrompt.CryptoObject`.
- A documented future Protocol v2 backend enhancement can store `identityPublicKeySpkiBase64` and `authPublicKeySpkiBase64` separately so even session re-login after expiry uses `ALIAS_DEVICE_IDENTITY` silently while `AUTH_CHALLENGE` remains bound to `ALIAS_BIOMETRIC_AUTH`.

### Cross-Platform Cryptographic Compatibility (Android Java ↔ Windows .NET ↔ Node.js Server)

| Parameter | Value Across All 3 Components |
|---|---|
| Asymmetric curve | ECDSA NIST P-256 (`secp256r1`) |
| Hash algorithm | SHA-256 (`SHA256withECDSA`) |
| Public-key encoding | X.509 `SubjectPublicKeyInfo` DER (`X.509-SPKI-DER`), Base64 |
| Fingerprint format | Uppercase colon-delimited SHA-256 of SPKI DER (`AA:BB:...`, 95 chars) |
| Wire signature format | RFC 3279 ASN.1 DER sequence (`ECDSA-P256-SHA256-DER`) — native to Java `SHA256withECDSA`, .NET `DSASignatureFormat.Rfc3279DerSequence`, and Node.js `crypto.verify('sha256', ...)` |
| Challenge binary encoding | `PHONEKEY-AUTH-CHALLENGE-V1` + `uint16 BE` version + length-prefixed UTF-8/raw fields + `int64 BE` UTC epoch millis |
| Proof-of-Possession domains | `PHONEKEY-DEVICE-REGISTER-V1`, `PHONEKEY-SESSION-LOGIN-V1`, `PHONEKEY-PAIRING-CLAIM-V1` |

`PublicKeyUtils` also implements strict DER structure validation and `derToIeeeP1363` / `ieeeP1363ToDer` converters verified in unit tests.

---

## 5. Device Registration, WebSocket, QR Pairing & Biometric Signing Workflows

### A. Device Registration (`POST /api/v1/devices/register`)
1. Open **Settings** and enter the **Server URL** and the exact **Owner Key** used by your PhoneKey Windows desktop app (e.g., `owner_<windows-user>`).
2. Open **Connections**, tap **Test Server Connection** (`GET /api/v1/health`), then tap **Register Device**.
3. Android prepares a `PHONEKEY-DEVICE-REGISTER-V1` Proof-of-Possession signature via `BiometricPrompt.CryptoObject`, submits the Android `X.509-SPKI-DER` public key (`deviceType: "ANDROID"`), persists the device registration metadata, and encrypts the returned session token in `EncryptedSessionStore`.

### B. Authenticated WebSocket (`ws://` / `wss://` `/ws`)
1. Tap **Connect** on **Connections** or **Dashboard**.
2. `PhoneKeyWebSocketClient` connects to `/ws` (never placing tokens in URL query parameters), waits for `DEVICE_CONNECT`, sends in-band `DEVICE_AUTH`, and transitions to **Connected and Authenticated** only after `DEVICE_AUTH_ACK`.
3. Sends periodic `HEARTBEAT` messages every 25s, proactively rotates sessions via `POST /api/v1/auth/session/rotate` before expiry, enforces an 8,192-byte frame cap, rejects unknown protocol versions, prevents duplicate sockets, and reconnects on unexpected drop using bounded exponential backoff with jitter (`1s → 30s`).

### C. Secure QR-Code Pairing
1. On **PhoneKey Windows**, open **Devices** and create a short-lived pairing QR code (`POST /api/v1/pairing/sessions`).
2. On **PhoneKey Android**, tap **Pair Computer** (Dashboard or Computers). Grant camera permission if prompted (`QrScannerActivity` runs offline CameraX + ZXing).
3. `PairingQrParser` validates protocol version, payload size, expiration, SHA-256 fingerprint syntax, and rejects payloads containing prohibited fields (`privateKey`, `sessionToken`).
4. Android displays the **Windows computer name, Device ID, and SHA-256 public-key fingerprint** and asks for explicit user confirmation.
5. Upon confirmation, Android signs `PHONEKEY-PAIRING-CLAIM-V1` (binding `pairingId`, `SHA-256(pairingSecret)`, `androidDeviceId`, `windowsDeviceId`, and `androidFingerprint`) via `BiometricPrompt.CryptoObject` and calls `POST /api/v1/pairing/sessions/:id/claim`.
6. On **PhoneKey Windows**, explicitly **Approve** the incoming smartphone claim (`POST /api/v1/pairing/sessions/:id/confirm`).
7. When `PAIRING_CONFIRMED` arrives, Android pins the Windows device ID + SHA-256 fingerprint in `TrustedComputerStore` (which throws `SecurityException` if any future message attempts silent public-key substitution).

### D. Fingerprint-Authorized Remote Challenge Signing
1. On **Computers** or **Authentication**, select an online paired Windows computer and tap **Authorize Computer** (`AUTH_SESSION_REQUEST`).
2. Windows verifies remote authorization is enabled and generates a fresh single-use 60-second `AUTH_CHALLENGE`.
3. Android validates protocol version, target device ID, purpose, and expiration, and starts a live expiration countdown.
4. Tap **Sign with Fingerprint** (or approve from foreground). Android initializes `Signature.getInstance("SHA256withECDSA")` with `ALIAS_BIOMETRIC_AUTH` inside `BiometricPrompt.CryptoObject`.
5. After genuine strong biometric authentication, Android signs the exact `ChallengePayloadCodec.encodeCanonicalSignableBytes(challenge)` bytes using the authorized `CryptoObject` (never a boolean fallback) and transmits `AUTH_RESPONSE`.
6. Windows independently verifies the ECDSA P-256 DER signature against its locally pinned Android public key and returns `AUTH_VERIFICATION_RESULT`.
7. Android displays **`Fingerprint authorization verified.`** alongside **`Windows unlock integration is not implemented.`**

---

## 6. Building, Testing & Running on Samsung Galaxy S21 FE

### Build & Run Automated Unit Tests (PowerShell from workspace root)

```powershell
# Run all JVM unit tests (includes Phase 01 biometric tests, protocol/crypto interop,
# Windows golden vector verification, OkHttp MockWebServer REST + WS, and trust-pinning tests)
Set-Location ".\Android"
.\gradlew.bat testDebugUnitTest --no-daemon

# Build Debug APK
.\gradlew.bat assembleDebug --no-daemon

# Build R8-minified Release APK (unsigned)
.\gradlew.bat assembleRelease --no-daemon
```

Generated APKs:
- Debug: `Android/app/build/outputs/apk/debug/app-debug.apk`
- Release (unsigned): `Android/app/build/outputs/apk/release/app-release-unsigned.apk`

### Local Development Testing on Physical Samsung Galaxy S21 FE (USB + `adb reverse`)

Because the local development server listens on `http://127.0.0.1:8443` on your Windows PC, a physical phone cannot reach `127.0.0.1` directly without ADB reverse port forwarding:

1. Start the local PhoneKey SQLite backend on Windows:
   ```powershell
   Set-Location ".\Server"
   npm run dev
   ```
2. Start the PhoneKey Windows desktop app and connect it to `http://127.0.0.1:8443` (note your Owner Key shown in Windows Settings).
3. Connect your **Samsung Galaxy S21 FE** via USB with **USB Debugging** enabled, then forward port `8443`:
   ```powershell
   adb devices
   adb reverse tcp:8443 tcp:8443
   ```
4. Install the Debug APK:
   ```powershell
   adb install -r ".\Android\app\build\outputs\apk\debug\app-debug.apk"
   ```
5. In the Android app:
   - Open **Settings**: set **Server Base URL** to `http://127.0.0.1:8443`, enable **"Allow debug loopback HTTP (`adb reverse`)"**, enter the same **Owner Key** used by Windows, and tap **Save Settings**.
   - Open **Connections**: tap **Test Server Connection** → **Register Device** → **Connect**.
   - Verify `http://127.0.0.1:8443/api/v1/health` now shows `"activeWebSocketConnections": 2` (Windows + Android).
   - Open **Computers** → **Pair Computer**, scan the QR code shown in PhoneKey Windows, confirm the computer fingerprint, and approve on Windows.
   - Open **Authentication** → **Authorize Computer**, authenticate with your physical fingerprint on the S21 FE, and verify Windows displays `Fingerprint authorization verified.`

> Remove ADB reverse forwarding when done with local USB testing: `adb reverse --remove tcp:8443`.

---

## 7. Android Background Execution Limitations & Future Push Plan

- Modern Android (API 26+ Doze mode, App Standby Buckets, Samsung One UI battery optimization) aggressively suspends background sockets when the app is not in the foreground.
- PhoneKey prioritizes reliable **foreground** WebSocket connectivity and **never** attempts to display `BiometricPrompt` from an unauthorized background context.
- If an `AUTH_CHALLENGE` arrives while the app process is alive in the background, `PhoneKeyNotificationHelper` posts a high-importance user-visible notification; tapping it opens `MainActivity` directly to the **Authentication** screen so the user can review the challenge and authenticate safely in the foreground.
- For reliable wake-up when the Android app has been stopped or Doze-restricted over the public internet, a future phase should add **Firebase Cloud Messaging (FCM)** high-priority data wake-up pings (carrying only an opaque `authSessionId`, never secrets or challenges) that prompt the user to open PhoneKey and fetch/sign the challenge over the authenticated connection.

---

## 8. Public Deployment Requirements

When moving beyond local `adb reverse` testing so Android (mobile data) and Windows (home/office network) communicate over the public internet without USB:

1. Host the PhoneKey backend behind a valid **HTTPS / WSS TLS reverse proxy** (e.g., Caddy, Nginx + Let's Encrypt, Cloudflare Tunnel, Railway, Render, or Fly.io) with a publicly trusted TLS certificate.
2. No Docker, WSL, or PostgreSQL is required for local development (SQLite runs natively), though a managed PostgreSQL instance is recommended for multi-instance public production deployments.
3. Build a signed **Release APK** (`assembleRelease`), configure the public `https://your-phonekey-domain` URL in Android & Windows Settings, and leave debug loopback HTTP disabled.

---

## 9. Known Limitations & Security Boundaries

- **Windows unlock is not implemented:** `windowsUnlockAuthority` remains `false`; no Windows Credential Provider or lock-screen integration exists in this phase.
- **Physical device tests:** Automated JVM unit tests and live Java ↔ SQLite Server ↔ Windows `.NET` integration tests verify protocol, REST, WebSocket, QR parsing, and ECDSA P-256 DER signature interoperability, whereas on-device `AndroidKeyStore` TEE/StrongBox hardware backing, live fingerprint sensor prompting, and live CameraX QR capture require running the APK on a physical Android device (e.g., Samsung Galaxy S21 FE).
- **Key attestation:** Android Key Attestation certificate-chain verification on Windows/Server is not yet enforced; Windows accurately records `AttestationVerified = false` until a future attestation phase.
- **Single-key backend schema:** See Section 4 above for the optional Protocol v2 dual-key enhancement.

---

## 10. Troubleshooting

| Symptom | Cause & Resolution |
|---|---|
| `Server address must use https://` | Release builds prohibit `http://`. In Debug builds for USB testing, enable **"Allow debug loopback HTTP (`adb reverse`)"** in Settings and use `http://127.0.0.1:8443`. |
| `Connection failed` on `127.0.0.1:8443` | Ensure `Server` (`npm run dev`) is running on Windows AND run `adb reverse tcp:8443 tcp:8443` after every USB reconnect. |
| `OWNERSHIP_MISMATCH` during QR pairing | Android and Windows must be registered under the exact same **Owner Key** in Settings. |
| `KeyPermanentlyInvalidatedException` | System fingerprints changed on the phone. Open **Settings → Reset Device Identity & Keys**, then re-register and re-pair. |
| Camera preview blank in QR scanner | Grant **Camera** permission in Android App Settings and ensure adequate lighting on the Windows QR code. |
| `DEVICE_REVOKED` / `401` | This device was revoked from Windows or the session expired. Tap **Reauthenticate** on **Connections** (or reset identity and re-register if revoked). |
