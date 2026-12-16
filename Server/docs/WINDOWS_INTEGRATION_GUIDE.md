# Windows Integration Guide (Future Phase 02 — Internet Relay Transport)

> **Scope Notice:** The existing `Windows/` C#/.NET 10 WPF application and Worker Service were NOT modified during server development. This guide explains how to connect `Windows/` to `Server/` cleanly while keeping Bluetooth (`WindowsBluetoothScanner`) as an optional local transport.

## 1. Plugging Into Existing `PhoneKey.Core` Abstractions

`PhoneKey.Core` is already 100% cryptographically compatible with `Server/`:
- `ChallengePayloadCodec.EncodeCanonicalSignableBytes` matches `Server/src/security/challengeCodec.ts` byte-for-byte.
- `EcdsaP256SignatureVerifier` (`DSASignatureFormat.Rfc3279DerSequence`) matches Android Keystore & server PoP signatures identically.
- `IntegrityProtectedTrustedDeviceStore` (DPAPI + HMAC-SHA256) already stores trusted Android public keys safely on disk.

## 2. New Infrastructure Components to Add in Windows Phase 02

Create `PhoneKey.Infrastructure/Relay/`:

1. **`WindowsDeviceIdentityStore`:** Generates a dedicated Windows device ECDSA P-256 key pair (stored in Windows CNG / DPAPI-protected per-user storage) used for `POST /api/v1/devices/register`, PoP session login, and signing `POP_PAIRING_CONFIRM_DOMAIN`.
2. **`InternetRelayClient` (`ClientWebSocket`):**
   - Connects outbound to `wss://<server-domain>/ws` (works over Ethernet, Wi-Fi, VPN, NAT, zero port forwarding).
   - Authenticates in-band via `DEVICE_AUTH` (never in URL), rotates short-lived session tokens via `POST /api/v1/auth/session/rotate`, sends `HEARTBEAT` every 25s, and reconnects with bounded exponential backoff.
   - Tracks live `DEVICE_STATUS` updates for paired smartphones (`online`/`offline`).
3. **`InternetPhoneKeyTransport` (implements `IPhoneKeyTransport`):**
   - Listens for incoming `AUTH_SESSION_REQUEST` from a paired Android device.
   - Verifies that remote authorization is explicitly enabled in `AppSettings` and that the smartphone exists and is enabled in `IntegrityProtectedTrustedDeviceStore`.
   - Calls `ChallengeManager.CreateChallenge(...)`, sends `AUTH_CHALLENGE` over WebSocket, awaits `AUTH_RESPONSE`, passes it into the existing `AuthenticationEngine.VerifyResponseAsync(...)`, and sends `AUTH_VERIFICATION_RESULT` back through the server!
4. **`InternetPairingService` (implements `IPairingService`):**
   - Calls `POST /api/v1/pairing/sessions` and renders `qrPayload` as a QR code in `DevicesView`.
   - On receiving `PAIRING_NOTIFICATION` (`PAIRING_CLAIM_RECEIVED`), displays the Android device name and SHA-256 fingerprint for explicit user confirmation.
   - On user approval, signs `POP_PAIRING_CONFIRM_DOMAIN`, calls `POST /api/v1/pairing/sessions/:pairingId/confirm`, and saves Android's verified X.509 SPKI public key into `IntegrityProtectedTrustedDeviceStore` locally so the server can never silently swap keys.

## 3. Coexistence with Optional Bluetooth Transport & Background Service

- Retain `WindowsBluetoothScanner` and `WindowsDeviceDiscoveryService` as an optional local transport selectable in **Settings** (`Transport Mode: Internet Relay / Local BLE / Auto`).
- Run `InternetRelayClient` inside `PhoneKey.Service` (`PhoneKeyBackgroundWorker`) and surface live paired device online/offline status to the WPF Dashboard over the existing ACL-protected local Named Pipe (`\\.\pipe\PhoneKey.LocalStatus.v1`).
- Windows workstation unlock remains strictly disabled until a reviewed, supported Windows authentication integration (Phase 03) is completed.
