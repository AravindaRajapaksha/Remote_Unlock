# Android Integration Guide (Future Phase 02 — Internet Relay)

> **Scope Notice:** The existing `Android/` Phase 01 project (Java + XML + AndroidX `BiometricPrompt`) was NOT modified during server development. This document specifies how `Android/` will integrate with `Server/` in Phase 02.

## 1. Android Keystore & BiometricPrompt CryptoObject

The existing Phase 01 contracts in `com.nuranova.phonekey.security` already match this server's exact cryptography:

- **`KeyPairSpec.Algorithm.EC_P256`** (`secp256r1`, `SHA256withECDSA`) -> matches server `EC-P256` / `ECDSA-P256-SHA256-DER`.
- **Two Separate Keys Recommended:**
  1. **Device Identity / Session Key** (Android Keystore EC P-256, unlocked when device is unlocked) — used for `POST /api/v1/auth/session/verify` and WebSocket login without prompting for fingerprint on every background reconnect.
  2. **Biometric Authentication Signing Key** (Android Keystore EC P-256, `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`, `setInvalidatedByBiometricEnrollment(true)`, StrongBox preferred) — passed via `BiometricPrompt.CryptoObject(Signature)` ONLY when signing an `AUTH_CHALLENGE`.
- **Canonical Encoding in Java:** Implement `ChallengePayloadCodec.java` using `ByteArrayOutputStream` + `DataOutputStream` (`writeBytes("PHONEKEY-AUTH-CHALLENGE-V1")`, `writeShort(1)`, length-prefixed UTF-8 strings + raw nonce bytes, `writeLong(issuedAtEpochMs)`, `writeLong(expiresAtEpochMs)`). `DataOutputStream` uses big-endian byte order matching `Server/src/security/challengeCodec.ts` and `Windows/src/PhoneKey.Core/Protocol/ChallengePayloadCodec.cs` identically.

## 2. Networking & Secure WebSocket Architecture

- Add `android.permission.INTERNET` and `android.permission.CAMERA` (for QR code scanning) in Phase 02.
- Use **OkHttp** (`OkHttpClient`) for HTTPS REST calls and `WebSocketListener` for `wss://<domain>/ws`:
  - Enforce TLS 1.2/1.3 (Android `network_security_config.xml` disabling cleartext traffic in release builds).
  - Never include `sessionToken` in the WebSocket URL; send `DEVICE_AUTH` immediately after `onOpen` / `DEVICE_CONNECT`.
  - Send `HEARTBEAT` every 25s and implement bounded exponential backoff (1s -> 2s -> 4s -> max 60s with jitter) when network switches (Wi-Fi <-> 4G/5G).

## 3. QR Pairing & Registered Computer Management

1. Windows displays QR code encoding `{ protocolVersion, pairingId, pairingSecret, windowsDeviceId, windowsDisplayName, windowsPublicKeyFingerprint, expiresAtUtc }`.
2. Android scans QR, displays Windows computer name & SHA-256 fingerprint for user verification, signs `POP_PAIRING_CLAIM_DOMAIN` with its key, and calls `POST /api/v1/pairing/sessions/:pairingId/claim`.
3. Wait for `PAIRING_NOTIFICATION` (`PAIRING_CONFIRMED`) after the user clicks Approve on Windows, then store the Windows computer's metadata and fingerprint in EncryptedSharedPreferences/Room.

## 4. Android Background Execution Limits & Push Notifications

- Modern Android (Samsung One UI / Android 14–16 Doze & App Standby) suspends idle background WebSocket connections when the app is not in the foreground.
- **Recommended Phase 02 UX:** Keep WebSocket active while the PhoneKey app is open (the user opens PhoneKey on their S21 FE to see paired computers online/offline and tap **"Authenticate Laptop"** -> initiates `AUTH_SESSION_REQUEST` -> receives `AUTH_CHALLENGE` -> shows `BiometricPrompt`).
- **Optional Future Push Wakeup (Phase 03+):** If Windows ever initiates requests while Android is asleep, integrate Firebase Cloud Messaging (FCM) high-priority **data-only wakeups** containing ONLY `{ authSessionId }` (never sensitive payloads or challenges), prompting Android to reconnect `wss://` and fetch the challenge securely.
