# PhoneKey Server — REST API, WebSocket & Cryptographic Protocol Specification

## 1. Cryptographic Compatibility Contract

Shared identically across **Windows (`PhoneKey.Core`)**, **Android (Phase 02)**, and **Server (`src/security/`)**:

- **Curve:** NIST P-256 (`secp256r1` / `prime256v1`)
- **Public Key Wire Format:** Base64-encoded X.509 `SubjectPublicKeyInfo` DER (`X.509-SPKI-DER`)
- **Fingerprint:** Colon-separated uppercase SHA-256 of canonical SPKI DER (`AA:BB:...`)
- **Signature Algorithm ID:** `ECDSA-P256-SHA256-DER`
- **Signature Wire Format:** Base64-encoded RFC 3279 ASN.1 DER sequence (`SEQUENCE { r INTEGER, s INTEGER }`)
- **Canonical Challenge Encoding (`ChallengePayloadCodec`):** Big-endian binary framing starting with 26-byte ASCII `"PHONEKEY-AUTH-CHALLENGE-V1"`, `uint16 protocolVersion`, length-prefixed UTF-8 `challengeId`, `nonce` (>=32 bytes), `laptopDeviceId`, `smartphoneDeviceId`, `purpose`, and `int64` big-endian UTC epoch ms for `issuedAtUtc` and `expiresAtUtc`.

## 2. REST API Endpoints (`/api/v1`)

All authenticated endpoints require `Authorization: Bearer <sessionToken>`. Credentials in URL query strings are strictly rejected (`401 CREDENTIAL_IN_URL_PROHIBITED`).

| Method | Path | Auth | Purpose | Status Codes |
|---|---|---|---|---|
| `GET` | `/health` & `/api/v1/health` | Public | Server + SQLite database liveness/readiness check (`windowsUnlockAuthority=false`) | `200`, `503` |
| `GET` | `/api/v1/health/details` | Loopback / Diag Token / Bearer | Detailed diagnostics (DB provider, WS count, TLS/enrollment posture) | `200`, `401`, `403` |
| `GET` | `/api/v1/local-wifi/info` | Loopback / Diag Token / Bearer | Local Wi-Fi runtime metadata, LAN IPs & `PHONEKEY_LOCAL_WIFI_V1` QR payload (`local_wifi` mode) | `200`, `401`, `404` |
| `POST` | `/api/v1/owners/enrollment-tokens` | Bearer (Owner) | Mint single-use, short-lived `pke_...` owner-scoped device enrollment token | `201`, `401`, `429` |
| `POST` | `/api/v1/devices/register` | PoP Signed | Register Android/Windows device with ECDSA P-256 Proof-of-Possession | `201`, `400`, `409`, `429` |
| `POST` | `/api/v1/auth/session/challenge` | Public (RL) | Issue 60s single-use 32-byte login nonce for a registered device | `200`, `403`, `404`, `429` |
| `POST` | `/api/v1/auth/session/verify` | PoP Signed | Verify signed login nonce -> issue short-lived Bearer token (15m) | `200`, `401`, `403`, `429` |
| `POST` | `/api/v1/auth/session/rotate` | Bearer | Atomically revoke current session & issue rotated Bearer token | `200`, `401`, `429` |
| `POST` | `/api/v1/auth/session/revoke` | Bearer | Revoke current device session (logout) | `200`, `401` |
| `GET` | `/api/v1/devices` | Bearer | List owner's devices, live online status, and active paired links | `200`, `401` |
| `PATCH` | `/api/v1/devices/:deviceId` | Bearer (Owner) | Rename or enable/disable an owned device | `200`, `400`, `403`, `404` |
| `POST` | `/api/v1/devices/:deviceId/revoke` | Bearer (Owner) | Permanently revoke device, revoke sessions/links, close live WS | `200`, `403`, `404` |
| `POST` | `/api/v1/pairing/sessions` | Bearer (Windows) | Create short-lived single-use QR pairing session + 32-byte secret | `201`, `403`, `429` |
| `POST` | `/api/v1/pairing/sessions/:pairingId/claim` | Bearer (Android) | Claim pairing with secret + PoP signature (locks after 5 bad tries) | `200`, `400`, `403`, `409`, `410`, `429` |
| `POST` | `/api/v1/pairing/sessions/:pairingId/confirm` | Bearer (Windows) | Explicitly approve & pin Android public key fingerprint | `200`, `400`, `403`, `409`, `410` |
| `POST` | `/api/v1/pairing/sessions/:pairingId/cancel` | Bearer (Owner) | Cancel pending or claimed pairing session | `200`, `403`, `404`, `409` |
| `GET` | `/api/v1/auth-sessions/:authSessionId` | Bearer (Owner) | Inspect remote authentication session state | `200`, `403`, `404` |
| `GET` | `/api/v1/activity` | Bearer (Owner) | List redacted security activity events | `200`, `401` |

## 3. Authenticated WebSocket Protocol (`/ws`)

- **Transport:** `wss://<host>/ws` in production (`ws://` in local dev only).
- **In-Band Auth:** Never pass tokens in the URL (`?token=` closes with `4400`). Clients receive `DEVICE_CONNECT` and must send `DEVICE_AUTH` within `5000ms` (otherwise closed with `4401`).
- **Envelope Schema:**
  ```json
  {
    "protocolVersion": 1,
    "correlationId": "corr_a1b2c3d4",
    "type": "AUTH_SESSION_REQUEST",
    "timestampUtc": "2026-12-16T12:00:00.000Z",
    "payload": {}
  }
  ```
- **Supported Message Types:**
  - `DEVICE_CONNECT` (Server -> Client)
  - `DEVICE_AUTH` (Client -> Server) / `DEVICE_AUTH_ACK` (Server -> Client)
  - `SESSION_REFRESH` (Client -> Server) / `SESSION_REFRESH_ACK` (Server -> Client — zero-drop token rotation)
  - `HEARTBEAT` (Client -> Server) / `HEARTBEAT_ACK` (Server -> Client)
  - `WINDOWS_SESSION_STATE` (Windows -> Server -> Paired Android only: `LOCKED` | `UNLOCKED` | `DISCONNECTED` | `UNKNOWN`)
  - `DEVICE_STATUS` (Server -> Paired Peer only: `online: true | false`)
  - `PAIRING_NOTIFICATION` (Server -> Windows/Android: `PAIRING_CLAIM_RECEIVED`, `PAIRING_CONFIRMED`, `PAIRING_CANCELLED`)
  - `AUTH_SESSION_REQUEST` (Android -> Server -> Paired Windows)
  - `AUTH_CHALLENGE` (Windows -> Server -> Paired Android)
  - `AUTH_RESPONSE` (Android -> Server -> Paired Windows — atomic single-use relay)
  - `AUTH_VERIFICATION_RESULT` (Windows -> Server -> Paired Android)
  - `AUTH_CANCEL` (Either participant -> Server -> Peer)
  - `AUTH_EXPIRED` (Server sweeper -> Both participants)
  - `ERROR` (Server -> Sender with structured `code`, `message`, `correlationId`)
