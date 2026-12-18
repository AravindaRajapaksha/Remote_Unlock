# PhoneKey — Phase 08: Production Security Audit & Hardening Architecture

**Product:** PhoneKey — Your Phone. Your Key.  
**Developer:** Nuranova Solutions

---

## 1. Pre-Phase-08 Security Audit Findings & Fixes

Before preparing PhoneKey for public internet exposure, a full audit of `Server/`, `Windows/`, and `Android/` identified the following security gaps, all of which have been addressed in Phase 08:

| Severity | Component | Audit Finding | Phase 08 Fix Implemented |
|---|---|---|---|
| **CRITICAL** | `Server` | `POST /api/v1/devices/register` accepted any unauthenticated caller with a predictable `ownerKey` (e.g., `owner_rusal`), allowing an attacker on the public internet to attach a rogue device to an existing owner and list/disable/revoke victim devices. | Mandatory high-entropy `REGISTRATION_ENROLLMENT_SECRET` in `NODE_ENV=production` (fail-closed startup validation) + `X-PhoneKey-Enrollment-Token` header verified in constant time + new single-use owner-scoped `OwnerEnrollmentToken` (`POST /api/v1/owners/enrollment-tokens`, prefix `pke_`) + registration nonce replay cache. |
| **CRITICAL** | `Server` | `NODE_ENV=production` did not reject unencrypted HTTP or plain WS upgrades, did not enforce HSTS, and did not validate startup configuration fail-closed. | Added `createRequireHttpsMiddleware` (`426 HTTPS_REQUIRED`), WebSocket TLS upgrade validation (`4403 WSS_REQUIRED`), HSTS (`max-age=31536000; includeSubDomains`), CSWSH `Origin` validation, and `validateConfigSafety()` fail-closed startup checks. |
| **HIGH** | `Windows` & `Android` | Cross-server Bearer token leakage: `RotateSessionAsync` (Windows) and 6 API methods in `PhoneKeyConnectionManager` (Android) could send a cached session token from Server A (`127.0.0.1`) to Server B after changing `ServerBaseUrl`. | Enforced strict `session.ServerUrl == normalizedServerUrl` checks across all Windows and Android authenticated paths; server migration now clears old session tokens immediately before touching the new server. |
| **HIGH** | `Server` | Live WebSocket connections authenticated once at `DEVICE_AUTH` and never expired when `DEVICE_SESSION_TTL_SECONDS` elapsed. | Bound `sessionExpiresAtMs` to each `ManagedClient`, enforced expiry on heartbeats/auth frames (`4401`), and added zero-drop in-band `SESSION_REFRESH` / `SESSION_REFRESH_ACK` on Server, Windows, and Android. |
| **HIGH** | `Server` | Public `/api/v1/health` disclosed `databaseProvider`, `activeWebSocketConnections`, and server `version` to unauthenticated internet scanners. | Minimized public `/health` and `/api/v1/health` in production to `{ status, service, protocolVersion, database, windowsUnlockAuthority: false }`; moved detailed diagnostics to authenticated `/api/v1/health/details`. |
| **HIGH** | `Server` | No per-IP WebSocket connection cap, no per-authenticated-device REST rate limit, no per-socket WS message/auth throttling, and `DEVELOPMENT_SIMULATION` not blocked in production. | Added `MAX_WS_CONNECTIONS_PER_IP`, `REGISTRATION_RATE_LIMIT_MAX_REQUESTS`, `DEVICE_RATE_LIMIT_MAX_REQUESTS`, `WS_MAX_MESSAGES_PER_WINDOW`, `WS_MAX_AUTH_REQUESTS_PER_WINDOW`, and blocked `DEVELOPMENT_SIMULATION` / `isSimulated` in `NODE_ENV=production`. |
| **MEDIUM-HIGH** | `Android` | Unbounded `body.bytes()` read before 256 KB check; missing `ConnectionSpec.MODERN_TLS` explicit enforcement; missing runtime `POST_NOTIFICATIONS` request on Android 13+; no `NetworkCallback` for Wi-Fi/mobile-data switches. | Added stream-bounded 256 KB read, explicit `ConnectionSpec.MODERN_TLS` + defense-in-depth non-TLS rejection, runtime `POST_NOTIFICATIONS` request, `ConnectivityManager.NetworkCallback`, and opt-in user-visible Foreground Service (`PhoneKeyRelayService`). |
| **MEDIUM** | `Windows` | Phase 07C cancellation bug classified Android user cancellation as `MalformedResponse: Cancelled by user on Android`; TLS errors were masked as generic `"Server unavailable"`; no `NetworkChange` recovery; `SettingsViewModel` had no server-migration confirmation dialog. | Fixed cancellation across `AuthenticationEngine`, `InternetConnectionManager`, `BackgroundAuthenticationCoordinator`, and `DesktopServiceBridge` (`VerificationStatus.Cancelled`), enforced `Tls12 | Tls13` + `X509RevocationMode.Online` + explicit TLS error reporting, added `NetworkChange` recovery, and added explicit migration confirmation + memory-only enrollment token support. |

---

## 2. Cryptographic & Trust Boundaries

1. **Relay Is Not a Windows Authentication Authority (`windowsUnlockAuthority = false`):**
   - The server NEVER receives private keys, raw fingerprints, biometric templates, Windows passwords, or Windows PINs.
   - Windows independently verifies every ECDSA P-256 (`SHA256withECDSA`, RFC 3279 DER) signature over deterministic canonical binary bytes (`PHONEKEY-AUTH-CHALLENGE-V1`) using its **locally HMAC-protected pinned Android public key**.
2. **Owner Namespace vs. Enrollment Secret:**
   - `ownerKey` is strictly an **owner namespace label**, NEVER an authentication secret.
   - In production, registering a device requires cryptographic proof-of-possession of an ECDSA P-256 keypair **AND** either:
     - `X-PhoneKey-Enrollment-Token: <REGISTRATION_ENROLLMENT_SECRET>` (high-entropy 256-bit server bootstrap secret), OR
     - `X-PhoneKey-Enrollment-Token: <pke_...>` (short-lived, single-use owner enrollment token issued by an already-authenticated device via `POST /api/v1/owners/enrollment-tokens`).
   - Setting `ALLOW_BOOTSTRAP_SECRET_FOR_EXISTING_OWNER=false` enforces that once an owner has registered their first device, additional devices for that owner can **only** be added via a single-use owner-issued `pke_` token.
3. **Secret & Log Redaction:**
   - Pino redacts `authorization`, `x-phonekey-enrollment-token`, `x-phonekey-diagnostics-token`, `sessionToken`, `pairingSecret`, `enrollmentToken`, `token`, `secret`, `privateKey`, and `password`.
   - Global middleware and WebSocket upgrade handlers reject any token placed in URL query strings (`401` / `4400`).
4. **Dependency Security Audit:**
   - `npm --prefix Server audit` verified **0 vulnerabilities** across 302 dependencies (`info: 0, low: 0, moderate: 0, high: 0, critical: 0`).

---

## 3. Residual Risks & Operational Requirements

- **Layer 3/4 Volumetric DDoS:** Application-level IP/device rate limits and WS caps protect against modest abuse, but public internet hosts should rely on VPS firewall rules (`ufw`) and optionally a DDoS-mitigated proxy/CDN if attacked at high bandwidth.
- **No Physical Proximity Proof over Internet:** Connecting via the public relay does not prove the phone is physically near the laptop. Windows must never auto-approve authentication without explicit user action and strong Android biometric confirmation.
- **Certificate Renewal Monitoring:** Monitor Let's Encrypt auto-renewal (`caddy` or `certbot renew --dry-run`) so expired certificates do not lock out Windows and Android clients (both clients strictly fail closed on expired/mismatched certificates).
- **Windows Lock-Screen Unlocking:** Intentionally unimplemented (`WindowsUnlockImplemented = false`, `windowsUnlockAuthority = false`, Credential Provider prototype unregistered).
