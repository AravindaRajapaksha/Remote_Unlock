# Security Threat Model & Production Deployment Guide

## 1. Security Threat Model & Residual Risks

| Threat | Implemented Mitigation | Residual Risk / Operational Requirement |
|---|---|---|
| **Server Compromise** | The server only relays challenges/responses and stores public keys + hashed session tokens. Windows independently verifies ECDSA P-256 signatures against its **locally pinned** Android public key. A compromised server **cannot** forge a valid Android Keystore biometric signature or silently replace Windows' local pinned key. | A compromised server could deny service (drop messages), observe device online metadata, or attempt to trick a user into approving a fake pairing request — mitigated by out-of-band SHA-256 fingerprint verification during QR pairing. |
| **Replay & Concurrent Race Attacks** | Login nonces, pairing sessions, and auth challenges use atomic PostgreSQL `updateMany` checks inside `$transaction` (`consumedAt IS NULL`, `status = 'CHALLENGE_FORWARDED'`, `expiresAt > NOW()`). Windows also enforces single-use atomic consumption independently. | Clock skew between clients and server must stay within reasonable NTP bounds (+/- 5 minutes for PoP registration). |
| **Brute-Force Pairing & DoS** | 256-bit random pairing secrets (stored as SHA-256 hashes only), automatic `LOCKED` status after 5 bad guesses, REST rate limiters (`express-rate-limit`), max JSON body `16kb`, max WS message `8kb`, max WS connection cap (`500`), and 5s unauthenticated WS timeout. | Internet-facing production hosts should still sit behind a reverse proxy / CDN / firewall (e.g., Cloudflare, Caddy, or nginx) for Layer 3/4 DDoS mitigation. |
| **Device Theft** | Lost/stolen devices can be revoked immediately via `POST /api/v1/devices/:deviceId/revoke`, terminating live WebSockets, revoking all sessions/links, and blocking future logins. | On Android, private signing keys must remain hardware-bound with `AUTH_BIOMETRIC_STRONG` per-use authentication (`timeout = 0`) so a stolen unlocked phone cannot sign without the owner's fingerprint. |
| **Remote Non-Proximity Risk** | Because internet relay works across continents, being connected to the server does **not** imply physical proximity. | Windows must explicitly require user opt-in for remote authentication and display clear audit history; never auto-unlock without explicit Android biometric confirmation. |
| **Credential Leakage in Logs/URLs** | Pino automatically redacts `authorization`, `sessionToken`, `pairingSecret`, `token`, `secret`, `privateKey`, and `password`. Both REST middleware and WebSocket upgrade reject tokens placed in URL query strings. | Always enforce HTTPS/WSS (`TLS 1.2/1.3`) end-to-end in production; never run plaintext `http://`/`ws://` over the public internet. |

## 2. Production Deployment Requirements

### TLS Reverse Proxy (Mandatory for Production)
Run `docker compose up -d` so both PostgreSQL (`127.0.0.1:5432`) and PhoneKey Server (`127.0.0.1:8443`) bind strictly to loopback, never exposing PostgreSQL publicly. Place a TLS-terminating reverse proxy in front:

Example **Caddyfile** (automatic Let's Encrypt HTTPS + WSS):
```caddyfile
phonekey.yourdomain.com {
    reverse_proxy 127.0.0.1:8443
}
```
Set `TRUST_PROXY_HOPS=1` and `NODE_ENV=production` in `.env` so rate-limiters evaluate real client IPs from `X-Forwarded-For`.

### Database Migrations & Secrets
- Generate a strong random `POSTGRES_PASSWORD` (at least 32 random characters) in your hosting secret manager / `.env` (chmod `600`).
- Container startup automatically runs `npx prisma migrate deploy` before starting `node dist/server.js`.
- Monitor liveness/readiness via `GET /health` (returns HTTP `200` when PostgreSQL responds, `503` if unreachable).

### Hosting Options & Estimated Monthly Costs
- **Self-hosted Linux VPS (Hetzner / DigitalOcean / Lightsail — 1 vCPU, 1–2 GB RAM):** ~\$4–\$7/month + custom domain (~\$10–\$15/year) + free Let's Encrypt TLS via Caddy.
- **Managed PaaS (Render / Railway / Fly.io + Managed PostgreSQL):** Free/hobby tier for prototyping; ~\$10–\$20/month for always-on web service + managed PostgreSQL with backups.
- No paid third-party authentication or relay SaaS is required.
