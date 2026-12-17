# Security Threat Model, SQLite Deployment Notes & Optional PostgreSQL Migration

## 1. Security Threat Model & Residual Risks

| Threat | Implemented Mitigation | Residual Risk / Operational Requirement |
|---|---|---|
| **Server Compromise** | The server only relays challenges/responses and stores public keys + hashed session tokens. Windows independently verifies ECDSA P-256 signatures against its **locally pinned** Android public key. A compromised server **cannot** forge a valid Android Keystore biometric signature or silently replace Windows' local pinned key. | A compromised server could deny service (drop messages), observe device online metadata, or attempt to trick a user into approving a fake pairing request — mitigated by out-of-band SHA-256 fingerprint verification during QR pairing. |
| **Replay & Concurrent Race Attacks** | Login nonces, pairing sessions, and auth challenges use atomic Prisma `updateMany` checks inside `$transaction` (`consumedAt IS NULL`, `status = 'CHALLENGE_FORWARDED'`, `expiresAt > NOW()`), backed by SQLite WAL mode + serialized write transactions (`busy_timeout = 5000`). Windows also enforces single-use atomic consumption independently. | Clock skew between clients and server must stay within reasonable NTP bounds (+/- 5 minutes for PoP registration). |
| **Brute-Force Pairing & DoS** | 256-bit random pairing secrets (stored as SHA-256 hashes only), automatic `LOCKED` status after 5 bad guesses, REST rate limiters (`express-rate-limit`), max JSON body `16kb`, max WS message `8kb`, max WS connection cap (`500`), and 5s unauthenticated WS timeout. | Internet-facing production hosts should sit behind a TLS reverse proxy / firewall / CDN (e.g., Caddy, nginx, or Cloudflare) for Layer 3/4 DDoS mitigation. |
| **Device Theft** | Lost/stolen devices can be revoked immediately via `POST /api/v1/devices/:deviceId/revoke`, terminating live WebSockets, revoking all sessions/links, and blocking future logins. | On Android, private signing keys must remain hardware-bound with `AUTH_BIOMETRIC_STRONG` per-use authentication (`timeout = 0`) so a stolen unlocked phone cannot sign without the owner's fingerprint. |
| **Remote Non-Proximity Risk** | Because internet relay works across continents, being connected to the server does **not** imply physical proximity. | Windows must explicitly require user opt-in for remote authentication and display clear audit history; never auto-unlock without explicit Android biometric confirmation. |
| **Credential Leakage in Logs/URLs** | Pino automatically redacts `authorization`, `sessionToken`, `pairingSecret`, `token`, `secret`, `privateKey`, and `password`. Both REST middleware and WebSocket upgrade reject tokens placed in URL query strings. | Always enforce HTTPS/WSS (`TLS 1.2/1.3`) end-to-end in production; never run plaintext `http://`/`ws://` over the public internet. |

---

## 2. SQLite Local Architecture & Future Public Deployment Limitations

PhoneKey Server runs locally on Windows using **SQLite** with `PRAGMA journal_mode = WAL`, `PRAGMA busy_timeout = 5000`, `PRAGMA foreign_keys = ON`, and `PRAGMA synchronous = NORMAL`. This requires **zero Docker, zero WSL, zero BIOS virtualization, and zero external database servers**.

### Important SQLite Limitations for Future Public Deployment

1. **Single-Host / Persistent Disk Only:** SQLite stores data in a local filesystem file (`prisma/phonekey.db`). It works well for a **single personal VPS** (e.g., 1 Linux VM hosting personal PhoneKey devices) with a persistent disk volume, but **cannot be shared safely across multiple horizontally scaled server instances** or ephemeral serverless/container disks without persistent storage.
2. **Serialized Write Concurrency:** Even in WAL mode, SQLite permits only **one active write transaction at a time**. For personal or small-team usage (tens to hundreds of devices), this is fast and guarantees strict serializability; for high-concurrency multi-tenant deployments (thousands of concurrent writes/sec), write contention (`SQLITE_BUSY`) becomes a bottleneck.
3. **File-System Permissions & Backups:** Protect the `.db`, `.db-wal`, and `.db-shm` files with strict OS permissions (`chmod 600` on Linux, restricted ACLs on Windows). Use online SQLite backup tools (`.backup` or Litestream) rather than copying `.db` while writes are active.
4. **No Networked Role-Based DB Access:** Unlike PostgreSQL, SQLite has no built-in network authentication or per-table DB user roles; filesystem isolation is the security boundary.

---

## 3. Optional Future Migration to PostgreSQL (Multi-Node / Cloud Scale)

If you later deploy PhoneKey publicly at multi-instance scale (e.g., Render, Railway, Fly.io, AWS RDS, or Supabase):

1. Switch `datasource db` in `prisma/schema.prisma` from `provider = "sqlite"` to `provider = "postgresql"`.
2. Regenerate a PostgreSQL migration set (`npx prisma migrate dev --name init_postgres`).
3. Remove the SQLite-only `configureSqlitePragmas()` call in `src/app.ts` (or guard it on `config.DATABASE_URL.startsWith('file:')`).
4. Set `DATABASE_URL="postgresql://<user>:<strong-password>@<private-host>:5432/phonekey?schema=public&sslmode=require"` — never expose PostgreSQL to the public internet.

## 4. Production TLS Reverse Proxy Example (Single-Node VPS)

Run the Node.js server bound to loopback (`HOST=127.0.0.1`, `PORT=8443`, `TRUST_PROXY_HOPS=1`, `NODE_ENV=production`) behind **Caddy** (automatic Let's Encrypt HTTPS + WSS):

```caddyfile
phonekey.yourdomain.com {
    reverse_proxy 127.0.0.1:8443
}
```

### Hosting Estimates
- **Personal Linux VPS (Hetzner / DigitalOcean / Lightsail — 1 vCPU, 1 GB RAM + SQLite on disk):** ~\$4–\$6/month + domain (~\$10–\$15/year) + free Let's Encrypt TLS.
- **Managed PaaS + Managed PostgreSQL (for multi-instance scale):** ~\$10–\$20/month.
