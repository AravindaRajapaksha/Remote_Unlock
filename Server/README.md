# PhoneKey — Internet Backend Relay & Device Management Server

> **Your Phone. Your Key.**  
> Developed by **Nuranova Solutions**

The PhoneKey Internet Backend Server enables registered **Android smartphones** (e.g., Samsung Galaxy S21 FE) and **Windows 11 computers** (e.g., Lenovo V14) to authenticate securely across completely separate networks (mobile data, public Wi-Fi, home Ethernet, different geographic locations) using outbound HTTPS REST APIs and authenticated WebSockets — requiring **no Bluetooth, no shared Wi-Fi, no Docker, no WSL, no BIOS virtualization, and no separate database server**.

> **Architectural Security Principle:**  
> This server is strictly a **zero-trust communication relay and device management service** — it is **NOT** a Windows authentication authority. The server **never** stores fingerprint data, Android private keys, or Windows passwords, **never** exposes a direct "unlock Windows" endpoint, and **cannot** forge a valid biometric-backed ECDSA P-256 signature. Windows always verifies every signed challenge independently against its locally pinned Android public key.

---

## Technology Stack

- **Runtime & Language:** Node.js (`>=20`), TypeScript (`strict` ESM)
- **HTTP & Real-Time:** Express 5, `ws` WebSocket server, Helmet, CORS, `express-rate-limit`
- **Database & ORM:** **SQLite** (WAL mode + foreign keys + busy timeout) + **Prisma ORM (`6.12.0`)** with ACID transactions (optional PostgreSQL migration guidance for large multi-node cloud scale in `docs/SECURITY_AND_DEPLOYMENT.md`)
- **Validation & Logging:** Zod 4 schema validation, Pino redacted structured logging
- **Cryptography:** Node.js `node:crypto` — NIST P-256 (`prime256v1` / `secp256r1`), X.509 `SubjectPublicKeyInfo` (DER), RFC 3279 ASN.1 DER `SHA256withECDSA` (byte-for-byte compatible with Windows `PhoneKey.Core` and Android Keystore)
- **Testing & Quality:** Vitest 5 integration tests (isolated temporary SQLite databases), ESLint, Prettier

---

## Quick Start Commands — Zero Docker Required (Run Inside `Server/`)

### 1. Install Dependencies
```powershell
npm install
```

### 2. Configure Environment Variables
```powershell
Copy-Item .env.example .env
```
Default `.env` uses `DATABASE_URL="file:./phonekey.db"` (creates a local SQLite database at `prisma/phonekey.db`). No database server installation is required.

### 3. Generate Prisma Client & Initialize SQLite Database
```powershell
npx prisma generate
npx prisma migrate deploy
```
*(Or use the shorthand script: `npm run db:init`)*

### 4. Start Local Wi-Fi Mode (Recommended — SPKI-Pinned LAN HTTPS/WSS)
```powershell
npm run build
node scripts/start-local-wifi.mjs
```
Or start the full Local Wi-Fi stack from the repository root via `.\scripts\start-phonekey-wifi.ps1`.

### 5. Start USB Loopback Development Server
```powershell
npm run dev
```
Verify live health in your browser or PowerShell:
```powershell
Invoke-RestMethod http://127.0.0.1:8443/api/v1/health
```

### 6. Build & Run Production Server
```powershell
npm run build
npm start
```

### 7. Run Typecheck, Linter & Automated Tests (33 Vitest Integration Tests)
```powershell
npm run typecheck
npm run lint
npm test
```

### 7. Run Simulated Android ↔ Server ↔ Windows End-to-End Flow
Run the full automated 18-check simulation suite (uses an isolated temporary SQLite database automatically, or set `$env:SERVER_URL="http://127.0.0.1:8443"` to target a running server):
```powershell
npm run sim:e2e
```
Or run two interactive terminals against your running server:
```powershell
# Terminal 1 (Simulated Windows)
npm run sim:windows -- --url http://127.0.0.1:8443 --owner owner_demo

# Terminal 2 (Simulated Android — use pairingId & secret printed by sim:windows)
npm run sim:android -- --url http://127.0.0.1:8443 --owner owner_demo --pairing-id <pair_...> --secret <psec_...>
```

---

## Technical Documentation

- [REST API, WebSocket & Cryptographic Protocol Specification](docs/API_AND_WEBSOCKET_SPEC.md)
- [Android Future Internet Integration Guide](docs/ANDROID_INTEGRATION_GUIDE.md)
- [Windows Future Internet Integration Guide](docs/WINDOWS_INTEGRATION_GUIDE.md)
- [Security Threat Model, SQLite Limitations & Production Deployment Guide](docs/SECURITY_AND_DEPLOYMENT.md)
