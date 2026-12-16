# PhoneKey — Internet Backend Relay & Device Management Server

> **Your Phone. Your Key.**  
> Developed by **Nuranova Solutions**

The PhoneKey Internet Backend Server enables registered **Android smartphones** (e.g., Samsung Galaxy S21 FE) and **Windows 11 computers** (e.g., Lenovo V14) to authenticate securely across completely separate networks (mobile data, public Wi-Fi, home Ethernet, different geographic locations) using outbound HTTPS REST APIs and authenticated WebSockets — requiring **no Bluetooth, no shared Wi-Fi, no router port forwarding, and no public client IPs**.

> **Architectural Security Principle:**  
> This server is strictly a **zero-trust communication relay and device management service** — it is **NOT** a Windows authentication authority. The server **never** stores fingerprint data, Android private keys, or Windows passwords, **never** exposes a direct "unlock Windows" endpoint, and **cannot** forge a valid biometric-backed ECDSA P-256 signature. Windows always verifies every signed challenge independently against its locally pinned Android public key.

---

## Technology Stack

- **Runtime & Language:** Node.js (`>=20`, verified on `v24.20.0`), TypeScript (`strict` ESM)
- **HTTP & Real-Time:** Express 5, `ws` WebSocket server, Helmet, CORS, `express-rate-limit`
- **Database & ORM:** PostgreSQL 16 + Prisma ORM (`6.19.3`) with ACID transactions
- **Validation & Logging:** Zod schema validation, Pino redacted structured logging
- **Cryptography:** Node.js `node:crypto` — NIST P-256 (`prime256v1` / `secp256r1`), X.509 `SubjectPublicKeyInfo` (DER), RFC 3279 ASN.1 DER `SHA256withECDSA` (byte-for-byte compatible with Windows `PhoneKey.Core` and Android Keystore)
- **Testing & Quality:** Vitest integration tests (against real PostgreSQL wire protocol), ESLint, Prettier
- **Containers:** Multi-stage non-root `Dockerfile` + `docker-compose.yml`

---

## Quick Start Commands (Run Inside `Server/`)

### 1. Install Dependencies & Generate Prisma Client
```powershell
npm install
npx prisma generate
```

### 2. Configure Environment Variables
```powershell
Copy-Item .env.example .env
```
Edit `.env` to set `DATABASE_URL` (for Docker Postgres or local dev Postgres).

### 3. Start PostgreSQL Database
**Option A — Docker Compose (recommended when Docker is installed):**
```powershell
docker compose up -d postgres
```
**Option B — Built-in Local Development PostgreSQL (no Docker required):**
```powershell
npm run dev:db
```
*(Uses `DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:5432/postgres?schema=public`)*

### 4. Apply Database Migrations
```powershell
npx prisma migrate deploy
```
*(For schema changes during development: `npx prisma migrate dev`)*

### 5. Run the Development Server
```powershell
npm run dev
```

### 6. Build & Run Production Server
```powershell
npm run build
npm start
```

### 7. Typecheck, Lint & Run Automated Tests
```powershell
npm run typecheck
npm run lint
npm test
```

### 8. Run Simulated Android <-> Server <-> Windows End-to-End Flow
Run the full automated 18-check simulation suite (starts an isolated local PostgreSQL + server automatically, or set `$env:SERVER_URL="http://127.0.0.1:8443"` to target a running server):
```powershell
npm run sim:e2e
```
Or run two interactive terminals against a running server:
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
- [Security Threat Model & Production Deployment Guide](docs/SECURITY_AND_DEPLOYMENT.md)
