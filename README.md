# PhoneKey — Remote Unlock

> **Your Phone. Your Key.**  
> Developed by **Nuranova Solutions**

**PhoneKey** is a two-part personal security project designed to enable secure, biometric-backed cryptographic authentication between an Android smartphone (**Samsung Galaxy S21 FE**) and a Windows 11 laptop (**Lenovo V14**) over Bluetooth Low Energy (BLE).

## Repository Structure

```text
Remote_Unlock/
├── Android/    # Native Android app (Java, XML, AndroidX BiometricPrompt — Phase 01)
├── Windows/    # Native Windows 11 desktop app, Worker Service, Crypto Engine & CLI (C# / .NET 10 / WPF)
└── Server/     # Internet Relay & Device Management Backend (Node.js, TypeScript, Express, WebSocket, PostgreSQL, Prisma)
```

## Components

### 1. Android Application (`Android/`)
- **Stack:** Java 17, XML layouts, ViewBinding, Material 3, AndroidX `BiometricPrompt` (`BIOMETRIC_STRONG`), `minSdk 23`.
- **Current Stage (Phase 01):** Local hardware-backed fingerprint authentication, all 10 application states, dark cybersecurity UI, Phase 02 Android Keystore/CryptoObject contracts, and 20 JUnit unit tests.

### 2. Windows Application (`Windows/`)
- **Stack:** C#, .NET 10 LTS, WPF + MVVM, WinRT Bluetooth Low Energy, `System.Security.Cryptography` (ECDSA P-256 / SHA-256 / RFC 3279 DER / X.509 SPKI), DPAPI + HMAC-SHA256 integrity-protected trusted-device store, Worker Service + ACL-protected local Named Pipe IPC, System Tray, and Diagnostic CLI.
- **Current Stage:** Windows foundation, BLE capability & advertisement scanning, cryptographic challenge-response verification engine, isolated 12-scenario development simulator, 24 xUnit tests, and full protocol/security documentation.
- See [Windows/README.md](Windows/README.md) for complete build, test, run, and publish instructions.

### 3. Internet Backend Server (`Server/`)
- **Stack:** Node.js, TypeScript, Express 5, `ws` WebSocket server, PostgreSQL, Prisma ORM, Zod, Pino redacted structured logging, Vitest, ESLint, Prettier, Docker & Docker Compose.
- **Current Stage:** Zero-trust internet relay & device management backend supporting ECDSA P-256 Proof-of-Possession registration/login, short-lived QR pairing sessions with public-key pinning, authenticated WebSocket challenge-response routing with atomic replay protection, device revocation, 13 Vitest integration tests, and simulated Android/Windows CLI clients.
- See [Server/README.md](Server/README.md) for setup, migration, testing, and deployment instructions.

## Current Project Limitations

- **Client-to-Server Integration Pending:** The Android and Windows apps are not yet wired to the `Server/` internet relay (simulated Android & Windows CLI test clients are provided in `Server/scripts/`).
- **Windows Unlock Not Yet Implemented:** Real Windows lock-screen unlock / Credential Provider integration is intentionally deferred to a later reviewed phase.
