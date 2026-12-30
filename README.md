# PhoneKey — Remote Unlock

> **Your Phone. Your Key.**  
> Developed by **Nuranova Solutions**

**PhoneKey** is a multi-platform, biometric-backed cryptographic authentication system connecting an **Android smartphone** (Java 17/XML + Android Keystore `BIOMETRIC_STRONG` ECDSA P-256) and a **Windows 11 computer** (C#/.NET 10 WPF + Session 0 Background Service) through a self-hosted, SPKI-pinned **Local Wi-Fi HTTPS/WSS + SQLite WAL** relay backend (with optional Public Internet TLS and USB loopback dev modes).

> **Non-Negotiable Security Boundaries:**  
> `windowsUnlockAuthority = false` · `WindowsUnlockImplemented = false` · `CP_Registered = False` (`{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}`) · `RunAsPPL = 2` untouched · Zero Windows password/PIN storage or keystroke injection. Verified locked-screen authorizations report: **`PhoneKey authorization verified — Windows remains locked.`**

---

## Repository Structure

```text
Remote_Unlock/
├── Android/    # Native Android app (Java 17, XML, Material 3, Keystore P-256, SPKI-pinned TLS, CameraX+ZXing QR)
├── Windows/    # .NET 10 WPF App, Session 0 Service, Crypto Core, Infrastructure, CLI & isolated unregistered C++ prototype
├── Server/     # Zero-trust HTTPS/WSS relay & device management server (Node.js, TypeScript, Express 5, ws, Prisma, SQLite WAL)
├── scripts/    # Reusable 7-bit ASCII PowerShell 5.1/7+ automation (env check, diagnostics, tests, ADB, Session 0 service lifecycle)
└── docs/       # Architecture, Phase 08A/08B/09/09A validation reports, multi-computer automation & current checkpoint report
```

## Components & Automated Verification

| Component | Stack | Automated Coverage |
| :--- | :--- | :--- |
| **Windows (`Windows/`)** | C# `.NET 10`, WPF MVVM, CNG/DPAPI/HMAC, ACL-hardened Named Pipe IPC (`\\.\pipe\PhoneKey.AuthService.v1`), Session 0 `NT SERVICE\PhoneKeyBackgroundService` + `LocalWifiBackendSupervisor` | **126/126** xUnit tests (`PhoneKey.Core.Tests`) + **43/43** isolated unregistered Native C++ prototype assertions |
| **Backend (`Server/`)** | Node.js `>=20`, TypeScript 5.8 ESM, Express 5, `ws`, Prisma 6 + SQLite WAL, self-signed P-256 TLS + SPKI pin, LAN UDP/mDNS discovery | **33/33** Vitest integration tests (`tsc`, `eslint`, `build`) |
| **Android (`Android/`)** | Java 17, XML ViewBinding, Material 3, OkHttp 4.12, BiometricPrompt `CryptoObject`, CameraX + ZXing, `PhoneKeyRelayService` FGS | **76/76** active JUnit tests (`2` opt-in live-server tests skipped) |
| **Automation (`scripts/`)** | PowerShell 5.1 & 7+ (strictly 7-bit ASCII, zero hardcoded developer paths) | **23/23** AST + ASCII validated scripts |

## Quick Start (Local Wi-Fi Mode — Zero Docker Required)

```powershell
# 1. Dynamic host environment & security restriction check
.\scripts\phonekey-env-check.ps1

# 2. Run full cross-stack automated regression suite
.\scripts\phonekey-test.ps1 -Suite All

# 3. Start full Local Wi-Fi Console Mode stack (HTTPS/WSS backend + PhoneKey.Service + PhoneKey.App)
.\scripts\start-phonekey-wifi.ps1

# 4. Non-destructive full-stack diagnostics
.\scripts\phonekey-diagnostics.ps1

# 5. Clean shutdown
.\scripts\stop-phonekey.ps1
```

## Key Documentation

- [Current Development Checkpoint Report](docs/PHONEKEY_CURRENT_CHECKPOINT_REPORT.md)
- [Development Automation & Multi-Computer Rules](docs/PHONEKEY_DEVELOPMENT_AUTOMATION.md)
- [Phase 08B Final Validation Report](docs/PHONEKEY_PHASE08B_FINAL_VALIDATION_REPORT.md)
- [Phase 09 Windows Sign-In Feasibility Report](docs/PHONEKEY_PHASE09_SIGNIN_FEASIBILITY_REPORT.md)
- [Phase 09A Permanent Windows Service Report](docs/PHONEKEY_PHASE09A_IMPLEMENTATION_REPORT.md)
- Component guides: [Windows/README.md](Windows/README.md) · [Server/README.md](Server/README.md) · [Android/README.md](Android/README.md)
