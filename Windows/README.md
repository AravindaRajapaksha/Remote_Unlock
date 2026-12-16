# PhoneKey — Windows 11 Desktop Application & Authentication Engine

> **Your Phone. Your Key.**  
> Developed by **Nuranova Solutions**

PhoneKey is a native Windows 11 desktop application, background worker service, and cryptographic authentication engine built in **C# / .NET 10 LTS** and **WPF**. It forms the Windows counterpart to the existing Java/XML Android PhoneKey application (installed on Samsung Galaxy S21 FE), designed for secure biometric-backed wireless authentication on a Lenovo V14 Windows 11 laptop.

> **Current Phase Status:**
> - **Completed:** Windows WPF desktop dashboard, live Windows BLE capability detection and advertisement scanning, DPAPI + HMAC-SHA256 integrity-protected trusted-device public-key store, ECDSA P-256 deterministic binary challenge-response engine, atomic single-use replay prevention, background worker service, access-controlled local IPC named pipe, system tray integration, activity history, isolated 12-scenario development simulator, diagnostic CLI, and xUnit automated test suite.
> - **Pending Android Phase 02 Integration:** The existing Android Phase 01 APK currently performs local AndroidX `BiometricPrompt` verification only. Android Keystore EC P-256 key generation, `CryptoObject` signing, BLE GATT peripheral advertising, and interactive pairing must be implemented in Android Phase 02 before real phone-to-laptop authentication can operate.
> - **Windows Unlock Not Implemented:** Real Windows sign-in / workstation unlocking is intentionally deferred until Android Phase 02 and a supported, independently audited Windows authentication integration are complete. Successful cryptographic verification reports: `AUTHORIZATION VERIFIED — WINDOWS UNLOCK NOT IMPLEMENTED`.

---

## Technology Stack

- **Runtime & SDK:** .NET 10.0 LTS (`net10.0` for Core, `net10.0-windows10.0.19041.0` for Windows components)
- **Desktop UI:** Native WPF + XAML + MVVM (`PhoneKey.App`), dark cybersecurity palette matching the Android PhoneKey UI, native system tray (`NotifyIcon`)
- **Bluetooth Low Energy:** Native WinRT `Windows.Devices.Bluetooth`, `Windows.Devices.Bluetooth.Advertisement`, `Windows.Devices.Radios`
- **Cryptography:** `System.Security.Cryptography` (`RandomNumberGenerator`, `SHA256`, `ECDsa` NIST P-256, RFC 3279 ASN.1 DER signatures, X.509 `SubjectPublicKeyInfo` public keys)
- **Local Store Protection:** Per-user Windows DPAPI (`DataProtectionScope.CurrentUser`) + `HMAC-SHA256` constant-time integrity verification
- **Background Worker:** .NET Generic Host (`BackgroundService`, `Microsoft.Extensions.Hosting.WindowsServices`), ACL-restricted local Named Pipe IPC
- **Testing:** xUnit (`PhoneKey.Core.Tests`)

---

## Project Structure

```text
Windows/
├── PhoneKey.Windows.sln
├── Directory.Build.props
├── .gitignore
├── README.md
├── src/
│   ├── PhoneKey.Core/             # Pure domain models, protocol codecs, ECDSA P-256 verification, challenge manager, simulator
│   ├── PhoneKey.Infrastructure/   # WinRT BLE scanner, DPAPI+HMAC trusted store, JSON settings/history, startup & logging
│   ├── PhoneKey.App/              # Native WPF desktop application (7 pages + system tray)
│   ├── PhoneKey.Service/          # Background Worker Service + ACL-protected local Named Pipe IPC
│   └── PhoneKey.Cli/              # Command-line diagnostic & authentication test tool
├── tests/
│   └── PhoneKey.Core.Tests/       # Automated unit tests covering all cryptographic & security invariants
├── docs/
│   ├── ANDROID_WINDOWS_PROTOCOL.md
│   ├── BLE_GATT_DESIGN.md
│   ├── CRYPTOGRAPHY_AND_ENCODING.md
│   ├── SECURITY_THREAT_MODEL.md
│   └── WINDOWS_UNLOCK_INTEGRATION.md
└── scripts/
    ├── build.ps1
    ├── test.ps1
    └── publish-win-x64.ps1
```

---

## Prerequisites

- **OS:** Windows 10 (2004 / Build 19041+) or Windows 11 (recommended)
- **SDK:** .NET 10.0 SDK (`dotnet --list-sdks`)
- **Bluetooth:** Bluetooth 4.0+ / BLE Central-capable adapter (for live BLE discovery)

---

## Build, Test & Run Instructions

Run all commands from inside the `Windows/` folder:

### 1. Restore, Build & Test

```powershell
dotnet restore
dotnet build
dotnet test
```

Or use the included helper scripts:

```powershell
.\scripts\build.ps1
.\scripts\test.ps1
```

### 2. Launch the WPF Desktop Application

```powershell
dotnet run --project .\src\PhoneKey.App\PhoneKey.App.csproj
```

Optional flag to start minimized to the Windows system tray:

```powershell
dotnet run --project .\src\PhoneKey.App\PhoneKey.App.csproj -- --minimized
```

### 3. Run the Background Worker Service (Development Console Mode)

```powershell
dotnet run --project .\src\PhoneKey.Service\PhoneKey.Service.csproj
```

> Note: The service is **not** automatically installed as a Windows Service. Press `Ctrl+C` to stop cleanly.

### 4. Use the Diagnostic CLI (`PhoneKey.Cli`)

```powershell
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- status
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- version
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- devices
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- scan --seconds 8
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- generate-challenge --device phone_s21fe
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- test-auth
dotnet run --project .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -- diagnostics --export
```

### 5. Publish for Windows x64 Distribution

```powershell
dotnet publish .\src\PhoneKey.App\PhoneKey.App.csproj -c Release -r win-x64 --self-contained false -o .\publish\PhoneKey-App-win-x64
dotnet publish .\src\PhoneKey.Service\PhoneKey.Service.csproj -c Release -r win-x64 --self-contained false -o .\publish\PhoneKey-Service-win-x64
dotnet publish .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -c Release -r win-x64 --self-contained false -o .\publish\PhoneKey-Cli-win-x64
```

Or run `.\scripts\publish-win-x64.ps1`.

---

## Using the Development Authentication Simulator

Because Android Phase 02 BLE communication is not yet implemented, PhoneKey includes an isolated **Development Simulator**:

- Disabled by default (`EnableDevelopmentSimulator = false`).
- Uses ephemeral in-memory ECDSA P-256 key pairs that are **never** written to disk and **never** enter the production `ITrustedDeviceStore`.
- Exercises the genuine `AuthenticationEngine` and `EcdsaP256SignatureVerifier` across all 12 test cases (valid signature, invalid signature, wrong public key, expired challenge, replayed challenge, unknown device, disabled device, modified challenge, malformed response, unsupported protocol, timeout, cancelled request).
- Always displays: `DEVELOPMENT SIMULATION — NOT REAL PHONE AUTHENTICATION`.

---

## Technical Documentation

- [Android-to-Windows Communication Protocol](docs/ANDROID_WINDOWS_PROTOCOL.md)
- [BLE GATT Service & Characteristic Design](docs/BLE_GATT_DESIGN.md)
- [Cryptography & Deterministic Payload Encoding](docs/CRYPTOGRAPHY_AND_ENCODING.md)
- [Security Threat Model & Known Limitations](docs/SECURITY_THREAT_MODEL.md)
- [Future Windows Unlock & Credential Provider Integration](docs/WINDOWS_UNLOCK_INTEGRATION.md)
