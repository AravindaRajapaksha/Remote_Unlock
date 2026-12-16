# Security Threat Model & Known Limitations

## 1. Core Security Invariants

1. **Zero Biometric Data Exposure:** Windows never requests, receives, logs, or stores fingerprint templates or biometric data. Biometric verification happens strictly inside the smartphone's TEE/StrongBox via AndroidX `BiometricPrompt`.
2. **Fail-Closed Verification:** Any malformed JSON, oversized payload (> 4096 bytes), unknown device, disabled device, expired challenge, unknown/replayed challenge ID, protocol mismatch, curve mismatch, or store integrity failure results in explicit rejection.
3. **Atomic Single-Use Replay Protection:** `ChallengeManager` transitions challenge slots atomically using `Interlocked.CompareExchange`, blocking both sequential and concurrent multi-threaded replay attacks.
4. **Domain & Context Binding:** Every signature binds protocol version, challenge ID, 32-byte nonce, target laptop ID, smartphone ID, authentication purpose, and UTC expiration timestamp.
5. **Simulator Isolation:** Development simulation keys exist only in memory, run against an isolated in-memory store, and can never enter production storage or authorize Windows sign-in.
6. **Least Privilege & Access-Controlled IPC:** PhoneKey requires no administrator privileges for normal operation, opens zero network listeners, and protects its local Named Pipe (`PhoneKey.LocalStatus.v1`) with a per-user SID ACL.

## 2. Threat Analysis & Honest Limitations

| Threat | Mitigation in PhoneKey | Remaining Limitation / Residual Risk |
|---|---|---|
| **BLE Relay Attack (Mafia Fraud)** | Application-level ECDSA P-256 signature + user-initiated biometric confirmation reduces silent unlock risk. | Standard BLE cannot cryptographically prove physical proximity; an attacker relaying BLE packets over a fast tunnel could still reach the phone if the user mistakenly approves an unexpected prompt. |
| **RSSI Proximity Spoofing** | RSSI is averaged across multiple samples and treated **strictly** as an approximate discovery hint — never as authorization. | Signal strength varies significantly with obstacles/orientation and can be amplified; RSSI must never substitute for cryptographic verification + user consent. |
| **Trusted-Device File Tampering** | `IntegrityProtectedTrustedDeviceStore` signs the store with a DPAPI-protected HMAC-SHA256 key and fails closed on mismatch. | Malware running under the **same logged-in Windows user account** can call `ProtectedData.Unprotect` for that user; elevated SYSTEM/Admin storage isolation is required before production OS unlock integration. |
| **Unverified Android Key Attestation** | `DevicePublicKey.AttestationVerified` defaults to `false` and is honestly displayed as "Not Yet Verified". | Until Android Key Attestation certificate-chain validation against Google Hardware Attestation Root CA is added in Phase 02+, Windows cannot cryptographically prove a manually imported key resides inside Android StrongBox/TEE. |
| **Session 0 Bluetooth Restrictions** | Bluetooth transport is abstracted behind `IBluetoothScanner` / `IPhoneKeyTransport`. | A Windows Service running in Session 0 may encounter restricted WinRT Bluetooth access compared to interactive user sessions; future lock-screen integration requires careful architecture validation on Windows 11. |
