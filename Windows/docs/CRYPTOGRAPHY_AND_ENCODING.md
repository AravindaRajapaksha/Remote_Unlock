# Cryptography & Deterministic Message Encoding

## 1. Interoperable Primitives (.NET 10 <-> Java / Android Keystore)

| Property | Standard / Format | Android Java API | Windows .NET API |
|---|---|---|---|
| **Asymmetric Curve** | NIST P-256 (`secp256r1`, OID `1.2.840.10045.3.1.7`) | `ECGenParameterSpec("secp256r1")` | `ECCurve.NamedCurves.nistP256` |
| **Public Key Encoding** | X.509 `SubjectPublicKeyInfo` (DER) | `publicKey.getEncoded()` | `ECDsa.ImportSubjectPublicKeyInfo(...)` |
| **Digest Algorithm** | SHA-256 | `SHA256withECDSA` | `HashAlgorithmName.SHA256` |
| **Signature Encoding** | RFC 3279 ASN.1 DER (`SEQUENCE { r, s }`) | `Signature.getInstance("SHA256withECDSA")` | `DSASignatureFormat.Rfc3279DerSequence` |
| **Algorithm Identifier** | `ECDSA-P256-SHA256-DER` | Wire field `signatureAlgorithm` | `PhoneKeyProtocolConstants.SupportedSignatureAlgorithm` |
| **Nonce Generation** | CSPRNG, >= 32 bytes (256 bits) | Verified non-empty | `RandomNumberGenerator.Fill(...)` |

## 2. Deterministic Binary Encoding for Signed Challenges

Signatures are **never** computed over raw JSON strings. Both Windows (`ChallengePayloadCodec.EncodeCanonicalSignableBytes`) and Android Phase 02 (`DataOutputStream`) construct the exact big-endian byte sequence:

```text
[26 bytes]  ASCII Domain Separator: "PHONEKEY-AUTH-CHALLENGE-V1"
[2 bytes]   uint16  ProtocolVersion (big-endian, e.g., 0x0001)
[2+N bytes] uint16  len + UTF-8 ChallengeId
[2+N bytes] uint16  len + raw Nonce bytes (length >= 32)
[2+N bytes] uint16  len + UTF-8 LaptopDeviceId
[2+N bytes] uint16  len + UTF-8 SmartphoneDeviceId
[2+N bytes] uint16  len + UTF-8 Purpose token
[8 bytes]   int64   IssuedAtUtc Unix milliseconds (big-endian)
[8 bytes]   int64   ExpiresAtUtc Unix milliseconds (big-endian)
```

Supported Purpose tokens:
- `WORKSTATION_UNLOCK`
- `SESSION_VERIFICATION`
- `DEVICE_PAIRING_CONFIRMATION`
- `DEVELOPMENT_SIMULATION` (strictly rejected by the production `AuthenticationEngine`)

## 3. Trusted Public-Key Store Integrity Protection

Windows stores **public keys only** in `%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\trusted-devices.json`, wrapped in an HMAC-SHA256 integrity envelope:

- A 256-bit random HMAC key is created once per Windows user and encrypted with Windows DPAPI (`ProtectedData.Protect(..., DataProtectionScope.CurrentUser)`).
- Every read validates the HMAC in constant time (`CryptographicOperations.FixedTimeEquals`).
- Any unauthorized modification to `trusted-devices.json` causes a fail-closed `TrustedStoreIntegrityException`.
- Simulator keys (`IsSimulated = true`) are rejected by both the store and the production `AuthenticationEngine`.
