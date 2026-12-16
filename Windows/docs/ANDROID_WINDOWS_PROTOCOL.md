# Android-to-Windows Communication Protocol (Phase 02 Contract)

> **Integration Status:** Pending Android Phase 02 implementation.  
> The existing Android Phase 01 app (`Android/`) implements local AndroidX `BiometricPrompt` verification only and defines preparatory security contracts (`KeystoreKeyManager`, `KeyPairSpec`, `CryptoOperationProvider`, `ChallengeResponseAuthenticator`).

## 1. End-to-End Authentication Sequence

```text
Windows Laptop (BLE Central)                 Android Smartphone (BLE Peripheral)
----------------------------                 -----------------------------------
1. Discover trusted device advertisement
2. Connect & discover PhoneKey GATT service
3. Generate single-use AuthenticationChallenge
   (32-byte CSPRNG nonce, UTC expiry = 60s)
4. Fragment & write challenge  ------------> 5. Reassemble & validate challenge
                                             6. Initialize Keystore Signature
                                                (SHA256withECDSA, CryptoObject)
                                             7. Show native BiometricPrompt
                                             8. User authenticates fingerprint
                                             9. Encode canonical binary payload
                                                and sign with unlocked private key
11. Reassemble & validate     <------------ 10. Fragment & notify signed response
12. Atomically consume challenge
13. Verify ECDSA P-256 DER signature against
    DPAPI+HMAC protected public key
14. Emit Authorization Verified (or Reject)
```

## 2. Public-Key Registration Protocol (User-Approved Pairing)

Nearby Bluetooth devices are **never** automatically trusted. Production registration requires:

1. Android generates a hardware-backed ECDSA P-256 key pair inside Android Keystore (`KeyPairSpec.Algorithm.EC_P256`, `requireBiometricPerUse = true`, `invalidatedByBiometricEnrollment = true`, `preferStrongBox = true`).
2. Android exports its X.509 `SubjectPublicKeyInfo` (DER) public key and (optionally in Phase 02+) Android Key Attestation certificate chain.
3. Windows computes the SHA-256 fingerprint of the raw SPKI DER bytes (`AA:BB:CC:...`) and displays it alongside Android's matching fingerprint for out-of-band human visual confirmation.
4. Windows verifies a pairing confirmation challenge signed by the new key before persisting the public key into the DPAPI+HMAC protected `IntegrityProtectedTrustedDeviceStore`.

## 3. Remaining Android Phase 02 Deliverables

Before real Samsung Galaxy S21 FE <-> Lenovo V14 wireless authentication can operate, the Android app must implement:

1. `AndroidKeystoreKeyManager` implementing `KeystoreKeyManager` (`EC_P256` with `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)`).
2. `KeystoreCryptoOperationProvider` implementing `CryptoOperationProvider` returning an initialized `BiometricPrompt.CryptoObject(Signature)`.
3. Java `ChallengePayloadCodec` replicating the exact big-endian binary layout defined in `CRYPTOGRAPHY_AND_ENCODING.md`.
4. `BluetoothLeAdvertiser` + `BluetoothGattServer` exposing the proposed PhoneKey GATT service and characteristics with `ProtocolFrameCodec` fragmentation/reassembly.
5. Explicit user-approved pairing screen displaying the SHA-256 public key fingerprint.
