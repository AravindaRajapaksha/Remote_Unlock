# BLE GATT Service & Characteristic Design (Proposed Phase 02 Contract)

> **Important:** The UUIDs documented below are **PROPOSED** Phase 02 contracts. They are **not** yet exposed by the existing Phase 01 Android APK, and Windows never assumes they exist unless explicitly advertised and verified during GATT service discovery.

## 1. Roles

- **Windows Laptop (Lenovo V14):** BLE Central / GATT Client (`Windows.Devices.Bluetooth.Advertisement` + `Windows.Devices.Bluetooth.GenericAttributeProfile`).
- **Android Smartphone (Samsung Galaxy S21 FE):** BLE Peripheral / GATT Server (`BluetoothLeAdvertiser` + `BluetoothGattServer`).

## 2. Proposed Service & Characteristics

| Element | Proposed UUID | Properties | Purpose |
|---|---|---|---|
| **PhoneKey Primary Service** | `6E400001-5048-4F4E-454B-455900000001` | Primary Service | Identifies PhoneKey Phase 02 peripheral |
| **Challenge Write Characteristic** | `6E400002-5048-4F4E-454B-455900000001` | Write (Encrypted) | Windows writes framed `AuthenticationChallenge` JSON/binary chunks |
| **Response Notify Characteristic** | `6E400003-5048-4F4E-454B-455900000001` | Notify (Encrypted) | Android pushes framed `AuthenticationResponse` chunks back to Windows |
| **Device Metadata Characteristic** | `6E400004-5048-4F4E-454B-455900000001` | Read | Exposes protocol version, device ID, and public-key fingerprint (non-sensitive) |

## 3. Message Framing & MTU Fragmentation

Because BLE ATT payloads are constrained (20 bytes baseline up to 512 bytes after MTU negotiation), `PhoneKey.Core.Protocol.ProtocolFrameCodec` splits payloads into bounded frames (max total reassembled payload: **4,096 bytes**):

```text
Offset  Size  Type     Field
------  ----  -------  -----------------------------------------
0       2     uint16   ProtocolVersion (big-endian, currently 1)
2       2     uint16   MessageId (correlates fragments)
4       2     uint16   FragmentIndex (0 .. TotalFragments - 1)
6       2     uint16   TotalFragments (>= 1)
8       N     bytes    Payload chunk (16 .. 504 bytes)
```

All oversized, duplicate, out-of-range, or mismatched-version frames are rejected immediately (fail-closed).
