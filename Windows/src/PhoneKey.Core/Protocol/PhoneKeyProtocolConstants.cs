namespace PhoneKey.Core.Protocol;

/// <summary>
/// Shared constants for the PhoneKey cryptographic protocol and bounded BLE message framing.
///
/// NOTE: The BLE GATT UUIDs listed in <see cref="BleProtocolContract"/> are PROPOSED Phase 02
/// contracts documented for future Android peripheral integration. They are NOT yet exposed by
/// the Phase 01 Android application.
/// </summary>
public static class PhoneKeyProtocolConstants
{
    public const ushort CurrentProtocolVersion = 1;
    public const string SupportedSignatureAlgorithm = "ECDSA-P256-SHA256-DER";
    public const string SupportedPublicKeyAlgorithm = "EC-P256";
    public const string SupportedPublicKeyFormat = "X.509-SPKI-DER";

    /// <summary>
    /// Fixed ASCII domain separator prepended to all signed challenge payloads to prevent
    /// cross-protocol signature reuse.
    /// </summary>
    public const string ChallengeDomainSeparator = "PHONEKEY-AUTH-CHALLENGE-V1";

    /// <summary>
    /// Domain separators for PhoneKey Internet backend Proof-of-Possession (PoP) payloads.
    /// Byte-for-byte aligned with Server/src/models/protocol.ts.
    /// </summary>
    public const string PopRegisterDomain = "PHONEKEY-DEVICE-REGISTER-V1";
    public const string PopSessionLoginDomain = "PHONEKEY-SESSION-LOGIN-V1";
    public const string PopPairingClaimDomain = "PHONEKEY-PAIRING-CLAIM-V1";
    public const string PopPairingConfirmDomain = "PHONEKEY-PAIRING-CONFIRM-V1";

    public const string DefaultDevelopmentServerUrl = "http://127.0.0.1:8443";
    public const string ApiBasePath = "/api/v1";
    public const string WebSocketPath = "/ws";
    public const int MaxWebSocketMessageBytes = 8192;

    public const int MinimumNonceLengthBytes = 32;
    public const int DefaultNonceLengthBytes = 32;
    public const int MaximumNonceLengthBytes = 64;

    public const int DefaultChallengeLifetimeSeconds = 60;
    public const int MinChallengeLifetimeSeconds = 15;
    public const int MaxChallengeLifetimeSeconds = 120;

    /// <summary>
    /// Strict upper bounds for external message validation (prevents memory exhaustion attacks).
    /// </summary>
    public const int MaxResponseMessageBytes = 4096;
    public const int MaxSignatureLengthBytes = 128; // DER ECDSA P-256 is 70-72 bytes
    public const int MaxDeviceIdLength = 128;
    public const int MaxChallengeIdLength = 128;
    public const int MaxFramePayloadBytes = 4096;
    public const int DefaultBleMtuPayloadChunkBytes = 180;
}

/// <summary>
/// Proposed BLE GATT contract for future Phase 02 Android peripheral implementation.
/// Explicitly marked as pending Android integration — never assumed to exist on the Phase 01 APK.
/// </summary>
public static class BleProtocolContract
{
    public const bool IsAndroidGattImplemented = false;

    /// <summary>
    /// Proposed PhoneKey BLE GATT Service UUID (Pending Phase 02 Android GATT server implementation).
    /// </summary>
    public static readonly Guid ProposedServiceUuid =
        new("6E400001-5048-4F4E-454B-455900000001");

    /// <summary>
    /// Proposed Characteristic: Windows writes framed authentication challenge to Android.
    /// </summary>
    public static readonly Guid ProposedChallengeWriteCharacteristicUuid =
        new("6E400002-5048-4F4E-454B-455900000001");

    /// <summary>
    /// Proposed Characteristic: Android notifies Windows with framed signed response.
    /// </summary>
    public static readonly Guid ProposedResponseNotifyCharacteristicUuid =
        new("6E400003-5048-4F4E-454B-455900000001");

    /// <summary>
    /// Proposed Characteristic: Device capability &amp; protocol metadata read characteristic.
    /// </summary>
    public static readonly Guid ProposedDeviceInfoReadCharacteristicUuid =
        new("6E400004-5048-4F4E-454B-455900000001");
}
