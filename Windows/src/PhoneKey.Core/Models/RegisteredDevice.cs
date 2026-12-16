namespace PhoneKey.Core.Models;

/// <summary>
/// Represents a validated ECDSA P-256 public key encoded in X.509 SubjectPublicKeyInfo (DER) format,
/// matching Android Keystore's <c>PublicKey.getEncoded()</c> output.
/// Windows stores public keys only and never handles Android private key material.
/// </summary>
public sealed record DevicePublicKey
{
    public required string Algorithm { get; init; }
    public required string Format { get; init; }
    public required string SubjectPublicKeyInfoBase64 { get; init; }
    public required string FingerprintSha256 { get; init; }
    public required DateTimeOffset ImportedAtUtc { get; init; }

    /// <summary>
    /// Explicitly reports whether hardware-backing / biometric-binding attestation has been
    /// cryptographically verified via Android Key Attestation. Never claimed unless verified.
    /// </summary>
    public bool AttestationVerified { get; init; }
}

/// <summary>
/// Represents a user-approved trusted smartphone registered with this Windows laptop.
/// </summary>
public sealed record RegisteredDevice
{
    public required string DeviceId { get; init; }
    public required string Name { get; init; }
    public string? BluetoothAddress { get; init; }
    public required DevicePublicKey PublicKey { get; init; }
    public required DateTimeOffset RegisteredAtUtc { get; init; }
    public DateTimeOffset? LastVerifiedAuthUtc { get; init; }
    public DateTimeOffset? LastSeenUtc { get; init; }
    public bool IsEnabled { get; init; } = true;
    public DeviceConnectionState ConnectionState { get; init; } = DeviceConnectionState.Disconnected;
    public int? LastRssiDbm { get; init; }

    /// <summary>
    /// Security isolation guard: simulated development devices must never be persisted to the
    /// production trusted-device store.
    /// </summary>
    public bool IsSimulated { get; init; }
}
