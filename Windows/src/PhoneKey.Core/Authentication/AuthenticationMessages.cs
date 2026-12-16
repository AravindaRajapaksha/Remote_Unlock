using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Core.Authentication;

/// <summary>
/// Strongly typed, immutable, single-use cryptographic authentication challenge issued by Windows.
/// </summary>
public sealed record AuthenticationChallenge
{
    public required ushort ProtocolVersion { get; init; }
    public required string ChallengeId { get; init; }
    public required string NonceBase64 { get; init; }
    public required string LaptopDeviceId { get; init; }
    public required string SmartphoneDeviceId { get; init; }
    public required AuthenticationPurpose Purpose { get; init; }
    public required DateTimeOffset IssuedAtUtc { get; init; }
    public required DateTimeOffset ExpiresAtUtc { get; init; }

    public byte[] GetNonceBytes() => Convert.FromBase64String(NonceBase64);

    public bool IsExpired(DateTimeOffset utcNow) => utcNow >= ExpiresAtUtc;

    public TimeSpan GetRemainingLifetime(DateTimeOffset utcNow)
    {
        var remaining = ExpiresAtUtc - utcNow;
        return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
    }

    public void ValidateStructure()
    {
        if (ProtocolVersion != PhoneKeyProtocolConstants.CurrentProtocolVersion)
        {
            throw new InvalidOperationException($"Unsupported protocol version {ProtocolVersion}.");
        }

        if (string.IsNullOrWhiteSpace(ChallengeId) || ChallengeId.Length > PhoneKeyProtocolConstants.MaxChallengeIdLength)
        {
            throw new ArgumentException("ChallengeId is invalid.");
        }

        if (string.IsNullOrWhiteSpace(LaptopDeviceId) || LaptopDeviceId.Length > PhoneKeyProtocolConstants.MaxDeviceIdLength)
        {
            throw new ArgumentException("LaptopDeviceId is invalid.");
        }

        if (string.IsNullOrWhiteSpace(SmartphoneDeviceId) || SmartphoneDeviceId.Length > PhoneKeyProtocolConstants.MaxDeviceIdLength)
        {
            throw new ArgumentException("SmartphoneDeviceId is invalid.");
        }

        var nonceBytes = GetNonceBytes();
        if (nonceBytes.Length < PhoneKeyProtocolConstants.MinimumNonceLengthBytes)
        {
            throw new ArgumentException($"Nonce must be at least {PhoneKeyProtocolConstants.MinimumNonceLengthBytes} bytes.");
        }

        if (ExpiresAtUtc <= IssuedAtUtc)
        {
            throw new ArgumentException("ExpiresAtUtc must be strictly greater than IssuedAtUtc.");
        }
    }
}

/// <summary>
/// Strongly typed signed authentication response transmitted from a smartphone back to Windows.
/// </summary>
public sealed record AuthenticationResponse
{
    public ushort ProtocolVersion { get; init; }
    public string ChallengeId { get; init; } = string.Empty;
    public string SmartphoneDeviceId { get; init; } = string.Empty;
    public string SignatureAlgorithm { get; init; } = string.Empty;
    public string SignatureBase64 { get; init; } = string.Empty;
    public DateTimeOffset? RespondedAtUtc { get; init; }
}
