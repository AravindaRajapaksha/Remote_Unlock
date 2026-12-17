using System.Buffers.Binary;
using System.Text;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Models;

namespace PhoneKey.Core.Protocol;

/// <summary>
/// Produces a deterministic, canonical binary representation of an <see cref="AuthenticationChallenge"/>
/// for ECDSA P-256 signing and verification.
///
/// <para>
/// Security rationale: Never sign raw JSON, because serializer whitespace or property reordering
/// across Java/Android and .NET causes verification ambiguity or canonicalization vulnerabilities.
/// </para>
///
/// <para>
/// Exact big-endian wire layout (directly reproducible in Android Java via <c>DataOutputStream</c>):
/// <code>
/// [26 bytes]  ASCII domain separator ("PHONEKEY-AUTH-CHALLENGE-V1")
/// [2 bytes]   uint16 ProtocolVersion (big-endian)
/// [2+N bytes] uint16 byte-length + UTF-8 ChallengeId
/// [2+N bytes] uint16 byte-length + raw Nonce bytes (>= 32 bytes)
/// [2+N bytes] uint16 byte-length + UTF-8 LaptopDeviceId
/// [2+N bytes] uint16 byte-length + UTF-8 SmartphoneDeviceId
/// [2+N bytes] uint16 byte-length + UTF-8 Purpose token
/// [8 bytes]   int64  IssuedAtUtc Unix milliseconds (big-endian)
/// [8 bytes]   int64  ExpiresAtUtc Unix milliseconds (big-endian)
/// </code>
/// </para>
/// </summary>
public static class ChallengePayloadCodec
{
    private static readonly byte[] DomainSeparatorBytes =
        Encoding.ASCII.GetBytes(PhoneKeyProtocolConstants.ChallengeDomainSeparator);

    public static byte[] EncodeCanonicalSignableBytes(AuthenticationChallenge challenge)
    {
        ArgumentNullException.ThrowIfNull(challenge);

        var challengeIdBytes = Encoding.UTF8.GetBytes(challenge.ChallengeId);
        var nonceBytes = challenge.GetNonceBytes();
        var laptopIdBytes = Encoding.UTF8.GetBytes(challenge.LaptopDeviceId);
        var smartphoneIdBytes = Encoding.UTF8.GetBytes(challenge.SmartphoneDeviceId);
        var purposeBytes = Encoding.UTF8.GetBytes(EncodePurposeToken(challenge.Purpose));

        int totalLength =
            DomainSeparatorBytes.Length +
            sizeof(ushort) +
            (sizeof(ushort) + challengeIdBytes.Length) +
            (sizeof(ushort) + nonceBytes.Length) +
            (sizeof(ushort) + laptopIdBytes.Length) +
            (sizeof(ushort) + smartphoneIdBytes.Length) +
            (sizeof(ushort) + purposeBytes.Length) +
            sizeof(long) +
            sizeof(long);

        var buffer = new byte[totalLength];
        var span = buffer.AsSpan();
        int offset = 0;

        DomainSeparatorBytes.CopyTo(span[offset..]);
        offset += DomainSeparatorBytes.Length;

        BinaryPrimitives.WriteUInt16BigEndian(span[offset..], challenge.ProtocolVersion);
        offset += sizeof(ushort);

        offset = WriteLengthPrefixed(span, offset, challengeIdBytes);
        offset = WriteLengthPrefixed(span, offset, nonceBytes);
        offset = WriteLengthPrefixed(span, offset, laptopIdBytes);
        offset = WriteLengthPrefixed(span, offset, smartphoneIdBytes);
        offset = WriteLengthPrefixed(span, offset, purposeBytes);

        BinaryPrimitives.WriteInt64BigEndian(span[offset..], challenge.IssuedAtUtc.ToUnixTimeMilliseconds());
        offset += sizeof(long);

        BinaryPrimitives.WriteInt64BigEndian(span[offset..], challenge.ExpiresAtUtc.ToUnixTimeMilliseconds());

        return buffer;
    }

    public static string EncodePurposeToken(AuthenticationPurpose purpose) => purpose switch
    {
        AuthenticationPurpose.WorkstationUnlock => "WORKSTATION_UNLOCK",
        AuthenticationPurpose.SessionVerification => "SESSION_VERIFICATION",
        AuthenticationPurpose.DevicePairingConfirmation => "DEVICE_PAIRING_CONFIRMATION",
        AuthenticationPurpose.DevelopmentSimulation => "DEVELOPMENT_SIMULATION",
        _ => throw new ArgumentOutOfRangeException(nameof(purpose), purpose, "Unknown authentication purpose.")
    };

    public static bool TryParsePurposeToken(string? wireToken, out AuthenticationPurpose purpose)
    {
        switch (wireToken?.Trim().ToUpperInvariant())
        {
            case "WORKSTATION_UNLOCK":
                purpose = AuthenticationPurpose.WorkstationUnlock;
                return true;
            case "SESSION_VERIFICATION":
                purpose = AuthenticationPurpose.SessionVerification;
                return true;
            case "DEVICE_PAIRING_CONFIRMATION":
                purpose = AuthenticationPurpose.DevicePairingConfirmation;
                return true;
            case "DEVELOPMENT_SIMULATION":
                purpose = AuthenticationPurpose.DevelopmentSimulation;
                return true;
            default:
                purpose = default;
                return false;
        }
    }

    private static int WriteLengthPrefixed(Span<byte> target, int offset, ReadOnlySpan<byte> value)
    {
        if (value.Length > ushort.MaxValue)
        {
            throw new InvalidOperationException("Field exceeds maximum uint16 wire length.");
        }

        BinaryPrimitives.WriteUInt16BigEndian(target[offset..], (ushort)value.Length);
        offset += sizeof(ushort);
        value.CopyTo(target[offset..]);
        return offset + value.Length;
    }
}
