using System.Buffers.Binary;
using System.Text;

namespace PhoneKey.Core.Protocol;

/// <summary>
/// Deterministic big-endian binary encoder for PhoneKey backend Proof-of-Possession (PoP) signatures.
///
/// <para>
/// BYTE-FOR-BYTE IDENTICAL to <c>encodeProofOfPossessionPayload</c> in
/// <c>Server/src/security/challengeCodec.ts</c>:
/// <code>
/// [len(domain) bytes] ASCII domain separator
/// [2 bytes]           uint16 ProtocolVersion (big-endian, currently 1)
/// For each field in fields:
///   [2 bytes]         uint16 UTF-8 byte length (big-endian)
///   [N bytes]         UTF-8 field bytes
/// </code>
/// </para>
/// </summary>
public static class ProofOfPossessionCodec
{
    public static byte[] EncodePayload(string domainSeparator, IReadOnlyList<string> fields)
    {
        if (string.IsNullOrWhiteSpace(domainSeparator))
        {
            throw new ArgumentException("Domain separator is required.", nameof(domainSeparator));
        }

        ArgumentNullException.ThrowIfNull(fields);

        byte[] domainBytes = Encoding.ASCII.GetBytes(domainSeparator);
        var encodedFields = new byte[fields.Count][];
        int totalLength = domainBytes.Length + sizeof(ushort);

        for (int i = 0; i < fields.Count; i++)
        {
            byte[] fieldBytes = Encoding.UTF8.GetBytes(fields[i] ?? string.Empty);
            if (fieldBytes.Length > ushort.MaxValue)
            {
                throw new InvalidOperationException($"PoP field {i} exceeds uint16 wire length limit.");
            }
            encodedFields[i] = fieldBytes;
            totalLength += sizeof(ushort) + fieldBytes.Length;
        }

        var buffer = new byte[totalLength];
        var span = buffer.AsSpan();
        int offset = 0;

        domainBytes.CopyTo(span[offset..]);
        offset += domainBytes.Length;

        BinaryPrimitives.WriteUInt16BigEndian(span[offset..], PhoneKeyProtocolConstants.CurrentProtocolVersion);
        offset += sizeof(ushort);

        for (int i = 0; i < encodedFields.Length; i++)
        {
            byte[] fb = encodedFields[i];
            BinaryPrimitives.WriteUInt16BigEndian(span[offset..], (ushort)fb.Length);
            offset += sizeof(ushort);
            fb.CopyTo(span[offset..]);
            offset += fb.Length;
        }

        return buffer;
    }

    /// <summary>
    /// Encodes the PoP payload verified by <c>POST /api/v1/devices/register</c>.
    /// </summary>
    public static byte[] EncodeRegistrationPayload(
        string ownerKey,
        string deviceId,
        string deviceType,
        string publicKeyFingerprint,
        string timestampUtcIso,
        string nonceBase64) =>
        EncodePayload(
            PhoneKeyProtocolConstants.PopRegisterDomain,
            [ownerKey, deviceId, deviceType, publicKeyFingerprint, timestampUtcIso, nonceBase64]);

    /// <summary>
    /// Encodes the PoP payload verified by <c>POST /api/v1/auth/session/verify</c>.
    /// </summary>
    public static byte[] EncodeSessionLoginPayload(
        string deviceId,
        string nonceId,
        string nonceBase64) =>
        EncodePayload(
            PhoneKeyProtocolConstants.PopSessionLoginDomain,
            [deviceId, nonceId, nonceBase64]);

    /// <summary>
    /// Encodes the Windows approval PoP payload verified by <c>POST /api/v1/pairing/sessions/:pairingId/confirm</c>.
    /// </summary>
    public static byte[] EncodePairingConfirmPayload(
        string pairingId,
        string windowsDeviceId,
        string androidDeviceId,
        string androidPublicKeyFingerprint) =>
        EncodePayload(
            PhoneKeyProtocolConstants.PopPairingConfirmDomain,
            [pairingId, windowsDeviceId, androidDeviceId, androidPublicKeyFingerprint]);

    /// <summary>
    /// Encodes the Android claim PoP payload verified by <c>POST /api/v1/pairing/sessions/:pairingId/claim</c>.
    /// </summary>
    public static byte[] EncodePairingClaimPayload(
        string pairingId,
        string secretSha256Hex,
        string androidDeviceId,
        string windowsDeviceId,
        string androidPublicKeyFingerprint) =>
        EncodePayload(
            PhoneKeyProtocolConstants.PopPairingClaimDomain,
            [pairingId, secretSha256Hex, androidDeviceId, windowsDeviceId, androidPublicKeyFingerprint]);
}
