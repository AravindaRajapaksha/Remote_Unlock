using System.Security.Cryptography;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Core.Cryptography;

/// <summary>
/// Verifies ECDSA P-256 SHA-256 digital signatures in RFC 3279 ASN.1 DER sequence format,
/// directly interoperable with Android Keystore's <c>Signature.getInstance("SHA256withECDSA")</c>.
/// Fails closed on any malformed key, curve mismatch, or invalid signature.
/// </summary>
public sealed class EcdsaP256SignatureVerifier : ISignatureVerificationService
{
    public bool VerifyChallengeSignature(
        AuthenticationChallenge challenge,
        DevicePublicKey publicKey,
        byte[] derSignatureBytes)
    {
        if (challenge is null || publicKey is null || derSignatureBytes is null)
        {
            return false;
        }

        if (derSignatureBytes.Length == 0 ||
            derSignatureBytes.Length > PhoneKeyProtocolConstants.MaxSignatureLengthBytes)
        {
            return false;
        }

        try
        {
            // Re-validate public key structure and curve strictly before verification
            byte[] spkiBytes = Convert.FromBase64String(publicKey.SubjectPublicKeyInfoBase64);
            var validated = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(
                spkiBytes,
                publicKey.ImportedAtUtc,
                publicKey.AttestationVerified);

            if (!string.Equals(validated.FingerprintSha256, publicKey.FingerprintSha256, StringComparison.Ordinal))
            {
                return false;
            }

            byte[] canonicalPayload = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(spkiBytes, out _);

            return ecdsa.VerifyData(
                canonicalPayload,
                derSignatureBytes,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (CryptographicException)
        {
            return false;
        }
        catch (FormatException)
        {
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    /// <summary>
    /// Converts a valid RFC 3279 ASN.1 DER ECDSA P-256 signature (<c>SEQUENCE { INTEGER r, INTEGER s }</c>)
    /// to fixed 64-byte IEEE P1363 (<c>r || s</c>) encoding for cross-platform cryptographic verification.
    /// </summary>
    public static byte[] ConvertDerToIeeeP1363(byte[] derSignature)
    {
        if (derSignature is null || derSignature.Length < 8 || derSignature[0] != 0x30)
        {
            throw new FormatException("Signature is not a valid ASN.1 DER SEQUENCE.");
        }

        int offset = 1;
        int seqLen = derSignature[offset++] & 0xFF;
        if ((seqLen & 0x80) != 0)
        {
            int lenBytes = seqLen & 0x7F;
            if (lenBytes != 1 || offset >= derSignature.Length)
            {
                throw new FormatException("Unsupported ASN.1 DER length encoding.");
            }
            seqLen = derSignature[offset++] & 0xFF;
        }
        if (offset + seqLen != derSignature.Length)
        {
            throw new FormatException("ASN.1 DER sequence length does not match buffer size.");
        }

        byte[] r = ReadDerIntegerTo32Bytes(derSignature, ref offset);
        byte[] s = ReadDerIntegerTo32Bytes(derSignature, ref offset);
        if (offset != derSignature.Length)
        {
            throw new FormatException("Trailing bytes found after ASN.1 DER ECDSA signature.");
        }

        byte[] p1363 = new byte[64];
        Buffer.BlockCopy(r, 0, p1363, 0, 32);
        Buffer.BlockCopy(s, 0, p1363, 32, 32);
        return p1363;
    }

    /// <summary>
    /// Converts a fixed 64-byte IEEE P1363 ECDSA P-256 signature (<c>r || s</c>) into canonical
    /// RFC 3279 ASN.1 DER encoding, interoperable with Java <c>SHA256withECDSA</c> and Android Keystore.
    /// </summary>
    public static byte[] ConvertIeeeP1363ToDer(byte[] ieeeP1363Signature)
    {
        if (ieeeP1363Signature is null || ieeeP1363Signature.Length != 64)
        {
            throw new FormatException("IEEE P1363 ECDSA P-256 signature must be exactly 64 bytes.");
        }

        byte[] rDer = EncodePositiveDerInteger(ieeeP1363Signature.AsSpan(0, 32));
        byte[] sDer = EncodePositiveDerInteger(ieeeP1363Signature.AsSpan(32, 32));
        int totalLen = 2 + rDer.Length + 2 + sDer.Length;
        byte[] output = new byte[2 + totalLen];
        int pos = 0;
        output[pos++] = 0x30;
        output[pos++] = (byte)totalLen;
        output[pos++] = 0x02;
        output[pos++] = (byte)rDer.Length;
        Buffer.BlockCopy(rDer, 0, output, pos, rDer.Length);
        pos += rDer.Length;
        output[pos++] = 0x02;
        output[pos++] = (byte)sDer.Length;
        Buffer.BlockCopy(sDer, 0, output, pos, sDer.Length);
        return output;
    }

    private static byte[] ReadDerIntegerTo32Bytes(byte[] der, ref int offset)
    {
        if (offset + 2 > der.Length || der[offset++] != 0x02)
        {
            throw new FormatException("Expected ASN.1 INTEGER tag in ECDSA DER signature.");
        }
        int len = der[offset++] & 0xFF;
        if (len <= 0 || offset + len > der.Length)
        {
            throw new FormatException("Invalid ASN.1 INTEGER length in ECDSA DER signature.");
        }

        int srcStart = offset;
        offset += len;

        // Strip single leading 0x00 sign byte when present
        if (len == 33 && der[srcStart] == 0x00)
        {
            srcStart++;
            len = 32;
        }
        if (len > 32)
        {
            throw new FormatException("ECDSA P-256 coordinate exceeds 32 bytes.");
        }

        byte[] padded = new byte[32];
        Buffer.BlockCopy(der, srcStart, padded, 32 - len, len);
        return padded;
    }

    private static byte[] EncodePositiveDerInteger(ReadOnlySpan<byte> raw32)
    {
        int i = 0;
        while (i < raw32.Length - 1 && raw32[i] == 0x00)
        {
            i++;
        }
        int trimmedLen = raw32.Length - i;
        bool needsLeadingZero = (raw32[i] & 0x80) != 0;
        byte[] result = new byte[trimmedLen + (needsLeadingZero ? 1 : 0)];
        raw32[i..].CopyTo(result.AsSpan(needsLeadingZero ? 1 : 0));
        return result;
    }
}
