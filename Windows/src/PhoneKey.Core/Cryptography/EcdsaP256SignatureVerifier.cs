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
}
