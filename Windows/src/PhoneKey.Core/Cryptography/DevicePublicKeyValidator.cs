using System.Security.Cryptography;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Core.Cryptography;

/// <summary>
/// Validates and normalizes X.509 SubjectPublicKeyInfo ECDSA P-256 public keys and computes
/// human-readable SHA-256 fingerprints.
/// </summary>
public static class DevicePublicKeyValidator
{
    private const string NistP256Oid = "1.2.840.10045.3.1.7";

    /// <summary>
    /// Validates a Base64-encoded X.509 SubjectPublicKeyInfo ECDSA P-256 public key and returns
    /// a normalized <see cref="DevicePublicKey"/>.
    /// </summary>
    public static DevicePublicKey ImportAndValidateSpkiBase64(
        string subjectPublicKeyInfoBase64,
        DateTimeOffset importedAtUtc,
        bool attestationVerified = false)
    {
        if (string.IsNullOrWhiteSpace(subjectPublicKeyInfoBase64))
        {
            throw new ArgumentException("Public key material cannot be empty.", nameof(subjectPublicKeyInfoBase64));
        }

        byte[] spkiBytes;
        try
        {
            spkiBytes = Convert.FromBase64String(subjectPublicKeyInfoBase64.Trim());
        }
        catch (FormatException ex)
        {
            throw new CryptographicException("Public key is not valid Base64.", ex);
        }

        return ImportAndValidateSpkiBytes(spkiBytes, importedAtUtc, attestationVerified);
    }

    /// <summary>
    /// Validates raw DER X.509 SubjectPublicKeyInfo bytes, ensuring the key is strictly a valid
    /// NIST P-256 (secp256r1) public key (matching Android Keystore's <c>EC_P256</c>).
    /// </summary>
    public static DevicePublicKey ImportAndValidateSpkiBytes(
        byte[] spkiBytes,
        DateTimeOffset importedAtUtc,
        bool attestationVerified = false)
    {
        if (spkiBytes is null || spkiBytes.Length < 64 || spkiBytes.Length > 512)
        {
            throw new CryptographicException("SubjectPublicKeyInfo byte length is outside valid EC P-256 bounds.");
        }

        using var ecdsa = ECDsa.Create();
        try
        {
            ecdsa.ImportSubjectPublicKeyInfo(spkiBytes, out int bytesRead);
            if (bytesRead != spkiBytes.Length)
            {
                throw new CryptographicException("SubjectPublicKeyInfo contains unexpected trailing bytes.");
            }

            if (ecdsa.KeySize != 256)
            {
                throw new CryptographicException($"Unsupported EC key size {ecdsa.KeySize}; only 256-bit NIST P-256 is permitted.");
            }

            var parameters = ecdsa.ExportParameters(includePrivateParameters: false);
            if (parameters.Curve.Oid?.Value != NistP256Oid)
            {
                throw new CryptographicException("Unsupported elliptic curve; only NIST P-256 (secp256r1) is permitted.");
            }
        }
        catch (CryptographicException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new CryptographicException("Failed to import ECDSA P-256 SubjectPublicKeyInfo public key.", ex);
        }

        string fingerprint = ComputeFingerprintSha256(spkiBytes);
        return new DevicePublicKey
        {
            Algorithm = PhoneKeyProtocolConstants.SupportedPublicKeyAlgorithm,
            Format = PhoneKeyProtocolConstants.SupportedPublicKeyFormat,
            SubjectPublicKeyInfoBase64 = Convert.ToBase64String(spkiBytes),
            FingerprintSha256 = fingerprint,
            ImportedAtUtc = importedAtUtc,
            AttestationVerified = attestationVerified
        };
    }

    public static string ComputeFingerprintSha256(ReadOnlySpan<byte> spkiBytes)
    {
        Span<byte> hash = stackalloc byte[32];
        SHA256.HashData(spkiBytes, hash);
        string hex = Convert.ToHexString(hash);
        // Format as AA:BB:CC:... for clean visual verification during pairing
        var chars = new char[hex.Length + (hex.Length / 2) - 1];
        int dst = 0;
        for (int i = 0; i < hex.Length; i += 2)
        {
            if (i > 0)
            {
                chars[dst++] = ':';
            }
            chars[dst++] = hex[i];
            chars[dst++] = hex[i + 1];
        }
        return new string(chars);
    }
}
