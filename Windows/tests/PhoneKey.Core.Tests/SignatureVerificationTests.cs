using System.Security.Cryptography;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class SignatureVerificationTests
{
    [Fact]
    public void EcdsaP256Verifier_AcceptsValidRfc3279DerSignature()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var publicKey = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(
            ecdsa.ExportSubjectPublicKeyInfo(),
            DateTimeOffset.UtcNow);

        var manager = new ChallengeManager(new FakeClock());
        var challenge = manager.CreateChallenge("win_lenovo", "phone_s21fe", AuthenticationPurpose.WorkstationUnlock);
        byte[] canonical = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);
        byte[] derSig = ecdsa.SignData(canonical, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        var verifier = new EcdsaP256SignatureVerifier();
        Assert.True(verifier.VerifyChallengeSignature(challenge, publicKey, derSig));
    }

    [Fact]
    public void EcdsaP256Verifier_RejectsTamperedSignatureAndWrongKey()
    {
        using var trustedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        var publicKey = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(
            trustedKey.ExportSubjectPublicKeyInfo(),
            DateTimeOffset.UtcNow);

        var manager = new ChallengeManager(new FakeClock());
        var challenge = manager.CreateChallenge("win_lenovo", "phone_s21fe", AuthenticationPurpose.WorkstationUnlock);
        byte[] canonical = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);

        byte[] tamperedSig = trustedKey.SignData(canonical, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        tamperedSig[^1] ^= 0xAA;

        byte[] wrongKeySig = attackerKey.SignData(canonical, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        var verifier = new EcdsaP256SignatureVerifier();
        Assert.False(verifier.VerifyChallengeSignature(challenge, publicKey, tamperedSig));
        Assert.False(verifier.VerifyChallengeSignature(challenge, publicKey, wrongKeySig));
    }

    [Fact]
    public void PublicKeyValidator_RejectsNonP256CurvesAndMalformedKeys()
    {
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        byte[] p384Spki = p384.ExportSubjectPublicKeyInfo();

        Assert.Throws<CryptographicException>(() =>
            DevicePublicKeyValidator.ImportAndValidateSpkiBytes(p384Spki, DateTimeOffset.UtcNow));

        Assert.Throws<CryptographicException>(() =>
            DevicePublicKeyValidator.ImportAndValidateSpkiBase64("NOT_VALID_BASE64!!!", DateTimeOffset.UtcNow));
    }

    [Fact]
    public void CrossPlatformGoldenVector_MatchesAndroidJavaCanonicalBytes_DerAndIeeeP1363()
    {
        // Shared cross-platform test vector verified identically in Android Java (ProtocolAndCryptoInteropTest)
        byte[] fixedNonce = new byte[32];
        for (int i = 0; i < 32; i++) fixedNonce[i] = (byte)(i + 1);

        var issued = DateTimeOffset.Parse("2026-12-17T06:00:00.000Z");
        var expires = DateTimeOffset.Parse("2026-12-17T06:01:00.000Z");

        var challenge = new AuthenticationChallenge
        {
            ProtocolVersion = 1,
            ChallengeId = "chl_vector_001",
            NonceBase64 = Convert.ToBase64String(fixedNonce),
            LaptopDeviceId = "win_a0df4bf20cb4d14a",
            SmartphoneDeviceId = "and_s21fe_001",
            Purpose = AuthenticationPurpose.WorkstationUnlock,
            IssuedAtUtc = issued,
            ExpiresAtUtc = expires
        };

        byte[] canonical = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);
        const string expectedCanonicalB64 =
            "UEhPTkVLRVktQVVUSC1DSEFMTEVOR0UtVjEAAQAOY2hsX3ZlY3Rvcl8wMDEAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gABR3aW5fYTBkZjRiZjIwY2I0ZDE0YQANYW5kX3MyMWZlXzAwMQASV09SS1NUQVRJT05fVU5MT0NLAAABooKWBwAAAAGigpbxYA==";
        const string expectedSha256Hex =
            "DA1E866C609EF57E18DEBA08335949B5DC5CDFB5103022A5C8C16B8259EB69B0";
        const string vectorSpkiB64 =
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWPbCYXHf6e2Dm0hyi/qgKu7oK45sOXceijTlcjZKmHV3ZkWRYzWGfJUvjrCcYkzeCj7FhbHlEGO8CaWjx3KB6w==";
        const string expectedFp =
            "11:F7:BD:51:DD:88:23:C9:3B:43:01:F1:3E:1B:09:16:D0:20:C9:18:03:38:37:B8:4F:6F:B5:E0:DC:55:50:15";
        const string vectorDerSigB64 =
            "MEQCIBnB8ZjWslHOoyk/Y1xHIUjq7KyYkrkaIS+aYanMgmAVAiAK8Dz+qfxuO1d0xdHy7SjhXkmbSwA+eT3fYh9Dpdy3Rw==";

        Assert.Equal(151, canonical.Length);
        Assert.Equal(expectedCanonicalB64, Convert.ToBase64String(canonical));
        Assert.Equal(expectedSha256Hex, Convert.ToHexString(SHA256.HashData(canonical)));

        var pubKey = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(vectorSpkiB64, issued);
        Assert.Equal(expectedFp, pubKey.FingerprintSha256);

        byte[] derSig = Convert.FromBase64String(vectorDerSigB64);
        var verifier = new EcdsaP256SignatureVerifier();
        Assert.True(verifier.VerifyChallengeSignature(challenge, pubKey, derSig));

        // Verify ASN.1 DER <-> IEEE P1363 round-trip and .NET IeeeP1363 verification parity
        byte[] ieeeP1363 = EcdsaP256SignatureVerifier.ConvertDerToIeeeP1363(derSig);
        Assert.Equal(64, ieeeP1363.Length);

        using (var ecdsa = ECDsa.Create())
        {
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(vectorSpkiB64), out _);
            Assert.True(ecdsa.VerifyData(canonical, ieeeP1363, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        }

        byte[] reconstructedDer = EcdsaP256SignatureVerifier.ConvertIeeeP1363ToDer(ieeeP1363);
        Assert.True(verifier.VerifyChallengeSignature(challenge, pubKey, reconstructedDer));

        // Modified challenge MUST fail verification
        var modifiedChallenge = challenge with { Purpose = AuthenticationPurpose.SessionVerification };
        Assert.False(verifier.VerifyChallengeSignature(modifiedChallenge, pubKey, derSig));
    }
}
