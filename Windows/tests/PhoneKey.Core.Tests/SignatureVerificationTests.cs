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
}
