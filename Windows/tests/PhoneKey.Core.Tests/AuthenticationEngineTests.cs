using System.Security.Cryptography;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class AuthenticationEngineTests
{
    private sealed class HangingTransport : IPhoneKeyTransport
    {
        public bool IsProtocolSupportedByPeer => true;
        public string TransportStatusMessage => "Test hanging transport";

        public async Task<AuthenticationResponse> ExchangeChallengeAsync(
            RegisteredDevice targetDevice,
            AuthenticationChallenge challenge,
            TimeSpan timeout,
            CancellationToken cancellationToken = default)
        {
            await Task.Delay(TimeSpan.FromSeconds(10), cancellationToken);
            throw new TimeoutException("Timed out");
        }
    }

    private static (AuthenticationEngine Engine, FakeClock Clock, InMemoryTrustedStore Store, ECDsa Key, RegisteredDevice Device)
        CreateEngine(IPhoneKeyTransport? transport = null)
    {
        var clock = new FakeClock();
        var store = new InMemoryTrustedStore();
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(key.ExportSubjectPublicKeyInfo(), clock.UtcNow);
        var device = new RegisteredDevice
        {
            DeviceId = "phone_s21fe_01",
            Name = "Samsung Galaxy S21 FE",
            PublicKey = pub,
            RegisteredAtUtc = clock.UtcNow,
            IsEnabled = true,
            IsSimulated = false
        };
        store.SaveOrUpdateAsync(device).GetAwaiter().GetResult();

        var engine = new AuthenticationEngine(
            new ChallengeManager(clock),
            store,
            new EcdsaP256SignatureVerifier(),
            clock,
            transport: transport,
            isSimulationEngine: false);

        return (engine, clock, store, key, device);
    }

    private static AuthenticationResponse Sign(AuthenticationChallenge challenge, ECDsa key)
    {
        byte[] payload = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);
        byte[] sig = key.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return new AuthenticationResponse
        {
            ProtocolVersion = challenge.ProtocolVersion,
            ChallengeId = challenge.ChallengeId,
            SmartphoneDeviceId = challenge.SmartphoneDeviceId,
            SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
            SignatureBase64 = Convert.ToBase64String(sig),
            RespondedAtUtc = DateTimeOffset.UtcNow
        };
    }

    [Fact]
    public async Task ValidSignature_ReturnsAuthorizedWithUnlockNotImplementedNotice()
    {
        var (engine, _, _, key, device) = CreateEngine();
        using var _ = key;

        var ch = await engine.IssueChallengeAsync("win_v14", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);
        var outcome = await engine.VerifyResponseAsync(Sign(ch, key));

        Assert.True(outcome.IsAuthorized);
        Assert.Equal(VerificationStatus.Verified, outcome.Status);
        Assert.Equal(VerificationOutcome.VerifiedUnlockPendingMessage, outcome.Message);
        Assert.False(outcome.IsSimulationOnly);
    }

    [Fact]
    public async Task ExpiredChallenge_IsRejected()
    {
        var (engine, clock, _, key, device) = CreateEngine();
        using var _ = key;

        var ch = await engine.IssueChallengeAsync("win_v14", device.DeviceId, AuthenticationPurpose.WorkstationUnlock, TimeSpan.FromSeconds(30));
        var resp = Sign(ch, key);

        clock.UtcNow = clock.UtcNow.AddSeconds(31);
        var outcome = await engine.VerifyResponseAsync(resp);

        Assert.False(outcome.IsAuthorized);
        Assert.Equal(VerificationStatus.ExpiredChallenge, outcome.Status);
    }

    [Fact]
    public async Task ReplayedChallenge_IsRejectedAfterSingleUse()
    {
        var (engine, _, _, key, device) = CreateEngine();
        using var _ = key;

        var ch = await engine.IssueChallengeAsync("win_v14", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);
        var resp = Sign(ch, key);

        var first = await engine.VerifyResponseAsync(resp);
        var second = await engine.VerifyResponseAsync(resp);

        Assert.True(first.IsAuthorized);
        Assert.False(second.IsAuthorized);
        Assert.Equal(VerificationStatus.ChallengeAlreadyConsumed, second.Status);
    }

    [Fact]
    public async Task ConcurrentReplayAttempts_AllowExactlyOneAuthorization()
    {
        var (engine, _, _, key, device) = CreateEngine();
        using var _ = key;

        var ch = await engine.IssueChallengeAsync("win_v14", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);
        var resp = Sign(ch, key);

        var tasks = Enumerable.Range(0, 24)
            .Select(_ => Task.Run(() => engine.VerifyResponseAsync(resp)))
            .ToArray();

        var results = await Task.WhenAll(tasks);

        Assert.Equal(1, results.Count(r => r.Status == VerificationStatus.Verified));
        Assert.Equal(23, results.Count(r => r.Status == VerificationStatus.ChallengeAlreadyConsumed));
    }

    [Fact]
    public async Task UnknownDevice_IsRejected()
    {
        var (engine, _, _, key, _) = CreateEngine();
        using var _ = key;

        var ch = await engine.IssueChallengeAsync("win_v14", "unknown_phone_xyz", AuthenticationPurpose.WorkstationUnlock);
        var outcome = await engine.VerifyResponseAsync(Sign(ch, key));

        Assert.Equal(VerificationStatus.UnknownDevice, outcome.Status);
    }

    [Fact]
    public async Task DisabledDevice_IsRejected()
    {
        var (engine, _, store, key, device) = CreateEngine();
        using var _ = key;
        await store.SaveOrUpdateAsync(device with { IsEnabled = false });

        var ch = await engine.IssueChallengeAsync("win_v14", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);
        var outcome = await engine.VerifyResponseAsync(Sign(ch, key));

        Assert.Equal(VerificationStatus.DisabledDevice, outcome.Status);
    }

    [Fact]
    public async Task MalformedAndOversizedJsonResponses_AreRejected()
    {
        var (engine, _, _, key, _) = CreateEngine();
        using var _ = key;

        var malformed = await engine.VerifyRawResponseJsonAsync("{ not valid json");
        Assert.Equal(VerificationStatus.MalformedResponse, malformed.Status);

        string oversized = new string('A', PhoneKeyProtocolConstants.MaxResponseMessageBytes + 100);
        var tooBig = await engine.VerifyRawResponseJsonAsync(oversized);
        Assert.Equal(VerificationStatus.OversizedMessage, tooBig.Status);
    }

    [Fact]
    public async Task UnsupportedProtocolAndAlgorithm_AreRejected()
    {
        var (engine, _, _, key, device) = CreateEngine();
        using var _ = key;

        var ch = await engine.IssueChallengeAsync("win_v14", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);
        var badVersion = Sign(ch, key) with { ProtocolVersion = 2 };
        var badAlg = Sign(ch, key) with { SignatureAlgorithm = "NONE" };

        Assert.Equal(VerificationStatus.UnsupportedProtocolVersion, (await engine.VerifyResponseAsync(badVersion)).Status);
        Assert.Equal(VerificationStatus.UnsupportedSignatureAlgorithm, (await engine.VerifyResponseAsync(badAlg)).Status);
    }

    [Fact]
    public async Task IncorrectChallengeIdAndModifiedDeviceIdentity_AreRejected()
    {
        var (engine, _, _, key, device) = CreateEngine();
        using var _ = key;

        var ch = await engine.IssueChallengeAsync("win_v14", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);
        var wrongId = Sign(ch, key) with { ChallengeId = "chk_does_not_exist" };
        Assert.Equal(VerificationStatus.ChallengeNotFound, (await engine.VerifyResponseAsync(wrongId)).Status);

        var modifiedDevice = Sign(ch, key) with { SmartphoneDeviceId = "impersonated_device" };
        Assert.Equal(VerificationStatus.DeviceIdentityMismatch, (await engine.VerifyResponseAsync(modifiedDevice)).Status);
    }

    [Fact]
    public async Task CancelledChallenge_IsRejected()
    {
        var (engine, _, _, key, device) = CreateEngine();
        using var _ = key;

        var ch = await engine.IssueChallengeAsync("win_v14", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);
        Assert.True(engine.CancelActiveAuthentication());

        var outcome = await engine.VerifyResponseAsync(Sign(ch, key));
        Assert.Equal(VerificationStatus.Cancelled, outcome.Status);
        Assert.Equal(AuthenticationState.AuthenticationCancelled, engine.CurrentState);
    }

    [Fact]
    public async Task TransportTimeout_ReturnsTimedOutOutcome()
    {
        var (engine, _, _, key, device) = CreateEngine(transport: new HangingTransport());
        using var _ = key;

        var outcome = await engine.ExecuteTransportAuthenticationAsync(
            "win_v14",
            device,
            AuthenticationPurpose.WorkstationUnlock,
            TimeSpan.FromMilliseconds(120));

        Assert.False(outcome.IsAuthorized);
        Assert.Equal(VerificationStatus.TimedOut, outcome.Status);
        Assert.Equal(AuthenticationState.AuthenticationExpired, engine.CurrentState);
    }
}
