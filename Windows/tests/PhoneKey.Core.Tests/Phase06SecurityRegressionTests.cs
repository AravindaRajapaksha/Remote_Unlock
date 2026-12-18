using System.Security.Cryptography;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Storage;
using Xunit;

namespace PhoneKey.Core.Tests;

/// <summary>
/// Stage B comprehensive Phase 06 security regression suite verifying all 10 mandatory
/// authentication security invariants plus the Current Challenge UI state-clearing fix.
/// </summary>
public sealed class Phase06SecurityRegressionTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppDataPaths _paths;
    private readonly FakeClock _clock;
    private readonly IntegrityProtectedTrustedDeviceStore _trustedStore;
    private readonly JsonActivityHistoryStore _activityStore;
    private readonly ChallengeManager _challengeManager;
    private readonly AuthenticationEngine _engine;
    private readonly DeviceRegistrationService _registrationService;

    public Phase06SecurityRegressionTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "PhoneKeyTests_Phase06Reg_" + Guid.NewGuid().ToString("N"));
        _paths = new AppDataPaths(_tempDir);
        _clock = new FakeClock { UtcNow = DateTimeOffset.UtcNow };
        _trustedStore = new IntegrityProtectedTrustedDeviceStore(_paths);
        _activityStore = new JsonActivityHistoryStore(_paths, _clock);
        _challengeManager = new ChallengeManager(_clock);
        _engine = new AuthenticationEngine(
            _challengeManager,
            _trustedStore,
            new EcdsaP256SignatureVerifier(),
            _clock,
            activityHistory: _activityStore);
        _registrationService = new DeviceRegistrationService(_trustedStore, _clock, _activityStore);
    }

    [Fact]
    public async Task SuccessfulFingerprintAuth_ClearsActiveChallenge_DisplaysConsumed_AndBlocksReplay()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var device = await RegisterPhoneAsync("and_s21fe_reg", "Samsung SM-G990B2", phoneKey);

        var challenge = await _engine.IssueChallengeAsync(
            "win_rusala_sm02", device.DeviceId, AuthenticationPurpose.WorkstationUnlock, TimeSpan.FromSeconds(60));

        // While active, CurrentChallenge is populated and UI formatter displays active countdown
        Assert.NotNull(_engine.CurrentChallenge);
        Assert.Equal(challenge.ChallengeId, _engine.CurrentChallenge!.ChallengeId);

        var activeWorkflow = new RemoteAuthWorkflowSnapshot
        {
            State = AuthenticationState.WaitingForPhoneApproval,
            ChallengeId = challenge.ChallengeId,
            TargetDeviceId = device.DeviceId,
            TargetDeviceName = device.Name,
            IssuedAtUtc = challenge.IssuedAtUtc,
            ExpiresAtUtc = challenge.ExpiresAtUtc,
            IsInProgress = true
        };
        var (activeText, activeCountdown, activeCancel) = AuthenticationPrerequisiteEvaluator.FormatChallengeDisplay(
            activeWorkflow, _engine.CurrentChallenge, _engine.LastCompletedChallenge, _engine.CurrentState, _clock.UtcNow);
        Assert.Contains("Active Live Challenge", activeText);
        Assert.Contains("60s", activeCountdown);
        Assert.True(activeCancel);

        // Sign canonical challenge bytes using ECDSA P-256 RFC 3279 DER (Android Keystore format)
        var signedResp = SignChallenge(challenge, phoneKey);
        var outcome = await _engine.VerifyResponseAsync(signedResp);

        Assert.Equal(VerificationStatus.Verified, outcome.Status);
        Assert.Equal(AuthenticationState.AuthorizationVerified, _engine.CurrentState);
        Assert.False(outcome.IsSimulationOnly);
        Assert.Contains("WINDOWS UNLOCK NOT IMPLEMENTED", outcome.Message);

        // CRITICAL STAGE B UI FIX: CurrentChallenge is cleared immediately after consumption!
        Assert.Null(_engine.CurrentChallenge);
        Assert.NotNull(_engine.LastCompletedChallenge);
        Assert.Equal(challenge.ChallengeId, _engine.LastCompletedChallenge!.ChallengeId);

        var terminalWorkflow = new RemoteAuthWorkflowSnapshot
        {
            State = AuthenticationState.AuthorizationVerified,
            ChallengeId = challenge.ChallengeId,
            TargetDeviceId = device.DeviceId,
            TargetDeviceName = device.Name,
            IsInProgress = false,
            LastOutcome = outcome
        };
        var (afterText, afterCountdown, afterCancel) = AuthenticationPrerequisiteEvaluator.FormatChallengeDisplay(
            terminalWorkflow, _engine.CurrentChallenge, _engine.LastCompletedChallenge, _engine.CurrentState, _clock.UtcNow);

        Assert.StartsWith("No active challenge", afterText);
        Assert.Contains(challenge.ChallengeId, afterText);
        Assert.Contains("Consumed & Verified", afterText);
        Assert.Equal("Consumed (Single-Use)", afterCountdown);
        Assert.False(afterCancel);

        // CRITICAL REPLAY PROTECTION: Replaying the exact same completed response MUST be rejected!
        var replayOutcome = await _engine.VerifyResponseAsync(signedResp);
        Assert.Equal(VerificationStatus.ChallengeAlreadyConsumed, replayOutcome.Status);
        Assert.Equal(AuthenticationState.AuthorizationRejected, _engine.CurrentState);
    }

    [Fact]
    public async Task ConcurrentReplay_OnlyOneVerificationSucceeds_AllOthersRejected()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var device = await RegisterPhoneAsync("and_race_phone", "Samsung SM-G990B2", phoneKey);
        var challenge = await _engine.IssueChallengeAsync("win_host", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);
        var signedResp = SignChallenge(challenge, phoneKey);

        var tasks = Enumerable.Range(0, 12).Select(_ => _engine.VerifyResponseAsync(signedResp)).ToArray();
        var outcomes = await Task.WhenAll(tasks);

        Assert.Equal(1, outcomes.Count(o => o.Status == VerificationStatus.Verified));
        Assert.Equal(11, outcomes.Count(o => o.Status == VerificationStatus.ChallengeAlreadyConsumed));
        Assert.Null(_engine.CurrentChallenge);
    }

    [Fact]
    public async Task FingerprintCancellation_ClearsCurrentChallenge_AndRejectsLateSignature()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var device = await RegisterPhoneAsync("and_cancel_phone", "Samsung SM-G990B2", phoneKey);
        var challenge = await _engine.IssueChallengeAsync("win_host", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);

        Assert.True(_engine.CancelActiveAuthentication());
        Assert.Null(_engine.CurrentChallenge);
        Assert.Equal(AuthenticationState.AuthenticationCancelled, _engine.CurrentState);

        var (text, countdown, canCancel) = AuthenticationPrerequisiteEvaluator.FormatChallengeDisplay(
            new RemoteAuthWorkflowSnapshot { State = AuthenticationState.AuthenticationCancelled, ChallengeId = challenge.ChallengeId, IsInProgress = false },
            _engine.CurrentChallenge, _engine.LastCompletedChallenge, _engine.CurrentState, _clock.UtcNow);
        Assert.StartsWith("No active challenge", text);
        Assert.Equal("Cancelled", countdown);
        Assert.False(canCancel);

        var lateOutcome = await _engine.VerifyResponseAsync(SignChallenge(challenge, phoneKey));
        Assert.Equal(VerificationStatus.Cancelled, lateOutcome.Status);
    }

    [Fact]
    public async Task ChallengeExpiration_ClearsCurrentChallenge_AndRejectsLateSignature()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var device = await RegisterPhoneAsync("and_exp_phone", "Samsung SM-G990B2", phoneKey);
        var challenge = await _engine.IssueChallengeAsync("win_host", device.DeviceId, AuthenticationPurpose.WorkstationUnlock, TimeSpan.FromSeconds(30));

        _clock.UtcNow = _clock.UtcNow.AddSeconds(35);

        // CurrentChallenge automatically reflects expiration (fail-closed)
        Assert.Null(_engine.CurrentChallenge);

        var lateOutcome = await _engine.VerifyResponseAsync(SignChallenge(challenge, phoneKey));
        Assert.Equal(VerificationStatus.ExpiredChallenge, lateOutcome.Status);
        Assert.Equal(AuthenticationState.AuthenticationExpired, _engine.CurrentState);
    }

    [Fact]
    public async Task InvalidSignature_IsRejected_ClearsCurrentChallenge_AndConsumesSingleUse()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var device = await RegisterPhoneAsync("and_badsig_phone", "Samsung SM-G990B2", phoneKey);
        var challenge = await _engine.IssueChallengeAsync("win_host", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);

        var validResp = SignChallenge(challenge, phoneKey);
        byte[] sigBytes = Convert.FromBase64String(validResp.SignatureBase64);
        sigBytes[^1] ^= 0xFF;

        var badResp = validResp with { SignatureBase64 = Convert.ToBase64String(sigBytes) };
        var badOutcome = await _engine.VerifyResponseAsync(badResp);

        Assert.Equal(VerificationStatus.InvalidSignature, badOutcome.Status);
        Assert.Null(_engine.CurrentChallenge);

        // Even the real signature cannot reuse the already-consumed challenge
        var retryOutcome = await _engine.VerifyResponseAsync(validResp);
        Assert.Equal(VerificationStatus.ChallengeAlreadyConsumed, retryOutcome.Status);
    }

    [Fact]
    public async Task DisabledSmartphone_VerificationRejected_AndPrerequisiteDisabled()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var device = await RegisterPhoneAsync("and_disabled_phone", "Samsung SM-G990B2", phoneKey);
        var challenge = await _engine.IssueChallengeAsync("win_host", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);

        await _trustedStore.SaveOrUpdateAsync(device with { IsEnabled = false });
        var disabledDevice = await _trustedStore.GetByIdAsync(device.DeviceId);

        var netSnap = new InternetConnectionSnapshot
        {
            State = InternetConnectionState.ConnectedAndAuthenticated,
            IsDeviceRegistered = true,
            IsWebSocketAuthenticated = true,
            WindowsIdentity = MakeWinIdentity("win_host"),
            OnlinePairedSmartphoneIds = [device.DeviceId]
        };
        var prereq = AuthenticationPrerequisiteEvaluator.Evaluate(netSnap, true, disabledDevice, false, false);
        Assert.False(prereq.RequestCommandEnabled);
        Assert.False(prereq.SmartphoneEnabled);

        var outcome = await _engine.VerifyResponseAsync(SignChallenge(challenge, phoneKey));
        Assert.Equal(VerificationStatus.DisabledDevice, outcome.Status);
        Assert.Null(_engine.CurrentChallenge);
    }

    [Fact]
    public async Task OfflineSmartphone_PrerequisiteEvaluatorRejectsRequest()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var device = await RegisterPhoneAsync("and_offline_phone", "Samsung SM-G990B2", phoneKey);

        var netSnap = new InternetConnectionSnapshot
        {
            State = InternetConnectionState.ConnectedAndAuthenticated,
            IsDeviceRegistered = true,
            IsWebSocketAuthenticated = true,
            WindowsIdentity = MakeWinIdentity("win_host"),
            OnlinePairedSmartphoneIds = Array.Empty<string>()
        };

        var prereq = AuthenticationPrerequisiteEvaluator.Evaluate(netSnap, true, device, false, false);
        Assert.False(prereq.RequestCommandEnabled);
        Assert.False(prereq.SmartphoneOnline);
    }

    [Fact]
    public async Task TrustedKeyStoreTampering_FailsClosed_BlocksVerification()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var device = await RegisterPhoneAsync("and_tamper_phone", "Samsung SM-G990B2", phoneKey);
        var challenge = await _engine.IssueChallengeAsync("win_host", device.DeviceId, AuthenticationPurpose.WorkstationUnlock);

        // Tamper directly with the Base64 HMAC envelope on disk (simulates unauthorized modification)
        string raw = await File.ReadAllTextAsync(_paths.TrustedDevicesFilePath);
        int idx = raw.IndexOf("\"payloadBase64\"", StringComparison.OrdinalIgnoreCase);
        Assert.True(idx >= 0);
        int colon = raw.IndexOf(':', idx);
        int firstQuote = raw.IndexOf('"', colon + 1);
        char orig = raw[firstQuote + 2];
        char flipped = orig == 'A' ? 'B' : 'A';
        string tampered = raw[..(firstQuote + 2)] + flipped + raw[(firstQuote + 3)..];
        Assert.NotEqual(raw, tampered);
        await File.WriteAllTextAsync(_paths.TrustedDevicesFilePath, tampered);

        Assert.False(await _trustedStore.VerifyStoreIntegrityAsync());
        var outcome = await _engine.VerifyResponseAsync(SignChallenge(challenge, phoneKey));
        Assert.Equal(VerificationStatus.IntegrityError, outcome.Status);
        Assert.Null(_engine.CurrentChallenge);
    }

    [Fact]
    public async Task DevelopmentSimulationPurpose_StrictlyBlockedOnProductionEngine()
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            _engine.IssueChallengeAsync("win_host", "and_phone", AuthenticationPurpose.DevelopmentSimulation));
    }

    private static WindowsDeviceIdentityInfo MakeWinIdentity(string winId) => new()
    {
        DeviceId = winId,
        OwnerKey = "owner_test",
        DisplayName = "RUSALA_SM02",
        PublicKeyAlgorithm = PhoneKeyProtocolConstants.SupportedPublicKeyAlgorithm,
        PublicKeyFormat = PhoneKeyProtocolConstants.SupportedPublicKeyFormat,
        PublicKeySpkiBase64 = "TEST_SPKI",
        PublicKeyFingerprint = "AA:BB:CC:DD",
        KeyStorageProvider = "TestProvider",
        IsRevoked = false
    };

    private async Task<RegisteredDevice> RegisterPhoneAsync(string deviceId, string name, ECDsa key)
    {
        string spki = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
        return await _registrationService.RegisterWithApprovedPublicKeyAsync(deviceId, name, spki);
    }

    private static AuthenticationResponse SignChallenge(AuthenticationChallenge challenge, ECDsa key)
    {
        byte[] canonical = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);
        byte[] derSig = key.SignData(canonical, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        return new AuthenticationResponse
        {
            ProtocolVersion = challenge.ProtocolVersion,
            ChallengeId = challenge.ChallengeId,
            SmartphoneDeviceId = challenge.SmartphoneDeviceId,
            SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
            SignatureBase64 = Convert.ToBase64String(derSig),
            RespondedAtUtc = DateTimeOffset.UtcNow
        };
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
