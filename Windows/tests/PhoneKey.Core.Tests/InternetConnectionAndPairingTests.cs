using System.Net;
using System.Security.Cryptography;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Internet;
using PhoneKey.Infrastructure.Storage;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class InternetConnectionAndPairingTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppDataPaths _paths;
    private readonly WindowsDeviceIdentityStore _identityStore;
    private readonly DpapiSessionTokenStore _sessionStore;
    private readonly IntegrityProtectedTrustedDeviceStore _trustedStore;
    private readonly JsonSettingsStore _settingsStore;
    private readonly JsonActivityHistoryStore _activityStore;
    private readonly FakeClock _clock;
    private readonly ChallengeManager _challengeManager;
    private readonly AuthenticationEngine _authEngine;
    private readonly DeviceRegistrationService _registrationService;
    private readonly StubSystemInfoProvider _systemInfo;

    public InternetConnectionAndPairingTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "PhoneKeyTests_Internet_" + Guid.NewGuid().ToString("N"));
        _paths = new AppDataPaths(_tempDir);
        _clock = new FakeClock(DateTimeOffset.UtcNow);
        _identityStore = new WindowsDeviceIdentityStore(_paths);
        _sessionStore = new DpapiSessionTokenStore(_paths);
        _trustedStore = new IntegrityProtectedTrustedDeviceStore(_paths);
        _settingsStore = new JsonSettingsStore(_paths);
        _activityStore = new JsonActivityHistoryStore(_paths, _clock);
        _challengeManager = new ChallengeManager(_clock);
        _authEngine = new AuthenticationEngine(
            _challengeManager,
            _trustedStore,
            new EcdsaP256SignatureVerifier(),
            _clock,
            activityHistory: _activityStore);
        _registrationService = new DeviceRegistrationService(_trustedStore, _clock, _activityStore);
        _systemInfo = new StubSystemInfoProvider();
    }

    [Fact]
    public async Task ConnectAsync_FullLifecycle_RegistersWithPop_AuthenticatesWs_AndTransitionsStates()
    {
        var api = new FakeBackendApiClient(_clock);
        var ws = new FakeWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);

        var observedStates = new List<InternetConnectionState>();
        await using var manager = CreateManager(api, ws, owner);
        manager.SnapshotChanged += (_, snap) => observedStates.Add(snap.State);

        var result = await manager.ConnectAsync();

        Assert.Equal(InternetConnectionState.ConnectedAndAuthenticated, result.State);
        Assert.True(result.IsServerReachable);
        Assert.True(result.IsDeviceRegistered);
        Assert.True(result.IsSessionAuthenticated);
        Assert.True(result.IsWebSocketAuthenticated);
        Assert.True(api.RegistrationPopVerified);
        Assert.Contains(InternetConnectionState.Connecting, observedStates);
        Assert.Contains(InternetConnectionState.ServerConnected, observedStates);
        Assert.Contains(InternetConnectionState.RegistrationRequired, observedStates);
        Assert.Contains(InternetConnectionState.Registering, observedStates);
        Assert.Contains(InternetConnectionState.Authenticating, observedStates);
        Assert.Contains(InternetConnectionState.ConnectedAndAuthenticated, observedStates);

        await manager.DisconnectAsync();
        Assert.Equal(InternetConnectionState.Disconnected, manager.CurrentSnapshot.State);
        Assert.False(manager.CurrentSnapshot.IsWebSocketAuthenticated);
    }

    [Fact]
    public async Task ConnectAsync_ExpiredSessionRejectedByWebSocket_TriggersSessionExpiredAndFreshPopLogin()
    {
        var api = new FakeBackendApiClient(_clock);
        var ws = new FakeWebSocketClient { RejectFirstAuthWithCode = "INVALID_OR_EXPIRED_SESSION" };
        using var owner = new ConnectionOwnershipCoordinator(_paths);

        // Pre-create identity & stale session token
        var id = await _identityStore.GetOrCreateIdentityAsync("owner_test", "LENOVO-TEST");
        await _identityStore.MarkRegisteredAsync("http://127.0.0.1:8443", _clock.UtcNow.AddHours(-2));
        api.PreRegisteredDeviceIds[id.DeviceId] = id.PublicKeySpkiBase64;
        await _sessionStore.SaveAsync(new IssuedDeviceSession
        {
            SessionId = "sess_stale",
            SessionToken = "pks_stale_expired_token_123456789012",
            ExpiresAtUtc = _clock.UtcNow.AddMinutes(30),
            ServerUrl = "http://127.0.0.1:8443"
        });

        var states = new List<InternetConnectionState>();
        await using var manager = CreateManager(api, ws, owner);
        manager.SnapshotChanged += (_, s) => states.Add(s.State);

        var snap = await manager.ConnectAsync();

        Assert.Equal(InternetConnectionState.ConnectedAndAuthenticated, snap.State);
        Assert.Contains(InternetConnectionState.SessionExpired, states);
        Assert.True(api.SessionLoginPopVerified);
        Assert.Equal(2, ws.ConnectAttempts);
    }

    [Fact]
    public async Task ConnectAsync_DeviceRevoked_TransitionsToDeviceRevokedAndClearsSession()
    {
        var api = new FakeBackendApiClient(_clock) { ForceDeviceRevokedOnRegister = true };
        var ws = new FakeWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);

        await using var manager = CreateManager(api, ws, owner);
        var snap = await manager.ConnectAsync();

        Assert.Equal(InternetConnectionState.DeviceRevoked, snap.State);
        Assert.False(snap.IsWebSocketAuthenticated);
        Assert.Null(await _sessionStore.LoadAsync());
    }

    [Fact]
    public async Task ConnectAsync_UnsupportedServerProtocolVersion_FailsClosedWithConnectionError()
    {
        var api = new FakeBackendApiClient(_clock) { HealthProtocolVersion = 99 };
        var ws = new FakeWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);

        await using var manager = CreateManager(api, ws, owner);
        var snap = await manager.ConnectAsync();

        Assert.Equal(InternetConnectionState.ConnectionError, snap.State);
        Assert.False(snap.IsWebSocketAuthenticated);
        Assert.Equal(0, ws.ConnectAttempts);
    }

    [Fact]
    public async Task ConnectAsync_WhenAnotherProcessOwnsLock_PreventsDuplicateConnection()
    {
        var api = new FakeBackendApiClient(_clock);
        var ws = new FakeWebSocketClient();
        using var externalOwner = new ConnectionOwnershipCoordinator(_paths);
        Assert.True(externalOwner.TryAcquireOwnership());

        using var appOwner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateManager(api, ws, appOwner);

        var snap = await manager.ConnectAsync();

        Assert.Equal(InternetConnectionState.Disconnected, snap.State);
        Assert.False(snap.IsConnectionOwner);
        Assert.Equal(0, ws.ConnectAttempts);
    }

    [Fact]
    public async Task InternetPairingService_RejectsExpiredSession_AndBlocksSilentPublicKeySubstitution()
    {
        var api = new FakeBackendApiClient(_clock);
        var ws = new FakeWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);

        await using var manager = CreateManager(api, ws, owner);
        await manager.ConnectAsync();

        var pairingService = new InternetPairingService(
            manager,
            api,
            _settingsStore,
            _identityStore,
            _trustedStore,
            _registrationService,
            _activityStore,
            _clock);

        using var phoneKey1 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string spki1 = Convert.ToBase64String(phoneKey1.ExportSubjectPublicKeyInfo());
        var validated1 = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(spki1, _clock.UtcNow);

        // 1. Expired pairing session must be rejected
        var expiredSession = await pairingService.CreatePairingSessionAsync(expiresInSeconds: 60);
        ws.RaisePairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = expiredSession.PairingId,
            WindowsDeviceId = manager.CurrentSnapshot.WindowsIdentity!.DeviceId,
            AndroidDeviceId = "and_s21fe_01",
            AndroidDisplayName = "Galaxy S21 FE",
            AndroidPublicKeySpkiBase64 = spki1,
            AndroidPublicKeyFingerprint = validated1.FingerprintSha256
        });

        _clock.Advance(TimeSpan.FromSeconds(120));
        await Assert.ThrowsAsync<InvalidOperationException>(() => pairingService.ApprovePendingClaimAsync());

        // 2. Valid fresh pairing pins Android public key locally
        var freshSession = await pairingService.CreatePairingSessionAsync(expiresInSeconds: 180);
        api.RegisterClaimSpki(freshSession.PairingId, spki1);
        ws.RaisePairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = freshSession.PairingId,
            WindowsDeviceId = manager.CurrentSnapshot.WindowsIdentity!.DeviceId,
            AndroidDeviceId = "and_s21fe_01",
            AndroidDisplayName = "Galaxy S21 FE",
            AndroidPublicKeySpkiBase64 = spki1,
            AndroidPublicKeyFingerprint = validated1.FingerprintSha256
        });

        var pinned = await pairingService.ApprovePendingClaimAsync();
        Assert.Equal("and_s21fe_01", pinned.DeviceId);
        Assert.Equal(validated1.FingerprintSha256, pinned.PublicKey.FingerprintSha256);
        Assert.True(api.PairingConfirmPopVerified);

        // 3. Silent public-key substitution for same Android device ID with DIFFERENT key MUST be blocked!
        using var roguePhoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string rogueSpki = Convert.ToBase64String(roguePhoneKey.ExportSubjectPublicKeyInfo());
        var rogueValidated = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(rogueSpki, _clock.UtcNow);

        var secondSession = await pairingService.CreatePairingSessionAsync(expiresInSeconds: 180);
        ws.RaisePairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = secondSession.PairingId,
            WindowsDeviceId = manager.CurrentSnapshot.WindowsIdentity!.DeviceId,
            AndroidDeviceId = "and_s21fe_01",
            AndroidDisplayName = "Spoofed Phone",
            AndroidPublicKeySpkiBase64 = rogueSpki,
            AndroidPublicKeyFingerprint = rogueValidated.FingerprintSha256
        });

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => pairingService.ApprovePendingClaimAsync());
        Assert.Contains("silent public-key replacement", ex.Message, StringComparison.OrdinalIgnoreCase);

        // Original pinned key must remain untouched
        var stillPinned = await _trustedStore.GetByIdAsync("and_s21fe_01");
        Assert.Equal(validated1.FingerprintSha256, stillPinned!.PublicKey.FingerprintSha256);
    }

    [Fact]
    public async Task RemoteAuthRelay_IndependentlyVerifiesValidSignature_RejectsInvalidSignatureAndReplay()
    {
        // Explicitly enable remote authorization with recorded consent for this test
        var settings = await _settingsStore.LoadAsync();
        settings.RemoteAuthorizationEnabled = true;
        settings.RemoteAuthorizationConsentRecorded = true;
        settings.RemoteAuthorizationConsentAtUtc = _clock.UtcNow;
        await _settingsStore.SaveAsync(settings);

        var api = new FakeBackendApiClient(_clock);
        var ws = new FakeWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);

        await using var manager = CreateManager(api, ws, owner);
        await manager.ConnectAsync();

        // Pin a trusted Android smartphone locally
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string spki = Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo());
        await _registrationService.RegisterWithApprovedPublicKeyAsync("and_trusted_01", "Samsung S21 FE", spki);

        // 1. Trigger remote AUTH_SESSION_REQUEST -> Windows issues challenge
        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "req_001",
            AuthSessionId = "auth_sess_01",
            AndroidDeviceId = "and_trusted_01",
            AndroidDisplayName = "Samsung S21 FE",
            PurposeWire = "WORKSTATION_UNLOCK",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
        });

        var issuedChallenge = await WaitForAsync(() => ws.LastSentChallenge);
        Assert.NotNull(issuedChallenge);

        // Sign canonical challenge with trusted phone key
        byte[] canonical = ChallengePayloadCodec.EncodeCanonicalSignableBytes(issuedChallenge!);
        byte[] validSig = phoneKey.SignData(canonical, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        var outcomeTcs = new TaskCompletionSource<VerificationOutcome>();
        manager.RemoteAuthenticationCompleted += (_, o) => outcomeTcs.TrySetResult(o);

        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "req_001",
            AuthSessionId = "auth_sess_01",
            Response = new AuthenticationResponse
            {
                ProtocolVersion = 1,
                ChallengeId = issuedChallenge!.ChallengeId,
                SmartphoneDeviceId = "and_trusted_01",
                SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                SignatureBase64 = Convert.ToBase64String(validSig),
                RespondedAtUtc = _clock.UtcNow
            }
        });

        var outcome = await outcomeTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(VerificationStatus.Verified, outcome.Status);
        Assert.Equal(VerificationOutcome.VerifiedUnlockPendingMessage, outcome.Message);
        Assert.True(ws.LastVerificationSent?.Verified);

        // 2. Replaying the exact same response MUST be rejected (not verified a second time)
        int resultsBeforeReplay = ws.VerificationResultsCount;
        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "req_001_replay",
            AuthSessionId = "auth_sess_01",
            Response = new AuthenticationResponse
            {
                ProtocolVersion = 1,
                ChallengeId = issuedChallenge.ChallengeId,
                SmartphoneDeviceId = "and_trusted_01",
                SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                SignatureBase64 = Convert.ToBase64String(validSig),
                RespondedAtUtc = _clock.UtcNow
            }
        });
        await Task.Delay(100);
        Assert.Equal(resultsBeforeReplay, ws.VerificationResultsCount);

        // 3. Second session with INVALID signature must fail closed
        ws.LastSentChallenge = null;
        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "req_002",
            AuthSessionId = "auth_sess_02",
            AndroidDeviceId = "and_trusted_01",
            AndroidDisplayName = "Samsung S21 FE",
            PurposeWire = "SESSION_VERIFICATION",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
        });

        var challenge2 = await WaitForAsync(() => ws.LastSentChallenge);
        Assert.NotNull(challenge2);

        byte[] badSig = validSig.ToArray();
        badSig[^1] ^= 0xFF;

        var badOutcomeTcs = new TaskCompletionSource<VerificationOutcome>();
        EventHandler<VerificationOutcome>? handler = null;
        handler = (_, o) =>
        {
            if (o.ChallengeId == challenge2!.ChallengeId)
            {
                manager.RemoteAuthenticationCompleted -= handler;
                badOutcomeTcs.TrySetResult(o);
            }
        };
        manager.RemoteAuthenticationCompleted += handler;

        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "req_002",
            AuthSessionId = "auth_sess_02",
            Response = new AuthenticationResponse
            {
                ProtocolVersion = 1,
                ChallengeId = challenge2!.ChallengeId,
                SmartphoneDeviceId = "and_trusted_01",
                SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                SignatureBase64 = Convert.ToBase64String(badSig),
                RespondedAtUtc = _clock.UtcNow
            }
        });

        var badOutcome = await badOutcomeTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(VerificationStatus.InvalidSignature, badOutcome.Status);
        Assert.False(ws.LastVerificationSent?.Verified);
    }

    private InternetConnectionManager CreateManager(
        IBackendApiClient api,
        IPhoneKeyWebSocketClient ws,
        IConnectionOwnershipCoordinator owner) =>
        new(
            _settingsStore,
            _systemInfo,
            _identityStore,
            _sessionStore,
            api,
            ws,
            _trustedStore,
            _authEngine,
            _activityStore,
            owner,
            _clock);

    private static async Task<T?> WaitForAsync<T>(Func<T?> getter) where T : class
    {
        for (int i = 0; i < 50; i++)
        {
            var v = getter();
            if (v is not null) return v;
            await Task.Delay(25);
        }
        return getter();
    }

    public void Dispose()
    {
        _identityStore.CleanupPersistedKeyContainerAsync().GetAwaiter().GetResult();
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch { /* best-effort */ }
    }

    private sealed class FakeClock : IClock
    {
        public FakeClock(DateTimeOffset start) => UtcNow = start;
        public DateTimeOffset UtcNow { get; private set; }
        public void Advance(TimeSpan delta) => UtcNow = UtcNow.Add(delta);
    }

    [Fact]
    public async Task WindowsInitiatedRemoteAuth_ValidSignature_VerifiesAndBlocksReplayAndDuplicates()
    {
        var api = new FakeBackendApiClient(_clock);
        var ws = new FakeWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateManager(api, ws, owner);
        await manager.ConnectAsync();

        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string phoneSpkiB64 = Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo());
        var pinned = await _registrationService.RegisterWithApprovedPublicKeyAsync("and_s21fe_live", "Galaxy S21 FE", phoneSpkiB64);

        // Bring paired smartphone online via WS DEVICE_STATUS
        ws.RaiseStatus(new DeviceOnlineStatusEvent
        {
            DeviceId = pinned.DeviceId,
            DeviceType = "ANDROID",
            DisplayName = pinned.Name,
            IsOnline = true,
            IsRevoked = false
        });

        var workflowStates = new List<AuthenticationState>();
        manager.RemoteAuthWorkflowChanged += (_, wf) => workflowStates.Add(wf.State);
        var completedTcs = new TaskCompletionSource<VerificationOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        manager.RemoteAuthenticationCompleted += (_, o) => completedTcs.TrySetResult(o);

        // 1. Windows initiates live remote fingerprint challenge
        var wf = await manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId, AuthenticationPurpose.WorkstationUnlock);
        Assert.Equal(AuthenticationState.WaitingForPhoneApproval, wf.State);
        Assert.True(manager.HasActiveRemoteAuthentication);
        Assert.NotNull(ws.LastSentChallenge);
        Assert.NotNull(ws.LastSentAuthSessionId);

        // 2. Duplicate authentication request while one is in progress MUST be rejected
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId, AuthenticationPurpose.WorkstationUnlock));

        // 3. Smartphone signs canonical challenge bytes using ECDSA P-256 SHA-256 DER
        var ch = ws.LastSentChallenge!;
        string sessionId = ws.LastSentAuthSessionId!;
        byte[] canonical = ChallengePayloadCodec.EncodeCanonicalSignableBytes(ch);
        byte[] derSig = phoneKey.SignData(canonical, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        var response = new AuthenticationResponse
        {
            ProtocolVersion = 1,
            ChallengeId = ch.ChallengeId,
            SmartphoneDeviceId = pinned.DeviceId,
            SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
            SignatureBase64 = Convert.ToBase64String(derSig),
            RespondedAtUtc = _clock.UtcNow
        };

        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = ws.LastSentCorrelationId ?? "corr_1",
            AuthSessionId = sessionId,
            Response = response
        });

        var outcome = await completedTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(VerificationStatus.Verified, outcome.Status);
        Assert.True(outcome.IsAuthorized);
        Assert.False(manager.HasActiveRemoteAuthentication);
        Assert.Equal(AuthenticationState.AuthorizationVerified, manager.CurrentRemoteAuthWorkflow.State);
        Assert.Contains(AuthenticationState.AuthenticationRequested, workflowStates);
        Assert.Contains(AuthenticationState.WaitingForPhoneApproval, workflowStates);
        Assert.Contains(AuthenticationState.VerifyingSignature, workflowStates);
        Assert.Contains(AuthenticationState.AuthorizationVerified, workflowStates);
        Assert.True(ws.LastVerificationSent?.Verified);

        // 4. Replayed identical response MUST be rejected and NEVER emit a second verified result
        int priorCount = ws.VerificationResultsCount;
        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "corr_replay",
            AuthSessionId = sessionId,
            Response = response
        });
        await Task.Delay(100);
        Assert.Equal(priorCount, ws.VerificationResultsCount);
    }

    [Fact]
    public async Task WindowsInitiatedRemoteAuth_RejectsInvalidSignature_WrongKey_AndModifiedChallenge()
    {
        var api = new FakeBackendApiClient(_clock);
        var ws = new FakeWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateManager(api, ws, owner);
        await manager.ConnectAsync();

        using var pinnedKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pinned = await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_s21fe_neg", "Galaxy S21 FE", Convert.ToBase64String(pinnedKey.ExportSubjectPublicKeyInfo()));
        ws.RaiseStatus(new DeviceOnlineStatusEvent { DeviceId = pinned.DeviceId, IsOnline = true });

        // Scenario A: Invalid (tampered) signature
        var tcsA = new TaskCompletionSource<VerificationOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        void HandlerA(object? _, VerificationOutcome o) => tcsA.TrySetResult(o);
        manager.RemoteAuthenticationCompleted += HandlerA;
        await manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId);
        var chA = ws.LastSentChallenge!;
        byte[] sigA = pinnedKey.SignData(ChallengePayloadCodec.EncodeCanonicalSignableBytes(chA), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        sigA[^1] ^= 0xFF;
        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "c_bad",
            AuthSessionId = ws.LastSentAuthSessionId!,
            Response = new AuthenticationResponse
            {
                ProtocolVersion = 1,
                ChallengeId = chA.ChallengeId,
                SmartphoneDeviceId = pinned.DeviceId,
                SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                SignatureBase64 = Convert.ToBase64String(sigA),
                RespondedAtUtc = _clock.UtcNow
            }
        });
        var outA = await tcsA.Task.WaitAsync(TimeSpan.FromSeconds(5));
        manager.RemoteAuthenticationCompleted -= HandlerA;
        Assert.Equal(VerificationStatus.InvalidSignature, outA.Status);
        Assert.False(outA.IsAuthorized);
        Assert.Equal(AuthenticationState.AuthorizationRejected, manager.CurrentRemoteAuthWorkflow.State);

        // Scenario B: Incorrect public key (signed by attacker key)
        var tcsB = new TaskCompletionSource<VerificationOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        void HandlerB(object? _, VerificationOutcome o) => tcsB.TrySetResult(o);
        manager.RemoteAuthenticationCompleted += HandlerB;
        await manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId);
        var chB = ws.LastSentChallenge!;
        byte[] sigB = attackerKey.SignData(ChallengePayloadCodec.EncodeCanonicalSignableBytes(chB), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "c_wrongkey",
            AuthSessionId = ws.LastSentAuthSessionId!,
            Response = new AuthenticationResponse
            {
                ProtocolVersion = 1,
                ChallengeId = chB.ChallengeId,
                SmartphoneDeviceId = pinned.DeviceId,
                SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                SignatureBase64 = Convert.ToBase64String(sigB),
                RespondedAtUtc = _clock.UtcNow
            }
        });
        var outB = await tcsB.Task.WaitAsync(TimeSpan.FromSeconds(5));
        manager.RemoteAuthenticationCompleted -= HandlerB;
        Assert.Equal(VerificationStatus.InvalidSignature, outB.Status);
        Assert.False(outB.IsAuthorized);

        // Scenario C: Modified challenge bytes signed by genuine key
        var tcsC = new TaskCompletionSource<VerificationOutcome>(TaskCreationOptions.RunContinuationsAsynchronously);
        void HandlerC(object? _, VerificationOutcome o) => tcsC.TrySetResult(o);
        manager.RemoteAuthenticationCompleted += HandlerC;
        await manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId);
        var chC = ws.LastSentChallenge!;
        var tamperedChallenge = chC with { Purpose = AuthenticationPurpose.SessionVerification };
        byte[] sigC = pinnedKey.SignData(ChallengePayloadCodec.EncodeCanonicalSignableBytes(tamperedChallenge), HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "c_mod",
            AuthSessionId = ws.LastSentAuthSessionId!,
            Response = new AuthenticationResponse
            {
                ProtocolVersion = 1,
                ChallengeId = chC.ChallengeId,
                SmartphoneDeviceId = pinned.DeviceId,
                SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                SignatureBase64 = Convert.ToBase64String(sigC),
                RespondedAtUtc = _clock.UtcNow
            }
        });
        var outC = await tcsC.Task.WaitAsync(TimeSpan.FromSeconds(5));
        manager.RemoteAuthenticationCompleted -= HandlerC;
        Assert.Equal(VerificationStatus.InvalidSignature, outC.Status);
        Assert.False(outC.IsAuthorized);
    }

    [Fact]
    public async Task WindowsInitiatedRemoteAuth_EnforcesOffline_Disabled_Untrusted_Expiry_Cancel_AndConnectionLoss()
    {
        var api = new FakeBackendApiClient(_clock);
        var ws = new FakeWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateManager(api, ws, owner);
        await manager.ConnectAsync();

        // Untrusted smartphone MUST be blocked
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            manager.RequestRemoteFingerprintAuthenticationAsync("and_unknown_unpinned"));

        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pinned = await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_s21fe_edge", "Galaxy S21 FE", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));

        // Offline smartphone MUST be blocked
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId));

        // Disabled smartphone MUST be blocked even if online
        await _registrationService.SetDeviceEnabledAsync(pinned.DeviceId, false);
        ws.RaiseStatus(new DeviceOnlineStatusEvent { DeviceId = pinned.DeviceId, IsOnline = true });
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId));

        // Re-enable -> Windows-initiated Cancel sends AUTH_CANCEL and transitions to Cancelled
        await _registrationService.SetDeviceEnabledAsync(pinned.DeviceId, true);
        await manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId);
        bool cancelled = await manager.CancelActiveRemoteAuthenticationAsync("User pressed cancel");
        Assert.True(cancelled);
        Assert.Equal(1, ws.CancelSentCount);
        Assert.Equal(AuthenticationState.AuthenticationCancelled, manager.CurrentRemoteAuthWorkflow.State);
        Assert.False(manager.HasActiveRemoteAuthentication);

        // Smartphone-side Fingerprint Cancellation (AUTH_CANCEL from Android) -> transitions to Cancelled
        await manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId);
        ws.RaiseLifecycle(new RemoteAuthLifecycleEvent
        {
            CorrelationId = "c_and_cancel",
            AuthSessionId = ws.LastSentAuthSessionId!,
            EventType = WsMessageTypes.AuthCancel,
            CancelledByDeviceId = pinned.DeviceId,
            Message = "Fingerprint prompt cancelled by user."
        });
        await Task.Delay(50);
        Assert.Equal(AuthenticationState.AuthenticationCancelled, manager.CurrentRemoteAuthWorkflow.State);
        Assert.False(manager.HasActiveRemoteAuthentication);

        // Expired challenge -> transitions cleanly to Challenge Expired
        await manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId);
        _clock.Advance(TimeSpan.FromSeconds(120));
        bool expired = await manager.CheckAndExpireActiveRemoteAuthenticationAsync();
        Assert.True(expired);
        Assert.Equal(AuthenticationState.AuthenticationExpired, manager.CurrentRemoteAuthWorkflow.State);
        Assert.False(manager.HasActiveRemoteAuthentication);

        // Connection loss during active request -> transitions immediately to Connection Lost
        await manager.RequestRemoteFingerprintAuthenticationAsync(pinned.DeviceId);
        ws.RaiseDisconnect("Simulated network drop");
        Assert.Equal(AuthenticationState.ConnectionLost, manager.CurrentRemoteAuthWorkflow.State);
        Assert.False(manager.HasActiveRemoteAuthentication);
    }

    [Fact]
    public async Task ApprovePendingClaimAsync_SelectsNewPhone_SyncsOnlineStatus_AndEnablesLiveAuthCommand()
    {
        var api = new FakeBackendApiClient(_clock);
        var ws = new FakeWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateManager(api, ws, owner);
        var pairingService = new InternetPairingService(
            connectionManager: manager,
            apiClient: api,
            settingsStore: _settingsStore,
            identityStore: _identityStore,
            trustedDeviceStore: _trustedStore,
            deviceRegistrationService: _registrationService,
            activityHistory: _activityStore,
            clock: _clock);

        // Pre-existing stale offline phone in trusted store (reproduces post-reinstall scenario)
        using var staleKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var stalePhone = await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_stale_offline", "Samsung SM-G990B2", Convert.ToBase64String(staleKey.ExportSubjectPublicKeyInfo()));

        await manager.ConnectAsync();

        // Before pairing new online phone, live auth command MUST remain disabled (stale phone is offline)
        var beforeReport = AuthenticationPrerequisiteEvaluator.Evaluate(
            manager.CurrentSnapshot, true, stalePhone, manager.HasActiveRemoteAuthentication, false);
        Assert.False(beforeReport.RequestCommandEnabled);
        Assert.False(beforeReport.SmartphoneOnline);

        // Create QR session & simulate claim from new online Android device
        var session = await pairingService.CreatePairingSessionAsync();
        using var newPhoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string newPhoneSpki = Convert.ToBase64String(newPhoneKey.ExportSubjectPublicKeyInfo());
        string newPhoneFp = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(newPhoneSpki, _clock.UtcNow).FingerprintSha256;
        const string newPhoneId = "and_new_s21fe_online";
        api.RegisterClaimSpki(session.PairingId, newPhoneSpki);

        // Server reports both Windows and newly paired online Android when refreshed
        string winId = api.PreRegisteredDeviceIds.Keys.First();
        api.FakeServerDevices.Add(new ServerDeviceSummary
        {
            DeviceId = winId,
            DisplayName = "RUSALA_SM02",
            DeviceType = "WINDOWS",
            PublicKeyAlgorithm = "EC-P256",
            PublicKeyFormat = "X.509-SPKI-DER",
            PublicKeyFingerprint = "AA:BB",
            IsEnabled = true,
            IsOnline = true,
            RegisteredAtUtc = _clock.UtcNow,
            PairedWithDeviceIds = [stalePhone.DeviceId, newPhoneId]
        });
        api.FakeServerDevices.Add(new ServerDeviceSummary
        {
            DeviceId = newPhoneId,
            DisplayName = "Samsung SM-G990B2",
            DeviceType = "ANDROID",
            PublicKeyAlgorithm = "EC-P256",
            PublicKeyFormat = "X.509-SPKI-DER",
            PublicKeyFingerprint = newPhoneFp,
            IsEnabled = true,
            IsOnline = true,
            RegisteredAtUtc = _clock.UtcNow,
            PairedWithDeviceIds = [winId]
        });

        ws.RaisePairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = session.PairingId,
            WindowsDeviceId = winId,
            AndroidDeviceId = newPhoneId,
            AndroidDisplayName = "Samsung SM-G990B2",
            AndroidPublicKeySpkiBase64 = newPhoneSpki,
            AndroidPublicKeyFingerprint = newPhoneFp
        });

        var newlyApproved = await pairingService.ApprovePendingClaimAsync();

        // 1. Settings now persist newly approved device ID
        var updatedSettings = await _settingsStore.LoadAsync();
        Assert.Equal(newPhoneId, updatedSettings.SelectedRegisteredDeviceId);

        // 2. OnlinePairedSmartphoneIds immediately contains the newly approved online phone
        Assert.Contains(newPhoneId, manager.CurrentSnapshot.OnlinePairedSmartphoneIds);

        // 3. Prerequisite evaluator now enables Request Fingerprint Authentication!
        var allPinned = await _trustedStore.GetAllAsync();
        var best = AuthenticationPrerequisiteEvaluator.SelectBestSmartphone(
            allPinned, updatedSettings.SelectedRegisteredDeviceId, manager.CurrentSnapshot.OnlinePairedSmartphoneIds);
        Assert.Equal(newlyApproved.DeviceId, best?.DeviceId);

        var afterReport = AuthenticationPrerequisiteEvaluator.Evaluate(
            manager.CurrentSnapshot, true, best, manager.HasActiveRemoteAuthentication, false);
        Assert.True(afterReport.RequestCommandEnabled);
        Assert.True(afterReport.SmartphoneOnline);
        Assert.True(afterReport.PublicKeyPinned);
        Assert.True(afterReport.BiometricSigningKeyEnrolled);
    }

    private sealed class StubSystemInfoProvider : ISystemInfoProvider
    {
        public LaptopSystemInfo GetSystemInfo() => new()
        {
            LaptopDeviceId = "win_test_unit",
            ComputerName = "LENOVO-V14-TEST",
            WindowsVersion = "Windows 11 Test",
            SystemArchitecture = "X64",
            ApplicationVersion = "1.0.0",
            RuntimeFramework = ".NET 10"
        };
    }

    private sealed class FakeBackendApiClient : IBackendApiClient
    {
        private readonly FakeClock _clock;
        private readonly Dictionary<string, (string DeviceId, string NonceBase64)> _loginChallenges = new();
        private readonly Dictionary<string, string> _claimedAndroidSpki = new();

        public FakeBackendApiClient(FakeClock clock) => _clock = clock;

        public int HealthProtocolVersion { get; set; } = 1;
        public bool ForceDeviceRevokedOnRegister { get; set; }
        public bool RegistrationPopVerified { get; private set; }
        public bool SessionLoginPopVerified { get; private set; }
        public bool PairingConfirmPopVerified { get; private set; }
        public Dictionary<string, string> PreRegisteredDeviceIds { get; } = new(StringComparer.Ordinal);
        public List<ServerDeviceSummary> FakeServerDevices { get; } = new();

        public Task<ServerHealthStatus> GetHealthAsync(Uri baseUri, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult(new ServerHealthStatus
            {
                Status = "ok",
                Service = "phonekey-server",
                Version = "1.0.0",
                ProtocolVersion = HealthProtocolVersion,
                Database = "connected",
                DatabaseProvider = "sqlite",
                ActiveWebSocketConnections = 0,
                WindowsUnlockAuthority = false,
                TimestampUtc = _clock.UtcNow
            });

        public Task<DeviceRegistrationApiResult> RegisterWindowsDeviceAsync(
            Uri baseUri, string ownerKey, string? ownerDisplayName, string deviceId, string displayName,
            string publicKeySpkiBase64, string timestampUtcIso, string nonceBase64,
            string proofOfPossessionSignatureBase64, TimeSpan timeout, CancellationToken ct = default, string? enrollmentToken = null)
        {
            if (ForceDeviceRevokedOnRegister)
            {
                throw new BackendApiException(HttpStatusCode.Forbidden, "DEVICE_REVOKED", "Device is revoked.");
            }

            var validated = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(publicKeySpkiBase64, _clock.UtcNow);
            byte[] pop = ProofOfPossessionCodec.EncodeRegistrationPayload(
                ownerKey, deviceId, "WINDOWS", validated.FingerprintSha256, timestampUtcIso, nonceBase64);

            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeySpkiBase64), out _);
            RegistrationPopVerified = ecdsa.VerifyData(
                pop,
                Convert.FromBase64String(proofOfPossessionSignatureBase64),
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);

            if (!RegistrationPopVerified)
            {
                throw new BackendApiException(HttpStatusCode.BadRequest, "INVALID_POP_SIGNATURE", "PoP invalid");
            }

            PreRegisteredDeviceIds[deviceId] = publicKeySpkiBase64;
            return Task.FromResult(new DeviceRegistrationApiResult
            {
                Device = new ServerDeviceSummary
                {
                    DeviceId = deviceId,
                    DisplayName = displayName,
                    DeviceType = "WINDOWS",
                    PublicKeyAlgorithm = validated.Algorithm,
                    PublicKeyFormat = validated.Format,
                    PublicKeyFingerprint = validated.FingerprintSha256,
                    IsEnabled = true,
                    RegisteredAtUtc = _clock.UtcNow
                },
                Session = new IssuedDeviceSession
                {
                    SessionId = "sess_reg_01",
                    SessionToken = "pks_valid_registered_session_token_123456",
                    ExpiresAtUtc = _clock.UtcNow.AddHours(1),
                    ServerUrl = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/')
                }
            });
        }

        public Task<SessionLoginChallenge> RequestSessionLoginChallengeAsync(Uri baseUri, string deviceId, TimeSpan timeout, CancellationToken ct = default)
        {
            string nonceId = "lgn_" + Guid.NewGuid().ToString("N")[..12];
            string nonceB64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
            _loginChallenges[nonceId] = (deviceId, nonceB64);
            return Task.FromResult(new SessionLoginChallenge
            {
                NonceId = nonceId,
                NonceBase64 = nonceB64,
                ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
            });
        }

        public Task<IssuedDeviceSession> VerifySessionLoginAsync(Uri baseUri, string deviceId, string nonceId, string signatureBase64, TimeSpan timeout, CancellationToken ct = default)
        {
            var entry = _loginChallenges[nonceId];
            byte[] pop = ProofOfPossessionCodec.EncodeSessionLoginPayload(deviceId, nonceId, entry.NonceBase64);
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(PreRegisteredDeviceIds[deviceId]), out _);
            SessionLoginPopVerified = ecdsa.VerifyData(
                pop,
                Convert.FromBase64String(signatureBase64),
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);

            if (!SessionLoginPopVerified)
            {
                throw new BackendApiException(HttpStatusCode.Unauthorized, "INVALID_POP_SIGNATURE", "Bad login PoP");
            }

            return Task.FromResult(new IssuedDeviceSession
            {
                SessionId = "sess_login_02",
                SessionToken = "pks_fresh_login_session_token_abcdef123456",
                ExpiresAtUtc = _clock.UtcNow.AddHours(1),
                ServerUrl = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/')
            });
        }

        public Task<IssuedDeviceSession> RotateSessionAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult(new IssuedDeviceSession
            {
                SessionId = "sess_rot_03",
                SessionToken = "pks_rotated_session_token_abcdef1234567890",
                ExpiresAtUtc = _clock.UtcNow.AddHours(1),
                ServerUrl = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/')
            });

        public Task RevokeCurrentSessionAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<ServerDeviceSummary>> ListDevicesAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ServerDeviceSummary>>(FakeServerDevices.ToList());
        public Task<ServerDeviceSummary> UpdateDeviceAsync(Uri baseUri, string bearerToken, string targetDeviceId, string? displayName, bool? isEnabled, TimeSpan timeout, CancellationToken ct = default) =>
            throw new NotImplementedException();
        public Task<DateTimeOffset> RevokeDeviceAsync(Uri baseUri, string bearerToken, string targetDeviceId, string? reason, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult(_clock.UtcNow);

        public Task<PairingSessionInfo> CreatePairingSessionAsync(Uri baseUri, string bearerToken, int? expiresInSeconds, TimeSpan timeout, CancellationToken ct = default)
        {
            string pid = "pair_" + Guid.NewGuid().ToString("N")[..10];
            string secret = "psec_" + Guid.NewGuid().ToString("N");
            var exp = _clock.UtcNow.AddSeconds(expiresInSeconds ?? 180);
            string winId = PreRegisteredDeviceIds.Keys.First();
            return Task.FromResult(new PairingSessionInfo
            {
                PairingId = pid,
                PairingSecret = secret,
                ExpiresAtUtc = exp,
                QrPayload = new PairingQrPayload
                {
                    ProtocolVersion = 1,
                    PairingId = pid,
                    PairingSecret = secret,
                    WindowsDeviceId = winId,
                    WindowsDisplayName = "LENOVO-V14-TEST",
                    WindowsPublicKeyFingerprint = "AA:BB",
                    ExpiresAtUtc = exp
                },
                QrPayloadJson = "{}"
            });
        }

        public Task<PairingConfirmationResult> ConfirmPairingSessionAsync(
            Uri baseUri, string bearerToken, string pairingId, string androidDeviceId,
            string androidPublicKeyFingerprint, string approvalSignatureBase64, TimeSpan timeout, CancellationToken ct = default)
        {
            string winId = PreRegisteredDeviceIds.Keys.First();
            byte[] confirmPop = ProofOfPossessionCodec.EncodePairingConfirmPayload(pairingId, winId, androidDeviceId, androidPublicKeyFingerprint);
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(PreRegisteredDeviceIds[winId]), out _);
            PairingConfirmPopVerified = ecdsa.VerifyData(
                confirmPop,
                Convert.FromBase64String(approvalSignatureBase64),
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence);

            Assert.True(PairingConfirmPopVerified);

            return Task.FromResult(new PairingConfirmationResult
            {
                PairingId = pairingId,
                LinkId = "lnk_01",
                WindowsDeviceId = winId,
                AndroidDeviceId = androidDeviceId,
                AndroidPublicKeySpkiBase64 = _claimedAndroidSpki[pairingId],
                AndroidPublicKeyFingerprint = androidPublicKeyFingerprint,
                PairedAtUtc = _clock.UtcNow
            });
        }

        public void RegisterClaimSpki(string pairingId, string spki) => _claimedAndroidSpki[pairingId] = spki;

        public Task CancelPairingSessionAsync(Uri baseUri, string bearerToken, string pairingId, TimeSpan timeout, CancellationToken ct = default) => Task.CompletedTask;
        public Task<RemoteAuthSessionStatus> GetAuthSessionStatusAsync(Uri baseUri, string bearerToken, string authSessionId, TimeSpan timeout, CancellationToken ct = default) =>
            throw new NotImplementedException();
    }

    private sealed class FakeWebSocketClient : IPhoneKeyWebSocketClient
    {
        public event EventHandler<WebSocketAuthAckEvent>? Authenticated;
        public event EventHandler<DeviceOnlineStatusEvent>? DeviceStatusReceived;
        public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived;
        public event EventHandler<RemoteAuthRequestEvent>? AuthSessionRequested;
        public event EventHandler<RemoteAuthResponseEvent>? AuthResponseReceived;
        public event EventHandler<RemoteAuthLifecycleEvent>? AuthLifecycleReceived;
        public event EventHandler<WebSocketServerErrorEvent>? ServerErrorReceived;
        public event EventHandler<string>? Disconnected;

        public string? RejectFirstAuthWithCode { get; set; }
        public int ConnectAttempts { get; private set; }
        public bool IsConnected { get; private set; }
        public bool IsAuthenticated { get; private set; }
        public DateTimeOffset? LastActivityUtc { get; private set; }
        public AuthenticationChallenge? LastSentChallenge { get; set; }
        public string? LastSentAuthSessionId { get; private set; }
        public string? LastSentCorrelationId { get; private set; }
        public (bool Verified, string Status, string Message)? LastVerificationSent { get; private set; }
        public int VerificationResultsCount { get; private set; }
        public int CancelSentCount { get; private set; }
        public string? LastCancelReason { get; private set; }

        public Task<WebSocketAuthAckEvent> ConnectAndAuthenticateAsync(Uri webSocketUri, string sessionToken, TimeSpan connectTimeout, CancellationToken ct = default)
        {
            ConnectAttempts++;
            if (ConnectAttempts == 1 && !string.IsNullOrEmpty(RejectFirstAuthWithCode))
            {
                throw new WebSocketAuthenticationException(RejectFirstAuthWithCode, "Simulated WS auth error");
            }

            IsConnected = true;
            IsAuthenticated = true;
            LastActivityUtc = DateTimeOffset.UtcNow;

            var ack = new WebSocketAuthAckEvent
            {
                DeviceId = "win_test",
                DeviceType = "WINDOWS",
                DisplayName = "LENOVO-V14-TEST"
            };
            Authenticated?.Invoke(this, ack);
            return Task.FromResult(ack);
        }

        public Task SendAuthChallengeAsync(string authSessionId, AuthenticationChallenge challenge, string correlationId, CancellationToken ct = default)
        {
            LastSentAuthSessionId = authSessionId;
            LastSentCorrelationId = correlationId;
            LastSentChallenge = challenge;
            return Task.CompletedTask;
        }

        public Task SendAuthVerificationResultAsync(string authSessionId, bool verified, string status, string message, string correlationId, CancellationToken ct = default)
        {
            VerificationResultsCount++;
            LastVerificationSent = (verified, status, message);
            return Task.CompletedTask;
        }

        public Task SendAuthCancelAsync(string authSessionId, string? reason, string correlationId, CancellationToken ct = default)
        {
            CancelSentCount++;
            LastCancelReason = reason;
            return Task.CompletedTask;
        }

        public Task DisconnectAsync(string reason = "Client disconnecting", CancellationToken ct = default)
        {
            IsConnected = false;
            IsAuthenticated = false;
            return Task.CompletedTask;
        }

        public void RaisePairingNotification(PairingNotificationEvent evt) => PairingNotificationReceived?.Invoke(this, evt);
        public void RaiseAuthRequest(RemoteAuthRequestEvent evt) => AuthSessionRequested?.Invoke(this, evt);
        public void RaiseAuthResponse(RemoteAuthResponseEvent evt) => AuthResponseReceived?.Invoke(this, evt);
        public void RaiseStatus(DeviceOnlineStatusEvent evt) => DeviceStatusReceived?.Invoke(this, evt);
        public void RaiseLifecycle(RemoteAuthLifecycleEvent evt) => AuthLifecycleReceived?.Invoke(this, evt);
        public void RaiseError(WebSocketServerErrorEvent evt) => ServerErrorReceived?.Invoke(this, evt);
        public void RaiseDisconnect(string reason) => Disconnected?.Invoke(this, reason);

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
