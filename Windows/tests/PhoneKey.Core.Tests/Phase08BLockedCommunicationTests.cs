using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Internet;
using PhoneKey.Infrastructure.Ipc;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;
using PhoneKey.Service.Hosting;
using PhoneKey.Service.Workers;
using Xunit;

namespace PhoneKey.Core.Tests;

/// <summary>
/// Phase 08B automated test suite verifying:
/// - Windows session-state detection (Locked, Unlocked, Disconnected, Unknown)
/// - Phone-initiated authentication while Windows is locked
/// - Valid signature acceptance recording "PhoneKey authorization verified — Windows remains locked."
/// - Invalid signature, unpaired/disabled device, expired challenge, and replay rejection
/// - Authentication cancellation
/// - Backend restart recovery & session state re-publication
/// - Background service operation independent of WPF desktop app & duplicate-instance prevention
/// </summary>
public sealed class Phase08BLockedCommunicationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppDataPaths _paths;
    private readonly MutableClock _clock;
    private readonly IntegrityProtectedTrustedDeviceStore _trustedStore;
    private readonly JsonSettingsStore _settingsStore;
    private readonly JsonActivityHistoryStore _activityHistory;
    private readonly ChallengeManager _challengeManager;
    private readonly AuthenticationEngine _authEngine;
    private readonly DeviceRegistrationService _registrationService;
    private readonly WindowsDeviceIdentityStore _identityStore;
    private readonly DpapiSessionTokenStore _sessionStore;

    public Phase08BLockedCommunicationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"PhoneKey_Phase08B_{Guid.NewGuid():N}");
        _paths = new AppDataPaths(_tempDir);
        _clock = new MutableClock(new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero));
        _trustedStore = new IntegrityProtectedTrustedDeviceStore(_paths);
        _settingsStore = new JsonSettingsStore(_paths);
        _activityHistory = new JsonActivityHistoryStore(_paths, _clock);
        _challengeManager = new ChallengeManager(_clock);
        _authEngine = new AuthenticationEngine(
            _challengeManager,
            _trustedStore,
            new EcdsaP256SignatureVerifier(),
            _clock,
            activityHistory: _activityHistory,
            isSimulationEngine: false,
            requestCooldown: TimeSpan.Zero);
        _registrationService = new DeviceRegistrationService(_trustedStore, _clock, _activityHistory);
        _identityStore = new WindowsDeviceIdentityStore(_paths);
        _sessionStore = new DpapiSessionTokenStore(_paths);
    }

    public void Dispose()
    {
        try { _identityStore.CleanupPersistedKeyContainerAsync().GetAwaiter().GetResult(); } catch { /* ignore */ }
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
    }

    [Fact]
    public void WindowsSessionStateMonitor_DetectsLockedUnlockedDisconnectedUnknownAndTransitions()
    {
        var probe = new WtsSessionProbeResult
        {
            QuerySucceeded = true,
            ActiveConsoleSessionId = 1,
            ConnectState = WindowsSessionStateMonitor.WtsConnectStateActive,
            SessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsUnlocked
        };

        using var monitor = new WindowsSessionStateMonitor(_clock, () => probe, TimeSpan.FromMinutes(5));
        var observed = new List<WindowsSessionLockState>();
        monitor.SessionStateChanged += (_, s) => observed.Add(s.State);

        Assert.Equal(WindowsSessionLockState.Unlocked, monitor.CurrentState.State);
        Assert.Equal("UNLOCKED", monitor.CurrentState.WireState);

        // Win + L -> Locked
        probe = probe with { SessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsLocked };
        var lockedSnap = monitor.RefreshNow();
        Assert.Equal(WindowsSessionLockState.Locked, lockedSnap.State);
        Assert.Equal("LOCKED", lockedSnap.WireState);

        // Console disconnect -> Disconnected
        probe = probe with { ConnectState = WindowsSessionStateMonitor.WtsConnectStateDisconnected };
        var discSnap = monitor.RefreshNow();
        Assert.Equal(WindowsSessionLockState.Disconnected, discSnap.State);
        Assert.Equal("DISCONNECTED", discSnap.WireState);

        // Query failure -> Unknown
        probe = new WtsSessionProbeResult { QuerySucceeded = false, Source = "WTSSessionInfoEx.Error" };
        var unkSnap = monitor.RefreshNow();
        Assert.Equal(WindowsSessionLockState.Unknown, unkSnap.State);
        Assert.Equal("UNKNOWN", unkSnap.WireState);

        // SCM OnSessionChange notification -> Locked immediately
        monitor.NotifySessionEvent(WindowsSessionLockState.Locked, 1, "ServiceBase.OnSessionChange(SessionLock)");
        Assert.Equal(WindowsSessionLockState.Locked, monitor.CurrentState.State);

        Assert.Equal(
            new[]
            {
                WindowsSessionLockState.Locked,
                WindowsSessionLockState.Disconnected,
                WindowsSessionLockState.Unknown,
                WindowsSessionLockState.Locked
            },
            observed);
    }

    [Fact]
    public void WindowsSessionStateMonitor_AuthoritativeWtsLockEvents_HoldLockedWithoutUacMisclassification()
    {
        var probe = new WtsSessionProbeResult
        {
            QuerySucceeded = true,
            ActiveConsoleSessionId = 1,
            ConnectState = WindowsSessionStateMonitor.WtsConnectStateActive,
            SessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsUnlocked
        };

        using var monitor = new WindowsSessionStateMonitor(_clock, () => probe, TimeSpan.FromMinutes(5));
        Assert.Equal(WindowsSessionLockState.Unlocked, monitor.CurrentState.State);

        // 1. Without an OS WTS_SESSION_LOCK event or WTS_SESSIONSTATE_LOCK flag (e.g. during a UAC Secure Desktop prompt),
        // the session MUST remain UNLOCKED and never be falsely classified as LOCKED.
        var uacPoll = monitor.RefreshNow();
        Assert.Equal(WindowsSessionLockState.Unlocked, uacPoll.State);

        // 2. Real-time WTSRegisterSessionNotification(SessionLock) holds LOCKED even if WTSSessionInfoEx lags with SessionFlags=1
        monitor.NotifySessionEvent(WindowsSessionLockState.Locked, 1, "WTSRegisterSessionNotification(SessionLock)");
        Assert.Equal(WindowsSessionLockState.Locked, monitor.CurrentState.State);

        var polledWhileLocked = monitor.RefreshNow();
        Assert.Equal(WindowsSessionLockState.Locked, polledWhileLocked.State);
        Assert.Equal("WTSRegisterSessionNotification(SessionLock)", polledWhileLocked.Source);

        // 3. Explicit WTSRegisterSessionNotification(SessionUnlock) restores UNLOCKED immediately
        monitor.NotifySessionEvent(WindowsSessionLockState.Unlocked, 1, "WTSRegisterSessionNotification(SessionUnlock)");
        Assert.Equal(WindowsSessionLockState.Unlocked, monitor.CurrentState.State);

        // 4. Console disconnect clears a held lock override cleanly
        monitor.NotifySessionEvent(WindowsSessionLockState.Locked, 1, "WTSRegisterSessionNotification(SessionLock)");
        probe = probe with { ConnectState = WindowsSessionStateMonitor.WtsConnectStateDisconnected };
        var disconnected = monitor.RefreshNow();
        Assert.Equal(WindowsSessionLockState.Disconnected, disconnected.State);
    }

    [Fact]
    public async Task LockedWindows_PhoneInitiatedAuth_VerifiesValidSignatureAndRecordsLockedMessage()
    {
        await EnableExplicitRemoteAuthorizationConsentAsync();
        var lockedProbe = new WtsSessionProbeResult
        {
            QuerySucceeded = true,
            ActiveConsoleSessionId = 1,
            ConnectState = WindowsSessionStateMonitor.WtsConnectStateActive,
            SessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsLocked
        };
        using var sessionMonitor = new WindowsSessionStateMonitor(_clock, () => lockedProbe, TimeSpan.FromMinutes(5));
        var api = new StubBackendApi(_clock);
        var ws = new StubWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);

        await using var manager = CreateManager(api, ws, owner, sessionMonitor);
        await manager.ConnectAsync();

        // Connecting automatically published LOCKED session state over relay
        Assert.Contains(WindowsSessionLockState.Locked, ws.PublishedSessionStates);

        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string spki = Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo());
        await _registrationService.RegisterWithApprovedPublicKeyAsync("and_s21fe_locked", "Galaxy S21 FE", spki);

        // Phone presses "Authenticate PC" while Windows is LOCKED
        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "ph_req_1",
            AuthSessionId = "auth_locked_01",
            AndroidDeviceId = "and_s21fe_locked",
            AndroidDisplayName = "Galaxy S21 FE",
            PurposeWire = "WORKSTATION_UNLOCK",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
        });

        var challenge = await WaitForAsync(() => ws.LastSentChallenge);
        Assert.NotNull(challenge);
        Assert.Equal("and_s21fe_locked", challenge!.SmartphoneDeviceId);

        byte[] canonical = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);
        byte[] sig = phoneKey.SignData(canonical, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

        var outcomeTcs = new TaskCompletionSource<VerificationOutcome>();
        manager.RemoteAuthenticationCompleted += (_, o) => outcomeTcs.TrySetResult(o);

        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "ph_req_1",
            AuthSessionId = "auth_locked_01",
            Response = new AuthenticationResponse
            {
                ProtocolVersion = 1,
                ChallengeId = challenge.ChallengeId,
                SmartphoneDeviceId = "and_s21fe_locked",
                SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                SignatureBase64 = Convert.ToBase64String(sig),
                RespondedAtUtc = _clock.UtcNow
            }
        });

        var outcome = await outcomeTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(VerificationStatus.Verified, outcome.Status);
        Assert.Equal(VerificationOutcome.LockedVerifiedMessage, outcome.Message);
        Assert.Equal("PhoneKey authorization verified — Windows remains locked.", outcome.Message);
        Assert.True(ws.LastVerificationSent?.Verified);
        Assert.Equal("PhoneKey authorization verified — Windows remains locked.", ws.LastVerificationSent?.Message);

        // Audit logs must persist exact locked verification record
        var logs = await _activityHistory.GetRecentAsync(50);
        Assert.Contains(logs, e =>
            e.Description.Contains("PhoneKey authorization verified — Windows remains locked.", StringComparison.Ordinal));
    }

    [Fact]
    public async Task LockedWindows_PhoneInitiatedAuth_RejectsInvalidSignatureUnpairedExpiredAndReplay()
    {
        await EnableExplicitRemoteAuthorizationConsentAsync();
        var lockedProbe = new WtsSessionProbeResult
        {
            QuerySucceeded = true,
            ActiveConsoleSessionId = 1,
            ConnectState = WindowsSessionStateMonitor.WtsConnectStateActive,
            SessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsLocked
        };
        using var sessionMonitor = new WindowsSessionStateMonitor(_clock, () => lockedProbe, TimeSpan.FromMinutes(5));
        var api = new StubBackendApi(_clock);
        var ws = new StubWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);

        await using var manager = CreateManager(api, ws, owner, sessionMonitor);
        await manager.ConnectAsync();

        // 1. Unpaired device rejected immediately (no challenge issued!)
        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "unpaired_1",
            AuthSessionId = "auth_unpaired_01",
            AndroidDeviceId = "and_stranger_99",
            AndroidDisplayName = "Unknown Phone",
            PurposeWire = "WORKSTATION_UNLOCK",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
        });
        var unpairedRes = await WaitForAsync(() => ws.LastVerificationSent);
        Assert.NotNull(unpairedRes);
        Assert.False(unpairedRes!.Verified);
        Assert.Equal(VerificationStatus.UnknownDevice.ToString(), unpairedRes.Status);
        Assert.Null(ws.LastSentChallenge);

        // Register legitimate phone key
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_legit_01", "Galaxy S21 FE", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));

        // 2. Invalid signature (signed by wrong key) MUST be rejected
        ws.ResetAuthTracking();
        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "bad_sig_1",
            AuthSessionId = "auth_badsig_01",
            AndroidDeviceId = "and_legit_01",
            AndroidDisplayName = "Galaxy S21 FE",
            PurposeWire = "WORKSTATION_UNLOCK",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
        });
        var chBad = await WaitForAsync(() => ws.LastSentChallenge);
        Assert.NotNull(chBad);
        byte[] badSig = attackerKey.SignData(
            ChallengePayloadCodec.EncodeCanonicalSignableBytes(chBad!),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);

        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "bad_sig_1",
            AuthSessionId = "auth_badsig_01",
            Response = new AuthenticationResponse
            {
                ProtocolVersion = 1,
                ChallengeId = chBad!.ChallengeId,
                SmartphoneDeviceId = "and_legit_01",
                SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                SignatureBase64 = Convert.ToBase64String(badSig),
                RespondedAtUtc = _clock.UtcNow
            }
        });
        var badRes = await WaitForAsync(() => ws.LastVerificationSent);
        Assert.NotNull(badRes);
        Assert.False(badRes!.Verified);
        Assert.Equal(VerificationStatus.InvalidSignature.ToString(), badRes.Status);

        // 3. Expired challenge MUST be rejected
        ws.ResetAuthTracking();
        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "exp_1",
            AuthSessionId = "auth_exp_01",
            AndroidDeviceId = "and_legit_01",
            AndroidDisplayName = "Galaxy S21 FE",
            PurposeWire = "WORKSTATION_UNLOCK",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(30)
        });
        var chExp = await WaitForAsync(() => ws.LastSentChallenge);
        Assert.NotNull(chExp);
        byte[] validSigForExp = phoneKey.SignData(
            ChallengePayloadCodec.EncodeCanonicalSignableBytes(chExp!),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);

        // Advance clock past expiration
        _clock.Advance(TimeSpan.FromSeconds(45));
        ws.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "exp_1",
            AuthSessionId = "auth_exp_01",
            Response = new AuthenticationResponse
            {
                ProtocolVersion = 1,
                ChallengeId = chExp!.ChallengeId,
                SmartphoneDeviceId = "and_legit_01",
                SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                SignatureBase64 = Convert.ToBase64String(validSigForExp),
                RespondedAtUtc = _clock.UtcNow
            }
        });
        var expRes = await WaitForAsync(() => ws.LastVerificationSent);
        Assert.NotNull(expRes);
        Assert.False(expRes!.Verified);
        Assert.Equal(VerificationStatus.ExpiredChallenge.ToString(), expRes.Status);

        // 4. Valid verification followed by replay MUST reject replay
        ws.ResetAuthTracking();
        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "rep_1",
            AuthSessionId = "auth_rep_01",
            AndroidDeviceId = "and_legit_01",
            AndroidDisplayName = "Galaxy S21 FE",
            PurposeWire = "WORKSTATION_UNLOCK",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
        });
        var chRep = await WaitForAsync(() => ws.LastSentChallenge);
        Assert.NotNull(chRep);
        var repResp = new AuthenticationResponse
        {
            ProtocolVersion = 1,
            ChallengeId = chRep!.ChallengeId,
            SmartphoneDeviceId = "and_legit_01",
            SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
            SignatureBase64 = Convert.ToBase64String(phoneKey.SignData(
                ChallengePayloadCodec.EncodeCanonicalSignableBytes(chRep),
                HashAlgorithmName.SHA256,
                DSASignatureFormat.Rfc3279DerSequence)),
            RespondedAtUtc = _clock.UtcNow
        };
        ws.RaiseAuthResponse(new RemoteAuthResponseEvent { CorrelationId = "rep_1", AuthSessionId = "auth_rep_01", Response = repResp });
        var firstVerify = await WaitForAsync(() => ws.LastVerificationSent);
        Assert.True(firstVerify!.Verified);
        int verCountBeforeReplay = ws.VerificationCount;

        // Replay exact same response -> dropped fail-closed (no second verification!)
        ws.RaiseAuthResponse(new RemoteAuthResponseEvent { CorrelationId = "rep_2", AuthSessionId = "auth_rep_01", Response = repResp });
        await Task.Delay(150);
        Assert.Equal(verCountBeforeReplay, ws.VerificationCount);
        var replayDirect = await _authEngine.VerifyResponseAsync(repResp);
        Assert.Equal(VerificationStatus.ChallengeAlreadyConsumed, replayDirect.Status);
    }

    [Fact]
    public async Task LockedWindows_PhoneInitiatedAuth_CancellationClearsChallengeAndBlocksLaterResponse()
    {
        await EnableExplicitRemoteAuthorizationConsentAsync();
        var lockedProbe = new WtsSessionProbeResult
        {
            QuerySucceeded = true,
            ActiveConsoleSessionId = 1,
            ConnectState = WindowsSessionStateMonitor.WtsConnectStateActive,
            SessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsLocked
        };
        using var sessionMonitor = new WindowsSessionStateMonitor(_clock, () => lockedProbe, TimeSpan.FromMinutes(5));
        var api = new StubBackendApi(_clock);
        var ws = new StubWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);

        await using var manager = CreateManager(api, ws, owner, sessionMonitor);
        await manager.ConnectAsync();

        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_cancel_01", "Galaxy S21 FE", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));

        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "can_1",
            AuthSessionId = "auth_cancel_01",
            AndroidDeviceId = "and_cancel_01",
            AndroidDisplayName = "Galaxy S21 FE",
            PurposeWire = "WORKSTATION_UNLOCK",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
        });

        var ch = await WaitForAsync(() => ws.LastSentChallenge);
        Assert.NotNull(ch);

        // Android user cancels fingerprint dialog
        ws.RaiseAuthLifecycle(new RemoteAuthLifecycleEvent
        {
            CorrelationId = "can_1",
            AuthSessionId = "auth_cancel_01",
            EventType = WsMessageTypes.AuthCancel,
            CancelledByDeviceId = "and_cancel_01",
            Message = "Cancelled by user on Android"
        });

        Assert.True(await WaitBoolAsync(() =>
            manager.CurrentRemoteAuthWorkflow.State == AuthenticationState.AuthenticationCancelled &&
            !manager.HasActiveRemoteAuthentication));
        Assert.Null(_authEngine.CurrentChallenge);
    }

    [Fact]
    public async Task BackgroundService_OperatesIndependentlyOfDesktop_ExposesLockedStateOverIpcAndBlocksDuplicateService()
    {
        // SingleInstanceServiceGuard prevents duplicate PhoneKey.Service instances
        using var guard1 = new SingleInstanceServiceGuard(_paths);
        using var guard2 = new SingleInstanceServiceGuard(_paths);
        Assert.True(guard1.TryAcquire());
        Assert.False(guard2.TryAcquire());

        var lockedProbe = new WtsSessionProbeResult
        {
            QuerySucceeded = true,
            ActiveConsoleSessionId = 1,
            ConnectState = WindowsSessionStateMonitor.WtsConnectStateActive,
            SessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsLocked
        };
        using var sessionMonitor = new WindowsSessionStateMonitor(_clock, () => lockedProbe, TimeSpan.FromMinutes(5));
        var api = new StubBackendApi(_clock);
        var ws = new StubWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateManager(api, ws, owner, sessionMonitor);

        var worker = new PhoneKeyBackgroundWorker(
            NullLogger<PhoneKeyBackgroundWorker>.Instance,
            new StubSystemInfoProvider(),
            new StubBluetoothScanner(),
            _trustedStore,
            _settingsStore,
            _challengeManager,
            _activityHistory,
            manager,
            owner,
            sessionMonitor);

        // Run a single background worker cycle with ZERO WPF desktop application running
        await worker.RunSingleCycleAsync(CancellationToken.None);

        Assert.True(owner.HasOwnership);
        Assert.True(manager.CurrentSnapshot.IsWebSocketAuthenticated);
        Assert.Contains(WindowsSessionLockState.Locked, ws.PublishedSessionStates);

        // Verify IPC GET_STATUS exposes WindowsSessionState=LOCKED and WindowsUnlockAuthority=false
        using var coordinator = new BackgroundAuthenticationCoordinator(
            new IpcCallerAuthorizer(),
            manager,
            _trustedStore,
            _settingsStore,
            new StubBluetoothScanner(),
            _challengeManager,
            _authEngine,
            new StubSystemInfoProvider(),
            _activityHistory,
            _clock,
            sessionStateMonitor: sessionMonitor);

        var statusResp = await coordinator.HandleRequestAsync(
            new IpcRequestEnvelope { ProtocolVersion = 1, Command = PhoneKeyIpcConstants.CmdGetStatus },
            new IpcCallerIdentity
            {
                AccountSid = "S-1-5-21-1000",
                AccountName = "TestUser",
                ProcessId = 1234,
                SessionId = 1,
                IsAuthorizedOwner = true
            });

        Assert.True(statusResp.Ok);
        Assert.NotNull(statusResp.Status);
        Assert.Equal("LOCKED", statusResp.Status!.WindowsSessionState);
        Assert.False(statusResp.Status.WindowsUnlockAuthority);
        Assert.False(statusResp.Status.WindowsUnlockImplemented);
    }

    [Fact]
    public async Task BackendRestartRecovery_ReconnectsAndRepublishesWindowsSessionState()
    {
        var lockedProbe = new WtsSessionProbeResult
        {
            QuerySucceeded = true,
            ActiveConsoleSessionId = 1,
            ConnectState = WindowsSessionStateMonitor.WtsConnectStateActive,
            SessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsLocked
        };
        using var sessionMonitor = new WindowsSessionStateMonitor(_clock, () => lockedProbe, TimeSpan.FromMinutes(5));
        var api = new StubBackendApi(_clock);
        var ws = new StubWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateManager(
            api, ws, owner, sessionMonitor,
            new ReconnectBackoffPolicy(TimeSpan.FromMilliseconds(50), TimeSpan.FromMilliseconds(200), 0.0));

        await manager.ConnectAsync();
        Assert.Single(ws.PublishedSessionStates);

        // Simulate backend restart drop -> reconnect loop recovers automatically and re-publishes LOCKED!
        ws.SimulateUnexpectedDisconnect("Server restarting");

        Assert.True(await WaitBoolAsync(() =>
            manager.CurrentSnapshot.IsWebSocketAuthenticated &&
            ws.ConnectCount >= 2 &&
            ws.PublishedSessionStates.Count >= 2));
        Assert.Equal(WindowsSessionLockState.Locked, ws.PublishedSessionStates[^1]);
    }

    [Fact]
    public async Task RemoteAuthorizationConsent_FreshInstallAndUnconsentedMigrations_FailClosed_WhilePreservingExplicitChoices()
    {
        // 1. Fresh installation (no settings file) MUST default to disabled & unconsented (fail-closed)
        var fresh = await _settingsStore.LoadAsync();
        Assert.Equal(AppSettings.CurrentSettingsSchemaVersion, fresh.SettingsSchemaVersion);
        Assert.False(fresh.RemoteAuthorizationEnabled);
        Assert.False(fresh.RemoteAuthorizationConsentRecorded);
        Assert.False(fresh.IsRemoteAuthorizationAuthorized);

        // Verify live engine rejects phone-initiated request on fresh install
        var lockedProbe = new WtsSessionProbeResult
        {
            QuerySucceeded = true,
            ActiveConsoleSessionId = 1,
            ConnectState = WindowsSessionStateMonitor.WtsConnectStateActive,
            SessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsLocked
        };
        using var sessionMonitor = new WindowsSessionStateMonitor(_clock, () => lockedProbe, TimeSpan.FromMinutes(5));
        var api = new StubBackendApi(_clock);
        var ws = new StubWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateManager(api, ws, owner, sessionMonitor);
        await manager.ConnectAsync();

        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_consent_test", "Galaxy S21 FE", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));

        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "consent_fresh_1",
            AuthSessionId = "auth_consent_fresh",
            AndroidDeviceId = "and_consent_test",
            AndroidDisplayName = "Galaxy S21 FE",
            PurposeWire = "WORKSTATION_UNLOCK",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
        });
        await Task.Delay(150);
        Assert.Null(ws.LastSentChallenge);

        // 2. Legacy v1 settings with remoteAuthorizationEnabled=false MUST NOT be silently enabled
        await File.WriteAllTextAsync(
            _paths.SettingsFilePath,
            "{\"serverBaseUrl\":\"https://192.168.1.42:8443\",\"remoteAuthorizationEnabled\":false}");

        var migratedV1False = await _settingsStore.LoadAsync();
        Assert.Equal(AppSettings.CurrentSettingsSchemaVersion, migratedV1False.SettingsSchemaVersion);
        Assert.False(migratedV1False.RemoteAuthorizationEnabled);
        Assert.False(migratedV1False.RemoteAuthorizationConsentRecorded);
        Assert.False(migratedV1False.IsRemoteAuthorizationAuthorized);

        // 3. Migrated v2 settings with remoteAuthorizationEnabled=true but NO recorded consent MUST NOT silently grant authorization
        await File.WriteAllTextAsync(
            _paths.SettingsFilePath,
            "{\"settingsSchemaVersion\":2,\"serverBaseUrl\":\"https://192.168.1.42:8443\",\"remoteAuthorizationEnabled\":true}");

        var migratedV2Unconsented = await _settingsStore.LoadAsync();
        Assert.False(migratedV2Unconsented.RemoteAuthorizationConsentRecorded);
        Assert.False(migratedV2Unconsented.IsRemoteAuthorizationAuthorized);

        ws.ResetAuthTracking();
        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "consent_migrated_1",
            AuthSessionId = "auth_consent_migrated",
            AndroidDeviceId = "and_consent_test",
            AndroidDisplayName = "Galaxy S21 FE",
            PurposeWire = "WORKSTATION_UNLOCK",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
        });
        await Task.Delay(150);
        Assert.Null(ws.LastSentChallenge);

        // 4. Explicit user consent (opt-in) persists across reloads and authorizes phone-initiated challenges
        migratedV2Unconsented.RemoteAuthorizationEnabled = true;
        migratedV2Unconsented.RemoteAuthorizationConsentRecorded = true;
        migratedV2Unconsented.RemoteAuthorizationConsentAtUtc = _clock.UtcNow;
        await _settingsStore.SaveAsync(migratedV2Unconsented);

        var reloadedOptIn = await _settingsStore.LoadAsync();
        Assert.True(reloadedOptIn.RemoteAuthorizationEnabled);
        Assert.True(reloadedOptIn.RemoteAuthorizationConsentRecorded);
        Assert.True(reloadedOptIn.IsRemoteAuthorizationAuthorized);

        ws.ResetAuthTracking();
        ws.RaiseAuthRequest(new RemoteAuthRequestEvent
        {
            CorrelationId = "consent_granted_1",
            AuthSessionId = "auth_consent_granted",
            AndroidDeviceId = "and_consent_test",
            AndroidDisplayName = "Galaxy S21 FE",
            PurposeWire = "WORKSTATION_UNLOCK",
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60)
        });
        var issuedAfterConsent = await WaitForAsync(() => ws.LastSentChallenge);
        Assert.NotNull(issuedAfterConsent);

        // 5. Explicit user opt-out persists across reloads and blocks again
        reloadedOptIn.RemoteAuthorizationEnabled = false;
        reloadedOptIn.RemoteAuthorizationConsentRecorded = true;
        reloadedOptIn.RemoteAuthorizationConsentAtUtc = _clock.UtcNow;
        await _settingsStore.SaveAsync(reloadedOptIn);

        var reloadedOptOut = await _settingsStore.LoadAsync();
        Assert.False(reloadedOptOut.RemoteAuthorizationEnabled);
        Assert.True(reloadedOptOut.RemoteAuthorizationConsentRecorded);
        Assert.False(reloadedOptOut.IsRemoteAuthorizationAuthorized);
    }

    private async Task EnableExplicitRemoteAuthorizationConsentAsync()
    {
        var s = await _settingsStore.LoadAsync();
        s.RemoteAuthorizationEnabled = true;
        s.RemoteAuthorizationConsentRecorded = true;
        s.RemoteAuthorizationConsentAtUtc = _clock.UtcNow;
        await _settingsStore.SaveAsync(s);
    }

    private InternetConnectionManager CreateManager(
        IBackendApiClient api,
        IPhoneKeyWebSocketClient ws,
        IConnectionOwnershipCoordinator owner,
        IWindowsSessionStateMonitor sessionMonitor,
        ReconnectBackoffPolicy? backoff = null)
        => new(
            _settingsStore,
            new StubSystemInfoProvider(),
            _identityStore,
            _sessionStore,
            api,
            ws,
            _trustedStore,
            _authEngine,
            _activityHistory,
            owner,
            _clock,
            logger: null,
            backoffPolicy: backoff,
            sessionStateMonitor: sessionMonitor);

    private static async Task<T?> WaitForAsync<T>(Func<T?> getter) where T : class
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline)
        {
            var val = getter();
            if (val is not null) return val;
            await Task.Delay(20);
        }
        return getter();
    }

    private static async Task<bool> WaitBoolAsync(Func<bool> predicate)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline)
        {
            if (predicate()) return true;
            await Task.Delay(25);
        }
        return predicate();
    }

    private sealed class MutableClock : IClock
    {
        private DateTimeOffset _now;
        public MutableClock(DateTimeOffset start) => _now = start;
        public DateTimeOffset UtcNow => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private sealed class StubSystemInfoProvider : ISystemInfoProvider
    {
        public LaptopSystemInfo GetSystemInfo() => new()
        {
            ComputerName = "LENOVO-V14",
            WindowsVersion = "Windows 11 Home 25H2",
            SystemArchitecture = "X64",
            ApplicationVersion = "1.0.0",
            RuntimeFramework = ".NET 10",
            LaptopDeviceId = "win_phase08b_01"
        };
    }

    private sealed class StubBluetoothScanner : IBluetoothScanner
    {
        public bool IsScanning => false;
        public event EventHandler<DiscoveredBluetoothDevice>? DeviceDiscovered { add { } remove { } }
        public event EventHandler<BluetoothCapabilityStatus>? CapabilityChanged { add { } remove { } }
        public event EventHandler<string>? ScanStopped { add { } remove { } }
        public Task<BluetoothCapabilityStatus> GetCapabilityStatusAsync(CancellationToken ct = default)
            => Task.FromResult(new BluetoothCapabilityStatus { StatusSummary = "Not required in Local Wi-Fi Mode" });
        public Task StartScanAsync(TimeSpan duration, CancellationToken ct = default) => Task.CompletedTask;
        public Task StopScanAsync(CancellationToken ct = default) => Task.CompletedTask;
        public IReadOnlyList<DiscoveredBluetoothDevice> GetDiscoveredDevices() => Array.Empty<DiscoveredBluetoothDevice>();
        public void ClearDiscoveredDevices() { }
    }

    private sealed class StubBackendApi : IBackendApiClient
    {
        private readonly IClock _clock;
        public StubBackendApi(IClock clock) => _clock = clock;

        public Task<ServerHealthStatus> GetHealthAsync(Uri baseUri, TimeSpan timeout, CancellationToken ct = default)
            => Task.FromResult(new ServerHealthStatus
            {
                Status = "ok",
                Service = "phonekey-server",
                Version = "1.0.0",
                ProtocolVersion = 1,
                Database = "connected",
                DatabaseProvider = "sqlite",
                ActiveWebSocketConnections = 2,
                WindowsUnlockAuthority = false,
                TimestampUtc = _clock.UtcNow
            });

        public Task<DeviceRegistrationApiResult> RegisterWindowsDeviceAsync(
            Uri baseUri, string ownerKey, string? ownerDisplayName, string deviceId, string displayName,
            string publicKeySpkiBase64, string timestampUtcIso, string nonceBase64,
            string proofOfPossessionSignatureBase64, TimeSpan timeout, CancellationToken ct = default,
            string? enrollmentToken = null)
            => Task.FromResult(new DeviceRegistrationApiResult
            {
                Device = new ServerDeviceSummary
                {
                    DeviceId = deviceId,
                    DisplayName = displayName,
                    DeviceType = "WINDOWS",
                    PublicKeyAlgorithm = "EC-P256",
                    PublicKeyFormat = "X.509-SPKI-DER",
                    PublicKeyFingerprint = "AA:BB",
                    IsEnabled = true,
                    RegisteredAtUtc = _clock.UtcNow
                },
                Session = new IssuedDeviceSession
                {
                    SessionId = "sess_win_01",
                    SessionToken = "pks_win_phase08b_token_1234567890",
                    ExpiresAtUtc = _clock.UtcNow.AddMinutes(15),
                    ServerUrl = baseUri.ToString().TrimEnd('/')
                }
            });

        public Task<SessionLoginChallenge> RequestSessionLoginChallengeAsync(Uri baseUri, string deviceId, TimeSpan timeout, CancellationToken ct = default)
            => Task.FromResult(new SessionLoginChallenge
            {
                NonceId = "n_1",
                NonceBase64 = Convert.ToBase64String(new byte[32]),
                ExpiresAtUtc = _clock.UtcNow.AddMinutes(2)
            });

        public Task<IssuedDeviceSession> VerifySessionLoginAsync(Uri baseUri, string deviceId, string nonceId, string signatureBase64, TimeSpan timeout, CancellationToken ct = default)
            => Task.FromResult(new IssuedDeviceSession
            {
                SessionId = "sess_win_02",
                SessionToken = "pks_win_phase08b_token_fresh123456",
                ExpiresAtUtc = _clock.UtcNow.AddMinutes(15),
                ServerUrl = baseUri.ToString().TrimEnd('/')
            });

        public Task<IssuedDeviceSession> RotateSessionAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken ct = default)
            => VerifySessionLoginAsync(baseUri, "win", "n", "sig", timeout, ct);

        public Task RevokeCurrentSessionAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<ServerDeviceSummary>> ListDevicesAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ServerDeviceSummary>>(Array.Empty<ServerDeviceSummary>());
        public Task<ServerDeviceSummary> UpdateDeviceAsync(Uri baseUri, string bearerToken, string targetDeviceId, string? displayName, bool? isEnabled, TimeSpan timeout, CancellationToken ct = default)
            => throw new NotImplementedException();
        public Task<DateTimeOffset> RevokeDeviceAsync(Uri baseUri, string bearerToken, string targetDeviceId, string? reason, TimeSpan timeout, CancellationToken ct = default)
            => Task.FromResult(_clock.UtcNow);
        public Task<PairingSessionInfo> CreatePairingSessionAsync(Uri baseUri, string bearerToken, int? expiresInSeconds, TimeSpan timeout, CancellationToken ct = default)
            => throw new NotImplementedException();
        public Task<PairingConfirmationResult> ConfirmPairingSessionAsync(Uri baseUri, string bearerToken, string pairingId, string androidDeviceId, string androidPublicKeyFingerprint, string approvalSignatureBase64, TimeSpan timeout, CancellationToken ct = default)
            => throw new NotImplementedException();
        public Task CancelPairingSessionAsync(Uri baseUri, string bearerToken, string pairingId, TimeSpan timeout, CancellationToken ct = default) => Task.CompletedTask;
        public Task<RemoteAuthSessionStatus> GetAuthSessionStatusAsync(Uri baseUri, string bearerToken, string authSessionId, TimeSpan timeout, CancellationToken ct = default)
            => throw new NotImplementedException();
    }

    private sealed class StubWebSocketClient : IPhoneKeyWebSocketClient
    {
        public sealed record SentVerification(string AuthSessionId, bool Verified, string Status, string Message);

        public event EventHandler<WebSocketAuthAckEvent>? Authenticated;
        public event EventHandler<DeviceOnlineStatusEvent>? DeviceStatusReceived { add { } remove { } }
        public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived { add { } remove { } }
        public event EventHandler<RemoteAuthRequestEvent>? AuthSessionRequested;
        public event EventHandler<RemoteAuthResponseEvent>? AuthResponseReceived;
        public event EventHandler<RemoteAuthLifecycleEvent>? AuthLifecycleReceived;
        public event EventHandler<WebSocketServerErrorEvent>? ServerErrorReceived { add { } remove { } }
        public event EventHandler<string>? Disconnected;

        public bool IsConnected { get; private set; }
        public bool IsAuthenticated { get; private set; }
        public DateTimeOffset? LastActivityUtc { get; private set; }
        public int ConnectCount { get; private set; }
        public List<WindowsSessionLockState> PublishedSessionStates { get; } = new();
        public AuthenticationChallenge? LastSentChallenge { get; private set; }
        public SentVerification? LastVerificationSent { get; private set; }
        public int VerificationCount { get; private set; }

        public void ResetAuthTracking()
        {
            LastSentChallenge = null;
            LastVerificationSent = null;
        }

        public Task<WebSocketAuthAckEvent> ConnectAndAuthenticateAsync(Uri webSocketUri, string sessionToken, TimeSpan connectTimeout, CancellationToken ct = default)
        {
            IsConnected = true;
            IsAuthenticated = true;
            ConnectCount++;
            LastActivityUtc = DateTimeOffset.UtcNow;
            var ack = new WebSocketAuthAckEvent
            {
                DeviceId = "win_phase08b_01",
                DeviceType = "WINDOWS",
                DisplayName = "LENOVO-V14",
                PairedDeviceIds = new[] { "and_s21fe_locked" },
                OnlinePairedDeviceIds = new[] { "and_s21fe_locked" }
            };
            Authenticated?.Invoke(this, ack);
            return Task.FromResult(ack);
        }

        public Task SendWindowsSessionStateAsync(WindowsSessionLockState state, DateTimeOffset observedAtUtc, CancellationToken ct = default)
        {
            PublishedSessionStates.Add(state);
            return Task.CompletedTask;
        }

        public Task SendAuthChallengeAsync(string authSessionId, AuthenticationChallenge challenge, string correlationId, CancellationToken ct = default)
        {
            LastSentChallenge = challenge;
            return Task.CompletedTask;
        }

        public Task SendAuthVerificationResultAsync(string authSessionId, bool verified, string status, string message, string correlationId, CancellationToken ct = default)
        {
            LastVerificationSent = new SentVerification(authSessionId, verified, status, message);
            VerificationCount++;
            return Task.CompletedTask;
        }

        public Task SendAuthCancelAsync(string authSessionId, string? reason, string correlationId, CancellationToken ct = default)
            => Task.CompletedTask;

        public Task DisconnectAsync(string reason = "Client disconnecting", CancellationToken ct = default)
        {
            IsConnected = false;
            IsAuthenticated = false;
            return Task.CompletedTask;
        }

        public void RaiseAuthRequest(RemoteAuthRequestEvent evt) => AuthSessionRequested?.Invoke(this, evt);
        public void RaiseAuthResponse(RemoteAuthResponseEvent evt) => AuthResponseReceived?.Invoke(this, evt);
        public void RaiseAuthLifecycle(RemoteAuthLifecycleEvent evt) => AuthLifecycleReceived?.Invoke(this, evt);

        public void SimulateUnexpectedDisconnect(string reason)
        {
            IsConnected = false;
            IsAuthenticated = false;
            Disconnected?.Invoke(this, reason);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
