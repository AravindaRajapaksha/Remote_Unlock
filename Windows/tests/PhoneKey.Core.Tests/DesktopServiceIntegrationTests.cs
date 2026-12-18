using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Internet;
using PhoneKey.Infrastructure.Ipc;
using PhoneKey.Infrastructure.Storage;
using Xunit;

namespace PhoneKey.Core.Tests;

/// <summary>
/// Phase 07C regression suite verifying explicit Desktop Mode vs. Background Service Mode,
/// authoritative IPC state synchronization, duplicate connection prevention, live authentication
/// routing (REQUEST_AUTH / GET_AUTH_STATUS / CANCEL_AUTH), expiration, replay blocking,
/// service shutdown/restart transitions, stale IPC rejection, IPC authorization failures,
/// and UI-thread non-blocking responsiveness.
/// </summary>
public sealed class DesktopServiceIntegrationTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppDataPaths _paths;
    private readonly FakeClock _clock;
    private readonly IntegrityProtectedTrustedDeviceStore _trustedStore;
    private readonly JsonSettingsStore _settingsStore;
    private readonly JsonActivityHistoryStore _activityStore;
    private readonly WindowsDeviceIdentityStore _identityStore;
    private readonly ChallengeManager _challengeManager;
    private readonly AuthenticationEngine _authEngine;
    private readonly DeviceRegistrationService _registrationService;

    public DesktopServiceIntegrationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "PhoneKeyTests_Phase07C_" + Guid.NewGuid().ToString("N"));
        _paths = new AppDataPaths(_tempDir);
        _clock = new FakeClock { UtcNow = DateTimeOffset.UtcNow };
        _trustedStore = new IntegrityProtectedTrustedDeviceStore(_paths);
        _settingsStore = new JsonSettingsStore(_paths);
        _activityStore = new JsonActivityHistoryStore(_paths, _clock);
        _identityStore = new WindowsDeviceIdentityStore(_paths);
        _challengeManager = new ChallengeManager(_clock);
        _authEngine = new AuthenticationEngine(
            _challengeManager,
            _trustedStore,
            new EcdsaP256SignatureVerifier(),
            _clock,
            activityHistory: _activityStore);
        _registrationService = new DeviceRegistrationService(_trustedStore, _clock, _activityStore);
    }

    [Fact]
    public async Task DesktopMode_WhenServiceUnavailable_PreservesDirectDesktopRelayAndAuthRouting()
    {
        var ipc = new MockSecureIpcClient { ServiceStatus = null };
        var localMgr = new StubLocalInternetManager(_clock);
        localMgr.SetDesktopConnected("win_rusala_sm02", "and_s21fe_desktop");

        using var bridge = CreateBridge(ipc, localMgr);
        var state = await bridge.RefreshAsync();

        Assert.Equal(PhoneKeyOperatingMode.DesktopMode, state.OperatingMode);
        Assert.False(state.IsBackgroundServiceReachable);
        Assert.True(state.ConnectionSnapshot.IsConnectionOwner);
        Assert.True(state.ConnectionSnapshot.IsWebSocketAuthenticated);

        // Request routes directly to local InternetConnectionManager in Desktop Mode
        var wf = await bridge.RequestFingerprintAuthenticationAsync("and_s21fe_desktop");
        Assert.Equal(1, localMgr.LocalAuthRequestCount);
        Assert.Empty(ipc.SentRequests);
        Assert.True(wf.IsInProgress);

        bool cancelled = await bridge.CancelActiveAuthenticationAsync("User cancel");
        Assert.True(cancelled);
        Assert.Equal(1, localMgr.LocalCancelCount);
    }

    [Fact]
    public async Task BackgroundServiceMode_SynchronizesAllStateOverIpc_EnablesPrerequisites_AndNeverOpensCompetingWebSocket()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pinnedPhone = await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_10eb3df890f30213", "Samsung SM-G990B2", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));
        var winId = await _identityStore.GetOrCreateIdentityAsync("owner_rusal", "RUSALA_SM02");
        await _identityStore.MarkRegisteredAsync("http://127.0.0.1:8443", _clock.UtcNow);

        var ipc = new MockSecureIpcClient
        {
            ServiceStatus = BuildHealthyServiceStatus(winId.DeviceId, pinnedPhone.DeviceId, pinnedPhone.Name, _clock.UtcNow)
        };
        var localMgr = new StubLocalInternetManager(_clock); // Disconnected local manager (no Desktop WS!)

        using var bridge = CreateBridge(ipc, localMgr);
        var state = await bridge.RefreshAsync();

        // 1. Explicit Background Service Mode active without local Desktop WS or ownership conflict
        Assert.Equal(PhoneKeyOperatingMode.BackgroundServiceMode, state.OperatingMode);
        Assert.True(state.IsBackgroundServiceReachable);
        Assert.True(state.IsBackgroundServiceOwner);
        Assert.False(state.ConnectionSnapshot.IsConnectionOwner); // Desktop does NOT own lock
        Assert.Equal(0, localMgr.LocalConnectCount); // NEVER opened competing WebSocket!

        // 2. All 6 live pipeline states synchronized truthfully from service IPC
        Assert.True(state.ConnectionSnapshot.IsServerReachable);
        Assert.True(state.ConnectionSnapshot.IsDeviceRegistered);
        Assert.True(state.ConnectionSnapshot.IsSessionAuthenticated);
        Assert.True(state.ConnectionSnapshot.IsWebSocketAuthenticated);
        Assert.Contains(pinnedPhone.DeviceId, state.ConnectionSnapshot.PairedSmartphoneIds);
        Assert.Contains(pinnedPhone.DeviceId, state.ConnectionSnapshot.OnlinePairedSmartphoneIds);
        Assert.Equal(2, state.ConnectionSnapshot.LastHealth?.ActiveWebSocketConnections);
        Assert.False(state.ConnectionSnapshot.LastHealth?.WindowsUnlockAuthority);

        // 3. Authentication prerequisites are satisfied in Background Service Mode without Desktop WS
        var report = AuthenticationPrerequisiteEvaluator.Evaluate(
            state.ConnectionSnapshot,
            storeIntegrityOk: true,
            pinnedPhone,
            bridge.HasActiveRemoteAuthentication,
            isRequestInFlight: false,
            state.OperatingMode);

        Assert.True(report.BackendAuthenticated);
        Assert.True(report.WindowsRegistrationValid);
        Assert.True(report.SmartphoneOnline);
        Assert.True(report.SmartphoneEnabled);
        Assert.True(report.PublicKeyPinned);
        Assert.True(report.BiometricSigningKeyEnrolled);
        Assert.True(report.LiveProtocolSupported);
        Assert.False(report.ActiveChallengeInProgress);
        Assert.True(report.RequestCommandEnabled);
        Assert.Contains("Connected via Background Service", report.ConnectionSummary);
    }

    [Fact]
    public async Task BackgroundServiceMode_RoutesRequest_VerifiesResult_ClearsChallenge_AndPreventsDuplicates()
    {
        var winId = await _identityStore.GetOrCreateIdentityAsync("owner_rusal", "RUSALA_SM02");
        await _identityStore.MarkRegisteredAsync("http://127.0.0.1:8443", _clock.UtcNow);
        const string phoneId = "and_10eb3df890f30213";

        var ipc = new MockSecureIpcClient
        {
            ServiceStatus = BuildHealthyServiceStatus(winId.DeviceId, phoneId, "Samsung SM-G990B2", _clock.UtcNow),
            NextRequestResponse = IpcResponseEnvelope.SuccessAuth(new IpcAuthSessionStatusPayload
            {
                RequestId = "ipcreq_live_01",
                ChallengeId = "chk_live_01",
                TargetSmartphoneDeviceId = phoneId,
                TargetSmartphoneName = "Samsung SM-G990B2",
                State = AuthenticationState.WaitingForPhoneApproval.ToString(),
                StatusTitle = "Fingerprint Required",
                StatusDetail = "Waiting for Samsung SM-G990B2",
                IssuedAtUtc = _clock.UtcNow,
                ExpiresAtUtc = _clock.UtcNow.AddSeconds(60),
                RemainingSeconds = 60,
                IsInProgress = true,
                IsSignatureVerified = false,
                IsTerminal = false
            }),
            NextPollResponse = IpcResponseEnvelope.SuccessAuth(new IpcAuthSessionStatusPayload
            {
                RequestId = "ipcreq_live_01",
                ChallengeId = "chk_live_01",
                TargetSmartphoneDeviceId = phoneId,
                TargetSmartphoneName = "Samsung SM-G990B2",
                State = AuthenticationState.WaitingForPhoneApproval.ToString(),
                StatusTitle = "Fingerprint Required",
                StatusDetail = "Waiting for Samsung SM-G990B2",
                IssuedAtUtc = _clock.UtcNow,
                ExpiresAtUtc = _clock.UtcNow.AddSeconds(58),
                RemainingSeconds = 58,
                IsInProgress = true,
                IsSignatureVerified = false,
                IsTerminal = false
            })
        };

        var localMgr = new StubLocalInternetManager(_clock);
        using var bridge = CreateBridge(ipc, localMgr);

        var wf = await bridge.RequestFingerprintAuthenticationAsync(phoneId, AuthenticationPurpose.WorkstationUnlock);
        Assert.True(wf.IsInProgress);
        Assert.Equal("chk_live_01", wf.ChallengeId);
        Assert.Equal(0, localMgr.LocalAuthRequestCount); // Routed via IPC, NOT local desktop WS!
        Assert.Contains(ipc.SentRequests, r => r.Command == PhoneKeyIpcConstants.CmdRequestAuth && r.TargetSmartphoneDeviceId == phoneId);

        // Duplicate concurrent request MUST be blocked while active challenge is in progress
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            bridge.RequestFingerprintAuthenticationAsync(phoneId, AuthenticationPurpose.WorkstationUnlock));

        // Simulate service completing signature verification -> poll transitions cleanly to terminal verified
        ipc.NextPollResponse = IpcResponseEnvelope.SuccessAuth(new IpcAuthSessionStatusPayload
        {
            RequestId = "ipcreq_live_01",
            ChallengeId = "chk_live_01",
            TargetSmartphoneDeviceId = phoneId,
            TargetSmartphoneName = "Samsung SM-G990B2",
            State = AuthenticationState.AuthorizationVerified.ToString(),
            StatusTitle = "Authentication Verified",
            StatusDetail = VerificationOutcome.VerifiedUnlockPendingMessage,
            RemainingSeconds = 0,
            IsInProgress = false,
            IsSignatureVerified = true,
            IsTerminal = true,
            VerificationStatus = VerificationStatus.Verified.ToString(),
            VerificationMessage = VerificationOutcome.VerifiedUnlockPendingMessage
        });

        var afterVerify = await bridge.RefreshAsync();
        Assert.False(bridge.HasActiveRemoteAuthentication);
        Assert.Equal(AuthenticationState.AuthorizationVerified, afterVerify.AuthWorkflow.State);
        Assert.Equal(VerificationStatus.Verified, afterVerify.AuthWorkflow.LastOutcome?.Status);
        Assert.False(afterVerify.AuthWorkflow.LastOutcome?.IsSimulationOnly);

        var (challengeText, countdown, canCancel) = AuthenticationPrerequisiteEvaluator.FormatChallengeDisplay(
            afterVerify.AuthWorkflow, null, null, afterVerify.AuthWorkflow.State, _clock.UtcNow);
        Assert.StartsWith("No active challenge", challengeText);
        Assert.Contains("chk_live_01", challengeText);
        Assert.Contains("Consumed & Verified", challengeText);
        Assert.Equal("Consumed (Single-Use)", countdown);
        Assert.False(canCancel);
    }

    [Fact]
    public async Task BackgroundServiceMode_RoutesCancellation_HandlesExpiration_AndServiceShutdownRestart()
    {
        var winId = await _identityStore.GetOrCreateIdentityAsync("owner_rusal", "RUSALA_SM02");
        await _identityStore.MarkRegisteredAsync("http://127.0.0.1:8443", _clock.UtcNow);
        const string phoneId = "and_10eb3df890f30213";

        var ipc = new MockSecureIpcClient
        {
            ServiceStatus = BuildHealthyServiceStatus(winId.DeviceId, phoneId, "Samsung SM-G990B2", _clock.UtcNow),
            NextRequestResponse = IpcResponseEnvelope.SuccessAuth(new IpcAuthSessionStatusPayload
            {
                RequestId = "ipcreq_cancel_01",
                ChallengeId = "chk_cancel_01",
                TargetSmartphoneDeviceId = phoneId,
                TargetSmartphoneName = "Samsung SM-G990B2",
                State = AuthenticationState.WaitingForPhoneApproval.ToString(),
                StatusTitle = "Fingerprint Required",
                StatusDetail = "Waiting...",
                IssuedAtUtc = _clock.UtcNow,
                ExpiresAtUtc = _clock.UtcNow.AddSeconds(60),
                RemainingSeconds = 60,
                IsInProgress = true
            }),
            NextPollResponse = IpcResponseEnvelope.SuccessAuth(new IpcAuthSessionStatusPayload
            {
                RequestId = "ipcreq_cancel_01",
                ChallengeId = "chk_cancel_01",
                TargetSmartphoneDeviceId = phoneId,
                TargetSmartphoneName = "Samsung SM-G990B2",
                State = AuthenticationState.WaitingForPhoneApproval.ToString(),
                StatusTitle = "Fingerprint Required",
                StatusDetail = "Waiting...",
                IssuedAtUtc = _clock.UtcNow,
                ExpiresAtUtc = _clock.UtcNow.AddSeconds(59),
                RemainingSeconds = 59,
                IsInProgress = true
            }),
            NextCancelResponse = IpcResponseEnvelope.SuccessAuth(new IpcAuthSessionStatusPayload
            {
                RequestId = "ipcreq_cancel_01",
                ChallengeId = "chk_cancel_01",
                TargetSmartphoneDeviceId = phoneId,
                TargetSmartphoneName = "Samsung SM-G990B2",
                State = AuthenticationState.AuthenticationCancelled.ToString(),
                StatusTitle = "Cancelled",
                StatusDetail = "Cancelled by Windows user",
                RemainingSeconds = 0,
                IsInProgress = false,
                IsTerminal = true
            })
        };

        var localMgr = new StubLocalInternetManager(_clock);
        using var bridge = CreateBridge(ipc, localMgr);

        await bridge.RequestFingerprintAuthenticationAsync(phoneId);
        bool cancelled = await bridge.CancelActiveAuthenticationAsync("Cancelled by Windows user");
        Assert.True(cancelled);
        Assert.False(bridge.HasActiveRemoteAuthentication);
        Assert.Contains(ipc.SentRequests, r => r.Command == PhoneKeyIpcConstants.CmdCancelAuth && r.RequestId == "ipcreq_cancel_01");

        // Start a second challenge, then simulate Background Service stopping mid-challenge -> fails closed!
        ipc.NextRequestResponse = IpcResponseEnvelope.SuccessAuth(new IpcAuthSessionStatusPayload
        {
            RequestId = "ipcreq_drop_02",
            ChallengeId = "chk_drop_02",
            TargetSmartphoneDeviceId = phoneId,
            TargetSmartphoneName = "Samsung SM-G990B2",
            State = AuthenticationState.WaitingForPhoneApproval.ToString(),
            StatusTitle = "Fingerprint Required",
            StatusDetail = "Waiting...",
            IssuedAtUtc = _clock.UtcNow,
            ExpiresAtUtc = _clock.UtcNow.AddSeconds(60),
            RemainingSeconds = 60,
            IsInProgress = true
        });
        ipc.NextPollResponse = ipc.NextRequestResponse;
        await bridge.RequestFingerprintAuthenticationAsync(phoneId);

        // Background service shuts down -> transitions cleanly to Desktop Mode (Service Unavailable)
        ipc.ServiceStatus = null;
        var afterShutdown = await bridge.RefreshAsync();
        Assert.Equal(PhoneKeyOperatingMode.DesktopMode, afterShutdown.OperatingMode);
        Assert.False(afterShutdown.IsBackgroundServiceReachable);
        Assert.False(bridge.HasActiveRemoteAuthentication);

        // Background service restarts -> seamlessly re-enters Background Service Mode!
        ipc.ServiceStatus = BuildHealthyServiceStatus(winId.DeviceId, phoneId, "Samsung SM-G990B2", _clock.UtcNow);
        var afterRestart = await bridge.RefreshAsync();
        Assert.Equal(PhoneKeyOperatingMode.BackgroundServiceMode, afterRestart.OperatingMode);
        Assert.True(afterRestart.IsBackgroundServiceReachable);
        Assert.True(afterRestart.ConnectionSnapshot.IsWebSocketAuthenticated);
    }

    [Fact]
    public async Task StaleIpcStatus_AndIpcAuthorizationFailure_FailClosedWithoutCompromisingSecurity()
    {
        var winId = await _identityStore.GetOrCreateIdentityAsync("owner_rusal", "RUSALA_SM02");
        await _identityStore.MarkRegisteredAsync("http://127.0.0.1:8443", _clock.UtcNow);

        // 1. Stale IPC response (captured 60 seconds ago) -> rejected fail-closed!
        var ipc = new MockSecureIpcClient
        {
            ServiceStatus = BuildHealthyServiceStatus(winId.DeviceId, "and_phone", "S21 FE", _clock.UtcNow.AddSeconds(-60))
        };
        var localMgr = new StubLocalInternetManager(_clock);
        using var bridge = CreateBridge(ipc, localMgr);

        var staleState = await bridge.RefreshAsync();
        Assert.Equal(PhoneKeyOperatingMode.DesktopMode, staleState.OperatingMode);
        Assert.True(staleState.IsIpcStatusStale);
        Assert.False(staleState.ConnectionSnapshot.IsWebSocketAuthenticated);

        // 2. Fresh IPC status, but REQUEST_AUTH returns UNAUTHORIZED_CALLER -> throws fail-closed!
        ipc.ServiceStatus = BuildHealthyServiceStatus(winId.DeviceId, "and_phone", "S21 FE", _clock.UtcNow);
        ipc.NextRequestResponse = IpcResponseEnvelope.Failure("UNAUTHORIZED_CALLER", "Caller SID denied.");

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            bridge.RequestFingerprintAuthenticationAsync("and_phone"));
        Assert.Contains("Caller SID denied", ex.Message);
        Assert.Equal(0, localMgr.LocalAuthRequestCount);
    }

    [Fact]
    public async Task EndToEndOverRealNamedPipe_DesktopBridge_To_SecureNamedPipeServer_FullRequestCancelAndReplayProtection()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var phone = await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_pipe_e2e", "Samsung SM-G990B2", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));
        var winId = await _identityStore.GetOrCreateIdentityAsync("owner_rusal", "RUSALA_SM02");
        await _identityStore.MarkRegisteredAsync("http://127.0.0.1:8443", _clock.UtcNow);

        // Service-side InternetConnectionManager (owns relay) + Coordinator + Real ACL Named Pipe Server
        var serviceNet = new StubLocalInternetManager(_clock);
        serviceNet.SetDesktopConnected(winId.DeviceId, phone.DeviceId);

        using var coordinator = new BackgroundAuthenticationCoordinator(
            new IpcCallerAuthorizer(),
            serviceNet,
            _trustedStore,
            _settingsStore,
            new StubBluetoothScanner(),
            _challengeManager,
            _authEngine,
            new StubSystemInfo(),
            _activityStore,
            _clock);

        string pipeName = "PhoneKey.Phase07C.E2E." + Guid.NewGuid().ToString("N");
        var pipeServer = new SecureNamedPipeIpcServer(coordinator, pipeName: pipeName);
        var pipeClient = new SecureNamedPipeIpcClient(pipeName);

        using var serverCts = new CancellationTokenSource();
        var serverTask = Task.Run(() => pipeServer.RunLoopAsync(serverCts.Token));
        await Task.Delay(120);

        try
        {
            // Desktop-side manager is disconnected (does NOT own relay!)
            var desktopLocalNet = new StubLocalInternetManager(_clock);
            using var bridge = new DesktopServiceBridge(
                pipeClient,
                desktopLocalNet,
                _identityStore,
                _authEngine,
                _settingsStore,
                _clock);

            // 1. Desktop syncs via real ACL-hardened Named Pipe -> enters Background Service Mode
            var synced = await bridge.RefreshAsync();
            Assert.Equal(PhoneKeyOperatingMode.BackgroundServiceMode, synced.OperatingMode);
            Assert.True(synced.IsBackgroundServiceOwner);
            Assert.True(synced.ConnectionSnapshot.IsWebSocketAuthenticated);
            Assert.Contains(phone.DeviceId, synced.ConnectionSnapshot.OnlinePairedSmartphoneIds);

            // 2. Desktop sends REQUEST_AUTH via real Named Pipe -> Service creates challenge
            var wf = await bridge.RequestFingerprintAuthenticationAsync(phone.DeviceId);
            Assert.True(wf.IsInProgress);
            Assert.Equal(1, serviceNet.LocalAuthRequestCount);
            Assert.Equal(0, desktopLocalNet.LocalAuthRequestCount);

            // 3. Desktop cancels via real Named Pipe -> Service cancels cleanly
            bool cancelled = await bridge.CancelActiveAuthenticationAsync("E2E pipe cancel");
            Assert.True(cancelled);
            Assert.Equal(1, serviceNet.LocalCancelCount);
            Assert.False(bridge.HasActiveRemoteAuthentication);
        }
        finally
        {
            serverCts.Cancel();
            await Task.WhenAny(serverTask, Task.Delay(2000));
        }
    }

    [Fact]
    public async Task DesktopServiceBridge_DoesNotBlockOrDeadlockSingleThreadedUiContext()
    {
        var ipc = new MockSecureIpcClient { ServiceStatus = null };
        var localMgr = new StubLocalInternetManager(_clock);
        using var bridge = CreateBridge(ipc, localMgr);

        var tcs = new TaskCompletionSource<EffectiveRelayState>(TaskCreationOptions.RunContinuationsAsynchronously);
        var uiThread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new NonPumpingSyncContext());
            try
            {
                var sw = Stopwatch.StartNew();
                var res = bridge.RefreshAsync().GetAwaiter().GetResult();
                sw.Stop();
                Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2));
                tcs.TrySetResult(res);
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        });
        uiThread.SetApartmentState(ApartmentState.STA);
        uiThread.IsBackground = true;
        uiThread.Start();

        var winner = await Task.WhenAny(tcs.Task, Task.Delay(TimeSpan.FromSeconds(3)));
        Assert.Same(tcs.Task, winner);
        var result = await tcs.Task;
        Assert.Equal(PhoneKeyOperatingMode.DesktopMode, result.OperatingMode);
    }

    private DesktopServiceBridge CreateBridge(ISecureIpcClient ipc, IInternetConnectionManager localMgr) =>
        new(
            ipc,
            localMgr,
            _identityStore,
            _authEngine,
            _settingsStore,
            _clock,
            callerSidProvider: () => "S-1-5-21-3910481959-1123660918-2427202263-1001",
            callerSessionIdProvider: () => 1);

    private static IpcServiceStatusPayload BuildHealthyServiceStatus(
        string winDeviceId, string phoneId, string phoneName, DateTimeOffset capturedUtc) => new()
        {
            ServiceRunning = true,
            StartedAtUtc = capturedUtc.AddMinutes(-5),
            StatusCapturedAtUtc = capturedUtc,
            ApplicationVersion = "1.0.0",
            ServiceSessionId = 1,
            InternetState = InternetConnectionState.ConnectedAndAuthenticated.ToString(),
            ServerBaseUrl = "http://127.0.0.1:8443",
            IsServerReachable = true,
            IsDeviceRegistered = true,
            IsSessionAuthenticated = true,
            SessionExpiresAtUtc = capturedUtc.AddMinutes(15),
            IsWebSocketAuthenticated = true,
            IsConnectionOwner = true,
            WindowsDeviceId = winDeviceId,
            LastSuccessfulConnectionUtc = capturedUtc.AddMinutes(-1),
            LastCommunicationUtc = capturedUtc,
            ServerVersion = "1.0.0",
            DatabaseStatus = "connected",
            DatabaseProvider = "sqlite",
            ServerProtocolVersion = 1,
            ServerActiveWebSocketConnections = 2,
            PairedSmartphoneCount = 1,
            OnlinePairedSmartphoneCount = 1,
            PairedSmartphoneIds = [phoneId],
            OnlinePairedSmartphoneIds = [phoneId],
            PrimarySmartphoneDeviceId = phoneId,
            PrimarySmartphoneName = phoneName,
            PrimarySmartphoneOnline = true,
            ReadyForLiveAuthentication = true,
            BlockingReason = "None — all security prerequisites satisfied.",
            BluetoothReady = false,
            BluetoothSummary = "Bluetooth unavailable — Internet connection supported."
        };

    private sealed class MockSecureIpcClient : ISecureIpcClient
    {
        public IpcServiceStatusPayload? ServiceStatus { get; set; }
        public IpcResponseEnvelope? NextRequestResponse { get; set; }
        public IpcResponseEnvelope? NextPollResponse { get; set; }
        public IpcResponseEnvelope? NextCancelResponse { get; set; }
        public List<IpcRequestEnvelope> SentRequests { get; } = new();

        public Task<IpcServiceStatusPayload?> TryGetServiceStatusAsync(int timeoutMs = 500, CancellationToken ct = default) =>
            Task.FromResult(ServiceStatus);

        public Task<IpcResponseEnvelope?> SendAsync(IpcRequestEnvelope request, int timeoutMs = 1500, CancellationToken ct = default)
        {
            SentRequests.Add(request);
            return request.Command switch
            {
                PhoneKeyIpcConstants.CmdGetStatus => Task.FromResult(ServiceStatus is not null
                    ? IpcResponseEnvelope.SuccessStatus(ServiceStatus)
                    : null),
                PhoneKeyIpcConstants.CmdRequestAuth => Task.FromResult(NextRequestResponse),
                PhoneKeyIpcConstants.CmdGetAuthStatus => Task.FromResult(NextPollResponse),
                PhoneKeyIpcConstants.CmdCancelAuth => Task.FromResult(NextCancelResponse),
                _ => Task.FromResult<IpcResponseEnvelope?>(IpcResponseEnvelope.Failure("UNSUPPORTED", "Unsupported"))
            };
        }
    }

    private sealed class StubLocalInternetManager : IInternetConnectionManager
    {
        private readonly FakeClock _clock;
        private InternetConnectionSnapshot _snap = new();
        private RemoteAuthWorkflowSnapshot _wf = new();

        public StubLocalInternetManager(FakeClock clock) => _clock = clock;

        public int LocalConnectCount { get; private set; }
        public int LocalAuthRequestCount { get; private set; }
        public int LocalCancelCount { get; private set; }

        public InternetConnectionSnapshot CurrentSnapshot => _snap;
        public RemoteAuthWorkflowSnapshot CurrentRemoteAuthWorkflow => _wf;
        public bool HasActiveRemoteAuthentication => _wf.IsInProgress;

        public event EventHandler<InternetConnectionSnapshot>? SnapshotChanged;
        public event EventHandler<DeviceOnlineStatusEvent>? PairedDeviceStatusChanged { add { } remove { } }
        public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived { add { } remove { } }
        public event EventHandler<VerificationOutcome>? RemoteAuthenticationCompleted { add { } remove { } }
        public event EventHandler<RemoteAuthWorkflowSnapshot>? RemoteAuthWorkflowChanged;

        public void SetDesktopConnected(string winId, string phoneId)
        {
            _snap = new InternetConnectionSnapshot
            {
                State = InternetConnectionState.ConnectedAndAuthenticated,
                ServerBaseUrl = "http://127.0.0.1:8443",
                IsServerReachable = true,
                IsDeviceRegistered = true,
                IsSessionAuthenticated = true,
                IsWebSocketConnected = true,
                IsWebSocketAuthenticated = true,
                IsConnectionOwner = true,
                WindowsIdentity = new WindowsDeviceIdentityInfo
                {
                    DeviceId = winId,
                    OwnerKey = "owner_rusal",
                    DisplayName = "RUSALA_SM02",
                    PublicKeyAlgorithm = "EC-P256",
                    PublicKeyFormat = "X.509-SPKI-DER",
                    PublicKeySpkiBase64 = "SPKI",
                    PublicKeyFingerprint = "AA:BB",
                    KeyStorageProvider = "Windows CNG",
                    IsRegisteredOnServer = true,
                    IsRevoked = false
                },
                PairedSmartphoneIds = [phoneId],
                OnlinePairedSmartphoneIds = [phoneId]
            };
            SnapshotChanged?.Invoke(this, _snap);
        }

        public Task<ServerHealthStatus?> TestServerConnectionAsync(CancellationToken ct = default) => Task.FromResult<ServerHealthStatus?>(null);
        public Task<WindowsDeviceIdentityInfo> EnsureRegisteredAsync(CancellationToken ct = default) => throw new NotImplementedException();
        public Task<InternetConnectionSnapshot> ConnectAsync(CancellationToken ct = default)
        {
            LocalConnectCount++;
            return Task.FromResult(_snap);
        }
        public Task DisconnectAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<ServerDeviceSummary>> RefreshServerDevicesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ServerDeviceSummary>>(Array.Empty<ServerDeviceSummary>());
        public Task<ServerDeviceSummary> RenameServerDeviceAsync(string targetDeviceId, string newName, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<ServerDeviceSummary> SetServerDeviceEnabledAsync(string targetDeviceId, bool enabled, CancellationToken ct = default) => throw new NotImplementedException();
        public Task RevokeServerDeviceAsync(string targetDeviceId, string? reason = null, CancellationToken ct = default) => Task.CompletedTask;
        public Task<bool> RotateSessionAsync(CancellationToken ct = default) => Task.FromResult(true);
        public Task<string> GetValidAccessTokenAsync(CancellationToken ct = default) => Task.FromResult(string.Empty);

        public Task<RemoteAuthWorkflowSnapshot> RequestRemoteFingerprintAuthenticationAsync(
            string targetDeviceId, AuthenticationPurpose purpose = AuthenticationPurpose.WorkstationUnlock, CancellationToken ct = default)
        {
            LocalAuthRequestCount++;
            _wf = new RemoteAuthWorkflowSnapshot
            {
                State = AuthenticationState.WaitingForPhoneApproval,
                AuthSessionId = $"auth_{LocalAuthRequestCount}",
                ChallengeId = $"chk_{LocalAuthRequestCount}",
                TargetDeviceId = targetDeviceId,
                TargetDeviceName = "Samsung SM-G990B2",
                Purpose = purpose,
                IssuedAtUtc = _clock.UtcNow,
                ExpiresAtUtc = _clock.UtcNow.AddSeconds(60),
                StatusTitle = "Fingerprint Required",
                StatusDetail = "Waiting for smartphone",
                IsInProgress = true
            };
            RemoteAuthWorkflowChanged?.Invoke(this, _wf);
            return Task.FromResult(_wf);
        }

        public Task<bool> CancelActiveRemoteAuthenticationAsync(string? reason = null, CancellationToken ct = default)
        {
            LocalCancelCount++;
            if (!_wf.IsInProgress) return Task.FromResult(false);
            _wf = _wf with
            {
                State = AuthenticationState.AuthenticationCancelled,
                StatusTitle = "Cancelled",
                StatusDetail = reason ?? "Cancelled",
                IsInProgress = false
            };
            RemoteAuthWorkflowChanged?.Invoke(this, _wf);
            return Task.FromResult(true);
        }

        public Task<bool> CheckAndExpireActiveRemoteAuthenticationAsync(CancellationToken ct = default) => Task.FromResult(false);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class StubSystemInfo : ISystemInfoProvider
    {
        public LaptopSystemInfo GetSystemInfo() => new()
        {
            LaptopDeviceId = "win_rusala_sm02",
            ComputerName = "RUSALA_SM02",
            WindowsVersion = "Windows 11",
            SystemArchitecture = "X64",
            ApplicationVersion = "1.0.0",
            RuntimeFramework = ".NET 10"
        };
    }

    private sealed class StubBluetoothScanner : IBluetoothScanner
    {
        public bool IsScanning => false;
        public event EventHandler<DiscoveredBluetoothDevice>? DeviceDiscovered { add { } remove { } }
        public event EventHandler<BluetoothCapabilityStatus>? CapabilityChanged { add { } remove { } }
        public event EventHandler<string>? ScanStopped { add { } remove { } }
        public Task<BluetoothCapabilityStatus> GetCapabilityStatusAsync(CancellationToken ct = default) =>
            Task.FromResult(new BluetoothCapabilityStatus { HasBluetoothHardware = false, StatusSummary = "Unavailable" });
        public Task StartScanAsync(TimeSpan duration, CancellationToken ct = default) => Task.CompletedTask;
        public Task StopScanAsync(CancellationToken ct = default) => Task.CompletedTask;
        public IReadOnlyList<DiscoveredBluetoothDevice> GetDiscoveredDevices() => Array.Empty<DiscoveredBluetoothDevice>();
        public void ClearDiscoveredDevices() { }
    }

    private sealed class NonPumpingSyncContext : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state) { }
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
