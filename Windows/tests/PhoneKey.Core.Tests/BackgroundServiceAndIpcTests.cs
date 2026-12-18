using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Ipc;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;
using Xunit;

namespace PhoneKey.Core.Tests;

/// <summary>
/// Stage C, E, F &amp; G automated security tests for the background authentication service,
/// ACL-hardened Named Pipe IPC, session/account binding, replay protection, disconnect/cancel/timeout
/// handling, and read-only Windows integration diagnostics.
/// </summary>
public sealed class BackgroundServiceAndIpcTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppDataPaths _paths;
    private readonly FakeClock _clock;
    private readonly IntegrityProtectedTrustedDeviceStore _trustedStore;
    private readonly JsonSettingsStore _settingsStore;
    private readonly JsonActivityHistoryStore _activityStore;
    private readonly ChallengeManager _challengeManager;
    private readonly DeviceRegistrationService _registrationService;
    private readonly StubSystemInfoProvider _systemInfo;
    private readonly StubBluetoothScanner _scanner;

    public BackgroundServiceAndIpcTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "PhoneKeyTests_BgIpc_" + Guid.NewGuid().ToString("N"));
        _paths = new AppDataPaths(_tempDir);
        _clock = new FakeClock { UtcNow = DateTimeOffset.UtcNow };
        _trustedStore = new IntegrityProtectedTrustedDeviceStore(_paths);
        _settingsStore = new JsonSettingsStore(_paths);
        _activityStore = new JsonActivityHistoryStore(_paths, _clock);
        _challengeManager = new ChallengeManager(_clock);
        _registrationService = new DeviceRegistrationService(_trustedStore, _clock, _activityStore);
        _systemInfo = new StubSystemInfoProvider();
        _scanner = new StubBluetoothScanner();
    }

    [Fact]
    public void IpcCallerAuthorizer_AllowsAuthorizedCallers_AndRejectsUntrustedOrProhibitedCommands()
    {
        var authorizer = new IpcCallerAuthorizer(new[] { "LogonUI.exe", "PhoneKey.exe" });

        var systemCaller = new IpcCallerIdentity
        {
            AccountSid = "S-1-5-18",
            AccountName = @"NT AUTHORITY\SYSTEM",
            ProcessId = 800,
            SessionId = 1,
            IsLocalSystem = true,
            ExecutablePath = @"C:\Windows\System32\LogonUI.exe"
        };

        var untrustedUser = new IpcCallerIdentity
        {
            AccountSid = "S-1-5-21-999-888-777-1099",
            AccountName = @"LOCAL\OtherUser",
            ProcessId = 4321,
            SessionId = 2,
            IsAuthorizedOwner = false
        };

        var anonymousCaller = new IpcCallerIdentity
        {
            AccountSid = "S-1-5-7",
            AccountName = "ANONYMOUS LOGON",
            ProcessId = 4444,
            SessionId = 0,
            IsAuthorizedOwner = true // Even if misflagged, S-1-5-7 must be denied
        };

        var wrongExeCaller = systemCaller with { ExecutablePath = @"C:\Temp\untrusted_tool.exe" };

        Assert.True(authorizer.Authorize(systemCaller, PhoneKeyIpcConstants.CmdGetStatus).Allowed);
        Assert.True(authorizer.Authorize(systemCaller, PhoneKeyIpcConstants.CmdRequestAuth).Allowed);
        Assert.True(authorizer.Authorize(systemCaller, PhoneKeyIpcConstants.CmdGetAuthStatus).Allowed);
        Assert.True(authorizer.Authorize(systemCaller, PhoneKeyIpcConstants.CmdCancelAuth).Allowed);

        // Prohibited generic unlock or credential commands MUST be blocked
        var unlockAttempt = authorizer.Authorize(systemCaller, "UNLOCK_WINDOWS");
        Assert.False(unlockAttempt.Allowed);
        Assert.Equal("UNSUPPORTED_OR_PROHIBITED_COMMAND", unlockAttempt.ErrorCode);

        var pwdAttempt = authorizer.Authorize(systemCaller, "GET_PASSWORD");
        Assert.False(pwdAttempt.Allowed);

        // Untrusted local user & anonymous caller MUST be blocked
        Assert.False(authorizer.Authorize(untrustedUser, PhoneKeyIpcConstants.CmdGetStatus).Allowed);
        Assert.False(authorizer.Authorize(untrustedUser, PhoneKeyIpcConstants.CmdRequestAuth).Allowed);
        Assert.False(authorizer.Authorize(anonymousCaller, PhoneKeyIpcConstants.CmdGetStatus).Allowed);

        // Non-allowlisted executable blocked from auth commands
        var exeDeny = authorizer.Authorize(wrongExeCaller, PhoneKeyIpcConstants.CmdRequestAuth);
        Assert.False(exeDeny.Allowed);
        Assert.Equal("UNAUTHORIZED_CALLER_EXECUTABLE", exeDeny.ErrorCode);
    }

    [Fact]
    public void SecureNamedPipeIpcServer_HardenedDaclDeniesNetworkAndAnonymous_AndExcludesEveryone()
    {
        var internet = new FakeInternetManager(_clock);
        using var coordinator = CreateCoordinator(internet);
        var server = new SecureNamedPipeIpcServer(coordinator, pipeName: "PhoneKey.TestAcl." + Guid.NewGuid().ToString("N"));

        var security = server.BuildHardenedPipeSecurity();
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
            .Cast<PipeAccessRule>()
            .ToList();

        var networkSid = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
        var anonSid = new SecurityIdentifier(WellKnownSidType.AnonymousSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var everyoneSid = new SecurityIdentifier(WellKnownSidType.WorldSid, null);
        var authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);

        Assert.Contains(rules, r => r.IdentityReference.Equals(networkSid) && r.AccessControlType == AccessControlType.Deny);
        Assert.Contains(rules, r => r.IdentityReference.Equals(anonSid) && r.AccessControlType == AccessControlType.Deny);
        Assert.Contains(rules, r => r.IdentityReference.Equals(systemSid) && r.AccessControlType == AccessControlType.Allow);
        Assert.DoesNotContain(rules, r => r.IdentityReference.Equals(everyoneSid));
        Assert.DoesNotContain(rules, r => r.IdentityReference.Equals(authUsersSid));
    }

    [Fact]
    public async Task BackgroundCoordinator_SessionAccountNonceBinding_BlocksCrossSessionAndImpersonation()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var phone = await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_bound_s21fe", "Samsung SM-G990B2", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));

        var internet = new FakeInternetManager(_clock);
        internet.SetAuthenticatedWithOnlinePhone("win_rusala_sm02", phone.DeviceId);

        using var coordinator = CreateCoordinator(internet);

        var logonUiCaller = new IpcCallerIdentity
        {
            AccountSid = "S-1-5-18",
            ProcessId = 900,
            SessionId = 1,
            IsLocalSystem = true
        };

        const string ownerSid = "S-1-5-21-3910481959-1123660918-2427202263-1001";
        const string nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

        // 1. Issue session-bound request for Session 1 + Owner SID + Nonce
        var reqResp = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdRequestAuth,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = nonce,
            TargetSmartphoneDeviceId = phone.DeviceId,
            Purpose = "WORKSTATION_UNLOCK"
        }, logonUiCaller);

        Assert.True(reqResp.Ok);
        Assert.NotNull(reqResp.AuthSession);
        Assert.False(reqResp.AuthSession!.WindowsUnlockAuthorized);
        string requestId = reqResp.AuthSession.RequestId;

        // 2. Cross-session poll (Session 2) -> BLOCKED
        var wrongSession = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdGetAuthStatus,
            RequestId = requestId,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 2,
            SessionBindingNonce = nonce
        }, logonUiCaller);
        Assert.False(wrongSession.Ok);
        Assert.Equal("SESSION_BINDING_MISMATCH", wrongSession.ErrorCode);

        // 3. Cross-account poll (different SID) -> BLOCKED
        var wrongAccount = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdGetAuthStatus,
            RequestId = requestId,
            WindowsAccountSid = "S-1-5-21-3910481959-1123660918-2427202263-1002",
            WindowsSessionId = 1,
            SessionBindingNonce = nonce
        }, logonUiCaller);
        Assert.False(wrongAccount.Ok);
        Assert.Equal("SESSION_BINDING_MISMATCH", wrongAccount.ErrorCode);

        // 4. Wrong binding nonce -> BLOCKED
        var wrongNonce = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdGetAuthStatus,
            RequestId = requestId,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = "ffffffffffffffffffffffffffffffff"
        }, logonUiCaller);
        Assert.False(wrongNonce.Ok);
        Assert.Equal("SESSION_BINDING_MISMATCH", wrongNonce.ErrorCode);

        // 5. Non-SYSTEM user trying to request auth for another SID -> BLOCKED
        var nonSystemCaller = new IpcCallerIdentity
        {
            AccountSid = ownerSid,
            ProcessId = 1234,
            SessionId = 1,
            IsAuthorizedOwner = true
        };
        var impersonationAttempt = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdRequestAuth,
            WindowsAccountSid = "S-1-5-21-999-999-999-500",
            WindowsSessionId = 1,
            SessionBindingNonce = "fresh_nonce_000000000000000001"
        }, nonSystemCaller);
        Assert.False(impersonationAttempt.Ok);
        Assert.Equal("ACCOUNT_IMPERSONATION_BLOCKED", impersonationAttempt.ErrorCode);

        // 6. Simulate real cryptographic verification -> IsSignatureVerified=true, WindowsUnlockAuthorized STILL false!
        internet.SimulateVerified();
        var verifiedStatus = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdGetAuthStatus,
            RequestId = requestId,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = nonce
        }, logonUiCaller);

        Assert.True(verifiedStatus.Ok);
        Assert.True(verifiedStatus.AuthSession!.IsSignatureVerified);
        Assert.False(verifiedStatus.AuthSession.WindowsUnlockAuthorized);
        Assert.True(verifiedStatus.AuthSession.IsTerminal);

        // 7. Reusing the exact same SessionBindingNonce for a new request -> BLOCKED (replay protection)
        var nonceReplay = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdRequestAuth,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = nonce
        }, logonUiCaller);
        Assert.False(nonceReplay.Ok);
        Assert.Equal("BINDING_NONCE_REPLAYED", nonceReplay.ErrorCode);
    }

    [Fact]
    public async Task BackgroundCoordinator_BlocksSimulator_HandlesCancel_Timeout_AndDisconnection()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var phone = await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_lifecycle_phone", "Samsung SM-G990B2", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));

        var internet = new FakeInternetManager(_clock);
        internet.SetAuthenticatedWithOnlinePhone("win_rusala_sm02", phone.DeviceId);

        using var coordinator = CreateCoordinator(internet);
        var caller = new IpcCallerIdentity { AccountSid = "S-1-5-18", ProcessId = 700, SessionId = 1, IsLocalSystem = true };
        const string ownerSid = "S-1-5-21-100-200-300-1001";

        // 1. Simulator purpose strictly blocked
        var simResp = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdRequestAuth,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = "nonce_sim_block_000000000001",
            Purpose = "DEVELOPMENT_SIMULATION"
        }, caller);
        Assert.False(simResp.Ok);
        Assert.Equal("SIMULATOR_PROHIBITED", simResp.ErrorCode);

        // 2. Request + Cancel
        var req1 = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdRequestAuth,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = "nonce_cancel_test_0000000002"
        }, caller);
        Assert.True(req1.Ok);

        var cancelResp = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdCancelAuth,
            RequestId = req1.AuthSession!.RequestId,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = "nonce_cancel_test_0000000002",
            CancelReason = "User cancelled"
        }, caller);
        Assert.True(cancelResp.Ok);
        Assert.Equal(AuthenticationState.AuthenticationCancelled.ToString(), cancelResp.AuthSession!.State);
        Assert.True(cancelResp.AuthSession.IsTerminal);

        // 3. Request + Timeout expiration
        var req2 = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdRequestAuth,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = "nonce_timeout_test_000000003"
        }, caller);
        Assert.True(req2.Ok);

        _clock.UtcNow = _clock.UtcNow.AddSeconds(75);
        var expiredStatus = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdGetAuthStatus,
            RequestId = req2.AuthSession!.RequestId,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = "nonce_timeout_test_000000003"
        }, caller);
        Assert.True(expiredStatus.Ok);
        Assert.Equal(AuthenticationState.AuthenticationExpired.ToString(), expiredStatus.AuthSession!.State);
        Assert.False(expiredStatus.AuthSession.IsInProgress);

        // 4. Request + Service/Backend disconnection mid-request
        var req3 = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdRequestAuth,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = "nonce_disconnect_test_000004"
        }, caller);
        Assert.True(req3.Ok);

        internet.SimulateBackendDisconnect();
        var disconnectedStatus = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdGetAuthStatus,
            RequestId = req3.AuthSession!.RequestId,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = "nonce_disconnect_test_000004"
        }, caller);
        Assert.True(disconnectedStatus.Ok);
        Assert.Equal(AuthenticationState.ConnectionLost.ToString(), disconnectedStatus.AuthSession!.State);

        // 5. Smartphone goes offline -> new request fails closed
        internet.SetSmartphoneOffline();
        var offlineReq = await coordinator.HandleRequestAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = PhoneKeyIpcConstants.CmdRequestAuth,
            WindowsAccountSid = ownerSid,
            WindowsSessionId = 1,
            SessionBindingNonce = "nonce_offline_phone_00000005"
        }, caller);
        Assert.False(offlineReq.Ok);
        Assert.Equal("PREREQUISITES_NOT_MET", offlineReq.ErrorCode);
    }

    [Fact]
    public async Task SecureNamedPipeIpc_EndToEndOverRealPipe_EnforcesProtocolAndCleanShutdown()
    {
        var internet = new FakeInternetManager(_clock);
        using var coordinator = CreateCoordinator(internet);

        string pipeName = "PhoneKey.TestPipe." + Guid.NewGuid().ToString("N");
        var server = new SecureNamedPipeIpcServer(coordinator, pipeName: pipeName);
        var client = new SecureNamedPipeIpcClient(pipeName);

        using var cts = new CancellationTokenSource();
        var serverTask = Task.Run(() => server.RunLoopAsync(cts.Token));

        // Wait briefly for pipe creation
        await Task.Delay(120);

        // 1. Authorized owner GET_STATUS over real Windows Named Pipe succeeds
        var status = await client.TryGetServiceStatusAsync(timeoutMs: 2500);
        Assert.NotNull(status);
        Assert.True(status!.ServiceRunning);
        Assert.False(status.WindowsUnlockImplemented);
        Assert.False(status.WindowsUnlockAuthority);

        // 2. Prohibited UNLOCK_WINDOWS command over real Named Pipe is rejected fail-closed
        var prohibited = await client.SendAsync(new IpcRequestEnvelope
        {
            ProtocolVersion = 1,
            Command = "UNLOCK_WINDOWS"
        }, timeoutMs: 2500);
        Assert.NotNull(prohibited);
        Assert.False(prohibited!.Ok);
        Assert.Equal("UNSUPPORTED_OR_PROHIBITED_COMMAND", prohibited.ErrorCode);

        // 3. Oversized payload (> 4096 bytes) rejected fail-closed
        string oversized = "{\"protocolVersion\":1,\"command\":\"GET_STATUS\",\"cancelReason\":\"" + new string('A', 5000) + "\"}";
        var oversizedResp = await client.SendRawAsync(oversized, timeoutMs: 2500);
        Assert.NotNull(oversizedResp);
        Assert.False(oversizedResp!.Ok);
        Assert.Equal("OVERSIZED_MESSAGE", oversizedResp.ErrorCode);

        // 4. Clean lifecycle shutdown
        cts.Cancel();
        await Task.WhenAny(serverTask, Task.Delay(2000));
        Assert.True(serverTask.IsCompleted);
    }

    [Fact]
    public async Task WindowsIntegrationDiagnostics_ReportsTruthfulStatus_PreservesProviders_NeverClaimsUnlockReady()
    {
        var ipcClient = new SecureNamedPipeIpcClient("PhoneKey.NonExistentPipe." + Guid.NewGuid().ToString("N"));
        var diag = new WindowsIntegrationDiagnosticsService(ipcClient);

        var snap = await diag.GetIntegrationStatusAsync();

        Assert.False(snap.WindowsUnlockReady);
        Assert.False(snap.PrototypeRegisteredOnHost);
        Assert.False(snap.BackgroundServiceReachable);
        Assert.True(snap.StandardCredentialProviderCount > 0);
        Assert.DoesNotContain("Windows Unlock Ready", snap.WindowsAuthenticationIntegration, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Windows Unlock Ready", snap.CredentialProviderStatus, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Unregistered", snap.CredentialProviderStatus, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Preserved", snap.RecoveryReadiness, StringComparison.OrdinalIgnoreCase);
    }

    private BackgroundAuthenticationCoordinator CreateCoordinator(FakeInternetManager internet) =>
        new(
            new IpcCallerAuthorizer(),
            internet,
            _trustedStore,
            _settingsStore,
            _scanner,
            _challengeManager,
            new AuthenticationEngine(_challengeManager, _trustedStore, new EcdsaP256SignatureVerifier(), _clock, activityHistory: _activityStore),
            _systemInfo,
            _activityStore,
            _clock);

    private sealed class StubSystemInfoProvider : ISystemInfoProvider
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
            Task.FromResult(new BluetoothCapabilityStatus
            {
                HasBluetoothHardware = false,
                IsBluetoothEnabled = false,
                IsLowEnergySupported = false,
                StatusSummary = "Bluetooth unavailable"
            });
        public Task StartScanAsync(TimeSpan duration, CancellationToken ct = default) => Task.CompletedTask;
        public Task StopScanAsync(CancellationToken ct = default) => Task.CompletedTask;
        public IReadOnlyList<DiscoveredBluetoothDevice> GetDiscoveredDevices() => Array.Empty<DiscoveredBluetoothDevice>();
        public void ClearDiscoveredDevices() { }
    }

    private sealed class FakeInternetManager : IInternetConnectionManager
    {
        private readonly FakeClock _clock;
        private InternetConnectionSnapshot _snap = new();
        private RemoteAuthWorkflowSnapshot _wf = new();
        private int _seq;

        public FakeInternetManager(FakeClock clock) => _clock = clock;

        public InternetConnectionSnapshot CurrentSnapshot => _snap;
        public RemoteAuthWorkflowSnapshot CurrentRemoteAuthWorkflow => _wf;
        public bool HasActiveRemoteAuthentication => _wf.IsInProgress;

        public event EventHandler<InternetConnectionSnapshot>? SnapshotChanged;
        public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived { add { } remove { } }
        public event EventHandler<DeviceOnlineStatusEvent>? PairedDeviceStatusChanged { add { } remove { } }
        public event EventHandler<VerificationOutcome>? RemoteAuthenticationCompleted { add { } remove { } }
        public event EventHandler<RemoteAuthWorkflowSnapshot>? RemoteAuthWorkflowChanged;

        public void SetAuthenticatedWithOnlinePhone(string winId, string phoneId)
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
                WindowsIdentity = MakeWinIdentity(winId),
                PairedSmartphoneIds = [phoneId],
                OnlinePairedSmartphoneIds = [phoneId]
            };
            SnapshotChanged?.Invoke(this, _snap);
        }

        public void SetSmartphoneOffline()
        {
            _snap = _snap with { OnlinePairedSmartphoneIds = Array.Empty<string>() };
            SnapshotChanged?.Invoke(this, _snap);
        }

        public void SimulateVerified()
        {
            _wf = _wf with
            {
                State = AuthenticationState.AuthorizationVerified,
                StatusTitle = "Authentication Verified",
                StatusDetail = VerificationOutcome.VerifiedUnlockPendingMessage,
                IsInProgress = false,
                LastOutcome = new VerificationOutcome
                {
                    Status = VerificationStatus.Verified,
                    Message = VerificationOutcome.VerifiedUnlockPendingMessage,
                    ChallengeId = _wf.ChallengeId,
                    SmartphoneDeviceId = _wf.TargetDeviceId,
                    EvaluatedAtUtc = _clock.UtcNow,
                    IsSimulationOnly = false
                }
            };
            RemoteAuthWorkflowChanged?.Invoke(this, _wf);
        }

        public void SimulateBackendDisconnect()
        {
            _snap = _snap with
            {
                State = InternetConnectionState.Disconnected,
                IsWebSocketConnected = false,
                IsWebSocketAuthenticated = false,
                OnlinePairedSmartphoneIds = Array.Empty<string>()
            };
            SnapshotChanged?.Invoke(this, _snap);

            if (_wf.IsInProgress)
            {
                _wf = _wf with
                {
                    State = AuthenticationState.ConnectionLost,
                    StatusTitle = "Connection Lost",
                    StatusDetail = "Backend relay disconnected during challenge.",
                    IsInProgress = false
                };
                RemoteAuthWorkflowChanged?.Invoke(this, _wf);
            }
        }

        public Task<ServerHealthStatus?> TestServerConnectionAsync(CancellationToken ct = default) => Task.FromResult<ServerHealthStatus?>(null);
        public Task<WindowsDeviceIdentityInfo> EnsureRegisteredAsync(CancellationToken ct = default) =>
            Task.FromResult(_snap.WindowsIdentity ?? MakeWinIdentity("win_rusala_sm02"));
        public Task<InternetConnectionSnapshot> ConnectAsync(CancellationToken ct = default) => Task.FromResult(_snap);
        public Task DisconnectAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<ServerDeviceSummary>> RefreshServerDevicesAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ServerDeviceSummary>>(Array.Empty<ServerDeviceSummary>());
        public Task<ServerDeviceSummary> RenameServerDeviceAsync(string targetDeviceId, string newName, CancellationToken ct = default) =>
            Task.FromResult(MakeServerSummary(targetDeviceId, newName, true));
        public Task<ServerDeviceSummary> SetServerDeviceEnabledAsync(string targetDeviceId, bool enabled, CancellationToken ct = default) =>
            Task.FromResult(MakeServerSummary(targetDeviceId, "Device", enabled));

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

        private static ServerDeviceSummary MakeServerSummary(string id, string name, bool enabled) => new()
        {
            DeviceId = id,
            DisplayName = name,
            DeviceType = "ANDROID",
            PublicKeyAlgorithm = PhoneKeyProtocolConstants.SupportedPublicKeyAlgorithm,
            PublicKeyFormat = PhoneKeyProtocolConstants.SupportedPublicKeyFormat,
            PublicKeyFingerprint = "AA:BB:CC:DD",
            IsEnabled = enabled
        };
        public Task RevokeServerDeviceAsync(string targetDeviceId, string? reason = null, CancellationToken ct = default) => Task.CompletedTask;
        public Task<bool> RotateSessionAsync(CancellationToken ct = default) => Task.FromResult(true);
        public Task<string> GetValidAccessTokenAsync(CancellationToken ct = default) => Task.FromResult(string.Empty);

        public Task<RemoteAuthWorkflowSnapshot> RequestRemoteFingerprintAuthenticationAsync(
            string targetDeviceId,
            AuthenticationPurpose purpose = AuthenticationPurpose.WorkstationUnlock,
            CancellationToken ct = default)
        {
            _seq++;
            var now = _clock.UtcNow;
            _wf = new RemoteAuthWorkflowSnapshot
            {
                State = AuthenticationState.WaitingForPhoneApproval,
                AuthSessionId = $"auth_fake_{_seq}",
                ChallengeId = $"ch_fake_{_seq}",
                TargetDeviceId = targetDeviceId,
                TargetDeviceName = "Samsung SM-G990B2",
                Purpose = purpose,
                IssuedAtUtc = now,
                ExpiresAtUtc = now.AddSeconds(60),
                StatusTitle = "Fingerprint Required",
                StatusDetail = "Waiting for smartphone biometric signature...",
                IsInProgress = true
            };
            RemoteAuthWorkflowChanged?.Invoke(this, _wf);
            return Task.FromResult(_wf);
        }

        public Task<bool> CancelActiveRemoteAuthenticationAsync(string? reason = null, CancellationToken ct = default)
        {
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

        public Task<bool> CheckAndExpireActiveRemoteAuthenticationAsync(CancellationToken ct = default)
        {
            if (_wf.IsInProgress && _wf.ExpiresAtUtc is { } exp && _clock.UtcNow >= exp)
            {
                _wf = _wf with
                {
                    State = AuthenticationState.AuthenticationExpired,
                    StatusTitle = "Challenge Expired",
                    StatusDetail = "Challenge expired prior to smartphone response.",
                    IsInProgress = false
                };
                RemoteAuthWorkflowChanged?.Invoke(this, _wf);
                return Task.FromResult(true);
            }
            return Task.FromResult(false);
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
