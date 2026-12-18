using System.Net;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging.Abstractions;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Internet;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Service.Workers;
using Xunit;

namespace PhoneKey.Core.Tests;

/// <summary>
/// Phase 07B regression tests verifying exclusive background service connection ownership,
/// duplicate-instance prevention, desktop-to-service ownership handoff, shutdown lock release,
/// service restart reconnection, and HTTP-vs-WebSocket status distinction.
/// </summary>
public sealed class BackgroundServiceOwnershipTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppDataPaths _paths;
    private readonly FakeClock _clock;
    private readonly IntegrityProtectedTrustedDeviceStore _trustedStore;
    private readonly JsonSettingsStore _settingsStore;
    private readonly JsonActivityHistoryStore _activityStore;
    private readonly WindowsDeviceIdentityStore _identityStore;
    private readonly DpapiSessionTokenStore _sessionStore;
    private readonly ChallengeManager _challengeManager;
    private readonly AuthenticationEngine _authEngine;

    public BackgroundServiceOwnershipTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "PhoneKeyTests_SvcOwner_" + Guid.NewGuid().ToString("N"));
        _paths = new AppDataPaths(_tempDir);
        _clock = new FakeClock { UtcNow = DateTimeOffset.UtcNow };
        _trustedStore = new IntegrityProtectedTrustedDeviceStore(_paths);
        _settingsStore = new JsonSettingsStore(_paths);
        _activityStore = new JsonActivityHistoryStore(_paths, _clock);
        _identityStore = new WindowsDeviceIdentityStore(_paths);
        _sessionStore = new DpapiSessionTokenStore(_paths);
        _challengeManager = new ChallengeManager(_clock);
        _authEngine = new AuthenticationEngine(
            _challengeManager,
            _trustedStore,
            new EcdsaP256SignatureVerifier(),
            _clock,
            activityHistory: _activityStore);
    }

    [Fact]
    public async Task BackgroundWorker_AcquiresOwnershipAndAuthenticatesWebSocket_EvenWhenPreferFlagIsFalse()
    {
        // Reproduces exact pre-fix failure condition: PreferBackgroundServiceConnection = false,
        // Desktop app closed (no existing owner).
        await _settingsStore.SaveAsync(new AppSettings
        {
            ServerBaseUrl = "http://127.0.0.1:8443",
            AllowInsecureLoopbackHttp = true,
            PreferBackgroundServiceConnection = false,
            AutoConnectOnStartup = false
        });

        var api = new StubBackendApi(_clock);
        var ws = new StubWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateInternetManager(api, ws, owner);
        using var worker = CreateWorker(manager, owner);

        var nextDelay = await worker.RunSingleCycleAsync(CancellationToken.None);

        Assert.True(owner.HasOwnership);
        Assert.True(manager.CurrentSnapshot.IsConnectionOwner);
        Assert.True(manager.CurrentSnapshot.IsServerReachable);
        Assert.True(manager.CurrentSnapshot.IsWebSocketAuthenticated);
        Assert.Equal(InternetConnectionState.ConnectedAndAuthenticated, manager.CurrentSnapshot.State);
        Assert.Equal(1, ws.ConnectCallCount);
        Assert.NotNull(owner.GetCurrentOwnerSummary());
        Assert.Equal(TimeSpan.FromSeconds(30), nextDelay);
    }

    [Fact]
    public async Task DuplicateBackgroundWorker_CannotStealOwnership_StaysStandbyWithDistinctHttpVsWsStatus()
    {
        await _settingsStore.SaveAsync(new AppSettings
        {
            ServerBaseUrl = "http://127.0.0.1:8443",
            AllowInsecureLoopbackHttp = true
        });

        var api1 = new StubBackendApi(_clock);
        var ws1 = new StubWebSocketClient();
        using var owner1 = new ConnectionOwnershipCoordinator(_paths);
        await using var manager1 = CreateInternetManager(api1, ws1, owner1);
        using var worker1 = CreateWorker(manager1, owner1);

        // Instance #1 acquires ownership and opens the single authenticated WebSocket
        await worker1.RunSingleCycleAsync(CancellationToken.None);
        Assert.True(owner1.HasOwnership);
        Assert.True(manager1.CurrentSnapshot.IsWebSocketAuthenticated);

        // Duplicate Instance #2 starts against the exact same AppDataPaths
        var api2 = new StubBackendApi(_clock);
        var ws2 = new StubWebSocketClient();
        using var owner2 = new ConnectionOwnershipCoordinator(_paths);
        await using var manager2 = CreateInternetManager(api2, ws2, owner2);
        using var worker2 = CreateWorker(manager2, owner2);

        var retryDelay = await worker2.RunSingleCycleAsync(CancellationToken.None);

        // Instance #2 MUST NOT acquire ownership or open a duplicate WebSocket
        Assert.False(owner2.HasOwnership);
        Assert.False(manager2.CurrentSnapshot.IsConnectionOwner);
        Assert.False(manager2.CurrentSnapshot.IsWebSocketAuthenticated);
        Assert.True(manager2.CurrentSnapshot.IsServerReachable); // HTTP health reachable ONLY
        Assert.Equal(InternetConnectionState.ServerConnected, manager2.CurrentSnapshot.State);
        Assert.Equal(0, ws2.ConnectCallCount);
        Assert.InRange(retryDelay.TotalSeconds, 1.0, 30.0);
        Assert.NotNull(owner2.GetCurrentOwnerSummary());
    }

    [Fact]
    public async Task DesktopToServiceOwnershipTransition_ServiceTakesOverCleanlyAfterDesktopReleases()
    {
        await _settingsStore.SaveAsync(new AppSettings
        {
            ServerBaseUrl = "http://127.0.0.1:8443",
            AllowInsecureLoopbackHttp = true
        });

        // Simulate Desktop App holding exclusive connection ownership first
        using var desktopOwner = new ConnectionOwnershipCoordinator(_paths);
        Assert.True(desktopOwner.TryAcquireOwnership());

        var api = new StubBackendApi(_clock);
        var ws = new StubWebSocketClient();
        using var serviceOwner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateInternetManager(api, ws, serviceOwner);
        using var worker = CreateWorker(manager, serviceOwner);

        // While Desktop holds ownership, Service stays in standby
        await worker.RunSingleCycleAsync(CancellationToken.None);
        Assert.False(serviceOwner.HasOwnership);
        Assert.False(manager.CurrentSnapshot.IsWebSocketAuthenticated);
        Assert.Equal(0, ws.ConnectCallCount);

        // Desktop closes / disconnects and releases exclusive ownership
        desktopOwner.ReleaseOwnership();
        Assert.False(desktopOwner.HasOwnership);

        // Next Service cycle acquires ownership and establishes authenticated WebSocket
        await worker.RunSingleCycleAsync(CancellationToken.None);
        Assert.True(serviceOwner.HasOwnership);
        Assert.True(manager.CurrentSnapshot.IsConnectionOwner);
        Assert.True(manager.CurrentSnapshot.IsWebSocketAuthenticated);
        Assert.Equal(1, ws.ConnectCallCount);
    }

    [Fact]
    public async Task BackgroundWorker_ShutdownReleasesOwnership_AndRestartReacquiresAndReconnects()
    {
        await _settingsStore.SaveAsync(new AppSettings
        {
            ServerBaseUrl = "http://127.0.0.1:8443",
            AllowInsecureLoopbackHttp = true
        });

        // First service lifecycle: start -> verify Owner=True + WS authenticated -> graceful stop
        var api1 = new StubBackendApi(_clock);
        var ws1 = new StubWebSocketClient();
        using var owner1 = new ConnectionOwnershipCoordinator(_paths);
        await using var manager1 = CreateInternetManager(api1, ws1, owner1);
        using var worker1 = CreateWorker(manager1, owner1);

        await worker1.StartAsync(CancellationToken.None);
        await WaitUntilAsync(() => manager1.CurrentSnapshot.IsWebSocketAuthenticated && owner1.HasOwnership, TimeSpan.FromSeconds(5));
        string? firstDeviceId = manager1.CurrentSnapshot.WindowsIdentity?.DeviceId;
        Assert.False(string.IsNullOrWhiteSpace(firstDeviceId));

        await worker1.StopAsync(CancellationToken.None);

        // Ownership MUST be released immediately upon shutdown
        Assert.False(owner1.HasOwnership);
        Assert.False(manager1.CurrentSnapshot.IsConnectionOwner);
        Assert.False(manager1.CurrentSnapshot.IsWebSocketAuthenticated);

        // Restarted service lifecycle: immediately re-acquires Owner=True and reuses existing Windows identity
        var api2 = new StubBackendApi(_clock);
        var ws2 = new StubWebSocketClient();
        using var owner2 = new ConnectionOwnershipCoordinator(_paths);
        await using var manager2 = CreateInternetManager(api2, ws2, owner2);
        using var worker2 = CreateWorker(manager2, owner2);

        await worker2.RunSingleCycleAsync(CancellationToken.None);

        Assert.True(owner2.HasOwnership);
        Assert.True(manager2.CurrentSnapshot.IsConnectionOwner);
        Assert.True(manager2.CurrentSnapshot.IsWebSocketAuthenticated);
        Assert.Equal(firstDeviceId, manager2.CurrentSnapshot.WindowsIdentity?.DeviceId);
        Assert.Equal(1, ws2.ConnectCallCount);
    }

    [Fact]
    public async Task BackgroundWorker_WhenBackendUnavailable_ReleasesOwnershipAndRetriesWithBoundedBackoff()
    {
        await _settingsStore.SaveAsync(new AppSettings
        {
            ServerBaseUrl = "http://127.0.0.1:8443",
            AllowInsecureLoopbackHttp = true
        });

        var api = new StubBackendApi(_clock) { SimulateOffline = true };
        var ws = new StubWebSocketClient();
        using var owner = new ConnectionOwnershipCoordinator(_paths);
        await using var manager = CreateInternetManager(api, ws, owner);
        using var worker = CreateWorker(manager, owner);

        // Attempt 1: Backend down -> ownership released, bounded retry scheduled
        var retry1 = await worker.RunSingleCycleAsync(CancellationToken.None);
        Assert.False(owner.HasOwnership);
        Assert.False(manager.CurrentSnapshot.IsServerReachable);
        Assert.False(manager.CurrentSnapshot.IsWebSocketAuthenticated);
        Assert.Equal(InternetConnectionState.ServerUnavailable, manager.CurrentSnapshot.State);
        Assert.InRange(retry1.TotalSeconds, 1.5, 30.0);

        // Backend recovers -> next cycle automatically acquires ownership & connects WebSocket
        api.SimulateOffline = false;
        var retryAfterRecovery = await worker.RunSingleCycleAsync(CancellationToken.None);

        Assert.True(owner.HasOwnership);
        Assert.True(manager.CurrentSnapshot.IsServerReachable);
        Assert.True(manager.CurrentSnapshot.IsWebSocketAuthenticated);
        Assert.Equal(InternetConnectionState.ConnectedAndAuthenticated, manager.CurrentSnapshot.State);
        Assert.Equal(TimeSpan.FromSeconds(30), retryAfterRecovery);
    }

    private InternetConnectionManager CreateInternetManager(
        IBackendApiClient api,
        IPhoneKeyWebSocketClient ws,
        IConnectionOwnershipCoordinator owner) =>
        new(
            settingsStore: _settingsStore,
            systemInfoProvider: new StubSysInfo(),
            identityStore: _identityStore,
            sessionStore: _sessionStore,
            apiClient: api,
            wsClient: ws,
            trustedDeviceStore: _trustedStore,
            authEngine: _authEngine,
            activityHistory: _activityStore,
            ownershipCoordinator: owner,
            clock: _clock);

    private PhoneKeyBackgroundWorker CreateWorker(
        IInternetConnectionManager manager,
        IConnectionOwnershipCoordinator owner) =>
        new(
            NullLogger<PhoneKeyBackgroundWorker>.Instance,
            new StubSysInfo(),
            new StubScanner(),
            _trustedStore,
            _settingsStore,
            _challengeManager,
            _activityStore,
            manager,
            owner);

    private static async Task WaitUntilAsync(Func<bool> predicate, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (!predicate())
        {
            if (DateTimeOffset.UtcNow >= deadline)
            {
                throw new TimeoutException("Condition was not met within the expected timeout.");
            }
            await Task.Delay(50);
        }
    }

    private sealed class StubSysInfo : ISystemInfoProvider
    {
        public LaptopSystemInfo GetSystemInfo() => new()
        {
            LaptopDeviceId = "win_svc_test",
            ComputerName = "RUSALA_SM02",
            WindowsVersion = "Windows 11",
            SystemArchitecture = "X64",
            ApplicationVersion = "1.0.0",
            RuntimeFramework = ".NET 10"
        };
    }

    private sealed class StubScanner : IBluetoothScanner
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

    private sealed class StubBackendApi : IBackendApiClient
    {
        private readonly FakeClock _clock;
        public bool SimulateOffline { get; set; }

        public StubBackendApi(FakeClock clock) => _clock = clock;

        public Task<ServerHealthStatus> GetHealthAsync(Uri baseUri, TimeSpan timeout, CancellationToken ct = default)
        {
            if (SimulateOffline) throw new HttpRequestException("Simulated server offline.");
            return Task.FromResult(new ServerHealthStatus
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
        }

        public Task<DeviceRegistrationApiResult> RegisterWindowsDeviceAsync(
            Uri baseUri, string ownerKey, string? ownerDisplayName, string deviceId, string displayName,
            string publicKeySpkiBase64, string timestampUtcIso, string nonceBase64,
            string proofOfPossessionSignatureBase64, TimeSpan timeout, CancellationToken ct = default, string? enrollmentToken = null)
        {
            if (SimulateOffline) throw new HttpRequestException("Simulated server offline.");
            return Task.FromResult(new DeviceRegistrationApiResult
            {
                Device = new ServerDeviceSummary
                {
                    DeviceId = deviceId,
                    DisplayName = displayName,
                    DeviceType = "WINDOWS",
                    PublicKeyAlgorithm = "EC-P256",
                    PublicKeyFormat = "X.509-SPKI-DER",
                    PublicKeyFingerprint = "AA:BB:CC",
                    IsEnabled = true,
                    RegisteredAtUtc = _clock.UtcNow
                },
                Session = new IssuedDeviceSession
                {
                    SessionId = "sess_svc_01",
                    SessionToken = "pks_service_test_session_token_000001",
                    ExpiresAtUtc = _clock.UtcNow.AddHours(1),
                    ServerUrl = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/')
                }
            });
        }

        public Task<SessionLoginChallenge> RequestSessionLoginChallengeAsync(Uri baseUri, string deviceId, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult(new SessionLoginChallenge
            {
                NonceId = "n_01",
                NonceBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
                ExpiresAtUtc = _clock.UtcNow.AddMinutes(2)
            });

        public Task<IssuedDeviceSession> VerifySessionLoginAsync(
            Uri baseUri, string deviceId, string nonceId, string proofOfPossessionSignatureBase64,
            TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult(new IssuedDeviceSession
            {
                SessionId = "sess_svc_02",
                SessionToken = "pks_service_test_session_token_000002",
                ExpiresAtUtc = _clock.UtcNow.AddHours(1),
                ServerUrl = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/')
            });

        public Task<IssuedDeviceSession> RotateSessionAsync(Uri baseUri, string accessToken, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult(new IssuedDeviceSession
            {
                SessionId = "sess_svc_rot",
                SessionToken = "pks_service_test_session_token_rot01",
                ExpiresAtUtc = _clock.UtcNow.AddHours(1),
                ServerUrl = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/')
            });

        public Task RevokeCurrentSessionAsync(Uri baseUri, string accessToken, TimeSpan timeout, CancellationToken ct = default) => Task.CompletedTask;
        public Task<IReadOnlyList<ServerDeviceSummary>> ListDevicesAsync(Uri baseUri, string accessToken, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<ServerDeviceSummary>>(Array.Empty<ServerDeviceSummary>());
        public Task<ServerDeviceSummary> UpdateDeviceAsync(Uri baseUri, string accessToken, string deviceId, string? displayName, bool? isEnabled, TimeSpan timeout, CancellationToken ct = default) =>
            throw new NotImplementedException();
        public Task<DateTimeOffset> RevokeDeviceAsync(Uri baseUri, string accessToken, string deviceId, string? reason, TimeSpan timeout, CancellationToken ct = default) =>
            Task.FromResult(_clock.UtcNow);
        public Task<PairingSessionInfo> CreatePairingSessionAsync(Uri baseUri, string accessToken, int? expiresInSeconds, TimeSpan timeout, CancellationToken ct = default) =>
            throw new NotImplementedException();
        public Task<PairingConfirmationResult> ConfirmPairingSessionAsync(Uri baseUri, string accessToken, string pairingId, string androidDeviceId, string androidPublicKeyFingerprint, string windowsApprovalSignatureBase64, TimeSpan timeout, CancellationToken ct = default) =>
            throw new NotImplementedException();
        public Task CancelPairingSessionAsync(Uri baseUri, string accessToken, string pairingId, TimeSpan timeout, CancellationToken ct = default) => Task.CompletedTask;
        public Task<RemoteAuthSessionStatus> GetAuthSessionStatusAsync(Uri baseUri, string bearerToken, string authSessionId, TimeSpan timeout, CancellationToken ct = default) =>
            throw new NotImplementedException();
    }

    private sealed class StubWebSocketClient : IPhoneKeyWebSocketClient
    {
        public int ConnectCallCount { get; private set; }
        public bool IsConnected { get; private set; }
        public bool IsAuthenticated { get; private set; }
        public DateTimeOffset? LastActivityUtc => DateTimeOffset.UtcNow;

        public event EventHandler<WebSocketAuthAckEvent>? Authenticated { add { } remove { } }
        public event EventHandler<DeviceOnlineStatusEvent>? DeviceStatusReceived { add { } remove { } }
        public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived { add { } remove { } }
        public event EventHandler<RemoteAuthRequestEvent>? AuthSessionRequested { add { } remove { } }
        public event EventHandler<RemoteAuthResponseEvent>? AuthResponseReceived { add { } remove { } }
        public event EventHandler<RemoteAuthLifecycleEvent>? AuthLifecycleReceived { add { } remove { } }
        public event EventHandler<WebSocketServerErrorEvent>? ServerErrorReceived { add { } remove { } }
        public event EventHandler<string>? Disconnected { add { } remove { } }

        public Task<WebSocketAuthAckEvent> ConnectAndAuthenticateAsync(Uri webSocketUri, string sessionToken, TimeSpan connectTimeout, CancellationToken ct = default)
        {
            ConnectCallCount++;
            IsConnected = true;
            IsAuthenticated = true;
            return Task.FromResult(new WebSocketAuthAckEvent
            {
                DeviceId = "win_svc_test",
                DisplayName = "RUSALA_SM02",
                DeviceType = "WINDOWS",
                PairedDeviceIds = ["and_s21fe"],
                OnlinePairedDeviceIds = ["and_s21fe"]
            });
        }

        public Task SendAuthChallengeAsync(string authSessionId, AuthenticationChallenge challenge, string correlationId, CancellationToken ct = default) => Task.CompletedTask;
        public Task SendAuthVerificationResultAsync(string authSessionId, bool verified, string status, string message, string correlationId, CancellationToken ct = default) => Task.CompletedTask;
        public Task SendAuthCancelAsync(string authSessionId, string? reason, string correlationId, CancellationToken ct = default) => Task.CompletedTask;

        public Task DisconnectAsync(string reason = "Client disconnecting", CancellationToken ct = default)
        {
            IsConnected = false;
            IsAuthenticated = false;
            return Task.CompletedTask;
        }

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
