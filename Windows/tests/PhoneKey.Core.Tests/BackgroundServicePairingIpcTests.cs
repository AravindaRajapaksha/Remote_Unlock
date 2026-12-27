using System.Security.Cryptography;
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
/// Comprehensive automated regression tests for Phase 08B secure Background Service Mode
/// QR pairing coordination over ACL-hardened local Named Pipe IPC.
///
/// Covers all 14 required scenarios:
/// - Pairing session creation in Background Service Mode
/// - Exclusive WebSocket ownership preservation (Desktop never opens a competing WS)
/// - Pairing claim forwarding (PAIRING_CLAIM_RECEIVED -> IPC -> DesktopServiceBridge)
/// - Pending pairing state recovery after Desktop application restart
/// - Explicit user approval with PairingId + DeviceId + Fingerprint binding
/// - Explicit user rejection &amp; pairing cancellation
/// - Pairing expiration &amp; stale claim rejection
/// - Duplicate claim idempotency &amp; conflicting claim blocking
/// - Replay prevention on consumed/cancelled pairing sessions
/// - Unauthorized IPC caller &amp; missing/mismatched binding rejection
/// - Background service connection loss (fail-closed)
/// - Preservation of pre-existing offline trusted smartphones
/// </summary>
public sealed class BackgroundServicePairingIpcTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppDataPaths _paths;
    private readonly MutableClock _clock;
    private readonly IntegrityProtectedTrustedDeviceStore _trustedStore;
    private readonly JsonSettingsStore _settingsStore;
    private readonly JsonActivityHistoryStore _activityHistory;
    private readonly DeviceRegistrationService _registrationService;
    private readonly ChallengeManager _challengeManager;
    private readonly AuthenticationEngine _authEngine;

    public BackgroundServicePairingIpcTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"PhoneKey_PairingIpc_{Guid.NewGuid():N}");
        _paths = new AppDataPaths(_tempDir);
        _clock = new MutableClock(new DateTimeOffset(2026, 12, 27, 8, 0, 0, TimeSpan.Zero));
        _trustedStore = new IntegrityProtectedTrustedDeviceStore(_paths);
        _settingsStore = new JsonSettingsStore(_paths);
        _activityHistory = new JsonActivityHistoryStore(_paths, _clock);
        _registrationService = new DeviceRegistrationService(_trustedStore, _clock, _activityHistory);
        _challengeManager = new ChallengeManager(_clock);
        _authEngine = new AuthenticationEngine(
            _challengeManager,
            _trustedStore,
            new EcdsaP256SignatureVerifier(),
            _clock,
            activityHistory: _activityHistory,
            isSimulationEngine: false,
            requestCooldown: TimeSpan.Zero);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore transient Windows temp cleanup race
        }
    }

    [Fact]
    public async Task BackgroundServiceMode_FullQrPairingFlow_ForwardsClaim_PreservesExistingDevices_AndNeverTakesDesktopWsOwnership()
    {
        var existingOfflinePhoneKey = CreateTestP256Key();
        await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_old_offline_01", "Samsung SM-G990B2 (Old)", existingOfflinePhoneKey.SpkiBase64);

        var newPhoneKey = CreateTestP256Key();
        var env = await CreateServiceAndBridgeHarnessAsync(newPhoneKey);

        // 1. Desktop bridge detects Background Service Mode (exclusive service ownership)
        var initial = await env.Bridge.RefreshAsync();
        Assert.Equal(PhoneKeyOperatingMode.BackgroundServiceMode, initial.OperatingMode);
        Assert.True(initial.IsBackgroundServiceOwner);
        Assert.False(initial.ConnectionSnapshot.IsConnectionOwner);
        Assert.Equal(0, env.DesktopLocalInternet.ConnectCallCount);

        // 2. Desktop initiates QR pairing over IPC -> Service creates QR session without Desktop opening any WS
        var created = await env.Bridge.CreatePairingSessionAsync(180);
        Assert.True(created.HasActiveSession);
        Assert.Equal("pair_ipc_001", created.PairingId);
        Assert.Contains("pair_ipc_001", created.QrPayloadText);
        Assert.False(created.HasPendingClaim);
        Assert.Equal(0, env.DesktopLocalInternet.ConnectCallCount);

        // 3. Backend relays PAIRING_CLAIM_RECEIVED to PhoneKey.Service's exclusive WebSocket
        env.ServiceInternet.EmitPairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = "pair_ipc_001",
            WindowsDeviceId = "win_service_01",
            AndroidDeviceId = "and_new_s21fe_02",
            AndroidDisplayName = "Samsung SM-G990B2",
            AndroidPublicKeySpkiBase64 = newPhoneKey.SpkiBase64,
            AndroidPublicKeyFingerprint = newPhoneKey.Fingerprint
        });

        // 4. DesktopServiceBridge picks up forwarded claim via IPC
        await env.Bridge.RefreshAsync();
        var syncedPairing = env.Bridge.CurrentPairingState;
        Assert.NotNull(syncedPairing);
        Assert.True(syncedPairing!.HasPendingClaim);
        Assert.Equal("and_new_s21fe_02", syncedPairing.PendingAndroidDeviceId);
        Assert.Equal(newPhoneKey.Fingerprint, syncedPairing.PendingAndroidPublicKeyFingerprint);

        // 5. Desktop restarts completely -> brand-new DesktopServiceBridge recovers pending QR & claim from service
        using var restartedDesktopBridge = env.CreateFreshDesktopBridge();
        await restartedDesktopBridge.RefreshAsync();
        var recovered = restartedDesktopBridge.CurrentPairingState;
        Assert.NotNull(recovered);
        Assert.True(recovered!.HasActiveSession);
        Assert.Equal("pair_ipc_001", recovered.PairingId);
        Assert.Contains("pair_ipc_001", recovered.QrPayloadText);
        Assert.True(recovered.HasPendingClaim);
        Assert.Equal("and_new_s21fe_02", recovered.PendingAndroidDeviceId);
        Assert.Equal(newPhoneKey.Fingerprint, recovered.PendingAndroidPublicKeyFingerprint);

        // 6. Explicit approval via restarted desktop bridge pins new device & preserves pre-existing offline phone
        var approved = await restartedDesktopBridge.ApprovePendingPairingClaimAsync(
            "pair_ipc_001", "and_new_s21fe_02", newPhoneKey.Fingerprint);
        Assert.False(approved.HasActiveSession);
        Assert.False(approved.HasPendingClaim);
        Assert.Equal("and_new_s21fe_02", approved.LastCompletedDeviceId);
        Assert.Equal(newPhoneKey.Fingerprint, approved.LastCompletedPublicKeyFingerprint);

        var allTrusted = await _trustedStore.GetAllAsync();
        Assert.Equal(2, allTrusted.Count);
        Assert.Contains(allTrusted, d => d.DeviceId == "and_old_offline_01");
        Assert.Contains(allTrusted, d => d.DeviceId == "and_new_s21fe_02" && d.PublicKey.FingerprintSha256 == newPhoneKey.Fingerprint);
        Assert.True(await _trustedStore.VerifyStoreIntegrityAsync());

        // 7. Replaying approval or replaying PAIRING_CLAIM_RECEIVED for consumed pairing ID MUST fail closed
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            restartedDesktopBridge.ApprovePendingPairingClaimAsync(
                "pair_ipc_001", "and_new_s21fe_02", newPhoneKey.Fingerprint));

        env.ServiceInternet.EmitPairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = "pair_ipc_001",
            WindowsDeviceId = "win_service_01",
            AndroidDeviceId = "and_new_s21fe_02",
            AndroidDisplayName = "Samsung SM-G990B2",
            AndroidPublicKeySpkiBase64 = newPhoneKey.SpkiBase64,
            AndroidPublicKeyFingerprint = newPhoneKey.Fingerprint
        });
        Assert.Null(env.ServicePairing.PendingClaim);
        Assert.Equal(0, env.DesktopLocalInternet.ConnectCallCount);
    }

    [Fact]
    public async Task PairingIpc_RejectsUnauthorizedCallers_MismatchedBindings_AndDuplicateConflictingClaims()
    {
        var phoneA = CreateTestP256Key();
        var phoneB = CreateTestP256Key();
        var env = await CreateServiceAndBridgeHarnessAsync(phoneA);

        // 1. Unauthorized callers (anonymous, non-owner user, and LocalSystem/LogonUI) cannot invoke pairing commands
        var authorizer = new IpcCallerAuthorizer();
        var anonCaller = new IpcCallerIdentity { AccountSid = "S-1-5-7", ProcessId = 10, SessionId = 1 };
        var otherUserCaller = new IpcCallerIdentity { AccountSid = "S-1-5-21-9999", ProcessId = 11, SessionId = 1, IsAuthorizedOwner = false };
        var systemCaller = new IpcCallerIdentity { AccountSid = "S-1-5-18", ProcessId = 12, SessionId = 0, IsLocalSystem = true, IsAuthorizedOwner = false };
        var ownerCaller = new IpcCallerIdentity { AccountSid = "S-1-5-21-1000", ProcessId = 13, SessionId = 1, IsAuthorizedOwner = true };

        foreach (string cmd in new[]
        {
            PhoneKeyIpcConstants.CmdCreatePairing,
            PhoneKeyIpcConstants.CmdGetPairingStatus,
            PhoneKeyIpcConstants.CmdApprovePairing,
            PhoneKeyIpcConstants.CmdRejectPairing,
            PhoneKeyIpcConstants.CmdCancelPairing
        })
        {
            Assert.False(authorizer.Authorize(anonCaller, cmd).Allowed);
            Assert.False(authorizer.Authorize(otherUserCaller, cmd).Allowed);
            Assert.False(authorizer.Authorize(systemCaller, cmd).Allowed);
            Assert.True(authorizer.Authorize(ownerCaller, cmd).Allowed);
        }

        // 2. Create session & emit claim from phoneA
        await env.Bridge.RefreshAsync();
        await env.Bridge.CreatePairingSessionAsync(180);
        env.ServiceInternet.EmitPairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = "pair_ipc_001",
            WindowsDeviceId = "win_service_01",
            AndroidDeviceId = "and_phone_a",
            AndroidDisplayName = "Phone A",
            AndroidPublicKeySpkiBase64 = phoneA.SpkiBase64,
            AndroidPublicKeyFingerprint = phoneA.Fingerprint
        });

        // Duplicate identical claim is idempotent; conflicting second device claim is rejected without replacing Phone A
        env.ServiceInternet.EmitPairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = "pair_ipc_001",
            WindowsDeviceId = "win_service_01",
            AndroidDeviceId = "and_phone_a",
            AndroidDisplayName = "Phone A",
            AndroidPublicKeySpkiBase64 = phoneA.SpkiBase64,
            AndroidPublicKeyFingerprint = phoneA.Fingerprint
        });
        env.ServiceInternet.EmitPairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = "pair_ipc_001",
            WindowsDeviceId = "win_service_01",
            AndroidDeviceId = "and_attacker_b",
            AndroidDisplayName = "Attacker Phone",
            AndroidPublicKeySpkiBase64 = phoneB.SpkiBase64,
            AndroidPublicKeyFingerprint = phoneB.Fingerprint
        });
        Assert.Equal("and_phone_a", env.ServicePairing.PendingClaim?.AndroidDeviceId);

        // 3. APPROVE_PAIRING with missing or mismatched device/fingerprint MUST fail closed
        var missingBinding = await env.Coordinator.HandleRequestAsync(
            new IpcRequestEnvelope { ProtocolVersion = 1, Command = PhoneKeyIpcConstants.CmdApprovePairing, PairingId = "pair_ipc_001" },
            ownerCaller);
        Assert.False(missingBinding.Ok);
        Assert.Equal("INVALID_PAIRING_APPROVAL", missingBinding.ErrorCode);

        var wrongDevice = await env.Coordinator.HandleRequestAsync(
            new IpcRequestEnvelope
            {
                ProtocolVersion = 1,
                Command = PhoneKeyIpcConstants.CmdApprovePairing,
                PairingId = "pair_ipc_001",
                ExpectedAndroidDeviceId = "and_wrong_device",
                ExpectedAndroidPublicKeyFingerprint = phoneA.Fingerprint
            },
            ownerCaller);
        Assert.False(wrongDevice.Ok);
        Assert.Equal("PAIRING_APPROVAL_REJECTED", wrongDevice.ErrorCode);

        var wrongFingerprint = await env.Coordinator.HandleRequestAsync(
            new IpcRequestEnvelope
            {
                ProtocolVersion = 1,
                Command = PhoneKeyIpcConstants.CmdApprovePairing,
                PairingId = "pair_ipc_001",
                ExpectedAndroidDeviceId = "and_phone_a",
                ExpectedAndroidPublicKeyFingerprint = phoneB.Fingerprint
            },
            ownerCaller);
        Assert.False(wrongFingerprint.Ok);
        Assert.Equal("PAIRING_APPROVAL_REJECTED", wrongFingerprint.ErrorCode);

        Assert.Empty(await _trustedStore.GetAllAsync());
    }

    [Fact]
    public async Task PairingIpc_HandlesExplicitRejection_Cancellation_Expiration_AndServiceConnectionLossFailClosed()
    {
        var phoneKey = CreateTestP256Key();
        var env = await CreateServiceAndBridgeHarnessAsync(phoneKey);
        await env.Bridge.RefreshAsync();

        // 1. Explicit rejection clears pending claim and cancels on backend
        await env.Bridge.CreatePairingSessionAsync(180);
        env.ServiceInternet.EmitPairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = "pair_ipc_001",
            WindowsDeviceId = "win_service_01",
            AndroidDeviceId = "and_reject_me",
            AndroidDisplayName = "Rejected Phone",
            AndroidPublicKeySpkiBase64 = phoneKey.SpkiBase64,
            AndroidPublicKeyFingerprint = phoneKey.Fingerprint
        });
        await env.Bridge.RefreshAsync();
        Assert.True(env.Bridge.CurrentPairingState?.HasPendingClaim);

        var rejected = await env.Bridge.RejectPendingPairingClaimAsync("pair_ipc_001");
        Assert.False(rejected.HasActiveSession);
        Assert.False(rejected.HasPendingClaim);
        Assert.Equal(1, env.BackendApi.CancelCount);
        Assert.Empty(await _trustedStore.GetAllAsync());

        // 2. Explicit cancellation clears active QR session
        var second = await env.Bridge.CreatePairingSessionAsync(180);
        Assert.True(second.HasActiveSession);
        var cancelled = await env.Bridge.CancelPairingSessionAsync(second.PairingId);
        Assert.False(cancelled.HasActiveSession);
        Assert.Equal(2, env.BackendApi.CancelCount);

        // 3. Expiration clears session & rejects late claim + approval
        var expiring = await env.Bridge.CreatePairingSessionAsync(60);
        Assert.True(expiring.HasActiveSession);
        _clock.Advance(TimeSpan.FromSeconds(65));

        var afterExpiry = await env.Bridge.RefreshPairingStateAsync();
        Assert.NotNull(afterExpiry);
        Assert.False(afterExpiry!.HasActiveSession);

        env.ServiceInternet.EmitPairingNotification(new PairingNotificationEvent
        {
            Event = "PAIRING_CLAIM_RECEIVED",
            PairingId = expiring.PairingId!,
            WindowsDeviceId = "win_service_01",
            AndroidDeviceId = "and_late",
            AndroidDisplayName = "Late Phone",
            AndroidPublicKeySpkiBase64 = phoneKey.SpkiBase64,
            AndroidPublicKeyFingerprint = phoneKey.Fingerprint
        });
        Assert.Null(env.ServicePairing.PendingClaim);

        // 4. Service connection loss during active pairing clears stale pairing state fail-closed
        var activeBeforeDrop = await env.Bridge.CreatePairingSessionAsync(180);
        Assert.True(activeBeforeDrop.HasActiveSession);

        IpcPairingStatePayload? dropEvent = null;
        env.Bridge.PairingStateChanged += (_, p) => dropEvent = p;
        env.IpcTransport.SimulateServiceOffline = true;

        var afterDrop = await env.Bridge.RefreshAsync();
        Assert.Equal(PhoneKeyOperatingMode.DesktopMode, afterDrop.OperatingMode);
        Assert.NotNull(dropEvent);
        Assert.False(dropEvent!.HasActiveSession);
        Assert.Equal("ServiceUnavailable", dropEvent.Status);
    }

    private async Task<TestEnv> CreateServiceAndBridgeHarnessAsync(TestKeyInfo androidKey)
    {
        var settings = new AppSettings
        {
            ServerBaseUrl = "http://127.0.0.1:8443",
            AllowInsecureLoopbackHttp = true,
            OwnerKey = "owner_test"
        };
        await _settingsStore.SaveAsync(settings);

        var winIdentityStore = new StubWindowsIdentityStore();
        var backendApi = new StubPairingBackendApi(_clock, androidKey);
        var serviceInternet = new StubInternetManager(isOwner: true, isWsAuthenticated: true);
        var servicePairing = new InternetPairingService(
            serviceInternet,
            backendApi,
            _settingsStore,
            winIdentityStore,
            _trustedStore,
            _registrationService,
            _activityHistory,
            _clock);

        var coordinator = new BackgroundAuthenticationCoordinator(
            new IpcCallerAuthorizer(),
            serviceInternet,
            _trustedStore,
            _settingsStore,
            new StubBluetoothScanner(),
            _challengeManager,
            _authEngine,
            new StubSystemInfoProvider(),
            _activityHistory,
            _clock,
            pairingService: servicePairing);

        var ownerCaller = new IpcCallerIdentity
        {
            AccountSid = "S-1-5-21-1000",
            AccountName = "Owner",
            ProcessId = 4242,
            SessionId = 1,
            IsAuthorizedOwner = true
        };

        var ipcTransport = new InProcessCoordinatorIpcClient(coordinator, ownerCaller);
        var desktopLocalInternet = new StubInternetManager(isOwner: false, isWsAuthenticated: false);

        Func<DesktopServiceBridge> bridgeFactory = () => new DesktopServiceBridge(
            ipcTransport,
            desktopLocalInternet,
            winIdentityStore,
            _authEngine,
            _settingsStore,
            _clock,
            callerSidProvider: () => "S-1-5-21-1000",
            callerSessionIdProvider: () => 1);

        return new TestEnv(
            coordinator,
            serviceInternet,
            servicePairing,
            desktopLocalInternet,
            backendApi,
            ipcTransport,
            bridgeFactory(),
            bridgeFactory);
    }

    private sealed record TestEnv(
        BackgroundAuthenticationCoordinator Coordinator,
        StubInternetManager ServiceInternet,
        InternetPairingService ServicePairing,
        StubInternetManager DesktopLocalInternet,
        StubPairingBackendApi BackendApi,
        InProcessCoordinatorIpcClient IpcTransport,
        DesktopServiceBridge Bridge,
        Func<DesktopServiceBridge> CreateFreshDesktopBridge);

    private sealed record TestKeyInfo(string SpkiBase64, string Fingerprint);

    private static TestKeyInfo CreateTestP256Key()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] spki = ecdsa.ExportSubjectPublicKeyInfo();
        string spkiBase64 = Convert.ToBase64String(spki);
        var validated = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(spkiBase64, DateTimeOffset.UtcNow);
        return new TestKeyInfo(spkiBase64, validated.FingerprintSha256);
    }

    private sealed class MutableClock : IClock
    {
        private DateTimeOffset _now;
        public MutableClock(DateTimeOffset start) => _now = start;
        public DateTimeOffset UtcNow => _now;
        public void Advance(TimeSpan delta) => _now = _now.Add(delta);
    }

    private sealed class InProcessCoordinatorIpcClient : ISecureIpcClient
    {
        private readonly IBackgroundAuthenticationCoordinator _coordinator;
        private readonly IpcCallerIdentity _caller;
        public bool SimulateServiceOffline { get; set; }

        public InProcessCoordinatorIpcClient(IBackgroundAuthenticationCoordinator coordinator, IpcCallerIdentity caller)
        {
            _coordinator = coordinator;
            _caller = caller;
        }

        public async Task<IpcResponseEnvelope?> SendAsync(
            IpcRequestEnvelope request,
            int timeoutMs = 1500,
            CancellationToken cancellationToken = default)
        {
            if (SimulateServiceOffline) return null;
            return await _coordinator.HandleRequestAsync(request, _caller, cancellationToken);
        }

        public async Task<IpcServiceStatusPayload?> TryGetServiceStatusAsync(
            int timeoutMs = 500,
            CancellationToken cancellationToken = default)
        {
            if (SimulateServiceOffline) return null;
            var resp = await _coordinator.HandleRequestAsync(
                new IpcRequestEnvelope { ProtocolVersion = 1, Command = PhoneKeyIpcConstants.CmdGetStatus },
                _caller,
                cancellationToken);
            return resp.Ok ? resp.Status : null;
        }
    }

    private sealed class StubWindowsIdentityStore : IWindowsDeviceIdentityStore
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly WindowsDeviceIdentityInfo _info;

        public StubWindowsIdentityStore()
        {
            byte[] spki = _key.ExportSubjectPublicKeyInfo();
            string spkiB64 = Convert.ToBase64String(spki);
            var v = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(spkiB64, DateTimeOffset.UtcNow);
            _info = new WindowsDeviceIdentityInfo
            {
                DeviceId = "win_service_01",
                OwnerKey = "owner_test",
                DisplayName = "RUSALA_SM02",
                PublicKeySpkiBase64 = spkiB64,
                PublicKeyAlgorithm = "EC-P256",
                PublicKeyFormat = "X.509-SPKI-DER",
                PublicKeyFingerprint = v.FingerprintSha256,
                KeyStorageProvider = "TestKey",
                IsRegisteredOnServer = true,
                RegisteredServerUrl = "http://127.0.0.1:8443"
            };
        }

        public Task<WindowsDeviceIdentityInfo> GetOrCreateIdentityAsync(string ownerKey, string displayName, CancellationToken ct = default)
            => Task.FromResult(_info);
        public Task<WindowsDeviceIdentityInfo?> LoadExistingIdentityAsync(CancellationToken ct = default)
            => Task.FromResult<WindowsDeviceIdentityInfo?>(_info);
        public Task<byte[]> SignCanonicalDataAsync(byte[] canonicalData, CancellationToken ct = default)
            => Task.FromResult(_key.SignData(canonicalData, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
        public Task MarkRegisteredAsync(string serverUrl, DateTimeOffset registeredAtUtc, CancellationToken ct = default) => Task.CompletedTask;
        public Task MarkRevokedAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task ResetRegistrationStateAsync(CancellationToken ct = default) => Task.CompletedTask;
    }

    private sealed class StubPairingBackendApi : IBackendApiClient
    {
        private readonly IClock _clock;
        private readonly TestKeyInfo _androidKey;
        private int _seq;
        public int CancelCount { get; private set; }

        public StubPairingBackendApi(IClock clock, TestKeyInfo androidKey)
        {
            _clock = clock;
            _androidKey = androidKey;
        }

        public Task<PairingSessionInfo> CreatePairingSessionAsync(Uri baseUri, string bearerToken, int? expiresInSeconds, TimeSpan timeout, CancellationToken ct = default)
        {
            _seq++;
            string pid = $"pair_ipc_{_seq:000}";
            var exp = _clock.UtcNow.AddSeconds(expiresInSeconds ?? 180);
            var qr = new PairingQrPayload
            {
                ProtocolVersion = 1,
                PairingId = pid,
                PairingSecret = "psec_test_secret_1234567890",
                WindowsDeviceId = "win_service_01",
                WindowsDisplayName = "RUSALA_SM02",
                WindowsPublicKeyFingerprint = "AA:BB:CC",
                ExpiresAtUtc = exp
            };
            return Task.FromResult(new PairingSessionInfo
            {
                PairingId = pid,
                PairingSecret = qr.PairingSecret,
                ExpiresAtUtc = exp,
                QrPayload = qr,
                QrPayloadJson = $"{{\"pairingId\":\"{pid}\",\"pairingSecret\":\"{qr.PairingSecret}\",\"windowsDeviceId\":\"win_service_01\"}}",
                Status = "PENDING"
            });
        }

        public Task<PairingConfirmationResult> ConfirmPairingSessionAsync(
            Uri baseUri, string bearerToken, string pairingId, string androidDeviceId,
            string androidPublicKeyFingerprint, string approvalSignatureBase64, TimeSpan timeout, CancellationToken ct = default)
        {
            return Task.FromResult(new PairingConfirmationResult
            {
                PairingId = pairingId,
                LinkId = "link_001",
                WindowsDeviceId = "win_service_01",
                AndroidDeviceId = androidDeviceId,
                AndroidPublicKeySpkiBase64 = _androidKey.SpkiBase64,
                AndroidPublicKeyFingerprint = androidPublicKeyFingerprint,
                PairedAtUtc = _clock.UtcNow
            });
        }

        public Task CancelPairingSessionAsync(Uri baseUri, string bearerToken, string pairingId, TimeSpan timeout, CancellationToken ct = default)
        {
            CancelCount++;
            return Task.CompletedTask;
        }

        public Task<ServerHealthStatus> GetHealthAsync(Uri baseUri, TimeSpan timeout, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<DeviceRegistrationApiResult> RegisterWindowsDeviceAsync(Uri baseUri, string ownerKey, string? ownerDisplayName, string deviceId, string displayName, string publicKeySpkiBase64, string timestampUtcIso, string nonceBase64, string proofOfPossessionSignatureBase64, TimeSpan timeout, CancellationToken ct = default, string? enrollmentToken = null) => throw new NotImplementedException();
        public Task<SessionLoginChallenge> RequestSessionLoginChallengeAsync(Uri baseUri, string deviceId, TimeSpan timeout, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<IssuedDeviceSession> VerifySessionLoginAsync(Uri baseUri, string deviceId, string nonceId, string signatureBase64, TimeSpan timeout, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<IssuedDeviceSession> RotateSessionAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken ct = default) => throw new NotImplementedException();
        public Task RevokeCurrentSessionAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<IReadOnlyList<ServerDeviceSummary>> ListDevicesAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ServerDeviceSummary>>(Array.Empty<ServerDeviceSummary>());
        public Task<ServerDeviceSummary> UpdateDeviceAsync(Uri baseUri, string bearerToken, string targetDeviceId, string? displayName, bool? isEnabled, TimeSpan timeout, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<DateTimeOffset> RevokeDeviceAsync(Uri baseUri, string bearerToken, string targetDeviceId, string? reason, TimeSpan timeout, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<RemoteAuthSessionStatus> GetAuthSessionStatusAsync(Uri baseUri, string bearerToken, string authSessionId, TimeSpan timeout, CancellationToken ct = default) => throw new NotImplementedException();
    }

    private sealed class StubInternetManager : IInternetConnectionManager
    {
        public int ConnectCallCount { get; private set; }
        public InternetConnectionSnapshot CurrentSnapshot { get; private set; }
        public RemoteAuthWorkflowSnapshot CurrentRemoteAuthWorkflow => new();
        public bool HasActiveRemoteAuthentication => false;

        public event EventHandler<InternetConnectionSnapshot>? SnapshotChanged;
        public event EventHandler<DeviceOnlineStatusEvent>? PairedDeviceStatusChanged { add { } remove { } }
        public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived;
        public event EventHandler<VerificationOutcome>? RemoteAuthenticationCompleted { add { } remove { } }
        public event EventHandler<RemoteAuthWorkflowSnapshot>? RemoteAuthWorkflowChanged { add { } remove { } }

        public StubInternetManager(bool isOwner, bool isWsAuthenticated)
        {
            CurrentSnapshot = new InternetConnectionSnapshot
            {
                State = isWsAuthenticated ? InternetConnectionState.ConnectedAndAuthenticated : InternetConnectionState.Disconnected,
                ServerBaseUrl = "http://127.0.0.1:8443",
                IsServerReachable = isWsAuthenticated,
                IsDeviceRegistered = isWsAuthenticated,
                IsSessionAuthenticated = isWsAuthenticated,
                IsWebSocketConnected = isWsAuthenticated,
                IsWebSocketAuthenticated = isWsAuthenticated,
                IsConnectionOwner = isOwner,
                WindowsIdentity = new WindowsDeviceIdentityInfo
                {
                    DeviceId = "win_service_01",
                    OwnerKey = "owner_test",
                    DisplayName = "RUSALA_SM02",
                    PublicKeySpkiBase64 = string.Empty,
                    PublicKeyAlgorithm = "EC-P256",
                    PublicKeyFormat = "X.509-SPKI-DER",
                    PublicKeyFingerprint = "AA:BB:CC",
                    KeyStorageProvider = "TestKey",
                    IsRegisteredOnServer = true,
                    RegisteredServerUrl = "http://127.0.0.1:8443"
                }
            };
        }

        public void EmitPairingNotification(PairingNotificationEvent evt) => PairingNotificationReceived?.Invoke(this, evt);

        public Task<InternetConnectionSnapshot> ConnectAsync(CancellationToken ct = default)
        {
            ConnectCallCount++;
            SnapshotChanged?.Invoke(this, CurrentSnapshot);
            return Task.FromResult(CurrentSnapshot);
        }

        public Task<string> GetValidAccessTokenAsync(CancellationToken ct = default) => Task.FromResult("pks_test_token_123456");
        public Task<IReadOnlyList<ServerDeviceSummary>> RefreshServerDevicesAsync(CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<ServerDeviceSummary>>(Array.Empty<ServerDeviceSummary>());
        public Task<ServerHealthStatus?> TestServerConnectionAsync(CancellationToken ct = default) => Task.FromResult<ServerHealthStatus?>(null);
        public Task<WindowsDeviceIdentityInfo> EnsureRegisteredAsync(CancellationToken ct = default) => throw new NotImplementedException();
        public Task DisconnectAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task<ServerDeviceSummary> RenameServerDeviceAsync(string targetDeviceId, string newName, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<ServerDeviceSummary> SetServerDeviceEnabledAsync(string targetDeviceId, bool enabled, CancellationToken ct = default) => throw new NotImplementedException();
        public Task RevokeServerDeviceAsync(string targetDeviceId, string? reason = null, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<bool> RotateSessionAsync(CancellationToken ct = default) => Task.FromResult(true);
        public Task<RemoteAuthWorkflowSnapshot> RequestRemoteFingerprintAuthenticationAsync(string targetDeviceId, AuthenticationPurpose purpose = AuthenticationPurpose.WorkstationUnlock, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<bool> CancelActiveRemoteAuthenticationAsync(string? reason = null, CancellationToken ct = default) => Task.FromResult(false);
        public Task<bool> CheckAndExpireActiveRemoteAuthenticationAsync(CancellationToken ct = default) => Task.FromResult(false);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class StubSystemInfoProvider : ISystemInfoProvider
    {
        public LaptopSystemInfo GetSystemInfo() => new()
        {
            ComputerName = "RUSALA_SM02",
            WindowsVersion = "Windows 11 Home 25H2",
            SystemArchitecture = "X64",
            ApplicationVersion = "1.0.0",
            RuntimeFramework = ".NET 10",
            LaptopDeviceId = "win_service_01"
        };
    }

    private sealed class StubBluetoothScanner : IBluetoothScanner
    {
        public bool IsScanning => false;
        public event EventHandler<DiscoveredBluetoothDevice>? DeviceDiscovered { add { } remove { } }
        public event EventHandler<BluetoothCapabilityStatus>? CapabilityChanged { add { } remove { } }
        public event EventHandler<string>? ScanStopped { add { } remove { } }
        public Task<BluetoothCapabilityStatus> GetCapabilityStatusAsync(CancellationToken ct = default)
            => Task.FromResult(new BluetoothCapabilityStatus { StatusSummary = "Not required" });
        public Task StartScanAsync(TimeSpan duration, CancellationToken ct = default) => Task.CompletedTask;
        public Task StopScanAsync(CancellationToken ct = default) => Task.CompletedTask;
        public IReadOnlyList<DiscoveredBluetoothDevice> GetDiscoveredDevices() => Array.Empty<DiscoveredBluetoothDevice>();
        public void ClearDiscoveredDevices() { }
    }
}
