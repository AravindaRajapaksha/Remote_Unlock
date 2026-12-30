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
using PhoneKey.Infrastructure.System;
using Xunit;

namespace PhoneKey.Core.Tests;

/// <summary>
/// Regression tests verifying Phase 09A Session 0 split-storage IPC coordination (H1),
/// concurrent Named Pipe acceptance (H6), unlocked phone-initiated verification messaging (M1),
/// corrupted identity metadata fail-closed behavior (M3), directory-scoped IPC caller validation (M3),
/// and Fast User Switching lock-override scoping (M3).
/// </summary>
public sealed class Phase09ASessionZeroIpcAndResilienceTests : IDisposable
{
    private readonly List<string> _tempDirs = new();

    private string CreateTempDir(string prefix)
    {
        string path = Path.Combine(Path.GetTempPath(), $"PhoneKeyTests_P09A_IPC_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        _tempDirs.Add(path);
        return path;
    }

    public void Dispose()
    {
        foreach (string dir in _tempDirs)
        {
            try
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
            }
            catch
            {
                // Ignore temp cleanup races
            }
        }
    }

    [Fact]
    public async Task SplitStorageSessionZeroIpc_DevicesSettingsAndActivity_SyncOverIpcWithoutReadingLocalAppData()
    {
        // Service stores data in isolated %ProgramData%-like directory; Desktop has completely empty %LOCALAPPDATA% directory.
        string serviceDir = CreateTempDir("ServiceProgramData");
        string desktopDir = CreateTempDir("DesktopLocalAppData");
        var servicePaths = new AppDataPaths(serviceDir);
        var desktopPaths = new AppDataPaths(desktopDir);

        var clock = new FixedClock(new DateTimeOffset(2026, 12, 30, 10, 0, 0, TimeSpan.Zero));
        var svcTrusted = new IntegrityProtectedTrustedDeviceStore(servicePaths);
        var svcSettings = new JsonSettingsStore(servicePaths);
        var svcActivity = new JsonActivityHistoryStore(servicePaths, clock);
        var svcChallenges = new ChallengeManager(clock);
        var svcAuthEngine = new AuthenticationEngine(svcChallenges, svcTrusted, new EcdsaP256SignatureVerifier(), clock, activityHistory: svcActivity);
        var svcReg = new DeviceRegistrationService(svcTrusted, clock, svcActivity);

        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string spki = Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo());
        await svcReg.RegisterWithApprovedPublicKeyAsync("and_s21fe_svc", "Samsung S21 FE", spki);
        await svcSettings.SaveAsync(new AppSettings
        {
            ServerBaseUrl = "https://192.168.10.82:8443",
            ConnectionProfile = NetworkConnectionProfile.LocalWifi,
            AllowInsecureLoopbackHttp = false,
            SelectedRegisteredDeviceId = "and_s21fe_svc",
            ChallengeTimeoutSeconds = 45,
            RemoteAuthorizationEnabled = true,
            RemoteAuthorizationConsentRecorded = true
        });
        await svcActivity.RecordAsync(
            ActivityCategory.Authentication,
            ActivityOutcome.Success,
            "Session 0 Test Auth",
            "Verified in Session 0 storage.");

        var svcInternet = new StubInternetManager(clock, "win_svc_01", new[] { "and_s21fe_svc" });
        var ownerSid = WindowsIdentity.GetCurrent().User?.Value ?? "S-1-5-21-1000";
        var ownerCaller = new IpcCallerIdentity
        {
            AccountSid = ownerSid,
            AccountName = "OWNER",
            ProcessId = Environment.ProcessId,
            SessionId = Process.GetCurrentProcess().SessionId,
            IsAuthorizedOwner = true,
            ExecutablePath = @"C:\Program Files\NuranovaSolutions\PhoneKey\PhoneKey.exe"
        };

        var authorizer = new IpcCallerAuthorizer(
            new[] { "PhoneKey.exe" },
            new[] { @"C:\Program Files\NuranovaSolutions\PhoneKey" });

        using var coordinator = new BackgroundAuthenticationCoordinator(
            authorizer,
            svcInternet,
            svcTrusted,
            svcSettings,
            new StubBluetoothScanner(),
            svcChallenges,
            svcAuthEngine,
            new StubSystemInfo(),
            svcActivity,
            clock,
            paths: servicePaths);

        var ipcClient = new CoordinatorBackedIpcClient(coordinator, ownerCaller);

        // Desktop uses completely empty desktopPaths (%LOCALAPPDATA% empty)
        var desktopTrusted = new IntegrityProtectedTrustedDeviceStore(desktopPaths);
        var desktopSettings = new JsonSettingsStore(desktopPaths);
        var desktopActivity = new JsonActivityHistoryStore(desktopPaths, clock);
        var desktopIdentity = new WindowsDeviceIdentityStore(desktopPaths);
        var desktopAuthEngine = new AuthenticationEngine(new ChallengeManager(clock), desktopTrusted, new EcdsaP256SignatureVerifier(), clock);
        var desktopInternet = new StubInternetManager(clock, "win_desktop_unused", Array.Empty<string>(), connected: false);

        using var bridge = new DesktopServiceBridge(
            ipcClient,
            desktopInternet,
            desktopIdentity,
            desktopAuthEngine,
            desktopSettings,
            clock,
            localDeviceStore: desktopTrusted,
            localActivityStore: desktopActivity);

        var state = await bridge.RefreshAsync();
        Assert.Equal(PhoneKeyOperatingMode.BackgroundServiceMode, state.OperatingMode);

        // 1. Desktop reads Session 0 devices via IPC even though Desktop %LOCALAPPDATA% has 0 devices!
        Assert.Empty(await desktopTrusted.GetAllAsync());
        var devicesPayload = await bridge.GetDevicesSnapshotAsync();
        Assert.NotNull(devicesPayload);
        Assert.True(devicesPayload!.StoreIntegrityOk);
        Assert.Single(devicesPayload.PinnedDevices);
        Assert.Equal("Samsung S21 FE", devicesPayload.PinnedDevices[0].Name);
        Assert.Equal("and_s21fe_svc", devicesPayload.SelectedRegisteredDeviceId);

        // 2. Rename & disable via IPC mutate Session 0 storage and leave Desktop storage untouched
        var afterRename = await bridge.RenameDeviceAsync("and_s21fe_svc", "Galaxy S21 FE (Work)");
        Assert.Equal("Galaxy S21 FE (Work)", afterRename.PinnedDevices[0].Name);
        Assert.Equal("Galaxy S21 FE (Work)", (await svcTrusted.GetByIdAsync("and_s21fe_svc"))!.Name);

        var afterDisable = await bridge.SetDeviceEnabledAsync("and_s21fe_svc", false);
        Assert.False(afterDisable.PinnedDevices[0].IsEnabled);
        Assert.False((await svcTrusted.GetByIdAsync("and_s21fe_svc"))!.IsEnabled);

        // 3. Settings read & update via IPC mutate Session 0 settings
        var loadedSettings = await bridge.GetSettingsAsync();
        Assert.NotNull(loadedSettings);
        Assert.Equal(45, loadedSettings!.ChallengeTimeoutSeconds);
        loadedSettings.ChallengeTimeoutSeconds = 55;
        var savedSettings = await bridge.UpdateSettingsAsync(loadedSettings);
        Assert.Equal(55, savedSettings.ChallengeTimeoutSeconds);
        Assert.Equal(55, (await svcSettings.LoadAsync()).ChallengeTimeoutSeconds);

        // 4. Activity read & clear via IPC read/mutate Session 0 activity history
        var activityEntries = await bridge.GetActivityHistoryAsync(50);
        Assert.NotNull(activityEntries);
        Assert.Contains(activityEntries!, e => e.EventName == "Session 0 Test Auth");

        await bridge.ClearActivityHistoryAsync();
        Assert.Empty(await svcActivity.GetRecentAsync(50));

        // 5. Revoke & remove via IPC purges device from Session 0 store and clears selection
        var afterRemove = await bridge.RevokeAndRemoveDeviceAsync("and_s21fe_svc");
        Assert.Empty(afterRemove.PinnedDevices);
        Assert.Null(afterRemove.SelectedRegisteredDeviceId);
        Assert.Empty(await svcTrusted.GetAllAsync());
        Assert.Empty(await desktopTrusted.GetAllAsync());
    }

    [Fact]
    public void OwnerOnlyManagementIpcCommands_DenyLocalSystemAnonymousAndUntrustedDirectory()
    {
        var authorizer = new IpcCallerAuthorizer(
            new[] { "PhoneKey.exe", "LogonUI.exe" },
            new[] { @"C:\Program Files\NuranovaSolutions\PhoneKey", @"C:\Windows\System32" });

        var managementCommands = new[]
        {
            PhoneKeyIpcConstants.CmdGetDevices,
            PhoneKeyIpcConstants.CmdManageDevice,
            PhoneKeyIpcConstants.CmdGetActivity,
            PhoneKeyIpcConstants.CmdClearActivity,
            PhoneKeyIpcConstants.CmdGetSettings,
            PhoneKeyIpcConstants.CmdUpdateSettings
        };

        var localSystemCaller = new IpcCallerIdentity
        {
            AccountSid = "S-1-5-18",
            AccountName = @"NT AUTHORITY\SYSTEM",
            ProcessId = 700,
            SessionId = 1,
            IsLocalSystem = true,
            IsAuthorizedOwner = false,
            ExecutablePath = @"C:\Windows\System32\LogonUI.exe"
        };

        var rogueDirOwner = new IpcCallerIdentity
        {
            AccountSid = "S-1-5-21-1001",
            AccountName = "OWNER",
            ProcessId = 4000,
            SessionId = 1,
            IsAuthorizedOwner = true,
            ExecutablePath = @"C:\Temp\PhoneKey.exe"
        };

        var trustedOwner = rogueDirOwner with
        {
            ExecutablePath = @"C:\Program Files\NuranovaSolutions\PhoneKey\PhoneKey.exe"
        };

        foreach (string cmd in managementCommands)
        {
            // LocalSystem (LogonUI) MUST NEVER invoke owner management commands
            var sysRes = authorizer.Authorize(localSystemCaller, cmd);
            Assert.False(sysRes.Allowed);
            Assert.Equal("UNAUTHORIZED_PAIRING_CLIENT", sysRes.ErrorCode);

            // Owner running spoofed PhoneKey.exe outside Program Files MUST be rejected
            var rogueRes = authorizer.Authorize(rogueDirOwner, cmd);
            Assert.False(rogueRes.Allowed);
            Assert.Equal("UNAUTHORIZED_CALLER_DIRECTORY", rogueRes.ErrorCode);

            // Legitimate owner running installed PhoneKey.exe MUST be allowed
            var okRes = authorizer.Authorize(trustedOwner, cmd);
            Assert.True(okRes.Allowed, $"{cmd} should be allowed for trusted installed PhoneKey.exe: {okRes.Reason}");
        }

        // LocalSystem LogonUI.exe from System32 remains allowed for GET_STATUS and REQUEST_AUTH
        Assert.True(authorizer.Authorize(localSystemCaller, PhoneKeyIpcConstants.CmdGetStatus).Allowed);
        Assert.True(authorizer.Authorize(localSystemCaller, PhoneKeyIpcConstants.CmdRequestAuth).Allowed);
    }

    [Fact]
    public async Task SecureNamedPipeIpcServer_HandlesConcurrentConnectionsWithoutBlockingStatusPolls()
    {
        string pipeName = $"PhoneKey.TestConcurrent.{Guid.NewGuid():N}";
        var slowStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSlow = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var coordinator = new SlowAndFastTestCoordinator(slowStarted, releaseSlow);

        var server = new SecureNamedPipeIpcServer(coordinator, pipeName: pipeName);
        using var cts = new CancellationTokenSource();
        var serverTask = Task.Run(() => server.RunLoopAsync(cts.Token));

        try
        {
            await Task.Delay(100);
            var client = new SecureNamedPipeIpcClient(pipeName);

            // Start a slow IPC request that blocks inside the coordinator
            var slowTask = client.SendAsync(new IpcRequestEnvelope
            {
                ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                Command = PhoneKeyIpcConstants.CmdCreatePairing
            }, timeoutMs: 4000);

            await slowStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

            // While slow request is blocked, a concurrent GET_STATUS MUST succeed immediately!
            var sw = Stopwatch.StartNew();
            var fastStatus = await client.TryGetServiceStatusAsync(timeoutMs: 1500);
            sw.Stop();

            Assert.NotNull(fastStatus);
            Assert.True(fastStatus!.ServiceRunning);
            Assert.True(sw.ElapsedMilliseconds < 1200, $"Concurrent GET_STATUS took too long ({sw.ElapsedMilliseconds}ms); accept loop blocked!");

            releaseSlow.TrySetResult(true);
            var slowResp = await slowTask.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.NotNull(slowResp);
            Assert.True(slowResp!.Ok);
        }
        finally
        {
            releaseSlow.TrySetResult(true);
            cts.Cancel();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        }
    }

    [Fact]
    public async Task UnlockedWindows_PhoneInitiatedAuth_ReturnsUnlockedVerifiedMessage_NotLockedMessage()
    {
        string dir = CreateTempDir("UnlockedPhoneAuth");
        var paths = new AppDataPaths(dir);
        var clock = new FixedClock(new DateTimeOffset(2026, 12, 30, 11, 0, 0, TimeSpan.Zero));
        var trusted = new IntegrityProtectedTrustedDeviceStore(paths);
        var settingsStore = new JsonSettingsStore(paths);
        var activity = new JsonActivityHistoryStore(paths, clock);
        var identityStore = new WindowsDeviceIdentityStore(paths);
        var sessionStore = new DpapiSessionTokenStore(paths);
        var challenges = new ChallengeManager(clock);
        var engine = new AuthenticationEngine(challenges, trusted, new EcdsaP256SignatureVerifier(), clock, activityHistory: activity);
        var reg = new DeviceRegistrationService(trusted, clock, activity);

        try
        {
            await settingsStore.SaveAsync(new AppSettings
            {
                ServerBaseUrl = "http://127.0.0.1:8443",
                AllowInsecureLoopbackHttp = true,
                RemoteAuthorizationEnabled = true,
                RemoteAuthorizationConsentRecorded = true,
                RemoteAuthorizationConsentAtUtc = clock.UtcNow
            });

            var unlockedProbe = new WtsSessionProbeResult
            {
                QuerySucceeded = true,
                ActiveConsoleSessionId = 1,
                ConnectState = WindowsSessionStateMonitor.WtsConnectStateActive,
                SessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsUnlocked
            };
            using var sessionMonitor = new WindowsSessionStateMonitor(clock, () => unlockedProbe, TimeSpan.FromHours(1));
            var api = new MiniStubApi(clock);
            var ws = new MiniStubWs();
            using var owner = new ConnectionOwnershipCoordinator(paths);

            await using var manager = new InternetConnectionManager(
                settingsStore, new StubSystemInfo(), identityStore, sessionStore, api, ws,
                trusted, engine, activity, owner, clock, sessionStateMonitor: sessionMonitor);

            await manager.ConnectAsync();

            using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            await reg.RegisterWithApprovedPublicKeyAsync(
                "and_unlocked_01", "Galaxy S21 FE", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));

            ws.RaiseAuthRequest(new RemoteAuthRequestEvent
            {
                CorrelationId = "corr_u1",
                AuthSessionId = "auth_unlocked_01",
                AndroidDeviceId = "and_unlocked_01",
                AndroidDisplayName = "Galaxy S21 FE",
                PurposeWire = "WORKSTATION_UNLOCK",
                ExpiresAtUtc = clock.UtcNow.AddSeconds(60)
            });

            AuthenticationChallenge? challenge = null;
            for (int i = 0; i < 40 && challenge is null; i++)
            {
                challenge = ws.LastSentChallenge;
                if (challenge is null) await Task.Delay(25);
            }
            Assert.NotNull(challenge);

            byte[] canonical = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge!);
            byte[] sig = phoneKey.SignData(canonical, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);

            var outcomeTcs = new TaskCompletionSource<VerificationOutcome>();
            manager.RemoteAuthenticationCompleted += (_, o) => outcomeTcs.TrySetResult(o);

            ws.RaiseAuthResponse(new RemoteAuthResponseEvent
            {
                CorrelationId = "corr_u1",
                AuthSessionId = "auth_unlocked_01",
                Response = new AuthenticationResponse
                {
                    ProtocolVersion = 1,
                    ChallengeId = challenge!.ChallengeId,
                    SmartphoneDeviceId = "and_unlocked_01",
                    SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                    SignatureBase64 = Convert.ToBase64String(sig),
                    RespondedAtUtc = clock.UtcNow
                }
            });

            var outcome = await outcomeTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(VerificationStatus.Verified, outcome.Status);
            Assert.Equal(VerificationOutcome.UnlockedVerifiedMessage, outcome.Message);
            Assert.NotEqual(VerificationOutcome.LockedVerifiedMessage, outcome.Message);
            Assert.Equal(VerificationOutcome.UnlockedVerifiedMessage, ws.LastVerificationMessage);
        }
        finally
        {
            try { await identityStore.CleanupPersistedKeyContainerAsync(); } catch { }
        }
    }

    [Fact]
    public async Task WindowsDeviceIdentityStore_CorruptedMetadata_FailsClosedAndRefusesSilentKeyReplacement()
    {
        string dir = CreateTempDir("CorruptIdentity");
        var paths = new AppDataPaths(dir);
        var store = new WindowsDeviceIdentityStore(paths);

        await File.WriteAllTextAsync(paths.WindowsIdentityMetadataFilePath, "{ corrupted_json: [ ");

        // GetOrCreateIdentityAsync MUST throw instead of silently generating a new key pair
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            store.GetOrCreateIdentityAsync("owner_test", "RUSALA_SM02"));
        Assert.Contains("Refusing to silently replace", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void WindowsSessionStateMonitor_ClearsHeldLockOverrideOnFastUserSwitching()
    {
        var clock = new FixedClock(new DateTimeOffset(2026, 12, 30, 12, 0, 0, TimeSpan.Zero));
        int activeSession = 1;
        int flags = WindowsSessionStateMonitor.WtsSessionFlagsUnlocked;

        using var monitor = new WindowsSessionStateMonitor(
            clock,
            () => new WtsSessionProbeResult
            {
                QuerySucceeded = true,
                ActiveConsoleSessionId = activeSession,
                ConnectState = WindowsSessionStateMonitor.WtsConnectStateActive,
                SessionFlags = flags
            },
            TimeSpan.FromHours(1));

        // Lock Session 1 -> held even if WTSSessionInfoEx lags with Unlocked on Session 1
        monitor.NotifySessionEvent(WindowsSessionLockState.Locked, 1, "ServiceBase.OnSessionChange(SessionLock)");
        Assert.Equal(WindowsSessionLockState.Locked, monitor.RefreshNow().State);

        // Fast User Switch to Session 2 (Unlocked) -> stale Session 1 lock override MUST clear!
        activeSession = 2;
        flags = WindowsSessionStateMonitor.WtsSessionFlagsUnlocked;
        var switched = monitor.RefreshNow();
        Assert.Equal(WindowsSessionLockState.Unlocked, switched.State);
        Assert.Equal(2, switched.ActiveConsoleSessionId);
    }

    private sealed class FixedClock : IClock
    {
        public DateTimeOffset UtcNow { get; set; }
        public FixedClock(DateTimeOffset utcNow) => UtcNow = utcNow;
    }

    private sealed class CoordinatorBackedIpcClient : ISecureIpcClient
    {
        private readonly BackgroundAuthenticationCoordinator _coordinator;
        private readonly IpcCallerIdentity _caller;

        public CoordinatorBackedIpcClient(BackgroundAuthenticationCoordinator coordinator, IpcCallerIdentity caller)
        {
            _coordinator = coordinator;
            _caller = caller;
        }

        public Task<IpcResponseEnvelope?> SendAsync(IpcRequestEnvelope request, int timeoutMs = 1500, CancellationToken cancellationToken = default)
            => _coordinator.HandleRequestAsync(request, _caller, cancellationToken)!;

        public async Task<IpcServiceStatusPayload?> TryGetServiceStatusAsync(int timeoutMs = 500, CancellationToken cancellationToken = default)
        {
            var resp = await SendAsync(new IpcRequestEnvelope
            {
                ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                Command = PhoneKeyIpcConstants.CmdGetStatus
            }, timeoutMs, cancellationToken);
            return resp is { Ok: true } ? resp.Status : null;
        }
    }

    private sealed class SlowAndFastTestCoordinator : IBackgroundAuthenticationCoordinator
    {
        private readonly TaskCompletionSource<bool> _slowStarted;
        private readonly TaskCompletionSource<bool> _releaseSlow;

        public SlowAndFastTestCoordinator(TaskCompletionSource<bool> slowStarted, TaskCompletionSource<bool> releaseSlow)
        {
            _slowStarted = slowStarted;
            _releaseSlow = releaseSlow;
        }

        public async Task<IpcResponseEnvelope> HandleRequestAsync(IpcRequestEnvelope request, IpcCallerIdentity caller, CancellationToken cancellationToken = default)
        {
            if (string.Equals(request.Command, PhoneKeyIpcConstants.CmdCreatePairing, StringComparison.OrdinalIgnoreCase))
            {
                _slowStarted.TrySetResult(true);
                await _releaseSlow.Task.WaitAsync(cancellationToken);
                return IpcResponseEnvelope.SuccessPairing(new IpcPairingStatePayload { Status = "Idle" });
            }

            return IpcResponseEnvelope.SuccessStatus(new IpcServiceStatusPayload
            {
                ServiceRunning = true,
                StatusCapturedAtUtc = DateTimeOffset.UtcNow
            });
        }

        public async Task<IpcResponseEnvelope> HandleRawJsonRequestAsync(string rawRequestJson, IpcCallerIdentity caller, CancellationToken cancellationToken = default)
        {
            var req = System.Text.Json.JsonSerializer.Deserialize<IpcRequestEnvelope>(
                rawRequestJson,
                new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true })!;
            return await HandleRequestAsync(req, caller, cancellationToken);
        }
    }

    private sealed class StubSystemInfo : ISystemInfoProvider
    {
        public LaptopSystemInfo GetSystemInfo() => new()
        {
            ComputerName = "RUSALA_SM02",
            WindowsVersion = "Windows 11",
            SystemArchitecture = "X64",
            ApplicationVersion = "1.0.0",
            RuntimeFramework = ".NET 10",
            LaptopDeviceId = "win_svc_01"
        };
    }

    private sealed class StubBluetoothScanner : IBluetoothScanner
    {
        public bool IsScanning => false;
        public event EventHandler<DiscoveredBluetoothDevice>? DeviceDiscovered { add { } remove { } }
        public event EventHandler<BluetoothCapabilityStatus>? CapabilityChanged { add { } remove { } }
        public event EventHandler<string>? ScanStopped { add { } remove { } }
        public Task<BluetoothCapabilityStatus> GetCapabilityStatusAsync(CancellationToken ct = default)
            => Task.FromResult(new BluetoothCapabilityStatus { HasBluetoothHardware = false, IsLowEnergySupported = false, IsBluetoothEnabled = false, StatusSummary = "Unavailable" });
        public Task StartScanAsync(TimeSpan duration, CancellationToken ct = default) => Task.CompletedTask;
        public Task StopScanAsync(CancellationToken ct = default) => Task.CompletedTask;
        public IReadOnlyList<DiscoveredBluetoothDevice> GetDiscoveredDevices() => Array.Empty<DiscoveredBluetoothDevice>();
        public void ClearDiscoveredDevices() { }
    }

    private sealed class StubInternetManager : IInternetConnectionManager
    {
        public event EventHandler<InternetConnectionSnapshot>? SnapshotChanged { add { } remove { } }
        public event EventHandler<DeviceOnlineStatusEvent>? PairedDeviceStatusChanged { add { } remove { } }
        public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived { add { } remove { } }
        public event EventHandler<RemoteAuthWorkflowSnapshot>? RemoteAuthWorkflowChanged { add { } remove { } }
        public event EventHandler<VerificationOutcome>? RemoteAuthenticationCompleted { add { } remove { } }

        public InternetConnectionSnapshot CurrentSnapshot { get; }
        public RemoteAuthWorkflowSnapshot CurrentRemoteAuthWorkflow { get; } = new();
        public bool HasActiveRemoteAuthentication => false;

        public StubInternetManager(IClock clock, string deviceId, IReadOnlyList<string> pairedIds, bool connected = true)
        {
            CurrentSnapshot = new InternetConnectionSnapshot
            {
                State = connected ? InternetConnectionState.ConnectedAndAuthenticated : InternetConnectionState.Disconnected,
                ServerBaseUrl = "https://192.168.10.82:8443",
                IsServerReachable = connected,
                IsDeviceRegistered = connected,
                IsSessionAuthenticated = connected,
                IsWebSocketConnected = connected,
                IsWebSocketAuthenticated = connected,
                IsConnectionOwner = connected,
                PairedSmartphoneIds = pairedIds,
                OnlinePairedSmartphoneIds = pairedIds,
                WindowsIdentity = new WindowsDeviceIdentityInfo
                {
                    DeviceId = deviceId,
                    OwnerKey = "owner_rusal",
                    DisplayName = "RUSALA_SM02",
                    PublicKeyAlgorithm = PhoneKeyProtocolConstants.SupportedPublicKeyAlgorithm,
                    PublicKeyFormat = PhoneKeyProtocolConstants.SupportedPublicKeyFormat,
                    PublicKeySpkiBase64 = string.Empty,
                    PublicKeyFingerprint = "AA:BB",
                    KeyStorageProvider = "WindowsCngMachine",
                    IsRegisteredOnServer = connected
                },
                LastCommunicationUtc = clock.UtcNow
            };
        }

        public void SetPendingEnrollmentToken(string? enrollmentToken) { }
        public Task<ServerHealthStatus?> TestServerConnectionAsync(CancellationToken ct = default) => Task.FromResult<ServerHealthStatus?>(null);
        public Task<WindowsDeviceIdentityInfo> EnsureRegisteredAsync(CancellationToken ct = default) => throw new NotImplementedException();
        public Task<InternetConnectionSnapshot> ConnectAsync(CancellationToken ct = default) => Task.FromResult(CurrentSnapshot);
        public Task DisconnectAsync(CancellationToken ct = default) => Task.CompletedTask;
        public Task PrepareServerMigrationAsync(string newServerBaseUrl, string? newOwnerKey = null, CancellationToken ct = default) => Task.CompletedTask;
        public Task<bool> RotateSessionAsync(CancellationToken ct = default) => Task.FromResult(true);
        public Task<string> GetValidAccessTokenAsync(CancellationToken ct = default) => Task.FromResult("tok");
        public Task<IReadOnlyList<ServerDeviceSummary>> RefreshServerDevicesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<ServerDeviceSummary>>(Array.Empty<ServerDeviceSummary>());
        public Task<ServerDeviceSummary> RenameServerDeviceAsync(string deviceId, string newDisplayName, CancellationToken ct = default)
            => Task.FromResult(new ServerDeviceSummary { DeviceId = deviceId, DeviceType = "ANDROID", DisplayName = newDisplayName, IsEnabled = true, PublicKeyAlgorithm = "EC-P256", PublicKeyFormat = "X.509-SPKI-DER", PublicKeyFingerprint = "FP" });
        public Task<ServerDeviceSummary> SetServerDeviceEnabledAsync(string deviceId, bool enabled, CancellationToken ct = default)
            => Task.FromResult(new ServerDeviceSummary { DeviceId = deviceId, DeviceType = "ANDROID", DisplayName = deviceId, IsEnabled = enabled, PublicKeyAlgorithm = "EC-P256", PublicKeyFormat = "X.509-SPKI-DER", PublicKeyFingerprint = "FP" });
        public Task RevokeServerDeviceAsync(string deviceId, string? reason = null, CancellationToken ct = default) => Task.CompletedTask;
        public Task<RemoteAuthWorkflowSnapshot> RequestRemoteFingerprintAuthenticationAsync(string targetDeviceId, AuthenticationPurpose purpose = AuthenticationPurpose.WorkstationUnlock, CancellationToken ct = default) => throw new NotImplementedException();
        public Task<bool> CancelActiveRemoteAuthenticationAsync(string? reason = null, CancellationToken ct = default) => Task.FromResult(false);
        public Task<bool> CheckAndExpireActiveRemoteAuthenticationAsync(CancellationToken ct = default) => Task.FromResult(false);
        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }

    private sealed class MiniStubApi : IBackendApiClient
    {
        private readonly IClock _clock;
        public MiniStubApi(IClock clock) => _clock = clock;

        public Task<ServerHealthStatus> GetHealthAsync(Uri baseUri, TimeSpan timeout, CancellationToken ct = default)
            => Task.FromResult(new ServerHealthStatus { Status = "ok", Service = "phonekey-server", ProtocolVersion = 1, Database = "connected", DatabaseProvider = "sqlite", Version = "1.0.0" });

        public Task<DeviceRegistrationApiResult> RegisterWindowsDeviceAsync(
            Uri baseUri, string ownerKey, string? ownerDisplayName, string deviceId, string displayName,
            string publicKeySpkiBase64, string timestampUtcIso, string nonceBase64,
            string proofOfPossessionSignatureBase64, TimeSpan timeout, CancellationToken ct = default,
            string? enrollmentToken = null)
            => Task.FromResult(new DeviceRegistrationApiResult
            {
                Device = new ServerDeviceSummary { DeviceId = deviceId, DeviceType = "WINDOWS", DisplayName = displayName, IsEnabled = true, PublicKeyAlgorithm = "EC-P256", PublicKeyFormat = "X.509-SPKI-DER", PublicKeyFingerprint = "FP", RegisteredAtUtc = _clock.UtcNow },
                Session = new IssuedDeviceSession { SessionId = "s_1", SessionToken = "tok_1", ExpiresAtUtc = _clock.UtcNow.AddHours(1), ServerUrl = baseUri.ToString().TrimEnd('/') }
            });

        public Task<SessionLoginChallenge> RequestSessionLoginChallengeAsync(Uri baseUri, string deviceId, TimeSpan timeout, CancellationToken ct = default)
            => Task.FromResult(new SessionLoginChallenge { NonceId = "lc_1", NonceBase64 = Convert.ToBase64String(new byte[32]), ExpiresAtUtc = _clock.UtcNow.AddMinutes(5) });

        public Task<IssuedDeviceSession> VerifySessionLoginAsync(Uri baseUri, string deviceId, string nonceId, string signatureBase64, TimeSpan timeout, CancellationToken ct = default)
            => Task.FromResult(new IssuedDeviceSession { SessionId = "s_1", SessionToken = "tok_1", ExpiresAtUtc = _clock.UtcNow.AddHours(1), ServerUrl = baseUri.ToString().TrimEnd('/') });

        public Task<IssuedDeviceSession> RotateSessionAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken ct = default)
            => Task.FromResult(new IssuedDeviceSession { SessionId = "s_2", SessionToken = "tok_2", ExpiresAtUtc = _clock.UtcNow.AddHours(1), ServerUrl = baseUri.ToString().TrimEnd('/') });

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

        public Task CancelPairingSessionAsync(Uri baseUri, string bearerToken, string pairingId, TimeSpan timeout, CancellationToken ct = default)
            => Task.CompletedTask;

        public Task<RemoteAuthSessionStatus> GetAuthSessionStatusAsync(Uri baseUri, string bearerToken, string authSessionId, TimeSpan timeout, CancellationToken ct = default)
            => throw new NotImplementedException();
    }

    private sealed class MiniStubWs : IPhoneKeyWebSocketClient
    {
        public bool IsConnected { get; private set; }
        public bool IsAuthenticated { get; private set; }
        public DateTimeOffset? LastActivityUtc { get; private set; }
        public AuthenticationChallenge? LastSentChallenge { get; private set; }
        public string? LastVerificationMessage { get; private set; }

        public event EventHandler<WebSocketAuthAckEvent>? Authenticated { add { } remove { } }
        public event EventHandler<DeviceOnlineStatusEvent>? DeviceStatusReceived { add { } remove { } }
        public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived { add { } remove { } }
        public event EventHandler<RemoteAuthRequestEvent>? AuthSessionRequested;
        public event EventHandler<RemoteAuthResponseEvent>? AuthResponseReceived;
        public event EventHandler<RemoteAuthLifecycleEvent>? AuthLifecycleReceived { add { } remove { } }
        public event EventHandler<WebSocketServerErrorEvent>? ServerErrorReceived { add { } remove { } }
        public event EventHandler<string>? Disconnected { add { } remove { } }

        public void RaiseAuthRequest(RemoteAuthRequestEvent evt) => AuthSessionRequested?.Invoke(this, evt);
        public void RaiseAuthResponse(RemoteAuthResponseEvent evt) => AuthResponseReceived?.Invoke(this, evt);

        public Task<WebSocketAuthAckEvent> ConnectAndAuthenticateAsync(Uri webSocketUri, string sessionToken, TimeSpan connectTimeout, CancellationToken ct = default)
        {
            IsConnected = true;
            IsAuthenticated = true;
            LastActivityUtc = DateTimeOffset.UtcNow;
            return Task.FromResult(new WebSocketAuthAckEvent
            {
                DeviceId = "win_u1",
                DeviceType = "WINDOWS",
                DisplayName = "RUSALA_SM02",
                PairedDeviceIds = new[] { "and_unlocked_01" },
                OnlinePairedDeviceIds = new[] { "and_unlocked_01" }
            });
        }

        public Task DisconnectAsync(string reason = "Normal closure", CancellationToken ct = default)
        {
            IsConnected = false;
            IsAuthenticated = false;
            return Task.CompletedTask;
        }

        public Task SendWindowsSessionStateAsync(WindowsSessionLockState state, DateTimeOffset observedAtUtc, CancellationToken ct = default) => Task.CompletedTask;

        public Task SendAuthChallengeAsync(string authSessionId, AuthenticationChallenge challenge, string correlationId, CancellationToken ct = default)
        {
            LastSentChallenge = challenge;
            return Task.CompletedTask;
        }

        public Task SendAuthVerificationResultAsync(string authSessionId, bool verified, string status, string message, string correlationId, CancellationToken ct = default)
        {
            LastVerificationMessage = message;
            return Task.CompletedTask;
        }

        public Task SendAuthCancelAsync(string authSessionId, string? reason, string correlationId, CancellationToken ct = default)
            => Task.CompletedTask;

        public ValueTask DisposeAsync() => ValueTask.CompletedTask;
    }
}
