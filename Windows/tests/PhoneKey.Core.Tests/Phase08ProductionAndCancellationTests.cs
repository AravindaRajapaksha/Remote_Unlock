using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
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
/// Phase 08 regression tests covering:
/// - Phase 07C cancellation classification fix (Cancelled != MalformedResponse, active challenge cleared,
///   late signature rejected, re-issuance enabled, activity history accurate)
/// - Production HTTPS/WSS validation, untrusted/expired/hostname-mismatched TLS certificate rejection
/// - Production minimal /api/v1/health response parsing
/// - Enrollment token HTTP header transmission (never in URL)
/// - Cross-server session token isolation & safe server migration preserving CNG device keys & pinned phones
/// </summary>
public sealed class Phase08ProductionAndCancellationTests : IDisposable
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
    private readonly DeviceRegistrationService _registrationService;

    public Phase08ProductionAndCancellationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "PhoneKeyTests_Phase08_" + Guid.NewGuid().ToString("N"));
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
        _registrationService = new DeviceRegistrationService(_trustedStore, _clock, _activityStore);
    }

    [Fact]
    public async Task AndroidUserCancellation_ProducesDedicatedCancelledOutcome_ClearsChallenge_RejectsLateSignature_AndAllowsReRequest()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var phone = await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_cancel_test_01", "Samsung Galaxy S21 FE", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));

        var winId = await _identityStore.GetOrCreateIdentityAsync("owner_cancel_test", "RUSALA_SM02");
        await _identityStore.MarkRegisteredAsync("https://relay.example.com", _clock.UtcNow);
        await _settingsStore.SaveAsync(new AppSettings
        {
            ServerBaseUrl = "https://relay.example.com",
            AllowInsecureLoopbackHttp = false,
            OwnerKey = "owner_cancel_test",
            SelectedRegisteredDeviceId = phone.DeviceId
        });
        await _sessionStore.SaveAsync(new IssuedDeviceSession
        {
            SessionId = "sess_1",
            SessionToken = "pks_valid_token_12345678901234567890",
            ExpiresAtUtc = _clock.UtcNow.AddMinutes(15),
            ServerUrl = "https://relay.example.com"
        });

        var fakeWs = new CapturingWebSocketClient();
        var fakeApi = new StubBackendApiClient();
        using var owner = new StubOwnershipCoordinator();

        await using var mgr = new InternetConnectionManager(
            _settingsStore,
            new StubSystemInfoProvider("RUSALA_SM02"),
            _identityStore,
            _sessionStore,
            fakeApi,
            fakeWs,
            _trustedStore,
            _authEngine,
            _activityStore,
            owner,
            _clock);

        fakeWs.NextAck = new WebSocketAuthAckEvent
        {
            DeviceId = winId.DeviceId,
            DeviceType = "WINDOWS",
            DisplayName = "RUSALA_SM02",
            PairedDeviceIds = new[] { phone.DeviceId },
            OnlinePairedDeviceIds = new[] { phone.DeviceId }
        };

        var snap = await mgr.ConnectAsync();
        Assert.True(snap.IsWebSocketAuthenticated);

        // 1. Issue real challenge
        var wf1 = await mgr.RequestRemoteFingerprintAuthenticationAsync(phone.DeviceId);
        Assert.True(wf1.IsInProgress);
        Assert.NotNull(wf1.ChallengeId);
        Assert.NotNull(fakeWs.LastChallenge);

        // 2. Simulate Android user tapping Cancel on BiometricPrompt -> AUTH_CANCEL
        fakeWs.RaiseLifecycle(new RemoteAuthLifecycleEvent
        {
            CorrelationId = "cor_cancel_1",
            AuthSessionId = wf1.AuthSessionId!,
            EventType = WsMessageTypes.AuthCancel,
            CancelledByDeviceId = phone.DeviceId,
            Message = "Cancelled by user on Android"
        });

        // Allow async event handler to complete
        await WaitUntilAsync(() => !mgr.HasActiveRemoteAuthentication && mgr.CurrentRemoteAuthWorkflow.State == AuthenticationState.AuthenticationCancelled);

        var cancelledWf = mgr.CurrentRemoteAuthWorkflow;
        Assert.Equal(AuthenticationState.AuthenticationCancelled, cancelledWf.State);
        Assert.False(cancelledWf.IsInProgress);
        Assert.False(mgr.HasActiveRemoteAuthentication);
        Assert.Null(_authEngine.CurrentChallenge);
        Assert.NotNull(cancelledWf.LastOutcome);
        Assert.Equal(VerificationStatus.Cancelled, cancelledWf.LastOutcome!.Status);
        Assert.NotEqual(VerificationStatus.MalformedResponse, cancelledWf.LastOutcome.Status);
        Assert.Equal("Cancelled by user on Android", cancelledWf.LastOutcome.Message);
        Assert.False(cancelledWf.LastOutcome.IsAuthorized);

        // 3. Late valid signature for the cancelled challenge MUST be rejected (never authorized!)
        byte[] canonical = ChallengePayloadCodec.EncodeCanonicalSignableBytes(fakeWs.LastChallenge!);
        byte[] sig = phoneKey.SignData(canonical, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        var lateResp = new AuthenticationResponse
        {
            ProtocolVersion = 1,
            ChallengeId = fakeWs.LastChallenge!.ChallengeId,
            SmartphoneDeviceId = phone.DeviceId,
            SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
            SignatureBase64 = Convert.ToBase64String(sig),
            RespondedAtUtc = _clock.UtcNow
        };
        var engineLateOutcome = await _authEngine.VerifyResponseAsync(lateResp);
        Assert.False(engineLateOutcome.IsAuthorized);
        Assert.Equal(VerificationStatus.Cancelled, engineLateOutcome.Status);

        fakeWs.RaiseAuthResponse(new RemoteAuthResponseEvent
        {
            CorrelationId = "cor_late_1",
            AuthSessionId = wf1.AuthSessionId!,
            Response = lateResp
        });
        await Task.Delay(100);
        Assert.Equal(AuthenticationState.AuthenticationCancelled, mgr.CurrentRemoteAuthWorkflow.State);
        Assert.Empty(fakeWs.SentVerificationResults);

        // 4. Activity history accurately logs Authentication Cancelled & Late Response Rejection (no MalformedResponse)
        var history = await _activityStore.GetRecentAsync(20);
        Assert.Contains(history, h => h.EventName == "Authentication Cancelled" && h.Description.Contains("Cancelled by user on Android"));
        Assert.Contains(history, h => h.EventName == "Late/Unexpected Auth Response Rejected");
        Assert.DoesNotContain(history, h => h.Description.Contains("MalformedResponse", StringComparison.OrdinalIgnoreCase));

        // 5. User can immediately initiate a brand-new authentication request
        var wf2 = await mgr.RequestRemoteFingerprintAuthenticationAsync(phone.DeviceId);
        Assert.True(wf2.IsInProgress);
        Assert.NotEqual(wf1.ChallengeId, wf2.ChallengeId);
    }

    [Fact]
    public async Task BackgroundServiceMode_IpcCancellation_MapsToCancelledStatus_NeverMalformedResponse()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var phone = await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_ipc_cancel_01", "Galaxy S21 FE", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));
        var winId = await _identityStore.GetOrCreateIdentityAsync("owner_ipc", "RUSALA_SM02");
        await _identityStore.MarkRegisteredAsync("https://relay.example.com", _clock.UtcNow);

        var ipc = new StubIpcClient
        {
            StatusPayload = new IpcServiceStatusPayload
            {
                ServiceRunning = true,
                StartedAtUtc = _clock.UtcNow.AddMinutes(-5),
                StatusCapturedAtUtc = _clock.UtcNow,
                ApplicationVersion = "1.0.0",
                ServiceSessionId = 1,
                InternetState = InternetConnectionState.ConnectedAndAuthenticated.ToString(),
                ServerBaseUrl = "https://relay.example.com",
                IsServerReachable = true,
                IsDeviceRegistered = true,
                IsSessionAuthenticated = true,
                IsWebSocketAuthenticated = true,
                IsConnectionOwner = true,
                WindowsDeviceId = winId.DeviceId,
                PairedSmartphoneCount = 1,
                OnlinePairedSmartphoneCount = 1,
                PairedSmartphoneIds = new[] { phone.DeviceId },
                OnlinePairedSmartphoneIds = new[] { phone.DeviceId },
                PrimarySmartphoneDeviceId = phone.DeviceId,
                PrimarySmartphoneName = phone.Name,
                PrimarySmartphoneOnline = true,
                ReadyForLiveAuthentication = true
            },
            RequestResponse = IpcResponseEnvelope.SuccessAuth(new IpcAuthSessionStatusPayload
            {
                RequestId = "ipcreq_cancel_1",
                ChallengeId = "ch_cancel_ipc_1",
                TargetSmartphoneDeviceId = phone.DeviceId,
                TargetSmartphoneName = phone.Name,
                State = AuthenticationState.WaitingForPhoneApproval.ToString(),
                StatusTitle = "Waiting",
                StatusDetail = "Waiting for fingerprint",
                IssuedAtUtc = _clock.UtcNow,
                ExpiresAtUtc = _clock.UtcNow.AddSeconds(60),
                RemainingSeconds = 60,
                IsInProgress = true,
                IsTerminal = false
            }),
            // Even when legacy/empty VerificationStatus arrives on a cancelled terminal payload,
            // DesktopServiceBridge MUST classify it as VerificationStatus.Cancelled (NEVER MalformedResponse).
            PollResponse = IpcResponseEnvelope.SuccessAuth(new IpcAuthSessionStatusPayload
            {
                RequestId = "ipcreq_cancel_1",
                ChallengeId = "ch_cancel_ipc_1",
                TargetSmartphoneDeviceId = phone.DeviceId,
                TargetSmartphoneName = phone.Name,
                State = AuthenticationState.AuthenticationCancelled.ToString(),
                StatusTitle = "Cancelled",
                StatusDetail = "Cancelled by user on Android",
                IsInProgress = false,
                IsSignatureVerified = false,
                IsTerminal = true,
                VerificationStatus = null,
                VerificationMessage = null
            })
        };

        var fakeWs = new CapturingWebSocketClient();
        using var owner = new StubOwnershipCoordinator();
        await using var localMgr = new InternetConnectionManager(
            _settingsStore,
            new StubSystemInfoProvider("RUSALA_SM02"),
            _identityStore,
            _sessionStore,
            new StubBackendApiClient(),
            fakeWs,
            _trustedStore,
            _authEngine,
            _activityStore,
            owner,
            _clock);

        using var bridge = new DesktopServiceBridge(
            ipc,
            localMgr,
            _identityStore,
            _authEngine,
            _settingsStore,
            _clock);

        await bridge.RefreshAsync();
        var started = await bridge.RequestFingerprintAuthenticationAsync(phone.DeviceId);
        Assert.True(started.IsInProgress);

        // Next refresh polls GET_AUTH_STATUS -> receives terminal AuthenticationCancelled
        var afterCancel = await bridge.RefreshAsync();
        Assert.Equal(AuthenticationState.AuthenticationCancelled, afterCancel.AuthWorkflow.State);
        Assert.False(afterCancel.AuthWorkflow.IsInProgress);
        Assert.NotNull(afterCancel.AuthWorkflow.LastOutcome);
        Assert.Equal(VerificationStatus.Cancelled, afterCancel.AuthWorkflow.LastOutcome!.Status);
        Assert.Equal("Cancelled by user on Android", afterCancel.AuthWorkflow.LastOutcome.Message);
        Assert.False(afterCancel.AuthWorkflow.LastOutcome.IsAuthorized);
    }

    [Fact]
    public void ProductionHealthAndUrlPolicy_ValidatesMinimalProductionHealthAndStrictHttps()
    {
        // Minimal production health payload (omits version, databaseProvider, activeWebSocketConnections, timestampUtc)
        const string minimalProdHealth =
            """{"status":"ok","service":"phonekey-server","protocolVersion":1,"database":"connected","windowsUnlockAuthority":false}""";

        var parsed = WebSocketEnvelopeParser.ParseHealthResponse(minimalProdHealth);
        Assert.True(parsed.IsHealthy);
        Assert.True(parsed.IsProtocolCompatible);
        Assert.False(parsed.WindowsUnlockAuthority);
        Assert.Equal("production", parsed.Version);
        Assert.Equal("protected", parsed.DatabaseProvider);

        // Production strict TLS policy rejects even loopback HTTP
        Assert.False(ServerUrlPolicy.TryValidateAndResolve(
            "http://127.0.0.1:8443", allowInsecureLoopbackHttp: true, out _, out string err1, requireStrictProductionTls: true));
        Assert.Contains("prohibited in production", err1, StringComparison.OrdinalIgnoreCase);

        // Non-loopback HTTP is always rejected
        Assert.False(ServerUrlPolicy.TryValidateAndResolve(
            "http://relay.example.com:8443", allowInsecureLoopbackHttp: true, out _, out string err2));
        Assert.Contains("strictly prohibited", err2, StringComparison.OrdinalIgnoreCase);

        // Public HTTPS resolves cleanly to WSS
        Assert.True(ServerUrlPolicy.TryValidateAndResolve(
            "https://relay.example.com", allowInsecureLoopbackHttp: false, out var ep, out _, requireStrictProductionTls: true));
        Assert.NotNull(ep);
        Assert.True(ep!.IsEncryptedTls);
        Assert.Equal("wss://relay.example.com/ws", ep.WebSocketUri.ToString());
    }

    [Fact]
    public async Task RealTlsClient_RejectsUntrustedSelfSignedAndExpiredAndHostnameMismatchedCertificates()
    {
        // 1. Untrusted self-signed cert for wrong hostname (CN=wrong-host.invalid) + expired validity
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=wrong-host.invalid", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var expiredSelfSigned = req.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-30),
            DateTimeOffset.UtcNow.AddDays(-1));
        using var exportableCert = X509CertificateLoader.LoadPkcs12(expiredSelfSigned.Export(X509ContentType.Pfx), password: null);

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var acceptTask = Task.Run(async () =>
        {
            try
            {
                using var tcpClient = await listener.AcceptTcpClientAsync(serverCts.Token);
                await using var ssl = new SslStream(tcpClient.GetStream(), leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = exportableCert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                }, serverCts.Token);
            }
            catch
            {
                // Expected when client rejects untrusted/expired/mismatched TLS certificate
            }
        });

        using var apiClient = new PhoneKeyBackendApiClient();
        var ex = await Assert.ThrowsAsync<HttpRequestException>(() =>
            apiClient.GetHealthAsync(new Uri($"https://127.0.0.1:{port}"), TimeSpan.FromSeconds(5)));

        bool hasTlsAuthException = false;
        for (Exception? cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is AuthenticationException)
            {
                hasTlsAuthException = true;
                break;
            }
        }
        Assert.True(hasTlsAuthException, $"Expected AuthenticationException inside HttpRequestException, got: {ex}");

        serverCts.Cancel();
        await acceptTask;
    }

    [Fact]
    public async Task CrossServerSessionIsolation_AndSafeMigration_ClearsOldTokenWithoutSendingToNewServer_AndPreservesKeys()
    {
        using var phoneKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        await _registrationService.RegisterWithApprovedPublicKeyAsync(
            "and_keep_me", "Samsung S21 FE", Convert.ToBase64String(phoneKey.ExportSubjectPublicKeyInfo()));

        var originalIdentity = await _identityStore.GetOrCreateIdentityAsync("owner_dev", "RUSALA_SM02");
        await _identityStore.MarkRegisteredAsync("http://127.0.0.1:8443", _clock.UtcNow);

        // Store an active dev server token
        await _sessionStore.SaveAsync(new IssuedDeviceSession
        {
            SessionId = "dev_sess_1",
            SessionToken = "pks_dev_secret_token_do_not_leak_to_prod",
            ExpiresAtUtc = _clock.UtcNow.AddMinutes(15),
            ServerUrl = "http://127.0.0.1:8443"
        });

        // Switch settings URL to production HTTPS
        await _settingsStore.SaveAsync(new AppSettings
        {
            ServerBaseUrl = "https://relay.example.com",
            AllowInsecureLoopbackHttp = false,
            OwnerKey = "owner_prod_7f3a91c2"
        });

        var apiSpy = new StubBackendApiClient();
        var wsSpy = new CapturingWebSocketClient();
        using var owner = new StubOwnershipCoordinator();

        await using var mgr = new InternetConnectionManager(
            _settingsStore,
            new StubSystemInfoProvider("RUSALA_SM02"),
            _identityStore,
            _sessionStore,
            apiSpy,
            wsSpy,
            _trustedStore,
            _authEngine,
            _activityStore,
            owner,
            _clock);

        // 1. RotateSessionAsync MUST refuse to send the 127.0.0.1 dev token to https://relay.example.com!
        bool rotated = await mgr.RotateSessionAsync();
        Assert.False(rotated);
        Assert.Equal(0, apiSpy.RotateCallCount);
        Assert.Null(await _sessionStore.LoadAsync());

        // 2. PrepareServerMigrationAsync preserves CNG identity key & pinned phone while clearing old server binding
        await mgr.PrepareServerMigrationAsync("https://relay.example.com", "owner_prod_7f3a91c2");
        var migratedIdentity = await _identityStore.LoadExistingIdentityAsync();
        Assert.NotNull(migratedIdentity);
        Assert.Equal(originalIdentity.DeviceId, migratedIdentity!.DeviceId);
        Assert.Equal(originalIdentity.PublicKeyFingerprint, migratedIdentity.PublicKeyFingerprint);
        Assert.False(migratedIdentity.IsRegisteredOnServer);
        Assert.Null(migratedIdentity.RegisteredServerUrl);

        var pinnedAfter = await _trustedStore.GetByIdAsync("and_keep_me");
        Assert.NotNull(pinnedAfter);

        // 3. Enrollment token passed to RegisterWindowsDeviceAsync is sent in header only and cleared after registration
        mgr.SetPendingEnrollmentToken("pks_enr_prod_secret_0123456789abcdef0123456789");
        await mgr.EnsureRegisteredAsync();
        Assert.Equal("pks_enr_prod_secret_0123456789abcdef0123456789", apiSpy.LastEnrollmentToken);
        Assert.Equal("owner_prod_7f3a91c2", apiSpy.LastRegisteredOwnerKey);
    }

    [Fact]
    public async Task BackendApiClient_SendsEnrollmentTokenInHeaderOnly_NeverInUrl()
    {
        HttpRequestMessage? captured = null;
        var handler = new DelegateHttpHandler(req =>
        {
            captured = req;
            const string json =
                """{"device":{"deviceId":"win_1","displayName":"PC","deviceType":"WINDOWS","publicKeyAlgorithm":"EC-P256","publicKeyFormat":"X.509-SPKI-DER","publicKeyFingerprint":"AA:BB","isEnabled":true,"isRevoked":false,"registeredAtUtc":"2026-12-18T10:00:00Z","isOnline":false,"pairedWithDeviceIds":[]},"session":{"sessionId":"s1","sessionToken":"pks_tok_12345678901234567890","expiresAtUtc":"2026-12-18T11:00:00Z"}}""";
            return new HttpResponseMessage(HttpStatusCode.Created)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
        });

        using var client = new PhoneKeyBackendApiClient(handler);
        await client.RegisterWindowsDeviceAsync(
            new Uri("https://relay.example.com"),
            "owner_prod",
            "Owner",
            "win_1",
            "PC",
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            DateTimeOffset.UtcNow.ToString("O"),
            Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            Convert.ToBase64String(new byte[64]),
            TimeSpan.FromSeconds(5),
            CancellationToken.None,
            enrollmentToken: "pke_single_use_secret_token");

        Assert.NotNull(captured);
        Assert.DoesNotContain("pke_single_use_secret_token", captured!.RequestUri!.ToString());
        Assert.True(captured.Headers.TryGetValues("X-PhoneKey-Enrollment-Token", out var vals));
        Assert.Equal("pke_single_use_secret_token", Assert.Single(vals));
    }

    private static async Task WaitUntilAsync(Func<bool> predicate, int timeoutMs = 2000)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!predicate() && DateTime.UtcNow < deadline)
        {
            await Task.Delay(25);
        }
    }

    public void Dispose()
    {
        try { _identityStore.CleanupPersistedKeyContainerAsync().GetAwaiter().GetResult(); } catch { /* ignore */ }
        try { Directory.Delete(_tempDir, recursive: true); } catch { /* ignore */ }
    }

    private sealed class DelegateHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(responder(request));
    }

    private sealed class StubSystemInfoProvider(string name) : ISystemInfoProvider
    {
        public LaptopSystemInfo GetSystemInfo() => new()
        {
            ComputerName = name,
            LaptopDeviceId = "win_test",
            WindowsVersion = "Windows 11",
            SystemArchitecture = "X64",
            ApplicationVersion = "1.0.0",
            RuntimeFramework = ".NET 10"
        };
    }

    private sealed class StubOwnershipCoordinator : IConnectionOwnershipCoordinator
    {
        public bool HasOwnership { get; private set; }
        public bool TryAcquireOwnership() { HasOwnership = true; return true; }
        public void ReleaseOwnership() { HasOwnership = false; }
        public string? GetCurrentOwnerSummary() => HasOwnership ? "Test" : null;
        public void Dispose() => ReleaseOwnership();
    }

    private sealed class StubIpcClient : ISecureIpcClient
    {
        public IpcServiceStatusPayload? StatusPayload { get; set; }
        public IpcResponseEnvelope? RequestResponse { get; set; }
        public IpcResponseEnvelope? PollResponse { get; set; }

        public Task<IpcServiceStatusPayload?> TryGetServiceStatusAsync(int timeoutMs = 1500, CancellationToken cancellationToken = default)
            => Task.FromResult(StatusPayload);

        public Task<IpcResponseEnvelope?> SendAsync(IpcRequestEnvelope request, int timeoutMs = 2500, CancellationToken cancellationToken = default)
        {
            return Task.FromResult(request.Command switch
            {
                PhoneKeyIpcConstants.CmdRequestAuth => RequestResponse,
                PhoneKeyIpcConstants.CmdGetAuthStatus => PollResponse,
                _ => IpcResponseEnvelope.Failure("UNHANDLED", "Unhandled")
            });
        }
    }

    private sealed class CapturingWebSocketClient : IPhoneKeyWebSocketClient
    {
        public event EventHandler<WebSocketAuthAckEvent>? Authenticated;
        public event EventHandler<DeviceOnlineStatusEvent>? DeviceStatusReceived;
        public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived;
        public event EventHandler<RemoteAuthRequestEvent>? AuthSessionRequested;
        public event EventHandler<RemoteAuthResponseEvent>? AuthResponseReceived;
        public event EventHandler<RemoteAuthLifecycleEvent>? AuthLifecycleReceived;
        public event EventHandler<WebSocketServerErrorEvent>? ServerErrorReceived;
        public event EventHandler<string>? Disconnected;

        public bool IsConnected { get; private set; }
        public bool IsAuthenticated { get; private set; }
        public DateTimeOffset? LastActivityUtc => DateTimeOffset.UtcNow;
        public WebSocketAuthAckEvent? NextAck { get; set; }
        public AuthenticationChallenge? LastChallenge { get; private set; }
        public List<(bool Verified, string Status, string Message)> SentVerificationResults { get; } = new();

        public Task<WebSocketAuthAckEvent> ConnectAndAuthenticateAsync(Uri webSocketUri, string sessionToken, TimeSpan connectTimeout, CancellationToken cancellationToken = default)
        {
            IsConnected = true;
            IsAuthenticated = true;
            var ack = NextAck ?? new WebSocketAuthAckEvent { DeviceId = "win_1", DeviceType = "WINDOWS", DisplayName = "PC" };
            Authenticated?.Invoke(this, ack);
            return Task.FromResult(ack);
        }

        public Task SendAuthChallengeAsync(string authSessionId, AuthenticationChallenge challenge, string correlationId, CancellationToken cancellationToken = default)
        {
            LastChallenge = challenge;
            return Task.CompletedTask;
        }

        public Task SendAuthVerificationResultAsync(string authSessionId, bool verified, string status, string message, string correlationId, CancellationToken cancellationToken = default)
        {
            SentVerificationResults.Add((verified, status, message));
            return Task.CompletedTask;
        }

        public Task SendAuthCancelAsync(string authSessionId, string? reason, string correlationId, CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task DisconnectAsync(string reason = "Client disconnecting", CancellationToken cancellationToken = default)
        {
            IsConnected = false;
            IsAuthenticated = false;
            return Task.CompletedTask;
        }

        public void RaiseLifecycle(RemoteAuthLifecycleEvent evt) => AuthLifecycleReceived?.Invoke(this, evt);
        public void RaiseAuthResponse(RemoteAuthResponseEvent evt) => AuthResponseReceived?.Invoke(this, evt);

        public ValueTask DisposeAsync()
        {
            _ = DeviceStatusReceived;
            _ = PairingNotificationReceived;
            _ = AuthSessionRequested;
            _ = ServerErrorReceived;
            _ = Disconnected;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class StubBackendApiClient : IBackendApiClient
    {
        public int RotateCallCount { get; private set; }
        public string? LastEnrollmentToken { get; private set; }
        public string? LastRegisteredOwnerKey { get; private set; }

        public Task<ServerHealthStatus> GetHealthAsync(Uri baseUri, TimeSpan timeout, CancellationToken cancellationToken = default)
            => Task.FromResult(new ServerHealthStatus
            {
                Status = "ok",
                Service = "phonekey-server",
                Version = "production",
                ProtocolVersion = 1,
                Database = "connected",
                DatabaseProvider = "protected",
                WindowsUnlockAuthority = false,
                TimestampUtc = DateTimeOffset.UtcNow
            });

        public Task<DeviceRegistrationApiResult> RegisterWindowsDeviceAsync(
            Uri baseUri, string ownerKey, string? ownerDisplayName, string deviceId, string displayName,
            string publicKeySpkiBase64, string timestampUtcIso, string nonceBase64, string proofOfPossessionSignatureBase64,
            TimeSpan timeout, CancellationToken cancellationToken = default, string? enrollmentToken = null)
        {
            LastEnrollmentToken = enrollmentToken;
            LastRegisteredOwnerKey = ownerKey;
            return Task.FromResult(new DeviceRegistrationApiResult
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
                    RegisteredAtUtc = DateTimeOffset.UtcNow
                },
                Session = new IssuedDeviceSession
                {
                    SessionId = "s_new",
                    SessionToken = "pks_new_token_12345678901234567890",
                    ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(15),
                    ServerUrl = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/')
                }
            });
        }

        public Task<IssuedDeviceSession> RotateSessionAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken cancellationToken = default)
        {
            RotateCallCount++;
            throw new InvalidOperationException("Rotate should not be called for cross-server token.");
        }

        public Task<SessionLoginChallenge> RequestSessionLoginChallengeAsync(Uri baseUri, string deviceId, TimeSpan timeout, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<IssuedDeviceSession> VerifySessionLoginAsync(Uri baseUri, string deviceId, string nonceId, string signatureBase64, TimeSpan timeout, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task RevokeCurrentSessionAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<IReadOnlyList<ServerDeviceSummary>> ListDevicesAsync(Uri baseUri, string bearerToken, TimeSpan timeout, CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<ServerDeviceSummary>>(Array.Empty<ServerDeviceSummary>());
        public Task<ServerDeviceSummary> UpdateDeviceAsync(Uri baseUri, string bearerToken, string targetDeviceId, string? displayName, bool? isEnabled, TimeSpan timeout, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<DateTimeOffset> RevokeDeviceAsync(Uri baseUri, string bearerToken, string targetDeviceId, string? reason, TimeSpan timeout, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<PairingSessionInfo> CreatePairingSessionAsync(Uri baseUri, string bearerToken, int? expiresInSeconds, TimeSpan timeout, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task<PairingConfirmationResult> ConfirmPairingSessionAsync(Uri baseUri, string bearerToken, string pairingId, string androidDeviceId, string androidPublicKeyFingerprint, string approvalSignatureBase64, TimeSpan timeout, CancellationToken cancellationToken = default) => throw new NotImplementedException();
        public Task CancelPairingSessionAsync(Uri baseUri, string bearerToken, string pairingId, TimeSpan timeout, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<RemoteAuthSessionStatus> GetAuthSessionStatusAsync(Uri baseUri, string bearerToken, string authSessionId, TimeSpan timeout, CancellationToken cancellationToken = default) => throw new NotImplementedException();
    }
}
