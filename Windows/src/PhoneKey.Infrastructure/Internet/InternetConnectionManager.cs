using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Security.Authentication;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Orchestrates the complete Windows-to-PhoneKey-Server internet lifecycle:
/// health probes, CNG/DPAPI device identity, Proof-of-Possession registration,
/// short-lived session authentication/rotation, authenticated WebSocket transport,
/// bounded exponential reconnection with jitter, single-owner process coordination,
/// and independent cryptographic verification of relayed remote authentication requests.
/// </summary>
public sealed class InternetConnectionManager : IInternetConnectionManager
{
    private readonly ISettingsStore _settingsStore;
    private readonly ISystemInfoProvider _systemInfoProvider;
    private readonly IWindowsDeviceIdentityStore _identityStore;
    private readonly IInternetSessionStore _sessionStore;
    private readonly IBackendApiClient _apiClient;
    private readonly IPhoneKeyWebSocketClient _wsClient;
    private readonly ITrustedDeviceStore _trustedDeviceStore;
    private readonly IAuthenticationEngine _authEngine;
    private readonly IActivityHistoryStore _activityHistory;
    private readonly IConnectionOwnershipCoordinator _ownershipCoordinator;
    private readonly IClock _clock;
    private readonly ReconnectBackoffPolicy _backoffPolicy;
    private readonly IWindowsSessionStateMonitor? _sessionStateMonitor;
    private readonly ILogger<InternetConnectionManager>? _logger;

    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private readonly SemaphoreSlim _remoteAuthGate = new(1, 1);
    private readonly object _snapshotLock = new();
    private readonly object _workflowLock = new();
    private readonly ConcurrentDictionary<string, ActiveRemoteAuthSession> _activeRemoteAuthSessions = new(StringComparer.Ordinal);

    private InternetConnectionSnapshot _snapshot = new();
    private RemoteAuthWorkflowSnapshot _remoteAuthWorkflow = new();
    private CancellationTokenSource? _reconnectCts;
    private CancellationTokenSource? _sessionRenewalCts;
    private CancellationTokenSource? _challengeExpiryCts;
    private string? _pendingEnrollmentToken;
    private DateTimeOffset _lastNetworkChangeHandledUtc = DateTimeOffset.MinValue;
    private volatile bool _userRequestedDisconnect;
    private volatile bool _disposed;

    private sealed record ActiveRemoteAuthSession(
        string AuthSessionId,
        string ChallengeId,
        string AndroidDeviceId,
        string AndroidDisplayName,
        AuthenticationPurpose Purpose,
        string CorrelationId,
        DateTimeOffset IssuedAtUtc,
        DateTimeOffset ExpiresAtUtc,
        bool IsPhoneInitiated = false,
        string WindowsDeviceId = "");

    public InternetConnectionManager(
        ISettingsStore settingsStore,
        ISystemInfoProvider systemInfoProvider,
        IWindowsDeviceIdentityStore identityStore,
        IInternetSessionStore sessionStore,
        IBackendApiClient apiClient,
        IPhoneKeyWebSocketClient wsClient,
        ITrustedDeviceStore trustedDeviceStore,
        IAuthenticationEngine authEngine,
        IActivityHistoryStore activityHistory,
        IConnectionOwnershipCoordinator ownershipCoordinator,
        IClock clock,
        ILogger<InternetConnectionManager>? logger = null,
        ReconnectBackoffPolicy? backoffPolicy = null,
        IWindowsSessionStateMonitor? sessionStateMonitor = null)
    {
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _systemInfoProvider = systemInfoProvider ?? throw new ArgumentNullException(nameof(systemInfoProvider));
        _identityStore = identityStore ?? throw new ArgumentNullException(nameof(identityStore));
        _sessionStore = sessionStore ?? throw new ArgumentNullException(nameof(sessionStore));
        _apiClient = apiClient ?? throw new ArgumentNullException(nameof(apiClient));
        _wsClient = wsClient ?? throw new ArgumentNullException(nameof(wsClient));
        _trustedDeviceStore = trustedDeviceStore ?? throw new ArgumentNullException(nameof(trustedDeviceStore));
        _authEngine = authEngine ?? throw new ArgumentNullException(nameof(authEngine));
        _activityHistory = activityHistory ?? throw new ArgumentNullException(nameof(activityHistory));
        _ownershipCoordinator = ownershipCoordinator ?? throw new ArgumentNullException(nameof(ownershipCoordinator));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _logger = logger;
        _backoffPolicy = backoffPolicy ?? new ReconnectBackoffPolicy();
        _sessionStateMonitor = sessionStateMonitor;

        _wsClient.DeviceStatusReceived += OnWsDeviceStatusReceived;
        _wsClient.PairingNotificationReceived += OnWsPairingNotificationReceived;
        _wsClient.AuthSessionRequested += (_, evt) => _ = HandleIncomingAuthRequestAsync(evt);
        _wsClient.AuthResponseReceived += (_, evt) => _ = HandleIncomingAuthResponseAsync(evt);
        _wsClient.AuthLifecycleReceived += (_, evt) => _ = HandleIncomingAuthLifecycleAsync(evt);
        _wsClient.ServerErrorReceived += OnWsServerErrorReceived;
        _wsClient.Disconnected += OnWsUnexpectedDisconnect;

        if (_sessionStateMonitor is not null)
        {
            _sessionStateMonitor.SessionStateChanged += OnWindowsSessionStateChanged;
        }

        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
    }

    public WindowsSessionLockState CurrentWindowsSessionState =>
        _sessionStateMonitor?.CurrentState.State ?? WindowsSessionLockState.Unknown;

    public async Task PublishWindowsSessionStateAsync(
        WindowsSessionStateSnapshot snapshot,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (!_wsClient.IsAuthenticated || _disposed)
        {
            return;
        }

        try
        {
            await _wsClient.SendWindowsSessionStateAsync(snapshot.State, snapshot.ObservedAtUtc, cancellationToken);
            UpdateSnapshot(s => s with { LastCommunicationUtc = _clock.UtcNow });
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Non-fatal error publishing WINDOWS_SESSION_STATE ({State}) over relay.", snapshot.WireState);
        }
    }

    private void OnWindowsSessionStateChanged(object? sender, WindowsSessionStateSnapshot snapshot)
    {
        if (_disposed)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            await RecordActivitySafeAsync(
                ActivityCategory.System,
                ActivityOutcome.Info,
                $"Windows Session {snapshot.State}",
                $"Detected Windows session state '{snapshot.WireState}' (ConsoleSessionId={snapshot.ActiveConsoleSessionId?.ToString() ?? "none"}, Source={snapshot.Source}).",
                null,
                CancellationToken.None);

            await PublishWindowsSessionStateAsync(snapshot, CancellationToken.None);
        });
    }

    public void SetPendingEnrollmentToken(string? enrollmentToken)
    {
        lock (_snapshotLock)
        {
            _pendingEnrollmentToken = string.IsNullOrWhiteSpace(enrollmentToken)
                ? null
                : enrollmentToken.Trim();
        }
    }

    public async Task PrepareServerMigrationAsync(
        string newServerBaseUrl,
        string? newOwnerKey = null,
        CancellationToken cancellationToken = default)
    {
        await DisconnectAsync(cancellationToken);
        await _sessionStore.ClearAsync(cancellationToken);

        var existingIdentity = await _identityStore.LoadExistingIdentityAsync(cancellationToken);
        string normalizedTarget = newServerBaseUrl.Trim().TrimEnd('/');
        if (existingIdentity is not null &&
            (!string.Equals(existingIdentity.RegisteredServerUrl, normalizedTarget, StringComparison.OrdinalIgnoreCase) ||
             (!string.IsNullOrWhiteSpace(newOwnerKey) &&
              !string.Equals(existingIdentity.OwnerKey, newOwnerKey.Trim(), StringComparison.Ordinal))))
        {
            // Preserves Windows CNG/DPAPI cryptographic keypair and DeviceId while clearing old server binding
            await _identityStore.ResetRegistrationStateAsync(cancellationToken);
        }

        UpdateSnapshot(s => s with
        {
            State = InternetConnectionState.Disconnected,
            ServerBaseUrl = normalizedTarget,
            IsServerReachable = false,
            IsDeviceRegistered = false,
            IsSessionAuthenticated = false,
            IsWebSocketConnected = false,
            IsWebSocketAuthenticated = false,
            SessionExpiresAtUtc = null,
            OnlinePairedSmartphoneIds = Array.Empty<string>(),
            StatusMessage = $"Prepared migration to {normalizedTarget}. Existing device keys and pinned smartphones preserved; click Connect to register.",
            LastError = null
        });

        await RecordActivitySafeAsync(
            ActivityCategory.Internet,
            ActivityOutcome.Info,
            "Server Migration Prepared",
            $"Cleared previous server session token and prepared migration to '{normalizedTarget}'. Existing Windows cryptographic identity key preserved.",
            null,
            cancellationToken);
    }

    public event EventHandler<InternetConnectionSnapshot>? SnapshotChanged;
    public event EventHandler<DeviceOnlineStatusEvent>? PairedDeviceStatusChanged;
    public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived;
    public event EventHandler<VerificationOutcome>? RemoteAuthenticationCompleted;
    public event EventHandler<RemoteAuthWorkflowSnapshot>? RemoteAuthWorkflowChanged;

    public InternetConnectionSnapshot CurrentSnapshot
    {
        get { lock (_snapshotLock) return _snapshot; }
    }

    public RemoteAuthWorkflowSnapshot CurrentRemoteAuthWorkflow
    {
        get { lock (_workflowLock) return _remoteAuthWorkflow; }
    }

    public bool HasActiveRemoteAuthentication =>
        _activeRemoteAuthSessions.Values.Any(s => s.ExpiresAtUtc > _clock.UtcNow);

    public async Task<ServerHealthStatus?> TestServerConnectionAsync(CancellationToken cancellationToken = default)
    {
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        var existingIdentity = await _identityStore.LoadExistingIdentityAsync(cancellationToken);

        if (!ServerUrlPolicy.TryValidateAndResolve(
                settings.ServerBaseUrl,
                settings.AllowInsecureLoopbackHttp,
                out var endpoints,
                out string policyError,
                connectionProfile: settings.ConnectionProfile))
        {
            var nextState = string.IsNullOrWhiteSpace(settings.ServerBaseUrl)
                ? InternetConnectionState.NotConfigured
                : InternetConnectionState.ConnectionError;

            UpdateSnapshot(s => s with
            {
                State = nextState,
                ServerBaseUrl = settings.ServerBaseUrl,
                ConnectionMode = settings.ConnectionMode,
                IsServerReachable = false,
                WindowsIdentity = existingIdentity ?? s.WindowsIdentity,
                IsDeviceRegistered = existingIdentity?.IsRegisteredOnServer ?? false,
                StatusMessage = policyError,
                LastError = policyError
            });
            return null;
        }

        if (settings.ConnectionProfile == NetworkConnectionProfile.LocalWifi &&
            settings.PinnedLocalServer is null)
        {
            const string pinMissingMsg =
                "Local Wi-Fi Mode requires an explicitly enrolled server certificate pin. Open Connections and click 'Enroll & Trust Local Server' first.";
            UpdateSnapshot(s => s with
            {
                State = InternetConnectionState.ConnectionError,
                ServerBaseUrl = endpoints!.NormalizedBaseUrl,
                ConnectionMode = settings.ConnectionMode,
                IsServerReachable = false,
                WindowsIdentity = existingIdentity ?? s.WindowsIdentity,
                IsDeviceRegistered = existingIdentity?.IsRegisteredOnServer ?? false,
                StatusMessage = pinMissingMsg,
                LastError = pinMissingMsg
            });
            return null;
        }

        await RecordActivitySafeAsync(
            ActivityCategory.Internet,
            ActivityOutcome.Info,
            "Server Connection Attempt",
            $"Testing backend health endpoint at {endpoints!.NormalizedBaseUrl}/api/v1/health.",
            null,
            cancellationToken);

        try
        {
            var health = await _apiClient.GetHealthAsync(
                endpoints.HttpBaseUri,
                TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds),
                cancellationToken);

            bool keepAuthenticated = CurrentSnapshot.IsWebSocketAuthenticated && _wsClient.IsAuthenticated;

            if (!health.IsProtocolCompatible)
            {
                string mismatchMsg =
                    $"Server protocol v{health.ProtocolVersion} is incompatible with Windows client protocol v{PhoneKeyProtocolConstants.CurrentProtocolVersion}.";
                UpdateSnapshot(s => s with
                {
                    State = InternetConnectionState.ConnectionError,
                    ServerBaseUrl = endpoints.NormalizedBaseUrl,
                    ConnectionMode = settings.ConnectionMode,
                    IsServerReachable = true,
                    LastHealth = health,
                    WindowsIdentity = existingIdentity ?? s.WindowsIdentity,
                    IsDeviceRegistered = IsRegisteredForServer(existingIdentity, endpoints.NormalizedBaseUrl),
                    StatusMessage = mismatchMsg,
                    LastError = mismatchMsg
                });

                await RecordActivitySafeAsync(
                    ActivityCategory.Security,
                    ActivityOutcome.Failure,
                    "Protocol Version Mismatch",
                    mismatchMsg,
                    null,
                    cancellationToken);
                return health;
            }

            if (!health.IsHealthy)
            {
                string degradedMsg = $"Server reported degraded status '{health.Status}' (database: {health.Database}).";
                UpdateSnapshot(s => s with
                {
                    State = keepAuthenticated ? s.State : InternetConnectionState.ServerUnavailable,
                    ServerBaseUrl = endpoints.NormalizedBaseUrl,
                    ConnectionMode = settings.ConnectionMode,
                    IsServerReachable = false,
                    LastHealth = health,
                    WindowsIdentity = existingIdentity ?? s.WindowsIdentity,
                    IsDeviceRegistered = IsRegisteredForServer(existingIdentity, endpoints.NormalizedBaseUrl),
                    StatusMessage = degradedMsg,
                    LastError = degradedMsg
                });
                return health;
            }

            bool isRegistered = IsRegisteredForServer(existingIdentity, endpoints.NormalizedBaseUrl);
            var resolvedState = keepAuthenticated
                ? InternetConnectionState.ConnectedAndAuthenticated
                : (existingIdentity?.IsRevoked == true
                    ? InternetConnectionState.DeviceRevoked
                    : InternetConnectionState.ServerConnected);

            UpdateSnapshot(s => s with
            {
                State = resolvedState,
                ServerBaseUrl = endpoints.NormalizedBaseUrl,
                ConnectionMode = settings.ConnectionMode,
                IsServerReachable = true,
                LastHealth = health,
                WindowsIdentity = existingIdentity ?? s.WindowsIdentity,
                IsDeviceRegistered = isRegistered,
                LastCommunicationUtc = _clock.UtcNow,
                StatusMessage = $"Server online (v{health.Version}, DB: {health.Database}/{health.DatabaseProvider}, WS clients: {health.ActiveWebSocketConnections}).",
                LastError = null
            });

            await RecordActivitySafeAsync(
                ActivityCategory.Internet,
                ActivityOutcome.Success,
                "Server Health Check Succeeded",
                $"Connected to {endpoints.NormalizedBaseUrl} (service={health.Service}, db={health.Database}/{health.DatabaseProvider}, activeWS={health.ActiveWebSocketConnections}, unlockAuthority={health.WindowsUnlockAuthority}).",
                null,
                cancellationToken);

            return health;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or TimeoutException)
        {
            bool isTlsError = ContainsTlsAuthenticationException(ex);
            string msg = isTlsError
                ? $"TLS certificate validation failed for {endpoints.NormalizedBaseUrl}: {ExtractTlsFailureReason(ex)}"
                : $"Server unavailable at {endpoints.NormalizedBaseUrl}: {ex.Message}";
            UpdateSnapshot(s => s with
            {
                State = isTlsError
                    ? InternetConnectionState.ConnectionError
                    : (CurrentSnapshot.IsWebSocketAuthenticated ? s.State : InternetConnectionState.ServerUnavailable),
                ServerBaseUrl = endpoints.NormalizedBaseUrl,
                ConnectionMode = settings.ConnectionMode,
                IsServerReachable = false,
                WindowsIdentity = existingIdentity ?? s.WindowsIdentity,
                IsDeviceRegistered = IsRegisteredForServer(existingIdentity, endpoints.NormalizedBaseUrl),
                StatusMessage = isTlsError
                    ? "TLS certificate or hostname validation failed (connection blocked for security)."
                    : "Server unavailable. Confirm the PhoneKey backend is running.",
                LastError = msg
            });

            await RecordActivitySafeAsync(
                isTlsError ? ActivityCategory.Security : ActivityCategory.Internet,
                ActivityOutcome.Failure,
                isTlsError ? "TLS Certificate Rejected" : "Server Unavailable",
                msg,
                null,
                cancellationToken);
            return null;
        }
        catch (Exception ex)
        {
            string msg = $"Invalid or unexpected server health response: {ex.Message}";
            UpdateSnapshot(s => s with
            {
                State = InternetConnectionState.ConnectionError,
                ServerBaseUrl = endpoints.NormalizedBaseUrl,
                ConnectionMode = settings.ConnectionMode,
                IsServerReachable = false,
                WindowsIdentity = existingIdentity ?? s.WindowsIdentity,
                IsDeviceRegistered = IsRegisteredForServer(existingIdentity, endpoints.NormalizedBaseUrl),
                StatusMessage = msg,
                LastError = msg
            });

            await RecordActivitySafeAsync(
                ActivityCategory.Internet,
                ActivityOutcome.Failure,
                "Server Health Check Failed",
                msg,
                null,
                cancellationToken);
            return null;
        }
    }

    public async Task<WindowsDeviceIdentityInfo> EnsureRegisteredAsync(CancellationToken cancellationToken = default)
    {
        await _lifecycleGate.WaitAsync(cancellationToken);
        try
        {
            var settings = await _settingsStore.LoadAsync(cancellationToken);
            var endpoints = ValidateEndpointsOrThrow(settings);
            return await EnsureRegisteredLockedAsync(settings, endpoints, cancellationToken);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public async Task<InternetConnectionSnapshot> ConnectAsync(CancellationToken cancellationToken = default)
    {
        _userRequestedDisconnect = false;
        CancelReconnectLoop();

        await _lifecycleGate.WaitAsync(cancellationToken);
        try
        {
            return await ConnectCoreLockedAsync(isReconnect: false, cancellationToken);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public async Task DisconnectAsync(CancellationToken cancellationToken = default)
    {
        _userRequestedDisconnect = true;
        CancelReconnectLoop();
        CancelSessionRenewalLoop();

        await _lifecycleGate.WaitAsync(cancellationToken);
        try
        {
            bool wasConnected = _wsClient.IsConnected || _wsClient.IsAuthenticated;
            bool hadActiveAuth = !_activeRemoteAuthSessions.IsEmpty;
            CancelChallengeExpiryWatchdog();
            if (hadActiveAuth && _wsClient.IsAuthenticated)
            {
                foreach (var pending in _activeRemoteAuthSessions.Values.ToList())
                {
                    try
                    {
                        await _wsClient.SendAuthCancelAsync(pending.AuthSessionId, "Windows client disconnected.", pending.CorrelationId, CancellationToken.None);
                    }
                    catch
                    {
                        // Best-effort cancel before disconnect
                    }
                }
            }
            var droppedOnDisconnect = _activeRemoteAuthSessions.Values.FirstOrDefault();
            _activeRemoteAuthSessions.Clear();
            if (hadActiveAuth)
            {
                string disconnectCancelReason = "Active authentication request cancelled because Windows disconnected.";
                _authEngine.CancelActiveAuthentication(disconnectCancelReason, recordActivity: false);
                var cancelOutcome = new VerificationOutcome
                {
                    Status = VerificationStatus.Cancelled,
                    Message = disconnectCancelReason,
                    ChallengeId = droppedOnDisconnect?.ChallengeId,
                    SmartphoneDeviceId = droppedOnDisconnect?.AndroidDeviceId,
                    EvaluatedAtUtc = _clock.UtcNow,
                    IsSimulationOnly = false
                };
                UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
                {
                    State = AuthenticationState.AuthenticationCancelled,
                    AuthSessionId = droppedOnDisconnect?.AuthSessionId,
                    ChallengeId = droppedOnDisconnect?.ChallengeId,
                    TargetDeviceId = droppedOnDisconnect?.AndroidDeviceId,
                    TargetDeviceName = droppedOnDisconnect?.AndroidDisplayName,
                    Purpose = droppedOnDisconnect?.Purpose,
                    StatusTitle = "Cancelled",
                    StatusDetail = disconnectCancelReason,
                    LastOutcome = cancelOutcome,
                    IsInProgress = false
                });
            }

            await _wsClient.DisconnectAsync("Disconnected by user", cancellationToken);
            _ownershipCoordinator.ReleaseOwnership();

            UpdateSnapshot(s => s with
            {
                State = InternetConnectionState.Disconnected,
                IsWebSocketConnected = false,
                IsWebSocketAuthenticated = false,
                IsConnectionOwner = false,
                OnlinePairedSmartphoneIds = Array.Empty<string>(),
                StatusMessage = "Disconnected from PhoneKey server.",
                LastError = null
            });

            if (wasConnected)
            {
                await RecordActivitySafeAsync(
                    ActivityCategory.Internet,
                    ActivityOutcome.Info,
                    "WebSocket Disconnected",
                    "Disconnected cleanly from PhoneKey relay server.",
                    null,
                    CancellationToken.None);
            }
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public async Task<IReadOnlyList<ServerDeviceSummary>> RefreshServerDevicesAsync(CancellationToken cancellationToken = default)
    {
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        var endpoints = ValidateEndpointsOrThrow(settings);
        string token = await GetValidAccessTokenAsync(cancellationToken);
        var timeout = TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds);

        var devices = await _apiClient.ListDevicesAsync(endpoints.HttpBaseUri, token, timeout, cancellationToken);

        var identity = await _identityStore.LoadExistingIdentityAsync(cancellationToken);
        var self = devices.FirstOrDefault(d => string.Equals(d.DeviceId, identity?.DeviceId, StringComparison.Ordinal));
        var pairedIds = self?.PairedWithDeviceIds ?? Array.Empty<string>();
        var onlinePaired = devices
            .Where(d => pairedIds.Contains(d.DeviceId, StringComparer.Ordinal) && d.IsOnline && !d.IsRevoked)
            .Select(d => d.DeviceId)
            .ToList();

        UpdateSnapshot(s => s with
        {
            PairedSmartphoneIds = pairedIds,
            OnlinePairedSmartphoneIds = onlinePaired,
            LastCommunicationUtc = _clock.UtcNow
        });

        return devices;
    }

    public async Task<ServerDeviceSummary> RenameServerDeviceAsync(
        string targetDeviceId,
        string newName,
        CancellationToken cancellationToken = default)
    {
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        var endpoints = ValidateEndpointsOrThrow(settings);
        string token = await GetValidAccessTokenAsync(cancellationToken);
        var updated = await _apiClient.UpdateDeviceAsync(
            endpoints.HttpBaseUri,
            token,
            targetDeviceId,
            displayName: newName,
            isEnabled: null,
            TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds),
            cancellationToken);

        await RecordActivitySafeAsync(
            ActivityCategory.Device,
            ActivityOutcome.Info,
            "Server Device Renamed",
            $"Renamed registered device '{targetDeviceId}' to '{updated.DisplayName}' on server.",
            updated.DisplayName,
            cancellationToken);

        return updated;
    }

    public async Task<ServerDeviceSummary> SetServerDeviceEnabledAsync(
        string targetDeviceId,
        bool enabled,
        CancellationToken cancellationToken = default)
    {
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        var endpoints = ValidateEndpointsOrThrow(settings);
        string token = await GetValidAccessTokenAsync(cancellationToken);
        var updated = await _apiClient.UpdateDeviceAsync(
            endpoints.HttpBaseUri,
            token,
            targetDeviceId,
            displayName: null,
            isEnabled: enabled,
            TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds),
            cancellationToken);

        await RecordActivitySafeAsync(
            ActivityCategory.Device,
            ActivityOutcome.Info,
            enabled ? "Server Device Enabled" : "Server Device Disabled",
            $"Updated server device '{updated.DisplayName}' enabled={enabled}.",
            updated.DisplayName,
            cancellationToken);

        return updated;
    }

    public async Task RevokeServerDeviceAsync(
        string targetDeviceId,
        string? reason = null,
        CancellationToken cancellationToken = default)
    {
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        var endpoints = ValidateEndpointsOrThrow(settings);
        string token = await GetValidAccessTokenAsync(cancellationToken);

        await _apiClient.RevokeDeviceAsync(
            endpoints.HttpBaseUri,
            token,
            targetDeviceId,
            reason ?? "Revoked from Windows PhoneKey application",
            TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds),
            cancellationToken);

        await RecordActivitySafeAsync(
            ActivityCategory.Security,
            ActivityOutcome.Warning,
            "Device Revoked",
            $"Revoked device '{targetDeviceId}' on PhoneKey server ({reason ?? "owner action"}).",
            targetDeviceId,
            cancellationToken);

        var identity = await _identityStore.LoadExistingIdentityAsync(cancellationToken);
        if (string.Equals(identity?.DeviceId, targetDeviceId, StringComparison.Ordinal))
        {
            await _identityStore.MarkRevokedAsync(cancellationToken);
            await _sessionStore.ClearAsync(cancellationToken);
            await DisconnectAsync(cancellationToken);
            UpdateSnapshot(s => s with
            {
                State = InternetConnectionState.DeviceRevoked,
                IsSessionAuthenticated = false,
                StatusMessage = "This Windows device was revoked on the server."
            });
        }
    }

    public async Task<bool> RotateSessionAsync(CancellationToken cancellationToken = default)
    {
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        var endpoints = ValidateEndpointsOrThrow(settings);
        var existing = await _sessionStore.LoadAsync(cancellationToken);
        if (existing is null)
        {
            return false;
        }

        // Security invariant: never transmit a session token minted for Server A to Server B
        if (!string.Equals(existing.ServerUrl, endpoints.NormalizedBaseUrl, StringComparison.OrdinalIgnoreCase))
        {
            await _sessionStore.ClearAsync(cancellationToken);
            return false;
        }

        try
        {
            var rotated = await _apiClient.RotateSessionAsync(
                endpoints.HttpBaseUri,
                existing.SessionToken,
                TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds),
                cancellationToken);

            await _sessionStore.SaveAsync(rotated, cancellationToken);

            // Push rotated session token over the live WebSocket so server expiry extends cleanly without dropping
            if (_wsClient.IsAuthenticated)
            {
                try
                {
                    await _wsClient.SendSessionRefreshAsync(rotated.SessionToken, cancellationToken);
                }
                catch (Exception ex)
                {
                    _logger?.LogDebug(ex, "Live WebSocket SESSION_REFRESH notification skipped.");
                }
            }

            UpdateSnapshot(s => s with
            {
                IsSessionAuthenticated = true,
                SessionExpiresAtUtc = rotated.ExpiresAtUtc,
                LastCommunicationUtc = _clock.UtcNow
            });

            await RecordActivitySafeAsync(
                ActivityCategory.Internet,
                ActivityOutcome.Success,
                "Session Rotated",
                $"Rotated short-lived device session (expires {rotated.ExpiresAtUtc:HH:mm:ss} UTC).",
                null,
                cancellationToken);
            return true;
        }
        catch (BackendApiException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized)
        {
            await _sessionStore.ClearAsync(cancellationToken);
            UpdateSnapshot(s => s with
            {
                State = InternetConnectionState.SessionExpired,
                IsSessionAuthenticated = false,
                StatusMessage = "Session expired during rotation; fresh PoP authentication required."
            });
            return false;
        }
    }

    public async Task<string> GetValidAccessTokenAsync(CancellationToken cancellationToken = default)
    {
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        var endpoints = ValidateEndpointsOrThrow(settings);
        var identity = await _identityStore.LoadExistingIdentityAsync(cancellationToken);

        if (identity is null || !IsRegisteredForServer(identity, endpoints.NormalizedBaseUrl))
        {
            identity = await EnsureRegisteredAsync(cancellationToken);
        }

        var session = await EnsureValidSessionLockedAsync(settings, endpoints, identity, forceFreshLogin: false, cancellationToken);
        return session.SessionToken;
    }

    private async Task<InternetConnectionSnapshot> ConnectCoreLockedAsync(
        bool isReconnect,
        CancellationToken cancellationToken)
    {
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        var existingIdentity = await _identityStore.LoadExistingIdentityAsync(cancellationToken);

        if (!ServerUrlPolicy.TryValidateAndResolve(
                settings.ServerBaseUrl,
                settings.AllowInsecureLoopbackHttp,
                out var endpoints,
                out string policyError,
                connectionProfile: settings.ConnectionProfile))
        {
            var nextState = string.IsNullOrWhiteSpace(settings.ServerBaseUrl)
                ? InternetConnectionState.NotConfigured
                : InternetConnectionState.ConnectionError;

            return UpdateSnapshot(s => s with
            {
                State = nextState,
                ServerBaseUrl = settings.ServerBaseUrl,
                ConnectionMode = settings.ConnectionMode,
                IsServerReachable = false,
                IsWebSocketConnected = false,
                IsWebSocketAuthenticated = false,
                WindowsIdentity = existingIdentity,
                StatusMessage = policyError,
                LastError = policyError
            });
        }

        if (settings.ConnectionProfile == NetworkConnectionProfile.LocalWifi &&
            settings.PinnedLocalServer is null)
        {
            const string pinMissingMsg =
                "Local Wi-Fi Mode requires explicit local server certificate enrollment before connecting.";
            return UpdateSnapshot(s => s with
            {
                State = InternetConnectionState.ConnectionError,
                ServerBaseUrl = endpoints!.NormalizedBaseUrl,
                ConnectionMode = settings.ConnectionMode,
                IsServerReachable = false,
                IsWebSocketConnected = false,
                IsWebSocketAuthenticated = false,
                WindowsIdentity = existingIdentity,
                StatusMessage = pinMissingMsg,
                LastError = pinMissingMsg
            });
        }

        if (!_ownershipCoordinator.TryAcquireOwnership())
        {
            string holder = _ownershipCoordinator.GetCurrentOwnerSummary() ?? "another PhoneKey process";
            string ownerMsg =
                $"Exclusive connection ownership is currently held by {holder}. Standing by without opening a duplicate WebSocket.";
            _logger?.LogInformation("Connection attempt deferred: {Reason}", ownerMsg);
            return UpdateSnapshot(s => s with
            {
                State = InternetConnectionState.Disconnected,
                ServerBaseUrl = endpoints!.NormalizedBaseUrl,
                ConnectionMode = settings.ConnectionMode,
                IsConnectionOwner = false,
                IsWebSocketConnected = false,
                IsWebSocketAuthenticated = false,
                WindowsIdentity = existingIdentity,
                StatusMessage = ownerMsg,
                LastError = ownerMsg
            });
        }

        _logger?.LogInformation(
            "Connection ownership acquired (Owner=True, Reconnect={IsReconnect}). TargetServer={Server}, IdentityLoaded={HasIdentity} ({DeviceId}).",
            isReconnect,
            endpoints!.NormalizedBaseUrl,
            existingIdentity is not null,
            existingIdentity?.DeviceId ?? "not-yet-created");

        UpdateSnapshot(s => s with
        {
            State = isReconnect ? InternetConnectionState.Reconnecting : InternetConnectionState.Connecting,
            ServerBaseUrl = endpoints!.NormalizedBaseUrl,
            ConnectionMode = settings.ConnectionMode,
            IsConnectionOwner = true,
            WindowsIdentity = existingIdentity,
            StatusMessage = isReconnect
                ? $"Reconnecting to {endpoints.NormalizedBaseUrl}..."
                : $"Connecting to {endpoints.NormalizedBaseUrl}...",
            LastError = null
        });

        await RecordActivitySafeAsync(
            ActivityCategory.Internet,
            ActivityOutcome.Info,
            isReconnect ? "Reconnection Attempt" : "Server Connection Attempt",
            $"Connecting to PhoneKey server at {endpoints!.NormalizedBaseUrl} (TLS={endpoints.IsEncryptedTls}).",
            null,
            cancellationToken);

        try
        {
            var timeout = TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds);

            // 1. Health & protocol compatibility check
            var health = await _apiClient.GetHealthAsync(endpoints.HttpBaseUri, timeout, cancellationToken);
            if (!health.IsProtocolCompatible)
            {
                string mismatch = $"Incompatible server protocol v{health.ProtocolVersion} (expected v{PhoneKeyProtocolConstants.CurrentProtocolVersion}).";
                _ownershipCoordinator.ReleaseOwnership();
                return UpdateSnapshot(s => s with
                {
                    State = InternetConnectionState.ConnectionError,
                    IsServerReachable = true,
                    IsConnectionOwner = false,
                    LastHealth = health,
                    StatusMessage = mismatch,
                    LastError = mismatch
                });
            }

            if (!health.IsHealthy)
            {
                string degraded = $"Backend server health degraded ({health.Status}, DB: {health.Database}).";
                _ownershipCoordinator.ReleaseOwnership();
                return UpdateSnapshot(s => s with
                {
                    State = InternetConnectionState.ServerUnavailable,
                    IsServerReachable = false,
                    IsConnectionOwner = false,
                    LastHealth = health,
                    StatusMessage = degraded,
                    LastError = degraded
                });
            }

            UpdateSnapshot(s => s with
            {
                State = InternetConnectionState.ServerConnected,
                IsServerReachable = true,
                LastHealth = health,
                LastCommunicationUtc = _clock.UtcNow,
                StatusMessage = "Server reachable and healthy. Verifying Windows device identity..."
            });

            // 2. Ensure persistent Windows identity is registered with PoP
            var identity = await EnsureRegisteredLockedAsync(settings, endpoints, cancellationToken);
            _logger?.LogInformation(
                "Windows device identity ready: DeviceId={DeviceId}, Provider={Provider}, RegisteredServer={Server}.",
                identity.DeviceId, identity.KeyStorageProvider, endpoints.NormalizedBaseUrl);

            // 3. Ensure valid authenticated session token.
            // If an explicitly SPKI-pinned local server was replaced with a fresh SQLite DB on the same LAN IP,
            // it returns 404 DEVICE_NOT_FOUND. Preserve the existing Windows CNG private key & DeviceId,
            // clear stale server-registration metadata, and re-register via ECDSA P-256 Proof-of-Possession.
            IssuedDeviceSession session;
            try
            {
                session = await EnsureValidSessionLockedAsync(settings, endpoints, identity, forceFreshLogin: false, cancellationToken);
            }
            catch (BackendApiException apiEx) when (apiEx.StatusCode == HttpStatusCode.NotFound &&
                                                    string.Equals(apiEx.ErrorCode, "DEVICE_NOT_FOUND", StringComparison.OrdinalIgnoreCase))
            {
                _logger?.LogWarning(
                    "Pinned server {Server} reported DEVICE_NOT_FOUND for {DeviceId}. Preserving Windows CNG keypair and re-registering via PoP...",
                    endpoints.NormalizedBaseUrl, identity.DeviceId);
                await _identityStore.ResetRegistrationStateAsync(cancellationToken);
                await _sessionStore.ClearAsync(cancellationToken);
                identity = await EnsureRegisteredLockedAsync(settings, endpoints, cancellationToken);
                session = await EnsureValidSessionLockedAsync(settings, endpoints, identity, forceFreshLogin: false, cancellationToken);
            }
            _logger?.LogInformation(
                "Device session authenticated for DeviceId={DeviceId} (SessionId={SessionId}, ExpiresUtc={ExpiresUtc:O}).",
                identity.DeviceId, session.SessionId, session.ExpiresAtUtc);

            // 4. Connect authenticated WebSocket (with 1 automatic recovery if server reports expired session)
            WebSocketAuthAckEvent ack;
            try
            {
                UpdateSnapshot(s => s with
                {
                    State = InternetConnectionState.Authenticating,
                    StatusMessage = "Opening WebSocket and authenticating with in-band DEVICE_AUTH..."
                });

                _logger?.LogInformation(
                    "Opening authenticated relay WebSocket to {WebSocketUri} for DeviceId={DeviceId}...",
                    endpoints.WebSocketUri, identity.DeviceId);

                ack = await _wsClient.ConnectAndAuthenticateAsync(
                    endpoints.WebSocketUri,
                    session.SessionToken,
                    timeout,
                    cancellationToken);
            }
            catch (WebSocketAuthenticationException wsAuthEx) when (wsAuthEx.ErrorCode == "INVALID_OR_EXPIRED_SESSION")
            {
                UpdateSnapshot(s => s with
                {
                    State = InternetConnectionState.SessionExpired,
                    IsSessionAuthenticated = false,
                    StatusMessage = "Stored session expired. Re-authenticating with ECDSA P-256 Proof-of-Possession..."
                });

                await RecordActivitySafeAsync(
                    ActivityCategory.Internet,
                    ActivityOutcome.Warning,
                    "Session Expired",
                    "Stored device session was rejected as expired; performing fresh Proof-of-Possession authentication.",
                    null,
                    cancellationToken);

                await _sessionStore.ClearAsync(cancellationToken);
                session = await EnsureValidSessionLockedAsync(settings, endpoints, identity, forceFreshLogin: true, cancellationToken);
                ack = await _wsClient.ConnectAndAuthenticateAsync(
                    endpoints.WebSocketUri,
                    session.SessionToken,
                    timeout,
                    cancellationToken);
            }

            var now = _clock.UtcNow;
            var latestHealth = await TryRefreshHealthSilentlyAsync(endpoints.HttpBaseUri, timeout, cancellationToken) ?? health;

            var connectedSnapshot = UpdateSnapshot(s => s with
            {
                State = InternetConnectionState.ConnectedAndAuthenticated,
                ServerBaseUrl = endpoints.NormalizedBaseUrl,
                ConnectionMode = settings.ConnectionMode,
                IsServerReachable = true,
                IsDeviceRegistered = true,
                IsSessionAuthenticated = true,
                IsWebSocketConnected = true,
                IsWebSocketAuthenticated = true,
                IsConnectionOwner = true,
                LastHealth = latestHealth,
                WindowsIdentity = identity,
                SessionExpiresAtUtc = session.ExpiresAtUtc,
                LastSuccessfulConnectionUtc = now,
                LastCommunicationUtc = now,
                PairedSmartphoneIds = ack.PairedDeviceIds,
                OnlinePairedSmartphoneIds = ack.OnlinePairedDeviceIds,
                StatusMessage = $"Connected & authenticated as {ack.DisplayName} ({ack.DeviceId}).",
                LastError = null
            });

            _logger?.LogInformation(
                "Relay WebSocket authenticated (Owner=True, DeviceId={DeviceId}, DisplayName={DisplayName}, Paired={PairedCount}, OnlinePaired={OnlineCount}, ServerActiveWS={ActiveWs}).",
                ack.DeviceId, ack.DisplayName, ack.PairedDeviceIds.Count, ack.OnlinePairedDeviceIds.Count,
                latestHealth.ActiveWebSocketConnections);

            await RecordActivitySafeAsync(
                ActivityCategory.Internet,
                ActivityOutcome.Success,
                isReconnect ? "Reconnected & Authenticated" : "WebSocket Authenticated",
                $"Authenticated WebSocket established to {endpoints.WebSocketUri} as {ack.DeviceId} (paired={ack.PairedDeviceIds.Count}, online={ack.OnlinePairedDeviceIds.Count}).",
                ack.DisplayName,
                cancellationToken);

            StartSessionRenewalLoop(endpoints, settings);

            if (_sessionStateMonitor is not null)
            {
                var currentWinSession = _sessionStateMonitor.RefreshNow();
                await PublishWindowsSessionStateAsync(currentWinSession, cancellationToken);
            }

            return connectedSnapshot;
        }
        catch (BackendApiException apiEx) when (apiEx.ErrorCode == "DEVICE_REVOKED")
        {
            return await HandleDeviceRevokedLockedAsync(apiEx.ServerMessage, cancellationToken);
        }
        catch (WebSocketAuthenticationException wsEx) when (wsEx.ErrorCode == "DEVICE_REVOKED")
        {
            return await HandleDeviceRevokedLockedAsync(wsEx.Message, cancellationToken);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or TimeoutException)
        {
            bool isTlsError = ContainsTlsAuthenticationException(ex);
            if (!isReconnect || isTlsError)
            {
                _ownershipCoordinator.ReleaseOwnership();
            }
            string msg = isTlsError
                ? $"TLS certificate validation failed for {endpoints.NormalizedBaseUrl}: {ExtractTlsFailureReason(ex)}"
                : $"Unable to reach PhoneKey server at {endpoints.NormalizedBaseUrl}: {ex.Message}";
            await RecordActivitySafeAsync(
                isTlsError ? ActivityCategory.Security : ActivityCategory.Internet,
                ActivityOutcome.Failure,
                isTlsError ? "TLS Certificate Rejected" : "Server Unavailable",
                msg,
                null,
                CancellationToken.None);

            return UpdateSnapshot(s => s with
            {
                State = isTlsError
                    ? InternetConnectionState.ConnectionError
                    : (isReconnect ? InternetConnectionState.Reconnecting : InternetConnectionState.ServerUnavailable),
                IsServerReachable = false,
                IsWebSocketConnected = false,
                IsWebSocketAuthenticated = false,
                IsConnectionOwner = _ownershipCoordinator.HasOwnership,
                StatusMessage = isTlsError
                    ? "TLS certificate or hostname validation failed (connection blocked for security)."
                    : "PhoneKey backend server is currently unreachable.",
                LastError = msg
            });
        }
        catch (Exception ex)
        {
            _ownershipCoordinator.ReleaseOwnership();
            string msg = $"Internet connection error: {ex.Message}";
            _logger?.LogWarning(ex, "Internet connection attempt failed.");

            await RecordActivitySafeAsync(
                ActivityCategory.Internet,
                ActivityOutcome.Failure,
                "Connection Error",
                msg,
                null,
                CancellationToken.None);

            return UpdateSnapshot(s => s with
            {
                State = InternetConnectionState.ConnectionError,
                IsWebSocketConnected = false,
                IsWebSocketAuthenticated = false,
                IsConnectionOwner = false,
                StatusMessage = msg,
                LastError = msg
            });
        }
    }

    private async Task<WindowsDeviceIdentityInfo> EnsureRegisteredLockedAsync(
        AppSettings settings,
        ResolvedServerEndpoints endpoints,
        CancellationToken cancellationToken)
    {
        var sys = _systemInfoProvider.GetSystemInfo();
        var existingBeforeCreate = await _identityStore.LoadExistingIdentityAsync(cancellationToken);
        if (existingBeforeCreate is not null &&
            existingBeforeCreate.IsRegisteredOnServer &&
            !string.Equals(existingBeforeCreate.RegisteredServerUrl, endpoints.NormalizedBaseUrl, StringComparison.OrdinalIgnoreCase))
        {
            // Migrating to a different server: preserve existing Windows CNG/DPAPI keypair & DeviceId
            // while clearing stale server binding/revocation and permitting an updated OwnerKey.
            await _identityStore.ResetRegistrationStateAsync(cancellationToken);
            await _sessionStore.ClearAsync(cancellationToken);
        }

        var identity = await _identityStore.GetOrCreateIdentityAsync(
            settings.OwnerKey,
            sys.ComputerName,
            cancellationToken);

        if (identity.IsRevoked &&
            string.Equals(identity.RegisteredServerUrl, endpoints.NormalizedBaseUrl, StringComparison.OrdinalIgnoreCase))
        {
            throw new BackendApiException(HttpStatusCode.Forbidden, "DEVICE_REVOKED", "This Windows device has been revoked.");
        }

        if (IsRegisteredForServer(identity, endpoints.NormalizedBaseUrl))
        {
            UpdateSnapshot(s => s with
            {
                WindowsIdentity = identity,
                IsDeviceRegistered = true
            });
            return identity;
        }

        UpdateSnapshot(s => s with
        {
            State = InternetConnectionState.RegistrationRequired,
            WindowsIdentity = identity,
            IsDeviceRegistered = false,
            StatusMessage = "Windows device registration required on backend server."
        });

        UpdateSnapshot(s => s with
        {
            State = InternetConnectionState.Registering,
            StatusMessage = $"Registering Windows device '{identity.DeviceId}' with ECDSA P-256 Proof-of-Possession..."
        });

        string timestampUtcIso = _clock.UtcNow.ToString("O");
        string nonceBase64 = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
        byte[] popPayload = ProofOfPossessionCodec.EncodeRegistrationPayload(
            identity.OwnerKey,
            identity.DeviceId,
            "WINDOWS",
            identity.PublicKeyFingerprint,
            timestampUtcIso,
            nonceBase64);

        byte[] popSignature = await _identityStore.SignCanonicalDataAsync(popPayload, cancellationToken);
        string popSignatureBase64 = Convert.ToBase64String(popSignature);

        var timeout = TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds);

        string? enrollmentToken;
        lock (_snapshotLock)
        {
            enrollmentToken = _pendingEnrollmentToken;
        }

        try
        {
            var registered = await _apiClient.RegisterWindowsDeviceAsync(
                endpoints.HttpBaseUri,
                identity.OwnerKey,
                settings.OwnerDisplayName,
                identity.DeviceId,
                identity.DisplayName,
                identity.PublicKeySpkiBase64,
                timestampUtcIso,
                nonceBase64,
                popSignatureBase64,
                timeout,
                cancellationToken,
                enrollmentToken);

            // Clear one-time/bootstrap enrollment token from memory immediately after registration succeeds
            SetPendingEnrollmentToken(null);

            await _identityStore.MarkRegisteredAsync(
                endpoints.NormalizedBaseUrl,
                registered.Device.RegisteredAtUtc,
                cancellationToken);
            await _sessionStore.SaveAsync(registered.Session, cancellationToken);

            var updatedIdentity = (await _identityStore.LoadExistingIdentityAsync(cancellationToken)) ?? identity;
            UpdateSnapshot(s => s with
            {
                WindowsIdentity = updatedIdentity,
                IsDeviceRegistered = true,
                IsSessionAuthenticated = true,
                SessionExpiresAtUtc = registered.Session.ExpiresAtUtc,
                StatusMessage = $"Registered Windows device '{updatedIdentity.DeviceId}' with verified PoP."
            });

            await RecordActivitySafeAsync(
                ActivityCategory.Device,
                ActivityOutcome.Success,
                "Windows Device Registered",
                $"Registered Windows computer '{updatedIdentity.DisplayName}' ({updatedIdentity.DeviceId}) using {updatedIdentity.KeyStorageProvider}.",
                updatedIdentity.DisplayName,
                cancellationToken);

            return updatedIdentity;
        }
        catch (BackendApiException ex) when (ex.StatusCode == HttpStatusCode.Conflict &&
                                             ex.ErrorCode is "DEVICE_ALREADY_EXISTS" or "DUPLICATE_PUBLIC_KEY")
        {
            // Device ID or public key already exists on this server — prove key possession via session login
            _logger?.LogInformation("Device {DeviceId} already registered on {Server}; verifying ownership via PoP session login.",
                identity.DeviceId, endpoints.NormalizedBaseUrl);

            var session = await PerformPopSessionLoginLockedAsync(settings, endpoints, identity, cancellationToken);
            await _identityStore.MarkRegisteredAsync(endpoints.NormalizedBaseUrl, _clock.UtcNow, cancellationToken);
            await _sessionStore.SaveAsync(session, cancellationToken);

            var updatedIdentity = (await _identityStore.LoadExistingIdentityAsync(cancellationToken)) ?? identity;
            UpdateSnapshot(s => s with
            {
                WindowsIdentity = updatedIdentity,
                IsDeviceRegistered = true,
                IsSessionAuthenticated = true,
                SessionExpiresAtUtc = session.ExpiresAtUtc
            });

            return updatedIdentity;
        }
    }

    private async Task<IssuedDeviceSession> EnsureValidSessionLockedAsync(
        AppSettings settings,
        ResolvedServerEndpoints endpoints,
        WindowsDeviceIdentityInfo identity,
        bool forceFreshLogin,
        CancellationToken cancellationToken)
    {
        var timeout = TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds);

        if (!forceFreshLogin)
        {
            var cached = await _sessionStore.LoadAsync(cancellationToken);
            if (cached is not null &&
                string.Equals(cached.ServerUrl, endpoints.NormalizedBaseUrl, StringComparison.OrdinalIgnoreCase))
            {
                var remaining = cached.ExpiresAtUtc - _clock.UtcNow;
                if (remaining > TimeSpan.FromMinutes(5))
                {
                    UpdateSnapshot(s => s with
                    {
                        IsSessionAuthenticated = true,
                        SessionExpiresAtUtc = cached.ExpiresAtUtc
                    });
                    return cached;
                }

                if (remaining > TimeSpan.FromSeconds(15))
                {
                    try
                    {
                        var rotated = await _apiClient.RotateSessionAsync(endpoints.HttpBaseUri, cached.SessionToken, timeout, cancellationToken);
                        await _sessionStore.SaveAsync(rotated, cancellationToken);
                        UpdateSnapshot(s => s with
                        {
                            IsSessionAuthenticated = true,
                            SessionExpiresAtUtc = rotated.ExpiresAtUtc
                        });
                        return rotated;
                    }
                    catch (BackendApiException ex) when (ex.StatusCode == HttpStatusCode.Unauthorized)
                    {
                        await _sessionStore.ClearAsync(cancellationToken);
                    }
                }
            }
        }

        UpdateSnapshot(s => s with
        {
            State = InternetConnectionState.AuthenticationRequired,
            IsSessionAuthenticated = false,
            StatusMessage = "Authenticating Windows device session via ECDSA P-256 Proof-of-Possession..."
        });

        var session = await PerformPopSessionLoginLockedAsync(settings, endpoints, identity, cancellationToken);
        await _sessionStore.SaveAsync(session, cancellationToken);

        UpdateSnapshot(s => s with
        {
            IsSessionAuthenticated = true,
            SessionExpiresAtUtc = session.ExpiresAtUtc
        });

        await RecordActivitySafeAsync(
            ActivityCategory.Internet,
            ActivityOutcome.Success,
            "Session Authenticated",
            $"Established short-lived device session via PoP challenge-response (expires {session.ExpiresAtUtc:HH:mm:ss} UTC).",
            identity.DisplayName,
            cancellationToken);

        return session;
    }

    private async Task<IssuedDeviceSession> PerformPopSessionLoginLockedAsync(
        AppSettings settings,
        ResolvedServerEndpoints endpoints,
        WindowsDeviceIdentityInfo identity,
        CancellationToken cancellationToken)
    {
        UpdateSnapshot(s => s with
        {
            State = InternetConnectionState.Authenticating,
            StatusMessage = "Completing cryptographic session login challenge..."
        });

        var timeout = TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds);
        var challenge = await _apiClient.RequestSessionLoginChallengeAsync(
            endpoints.HttpBaseUri,
            identity.DeviceId,
            timeout,
            cancellationToken);

        byte[] payload = ProofOfPossessionCodec.EncodeSessionLoginPayload(
            identity.DeviceId,
            challenge.NonceId,
            challenge.NonceBase64);

        byte[] sig = await _identityStore.SignCanonicalDataAsync(payload, cancellationToken);
        return await _apiClient.VerifySessionLoginAsync(
            endpoints.HttpBaseUri,
            identity.DeviceId,
            challenge.NonceId,
            Convert.ToBase64String(sig),
            timeout,
            cancellationToken);
    }

    private async Task<InternetConnectionSnapshot> HandleDeviceRevokedLockedAsync(
        string message,
        CancellationToken cancellationToken)
    {
        CancelReconnectLoop();
        CancelSessionRenewalLoop();
        await _wsClient.DisconnectAsync("Device revoked", CancellationToken.None);
        await _identityStore.MarkRevokedAsync(cancellationToken);
        await _sessionStore.ClearAsync(cancellationToken);
        _ownershipCoordinator.ReleaseOwnership();

        var identity = await _identityStore.LoadExistingIdentityAsync(cancellationToken);

        await RecordActivitySafeAsync(
            ActivityCategory.Security,
            ActivityOutcome.Failure,
            "Device Revoked",
            $"Server reported this Windows device is revoked: {message}",
            identity?.DisplayName,
            CancellationToken.None);

        return UpdateSnapshot(s => s with
        {
            State = InternetConnectionState.DeviceRevoked,
            IsDeviceRegistered = true,
            IsSessionAuthenticated = false,
            IsWebSocketConnected = false,
            IsWebSocketAuthenticated = false,
            IsConnectionOwner = false,
            WindowsIdentity = identity,
            StatusMessage = "This Windows device has been revoked on the server.",
            LastError = message
        });
    }

    private void OnWsDeviceStatusReceived(object? sender, DeviceOnlineStatusEvent evt)
    {
        UpdateSnapshot(s =>
        {
            var online = new HashSet<string>(s.OnlinePairedSmartphoneIds, StringComparer.Ordinal);
            if (evt.IsOnline && !evt.IsRevoked)
            {
                online.Add(evt.DeviceId);
            }
            else
            {
                online.Remove(evt.DeviceId);
            }

            return s with
            {
                OnlinePairedSmartphoneIds = online.ToList(),
                LastCommunicationUtc = _clock.UtcNow
            };
        });

        if (evt.IsRevoked)
        {
            var revokedSession = _activeRemoteAuthSessions.Values
                .FirstOrDefault(s => string.Equals(s.AndroidDeviceId, evt.DeviceId, StringComparison.Ordinal));
            if (revokedSession is not null && _activeRemoteAuthSessions.TryRemove(revokedSession.AuthSessionId, out _))
            {
                CancelChallengeExpiryWatchdog();
                _authEngine.CancelActiveAuthentication();
                UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
                {
                    State = AuthenticationState.AuthorizationRejected,
                    AuthSessionId = revokedSession.AuthSessionId,
                    ChallengeId = revokedSession.ChallengeId,
                    TargetDeviceId = revokedSession.AndroidDeviceId,
                    TargetDeviceName = revokedSession.AndroidDisplayName,
                    Purpose = revokedSession.Purpose,
                    StatusTitle = "Authentication Rejected",
                    StatusDetail = $"Smartphone '{revokedSession.AndroidDisplayName}' was revoked.",
                    IsInProgress = false
                });
            }
        }

        PairedDeviceStatusChanged?.Invoke(this, evt);
    }

    private void OnWsPairingNotificationReceived(object? sender, PairingNotificationEvent evt)
    {
        bool pairingConfirmed = string.Equals(evt.Event, "PAIRING_CONFIRMED", StringComparison.Ordinal) &&
                                !string.IsNullOrWhiteSpace(evt.AndroidDeviceId);

        UpdateSnapshot(s =>
        {
            var paired = new HashSet<string>(s.PairedSmartphoneIds, StringComparer.Ordinal);
            if (pairingConfirmed)
            {
                paired.Add(evt.AndroidDeviceId!);
            }

            return s with
            {
                PairedSmartphoneIds = paired.ToList(),
                LastCommunicationUtc = _clock.UtcNow
            };
        });

        PairingNotificationReceived?.Invoke(this, evt);

        if (pairingConfirmed)
        {
            // Refresh live server device online flags so OnlinePairedSmartphoneIds updates immediately
            _ = Task.Run(async () =>
            {
                try
                {
                    await RefreshServerDevicesAsync(CancellationToken.None);
                }
                catch (Exception ex)
                {
                    _logger?.LogDebug(ex, "Background post-pairing server device sync skipped.");
                }
            });
        }
    }

    private void OnWsServerErrorReceived(object? sender, WebSocketServerErrorEvent evt)
    {
        if (string.Equals(evt.Code, "DEVICE_REVOKED", StringComparison.Ordinal))
        {
            _ = Task.Run(async () =>
            {
                await _lifecycleGate.WaitAsync();
                try
                {
                    await HandleDeviceRevokedLockedAsync(evt.Message, CancellationToken.None);
                }
                finally
                {
                    _lifecycleGate.Release();
                }
            });
            return;
        }

        if (evt.AuthSessionId is not null &&
            _activeRemoteAuthSessions.TryRemove(evt.AuthSessionId, out var failedSession))
        {
            CancelChallengeExpiryWatchdog();
            _authEngine.CancelActiveAuthentication();
            var nextState = evt.Code is "ANDROID_DEVICE_OFFLINE" or "TARGET_DEVICE_UNAVAILABLE" or "DEVICES_NOT_PAIRED"
                ? AuthenticationState.DeviceUnavailable
                : AuthenticationState.Error;
            string title = evt.Code switch
            {
                "ANDROID_DEVICE_OFFLINE" => "Smartphone Offline",
                "TARGET_DEVICE_UNAVAILABLE" => "Smartphone Unavailable",
                "CONFLICTING_AUTH_SESSION" => "Duplicate Request Blocked",
                _ => "Authentication Rejected"
            };
            UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
            {
                State = nextState,
                AuthSessionId = failedSession.AuthSessionId,
                ChallengeId = failedSession.ChallengeId,
                TargetDeviceId = failedSession.AndroidDeviceId,
                TargetDeviceName = failedSession.AndroidDisplayName,
                Purpose = failedSession.Purpose,
                StatusTitle = title,
                StatusDetail = $"[{evt.Code}] {evt.Message}",
                IsInProgress = false
            });
        }

        UpdateSnapshot(s => s with { LastError = $"[{evt.Code}] {evt.Message}" });
        _ = RecordActivitySafeAsync(
            ActivityCategory.Internet,
            ActivityOutcome.Warning,
            "Server Relay Notice",
            $"[{evt.Code}] {evt.Message}",
            null,
            CancellationToken.None);
    }

    private void OnWsUnexpectedDisconnect(object? sender, string reason)
    {
        CancelSessionRenewalLoop();
        CancelChallengeExpiryWatchdog();

        if (!_activeRemoteAuthSessions.IsEmpty)
        {
            var dropped = _activeRemoteAuthSessions.Values.FirstOrDefault();
            _activeRemoteAuthSessions.Clear();
            string lostDetail = $"Relay connection lost while waiting for smartphone approval: {reason}";
            _authEngine.CancelActiveAuthentication(lostDetail, recordActivity: false);
            var lostOutcome = new VerificationOutcome
            {
                Status = VerificationStatus.TimedOut,
                Message = lostDetail,
                ChallengeId = dropped?.ChallengeId,
                SmartphoneDeviceId = dropped?.AndroidDeviceId,
                EvaluatedAtUtc = _clock.UtcNow,
                IsSimulationOnly = false
            };
            UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
            {
                State = AuthenticationState.ConnectionLost,
                AuthSessionId = dropped?.AuthSessionId,
                ChallengeId = dropped?.ChallengeId,
                TargetDeviceId = dropped?.AndroidDeviceId,
                TargetDeviceName = dropped?.AndroidDisplayName,
                Purpose = dropped?.Purpose,
                StatusTitle = "Connection Lost",
                StatusDetail = lostDetail,
                LastOutcome = lostOutcome,
                IsInProgress = false
            });
        }

        if (_userRequestedDisconnect || _disposed || CurrentSnapshot.State == InternetConnectionState.DeviceRevoked)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            await RecordActivitySafeAsync(
                ActivityCategory.Internet,
                ActivityOutcome.Warning,
                "Connection Lost",
                $"WebSocket connection lost: {reason}",
                null,
                CancellationToken.None);

            var settings = await _settingsStore.LoadAsync();
            if (!settings.InternetAutoReconnectEnabled)
            {
                _ownershipCoordinator.ReleaseOwnership();
                UpdateSnapshot(s => s with
                {
                    State = InternetConnectionState.Disconnected,
                    IsWebSocketConnected = false,
                    IsWebSocketAuthenticated = false,
                    IsConnectionOwner = false,
                    OnlinePairedSmartphoneIds = Array.Empty<string>(),
                    StatusMessage = "Disconnected from server (auto-reconnect disabled).",
                    LastError = reason
                });
                return;
            }

            StartReconnectLoop(reason);
        });
    }

    private void StartReconnectLoop(string initialReason)
    {
        CancelReconnectLoop();
        var cts = new CancellationTokenSource();
        _reconnectCts = cts;

        _ = Task.Run(async () =>
        {
            int attempt = 0;
            while (!cts.IsCancellationRequested && !_userRequestedDisconnect && !_disposed)
            {
                attempt++;
                TimeSpan delay = _backoffPolicy.ComputeDelay(attempt);
                UpdateSnapshot(s => s with
                {
                    State = InternetConnectionState.Reconnecting,
                    IsWebSocketConnected = false,
                    IsWebSocketAuthenticated = false,
                    OnlinePairedSmartphoneIds = Array.Empty<string>(),
                    StatusMessage = $"Connection lost. Reconnecting in {delay.TotalSeconds:F1}s (attempt {attempt})...",
                    LastError = initialReason
                });

                try
                {
                    await Task.Delay(delay, cts.Token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }

                await _lifecycleGate.WaitAsync(cts.Token);
                try
                {
                    if (_userRequestedDisconnect || _disposed)
                    {
                        break;
                    }

                    var result = await ConnectCoreLockedAsync(isReconnect: true, cts.Token);
                    if (result.State is InternetConnectionState.ConnectedAndAuthenticated or InternetConnectionState.DeviceRevoked or InternetConnectionState.NotConfigured)
                    {
                        break;
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                finally
                {
                    _lifecycleGate.Release();
                }
            }
        });
    }

    private void StartSessionRenewalLoop(ResolvedServerEndpoints endpoints, AppSettings settings)
    {
        CancelSessionRenewalLoop();
        var cts = new CancellationTokenSource();
        _sessionRenewalCts = cts;

        _ = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested && _wsClient.IsAuthenticated)
            {
                try
                {
                    var current = await _sessionStore.LoadAsync(cts.Token);
                    if (current is null)
                    {
                        break;
                    }

                    TimeSpan remaining = current.ExpiresAtUtc - _clock.UtcNow;
                    TimeSpan waitTime = remaining - TimeSpan.FromMinutes(3);
                    if (waitTime < TimeSpan.FromSeconds(30))
                    {
                        waitTime = TimeSpan.FromSeconds(30);
                    }

                    await Task.Delay(waitTime, cts.Token);
                    if (cts.IsCancellationRequested || !_wsClient.IsAuthenticated)
                    {
                        break;
                    }

                    bool rotated = await RotateSessionAsync(cts.Token);
                    if (!rotated && !cts.IsCancellationRequested && _wsClient.IsAuthenticated)
                    {
                        // Automatic PoP re-authentication recovery when short-lived session expired before rotation
                        var identity = await _identityStore.LoadExistingIdentityAsync(cts.Token);
                        if (identity is not null && !identity.IsRevoked)
                        {
                            var freshSession = await PerformPopSessionLoginLockedAsync(settings, endpoints, identity, cts.Token);
                            await _sessionStore.SaveAsync(freshSession, cts.Token);
                            await _wsClient.SendSessionRefreshAsync(freshSession.SessionToken, cts.Token);
                            UpdateSnapshot(s => s with
                            {
                                State = InternetConnectionState.ConnectedAndAuthenticated,
                                IsSessionAuthenticated = true,
                                SessionExpiresAtUtc = freshSession.ExpiresAtUtc,
                                LastCommunicationUtc = _clock.UtcNow
                            });
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger?.LogDebug(ex, "Background session renewal check skipped.");
                    try
                    {
                        await Task.Delay(TimeSpan.FromSeconds(60), cts.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
            }
        });
    }

    public async Task<RemoteAuthWorkflowSnapshot> RequestRemoteFingerprintAuthenticationAsync(
        string targetDeviceId,
        AuthenticationPurpose purpose = AuthenticationPurpose.WorkstationUnlock,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(targetDeviceId))
        {
            throw new ArgumentException("A paired smartphone device ID is required.", nameof(targetDeviceId));
        }

        if (purpose == AuthenticationPurpose.DevelopmentSimulation)
        {
            throw new InvalidOperationException(
                "Development simulation purpose is prohibited on live remote fingerprint authentication.");
        }

        await _remoteAuthGate.WaitAsync(cancellationToken);
        try
        {
            // Clean up any already-expired stale session before checking single-flight conflict
            await ExpireStaleSessionsLockedAsync(cancellationToken);

            if (HasActiveRemoteAuthentication)
            {
                throw new InvalidOperationException(
                    "An authentication request is already in progress. Wait for it to finish or cancel it first.");
            }

            var snap = CurrentSnapshot;
            if (!snap.IsWebSocketAuthenticated || !_wsClient.IsAuthenticated)
            {
                var failed = UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
                {
                    State = AuthenticationState.ConnectionLost,
                    TargetDeviceId = targetDeviceId,
                    Purpose = purpose,
                    StatusTitle = "Connection Lost",
                    StatusDetail = "Connect and authenticate with the PhoneKey relay server before requesting fingerprint authorization.",
                    IsInProgress = false
                });
                throw new InvalidOperationException(failed.StatusDetail);
            }

            var settings = await _settingsStore.LoadAsync(cancellationToken);
            var endpoints = ValidateEndpointsOrThrow(settings);
            var identity = await _identityStore.LoadExistingIdentityAsync(cancellationToken);
            if (!IsRegisteredForServer(identity, endpoints.NormalizedBaseUrl) || identity is null)
            {
                throw new InvalidOperationException(
                    "Windows device registration is invalid or revoked for the configured server.");
            }

            bool storeIntegrityOk = await _trustedDeviceStore.VerifyStoreIntegrityAsync(cancellationToken);
            if (!storeIntegrityOk)
            {
                throw new InvalidOperationException(
                    "Trusted device store failed HMAC integrity verification. Authentication blocked fail-closed.");
            }

            var targetDevice = await _trustedDeviceStore.GetByIdAsync(targetDeviceId, cancellationToken);
            if (targetDevice is null || targetDevice.IsSimulated)
            {
                throw new InvalidOperationException(
                    $"Smartphone '{targetDeviceId}' is not locally pinned and trusted in Windows PhoneKey.");
            }

            if (!targetDevice.IsEnabled)
            {
                throw new InvalidOperationException(
                    $"Smartphone '{targetDevice.Name}' is currently disabled in Windows PhoneKey.");
            }

            // Re-validate locally pinned ECDSA P-256 public key before issuing a live challenge
            if (!string.Equals(targetDevice.PublicKey.Algorithm, PhoneKeyProtocolConstants.SupportedPublicKeyAlgorithm, StringComparison.Ordinal) ||
                !string.Equals(targetDevice.PublicKey.Format, PhoneKeyProtocolConstants.SupportedPublicKeyFormat, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"Smartphone '{targetDevice.Name}' does not have a supported {PhoneKeyProtocolConstants.SupportedPublicKeyAlgorithm} ({PhoneKeyProtocolConstants.SupportedPublicKeyFormat}) public key.");
            }

            try
            {
                byte[] spki = Convert.FromBase64String(targetDevice.PublicKey.SubjectPublicKeyInfoBase64);
                var validatedKey = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(
                    spki,
                    targetDevice.PublicKey.ImportedAtUtc,
                    targetDevice.PublicKey.AttestationVerified);
                if (!string.Equals(validatedKey.FingerprintSha256, targetDevice.PublicKey.FingerprintSha256, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException("Pinned smartphone public-key fingerprint mismatch detected.");
                }
            }
            catch (Exception ex) when (ex is not InvalidOperationException)
            {
                throw new InvalidOperationException(
                    $"Locally pinned public key for '{targetDevice.Name}' failed cryptographic validation: {ex.Message}", ex);
            }

            if (!snap.OnlinePairedSmartphoneIds.Contains(targetDevice.DeviceId, StringComparer.Ordinal))
            {
                throw new InvalidOperationException(
                    $"Paired smartphone '{targetDevice.Name}' is currently offline.");
            }

            int lifetimeSeconds = Math.Clamp(
                settings.ChallengeTimeoutSeconds,
                PhoneKeyProtocolConstants.MinChallengeLifetimeSeconds,
                PhoneKeyProtocolConstants.MaxChallengeLifetimeSeconds);

            var challenge = await _authEngine.IssueChallengeAsync(
                identity.DeviceId,
                targetDevice.DeviceId,
                purpose,
                TimeSpan.FromSeconds(lifetimeSeconds),
                cancellationToken);

            string authSessionId = $"auth_{Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant()}";
            string correlationId = $"req_{Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant()}";

            var session = new ActiveRemoteAuthSession(
                authSessionId,
                challenge.ChallengeId,
                targetDevice.DeviceId,
                targetDevice.Name,
                purpose,
                correlationId,
                challenge.IssuedAtUtc,
                challenge.ExpiresAtUtc);

            _activeRemoteAuthSessions[authSessionId] = session;

            UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
            {
                State = AuthenticationState.AuthenticationRequested,
                AuthSessionId = authSessionId,
                ChallengeId = challenge.ChallengeId,
                TargetDeviceId = targetDevice.DeviceId,
                TargetDeviceName = targetDevice.Name,
                Purpose = purpose,
                IssuedAtUtc = challenge.IssuedAtUtc,
                ExpiresAtUtc = challenge.ExpiresAtUtc,
                StatusTitle = "Request Sent",
                StatusDetail = $"Sending fresh single-use challenge {challenge.ChallengeId} to {targetDevice.Name}...",
                IsInProgress = true
            });

            try
            {
                await _wsClient.SendAuthChallengeAsync(authSessionId, challenge, correlationId, cancellationToken);
            }
            catch (Exception ex)
            {
                _activeRemoteAuthSessions.TryRemove(authSessionId, out _);
                _authEngine.CancelActiveAuthentication();
                UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
                {
                    State = AuthenticationState.ConnectionLost,
                    AuthSessionId = authSessionId,
                    ChallengeId = challenge.ChallengeId,
                    TargetDeviceId = targetDevice.DeviceId,
                    TargetDeviceName = targetDevice.Name,
                    Purpose = purpose,
                    StatusTitle = "Connection Lost",
                    StatusDetail = $"Failed to transmit authentication challenge over relay: {ex.Message}",
                    IsInProgress = false
                });
                throw;
            }

            ScheduleChallengeExpiryWatchdog(session);
            UpdateSnapshot(s => s with { LastCommunicationUtc = _clock.UtcNow });

            await RecordActivitySafeAsync(
                ActivityCategory.Authentication,
                ActivityOutcome.Info,
                "Fingerprint Authentication Requested",
                $"Sent live single-use challenge {challenge.ChallengeId} ({ChallengePayloadCodec.EncodePurposeToken(purpose)}) to '{targetDevice.Name}'. Waiting for smartphone fingerprint signature.",
                targetDevice.Name,
                CancellationToken.None);

            return UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
            {
                State = AuthenticationState.WaitingForPhoneApproval,
                AuthSessionId = authSessionId,
                ChallengeId = challenge.ChallengeId,
                TargetDeviceId = targetDevice.DeviceId,
                TargetDeviceName = targetDevice.Name,
                Purpose = purpose,
                IssuedAtUtc = challenge.IssuedAtUtc,
                ExpiresAtUtc = challenge.ExpiresAtUtc,
                StatusTitle = "Fingerprint Required — Waiting for Signed Response",
                StatusDetail = $"Waiting for {targetDevice.Name} to authenticate with Android BiometricPrompt and return a signed ECDSA P-256 response...",
                IsInProgress = true
            });
        }
        finally
        {
            _remoteAuthGate.Release();
        }
    }

    public async Task<bool> CancelActiveRemoteAuthenticationAsync(
        string? reason = null,
        CancellationToken cancellationToken = default)
    {
        await _remoteAuthGate.WaitAsync(cancellationToken);
        try
        {
            CancelChallengeExpiryWatchdog();
            var sessions = _activeRemoteAuthSessions.Values.ToList();
            _activeRemoteAuthSessions.Clear();

            string effectiveReason = string.IsNullOrWhiteSpace(reason)
                ? "Cancelled by Windows user"
                : reason.Trim();

            bool engineCancelled = _authEngine.CancelActiveAuthentication(effectiveReason, recordActivity: false);

            if (sessions.Count == 0 && !engineCancelled)
            {
                return false;
            }

            foreach (var s in sessions)
            {
                if (_wsClient.IsAuthenticated)
                {
                    try
                    {
                        await _wsClient.SendAuthCancelAsync(s.AuthSessionId, effectiveReason, s.CorrelationId, cancellationToken);
                    }
                    catch (Exception ex)
                    {
                        _logger?.LogDebug(ex, "Best-effort AUTH_CANCEL send failed for session {SessionId}.", s.AuthSessionId);
                    }
                }
            }

            var primary = sessions.FirstOrDefault();
            var cancelOutcome = new VerificationOutcome
            {
                Status = VerificationStatus.Cancelled,
                Message = effectiveReason,
                ChallengeId = primary?.ChallengeId,
                SmartphoneDeviceId = primary?.AndroidDeviceId,
                EvaluatedAtUtc = _clock.UtcNow,
                IsSimulationOnly = false
            };

            UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
            {
                State = AuthenticationState.AuthenticationCancelled,
                AuthSessionId = primary?.AuthSessionId,
                ChallengeId = primary?.ChallengeId,
                TargetDeviceId = primary?.AndroidDeviceId,
                TargetDeviceName = primary?.AndroidDisplayName,
                Purpose = primary?.Purpose,
                StatusTitle = "Cancelled",
                StatusDetail = effectiveReason,
                LastOutcome = cancelOutcome,
                IsInProgress = false
            });

            await RecordActivitySafeAsync(
                ActivityCategory.Authentication,
                ActivityOutcome.Warning,
                "Authentication Cancelled",
                $"Cancelled active authentication request ({primary?.ChallengeId ?? "local"}): {effectiveReason}",
                primary?.AndroidDisplayName,
                CancellationToken.None);

            return true;
        }
        finally
        {
            _remoteAuthGate.Release();
        }
    }

    public async Task<bool> CheckAndExpireActiveRemoteAuthenticationAsync(CancellationToken cancellationToken = default)
    {
        await _remoteAuthGate.WaitAsync(cancellationToken);
        try
        {
            return await ExpireStaleSessionsLockedAsync(cancellationToken);
        }
        finally
        {
            _remoteAuthGate.Release();
        }
    }

    private async Task<bool> ExpireStaleSessionsLockedAsync(CancellationToken ct)
    {
        var now = _clock.UtcNow;
        var expired = _activeRemoteAuthSessions.Values.Where(s => s.ExpiresAtUtc <= now).ToList();
        if (expired.Count == 0)
        {
            return false;
        }

        CancelChallengeExpiryWatchdog();
        foreach (var s in expired)
        {
            _activeRemoteAuthSessions.TryRemove(s.AuthSessionId, out _);
        }

        var last = expired[^1];
        string expireDetail = $"Challenge {last.ChallengeId} expired before a valid signed response was received from {last.AndroidDisplayName}.";
        _authEngine.MarkActiveChallengeExpired(last.ChallengeId, expireDetail, recordActivity: false);
        var expireOutcome = new VerificationOutcome
        {
            Status = VerificationStatus.ExpiredChallenge,
            Message = expireDetail,
            ChallengeId = last.ChallengeId,
            SmartphoneDeviceId = last.AndroidDeviceId,
            EvaluatedAtUtc = _clock.UtcNow,
            IsSimulationOnly = false
        };

        UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
        {
            State = AuthenticationState.AuthenticationExpired,
            AuthSessionId = last.AuthSessionId,
            ChallengeId = last.ChallengeId,
            TargetDeviceId = last.AndroidDeviceId,
            TargetDeviceName = last.AndroidDisplayName,
            Purpose = last.Purpose,
            IssuedAtUtc = last.IssuedAtUtc,
            ExpiresAtUtc = last.ExpiresAtUtc,
            StatusTitle = "Challenge Expired",
            StatusDetail = expireDetail,
            LastOutcome = expireOutcome,
            IsInProgress = false
        });

        await RecordActivitySafeAsync(
            ActivityCategory.Authentication,
            ActivityOutcome.Warning,
            "Authentication Challenge Expired",
            $"Challenge {last.ChallengeId} expired before {last.AndroidDisplayName} returned a signed response.",
            last.AndroidDisplayName,
            ct);

        return true;
    }

    private void ScheduleChallengeExpiryWatchdog(ActiveRemoteAuthSession session)
    {
        CancelChallengeExpiryWatchdog();
        var cts = new CancellationTokenSource();
        _challengeExpiryCts = cts;
        var delay = session.ExpiresAtUtc - _clock.UtcNow + TimeSpan.FromMilliseconds(250);
        if (delay < TimeSpan.FromMilliseconds(50))
        {
            delay = TimeSpan.FromMilliseconds(50);
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(delay, cts.Token);
                if (!cts.IsCancellationRequested && _activeRemoteAuthSessions.ContainsKey(session.AuthSessionId))
                {
                    await CheckAndExpireActiveRemoteAuthenticationAsync(CancellationToken.None);
                }
            }
            catch (OperationCanceledException)
            {
                // Completed or cancelled before expiration
            }
        });
    }

    private void CancelChallengeExpiryWatchdog()
    {
        var prev = Interlocked.Exchange(ref _challengeExpiryCts, null);
        if (prev is not null)
        {
            try { prev.Cancel(); } catch { /* ignore */ }
            prev.Dispose();
        }
    }

    private async Task HandleIncomingAuthRequestAsync(RemoteAuthRequestEvent evt)
    {
        await _remoteAuthGate.WaitAsync();
        try
        {
            // Purge any stale/expired active sessions first so an expired watchdog race cannot block fresh requests.
            var nowUtc = _clock.UtcNow;
            foreach (var kvp in _activeRemoteAuthSessions)
            {
                if (nowUtc >= kvp.Value.ExpiresAtUtc)
                {
                    if (_activeRemoteAuthSessions.TryRemove(kvp.Key, out var expired))
                    {
                        _authEngine.CancelActiveAuthentication($"Challenge {expired.ChallengeId} expired before response.", recordActivity: false);
                    }
                }
            }

            var settings = await _settingsStore.LoadAsync();
            if (!settings.IsRemoteAuthorizationAuthorized)
            {
                string disabledMsg = settings.RemoteAuthorizationEnabled && !settings.RemoteAuthorizationConsentRecorded
                    ? "Remote authorization requires explicit user consent in Windows PhoneKey Settings (migrated setting without recorded consent)."
                    : "Remote authorization is disabled by default in Windows PhoneKey Settings.";
                await RecordActivitySafeAsync(
                    ActivityCategory.Security,
                    ActivityOutcome.Warning,
                    "Remote Auth Rejected (Disabled)",
                    $"Rejected remote auth request {evt.AuthSessionId} from '{evt.AndroidDisplayName}': {disabledMsg}",
                    evt.AndroidDisplayName,
                    CancellationToken.None);

                await _wsClient.SendAuthCancelAsync(evt.AuthSessionId, disabledMsg, evt.CorrelationId);
                return;
            }

            if (evt.IsSimulated ||
                !ChallengePayloadCodec.TryParsePurposeToken(evt.PurposeWire, out var purpose) ||
                purpose == AuthenticationPurpose.DevelopmentSimulation)
            {
                string badPurpose = $"Rejected unsupported or simulated remote authentication purpose '{evt.PurposeWire}'.";
                await RecordActivitySafeAsync(
                    ActivityCategory.Security,
                    ActivityOutcome.Failure,
                    "Remote Auth Rejected",
                    badPurpose,
                    evt.AndroidDisplayName,
                    CancellationToken.None);

                await _wsClient.SendAuthVerificationResultAsync(
                    evt.AuthSessionId,
                    verified: false,
                    status: VerificationStatus.UnauthorizedPurpose.ToString(),
                    message: badPurpose,
                    evt.CorrelationId);
                return;
            }

            if (HasActiveRemoteAuthentication)
            {
                await _wsClient.SendAuthCancelAsync(
                    evt.AuthSessionId,
                    "Another authentication request is already active on Windows.",
                    evt.CorrelationId);
                return;
            }

            bool storeIntegrityOk = await _trustedDeviceStore.VerifyStoreIntegrityAsync();
            if (!storeIntegrityOk)
            {
                const string tamperMsg = "Trusted device store HMAC integrity check failed (fail-closed).";
                await RecordActivitySafeAsync(
                    ActivityCategory.Security,
                    ActivityOutcome.Failure,
                    "Trusted Store Integrity Failure",
                    tamperMsg,
                    evt.AndroidDisplayName,
                    CancellationToken.None);

                await _wsClient.SendAuthVerificationResultAsync(
                    evt.AuthSessionId,
                    verified: false,
                    status: VerificationStatus.IntegrityError.ToString(),
                    message: tamperMsg,
                    evt.CorrelationId);
                return;
            }

            var trustedDevice = await _trustedDeviceStore.GetByIdAsync(evt.AndroidDeviceId);
            if (trustedDevice is null || !trustedDevice.IsEnabled || trustedDevice.IsSimulated)
            {
                string untrustedMsg =
                    $"Smartphone '{evt.AndroidDeviceId}' is not locally trusted or is disabled in Windows PhoneKey.";
                await RecordActivitySafeAsync(
                    ActivityCategory.Security,
                    ActivityOutcome.Failure,
                    "Untrusted Remote Device Blocked",
                    untrustedMsg,
                    evt.AndroidDisplayName,
                    CancellationToken.None);

                await _wsClient.SendAuthVerificationResultAsync(
                    evt.AuthSessionId,
                    verified: false,
                    status: trustedDevice is null ? VerificationStatus.UnknownDevice.ToString() : VerificationStatus.DisabledDevice.ToString(),
                    message: untrustedMsg,
                    evt.CorrelationId);
                return;
            }

            var identity = await _identityStore.LoadExistingIdentityAsync();
            if (identity is null)
            {
                return;
            }

            int lifetimeSeconds = Math.Clamp(
                (int)Math.Min(settings.ChallengeTimeoutSeconds, Math.Max(15, (evt.ExpiresAtUtc - _clock.UtcNow).TotalSeconds)),
                PhoneKeyProtocolConstants.MinChallengeLifetimeSeconds,
                PhoneKeyProtocolConstants.MaxChallengeLifetimeSeconds);

            var challenge = await _authEngine.IssueChallengeAsync(
                identity.DeviceId,
                trustedDevice.DeviceId,
                purpose,
                TimeSpan.FromSeconds(lifetimeSeconds));

            var session = new ActiveRemoteAuthSession(
                evt.AuthSessionId,
                challenge.ChallengeId,
                trustedDevice.DeviceId,
                trustedDevice.Name,
                purpose,
                evt.CorrelationId,
                challenge.IssuedAtUtc,
                challenge.ExpiresAtUtc,
                IsPhoneInitiated: true,
                WindowsDeviceId: identity.DeviceId);

            _activeRemoteAuthSessions[evt.AuthSessionId] = session;

            await _wsClient.SendAuthChallengeAsync(evt.AuthSessionId, challenge, evt.CorrelationId);
            ScheduleChallengeExpiryWatchdog(session);
            UpdateSnapshot(s => s with { LastCommunicationUtc = _clock.UtcNow });

            var currentSessionState = _sessionStateMonitor?.RefreshNow().State ?? WindowsSessionLockState.Unknown;
            await RecordActivitySafeAsync(
                ActivityCategory.Authentication,
                ActivityOutcome.Info,
                "Phone-Initiated Challenge Issued",
                $"Issued single-use challenge {challenge.ChallengeId} for '{trustedDevice.Name}' (Purpose={purpose}, WindowsSession={WindowsSessionLockStateWire.ToWire(currentSessionState)}).",
                trustedDevice.Name,
                CancellationToken.None);

            UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
            {
                State = AuthenticationState.WaitingForPhoneApproval,
                AuthSessionId = evt.AuthSessionId,
                ChallengeId = challenge.ChallengeId,
                TargetDeviceId = trustedDevice.DeviceId,
                TargetDeviceName = trustedDevice.Name,
                Purpose = purpose,
                IssuedAtUtc = challenge.IssuedAtUtc,
                ExpiresAtUtc = challenge.ExpiresAtUtc,
                StatusTitle = "Waiting for Signed Response",
                StatusDetail = $"Sent challenge {challenge.ChallengeId} to {trustedDevice.Name} in response to smartphone request (Windows session: {currentSessionState}). Waiting for fingerprint signature...",
                IsInProgress = true
            });
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Error handling incoming remote AUTH_SESSION_REQUEST {SessionId}.", evt.AuthSessionId);
            try
            {
                await _wsClient.SendAuthCancelAsync(evt.AuthSessionId, $"Windows error issuing challenge: {ex.Message}", evt.CorrelationId);
            }
            catch
            {
                // Ignore secondary send error
            }
        }
        finally
        {
            _remoteAuthGate.Release();
        }
    }

    private async Task HandleIncomingAuthResponseAsync(RemoteAuthResponseEvent evt)
    {
        try
        {
            if (!_activeRemoteAuthSessions.TryRemove(evt.AuthSessionId, out var pending))
            {
                // Defense-in-depth: drop late or replayed AUTH_RESPONSE for cancelled/expired/completed
                // sessions fail-closed without emitting a duplicate verification result over the relay.
                await RecordActivitySafeAsync(
                    ActivityCategory.Security,
                    ActivityOutcome.Failure,
                    "Late/Unexpected Auth Response Rejected",
                    $"Rejected AUTH_RESPONSE for unknown, cancelled, expired, or already completed session '{evt.AuthSessionId}' (challenge '{evt.Response.ChallengeId}').",
                    evt.Response.SmartphoneDeviceId,
                    CancellationToken.None);
                return;
            }

            CancelChallengeExpiryWatchdog();

            if (!string.Equals(pending.ChallengeId, evt.Response.ChallengeId, StringComparison.Ordinal) ||
                !string.Equals(pending.AndroidDeviceId, evt.Response.SmartphoneDeviceId, StringComparison.Ordinal))
            {
                _authEngine.CancelActiveAuthentication(
                    $"Cancelled pending challenge {pending.ChallengeId} due to mismatched AUTH_RESPONSE identity/challenge ID.",
                    recordActivity: false);

                var mismatch = new VerificationOutcome
                {
                    Status = VerificationStatus.DeviceIdentityMismatch,
                    Message = "Signed response challenge ID or smartphone device ID did not match the pending Windows challenge.",
                    ChallengeId = evt.Response.ChallengeId,
                    SmartphoneDeviceId = evt.Response.SmartphoneDeviceId,
                    EvaluatedAtUtc = _clock.UtcNow
                };

                await _wsClient.SendAuthVerificationResultAsync(
                    evt.AuthSessionId,
                    verified: false,
                    status: mismatch.Status.ToString(),
                    message: mismatch.Message,
                    evt.CorrelationId);

                UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
                {
                    State = AuthenticationState.AuthorizationRejected,
                    AuthSessionId = pending.AuthSessionId,
                    ChallengeId = pending.ChallengeId,
                    TargetDeviceId = pending.AndroidDeviceId,
                    TargetDeviceName = pending.AndroidDisplayName,
                    Purpose = pending.Purpose,
                    StatusTitle = "Authentication Rejected",
                    StatusDetail = mismatch.Message,
                    LastOutcome = mismatch,
                    IsInProgress = false
                });
                RemoteAuthenticationCompleted?.Invoke(this, mismatch);
                return;
            }

            UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
            {
                State = AuthenticationState.VerifyingSignature,
                AuthSessionId = pending.AuthSessionId,
                ChallengeId = pending.ChallengeId,
                TargetDeviceId = pending.AndroidDeviceId,
                TargetDeviceName = pending.AndroidDisplayName,
                Purpose = pending.Purpose,
                IssuedAtUtc = pending.IssuedAtUtc,
                ExpiresAtUtc = pending.ExpiresAtUtc,
                StatusTitle = "Verifying Signature",
                StatusDetail = $"Independently verifying ECDSA P-256 signature from {pending.AndroidDisplayName} against locally pinned public key...",
                IsInProgress = true
            });

            // Independent local ECDSA P-256 verification against Windows-pinned public key!
            var outcome = await _authEngine.VerifyResponseAsync(evt.Response);

            if (outcome.IsAuthorized && _sessionStateMonitor is not null)
            {
                var winSession = _sessionStateMonitor.RefreshNow();
                string authoritativeMessage = winSession.State == WindowsSessionLockState.Locked
                    ? VerificationOutcome.LockedVerifiedMessage
                    : (pending.IsPhoneInitiated
                        ? VerificationOutcome.UnlockedVerifiedMessage
                        : outcome.Message);

                outcome = outcome with { Message = authoritativeMessage };

                await RecordActivitySafeAsync(
                    ActivityCategory.Authentication,
                    ActivityOutcome.Success,
                    winSession.State == WindowsSessionLockState.Locked
                        ? "PhoneKey Authorization Verified (Windows Locked)"
                        : "PhoneKey Authorization Verified",
                    $"{authoritativeMessage} (Challenge={pending.ChallengeId}, Device={pending.AndroidDisplayName}, Purpose={pending.Purpose}, WindowsSession={winSession.WireState}, windowsUnlockAuthority=false).",
                    pending.AndroidDisplayName,
                    CancellationToken.None);
            }

            await _wsClient.SendAuthVerificationResultAsync(
                evt.AuthSessionId,
                verified: outcome.IsAuthorized,
                status: outcome.Status.ToString(),
                message: outcome.Message,
                evt.CorrelationId);

            UpdateSnapshot(s => s with { LastCommunicationUtc = _clock.UtcNow });

            var finalState = outcome.IsAuthorized
                ? AuthenticationState.AuthorizationVerified
                : outcome.Status switch
                {
                    VerificationStatus.ExpiredChallenge => AuthenticationState.AuthenticationExpired,
                    VerificationStatus.Cancelled => AuthenticationState.AuthenticationCancelled,
                    _ => AuthenticationState.AuthorizationRejected
                };

            string finalTitle = outcome.IsAuthorized
                ? "Authentication Verified"
                : outcome.Status switch
                {
                    VerificationStatus.ExpiredChallenge => "Challenge Expired",
                    VerificationStatus.Cancelled => "Cancelled",
                    _ => "Authentication Rejected"
                };

            UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
            {
                State = finalState,
                AuthSessionId = pending.AuthSessionId,
                ChallengeId = pending.ChallengeId,
                TargetDeviceId = pending.AndroidDeviceId,
                TargetDeviceName = pending.AndroidDisplayName,
                Purpose = pending.Purpose,
                IssuedAtUtc = pending.IssuedAtUtc,
                ExpiresAtUtc = pending.ExpiresAtUtc,
                StatusTitle = finalTitle,
                StatusDetail = outcome.Message,
                LastOutcome = outcome,
                IsInProgress = false
            });

            RemoteAuthenticationCompleted?.Invoke(this, outcome);
        }
        catch (Exception ex)
        {
            _logger?.LogError(ex, "Error independently verifying remote AUTH_RESPONSE for session {SessionId}.", evt.AuthSessionId);
        }
    }

    private async Task HandleIncomingAuthLifecycleAsync(RemoteAuthLifecycleEvent evt)
    {
        bool isExpired = string.Equals(evt.EventType, WsMessageTypes.AuthExpired, StringComparison.Ordinal);
        string detail = !string.IsNullOrWhiteSpace(evt.Message)
            ? evt.Message.Trim()
            : (isExpired ? "Authentication challenge expired." : "Smartphone cancelled fingerprint authentication.");

        if (_activeRemoteAuthSessions.TryRemove(evt.AuthSessionId, out var pending))
        {
            CancelChallengeExpiryWatchdog();
            if (isExpired)
            {
                _authEngine.MarkActiveChallengeExpired(pending.ChallengeId, detail, recordActivity: false);
            }
            else
            {
                _authEngine.CancelActiveAuthentication(detail, recordActivity: false);
            }

            var terminalOutcome = new VerificationOutcome
            {
                Status = isExpired ? VerificationStatus.ExpiredChallenge : VerificationStatus.Cancelled,
                Message = detail,
                ChallengeId = pending.ChallengeId,
                SmartphoneDeviceId = pending.AndroidDeviceId,
                EvaluatedAtUtc = _clock.UtcNow,
                IsSimulationOnly = false
            };

            UpdateRemoteAuthWorkflow(new RemoteAuthWorkflowSnapshot
            {
                State = isExpired ? AuthenticationState.AuthenticationExpired : AuthenticationState.AuthenticationCancelled,
                AuthSessionId = pending.AuthSessionId,
                ChallengeId = pending.ChallengeId,
                TargetDeviceId = pending.AndroidDeviceId,
                TargetDeviceName = pending.AndroidDisplayName,
                Purpose = pending.Purpose,
                StatusTitle = isExpired ? "Challenge Expired" : "Cancelled",
                StatusDetail = detail,
                LastOutcome = terminalOutcome,
                IsInProgress = false
            });
        }

        await RecordActivitySafeAsync(
            ActivityCategory.Authentication,
            ActivityOutcome.Warning,
            isExpired ? "Authentication Challenge Expired" : "Authentication Cancelled",
            $"Session {evt.AuthSessionId}: {detail}",
            evt.CancelledByDeviceId,
            CancellationToken.None);
    }

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (_disposed || _userRequestedDisconnect) return;
        HandleNetworkTransitionAsync($"Network availability changed (Available={e.IsAvailable})", e.IsAvailable);
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        if (_disposed || _userRequestedDisconnect) return;
        HandleNetworkTransitionAsync("Network interface address changed", NetworkInterface.GetIsNetworkAvailable());
    }

    private void HandleNetworkTransitionAsync(string reason, bool isAvailable)
    {
        var now = _clock.UtcNow;
        if ((now - _lastNetworkChangeHandledUtc) < TimeSpan.FromSeconds(2))
        {
            return;
        }
        _lastNetworkChangeHandledUtc = now;

        _ = Task.Run(async () =>
        {
            try
            {
                var snap = CurrentSnapshot;
                var settings = await _settingsStore.LoadAsync();
                if (!settings.InternetAutoReconnectEnabled || settings.ConnectionMode == ConnectionMode.Bluetooth)
                {
                    return;
                }

                if (!isAvailable && _wsClient.IsConnected)
                {
                    _logger?.LogInformation("Network became unavailable ({Reason}); monitoring relay connection.", reason);
                    return;
                }

                if (isAvailable &&
                    (snap.State is InternetConnectionState.Reconnecting or InternetConnectionState.ServerUnavailable or InternetConnectionState.ConnectionError) &&
                    !_userRequestedDisconnect &&
                    !_disposed)
                {
                    _logger?.LogInformation("Network restored ({Reason}); triggering immediate relay recovery.", reason);
                    await ConnectAsync(CancellationToken.None);
                }
            }
            catch (Exception ex)
            {
                _logger?.LogDebug(ex, "Network transition recovery check skipped.");
            }
        });
    }

    private static bool ContainsTlsAuthenticationException(Exception ex)
    {
        for (Exception? cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is AuthenticationException)
            {
                return true;
            }
        }
        return false;
    }

    private static string ExtractTlsFailureReason(Exception ex)
    {
        for (Exception? cur = ex; cur is not null; cur = cur.InnerException)
        {
            if (cur is AuthenticationException)
            {
                return cur.Message;
            }
        }
        return ex.Message;
    }

    private async Task<ServerHealthStatus?> TryRefreshHealthSilentlyAsync(Uri baseUri, TimeSpan timeout, CancellationToken ct)
    {
        try
        {
            return await _apiClient.GetHealthAsync(baseUri, timeout, ct);
        }
        catch
        {
            return null;
        }
    }

    private static ResolvedServerEndpoints ValidateEndpointsOrThrow(AppSettings settings)
    {
        if (!ServerUrlPolicy.TryValidateAndResolve(
                settings.ServerBaseUrl,
                settings.AllowInsecureLoopbackHttp,
                out var endpoints,
                out string error,
                connectionProfile: settings.ConnectionProfile) || endpoints is null)
        {
            throw new InvalidOperationException(error);
        }
        return endpoints;
    }

    private static bool IsRegisteredForServer(WindowsDeviceIdentityInfo? identity, string normalizedServerUrl) =>
        identity is not null &&
        identity.IsRegisteredOnServer &&
        !identity.IsRevoked &&
        string.Equals(identity.RegisteredServerUrl, normalizedServerUrl, StringComparison.OrdinalIgnoreCase);

    private RemoteAuthWorkflowSnapshot UpdateRemoteAuthWorkflow(RemoteAuthWorkflowSnapshot next)
    {
        lock (_workflowLock)
        {
            _remoteAuthWorkflow = next;
        }
        RemoteAuthWorkflowChanged?.Invoke(this, next);
        return next;
    }

    private InternetConnectionSnapshot UpdateSnapshot(Func<InternetConnectionSnapshot, InternetConnectionSnapshot> updater)
    {
        InternetConnectionSnapshot updated;
        lock (_snapshotLock)
        {
            updated = updater(_snapshot);
            _snapshot = updated;
        }

        SnapshotChanged?.Invoke(this, updated);
        return updated;
    }

    private void CancelReconnectLoop()
    {
        var prev = Interlocked.Exchange(ref _reconnectCts, null);
        if (prev is not null)
        {
            try { prev.Cancel(); } catch { /* ignore */ }
            prev.Dispose();
        }
    }

    private void CancelSessionRenewalLoop()
    {
        var prev = Interlocked.Exchange(ref _sessionRenewalCts, null);
        if (prev is not null)
        {
            try { prev.Cancel(); } catch { /* ignore */ }
            prev.Dispose();
        }
    }

    private async Task RecordActivitySafeAsync(
        ActivityCategory category,
        ActivityOutcome outcome,
        string eventName,
        string description,
        string? deviceName,
        CancellationToken ct)
    {
        try
        {
            await _activityHistory.RecordAsync(category, outcome, eventName, description, deviceName, ct);
        }
        catch
        {
            // Never allow audit logging failure to disrupt transport state transitions.
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _userRequestedDisconnect = true;
        if (_sessionStateMonitor is not null)
        {
            _sessionStateMonitor.SessionStateChanged -= OnWindowsSessionStateChanged;
        }
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
        CancelReconnectLoop();
        CancelSessionRenewalLoop();
        CancelChallengeExpiryWatchdog();

        await _wsClient.DisconnectAsync("Disposing connection manager", CancellationToken.None);
        _ownershipCoordinator.ReleaseOwnership();
        _lifecycleGate.Dispose();
        _remoteAuthGate.Dispose();
    }
}
