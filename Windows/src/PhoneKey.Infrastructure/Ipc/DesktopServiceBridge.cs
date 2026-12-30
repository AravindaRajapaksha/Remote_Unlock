using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Infrastructure.Ipc;

/// <summary>
/// Phase 07C Desktop-to-Background-Service integration coordinator.
///
/// <para>
/// Responsibilities:
/// - Explicitly resolves <see cref="PhoneKeyOperatingMode.BackgroundServiceMode"/> vs.
///   <see cref="PhoneKeyOperatingMode.DesktopMode"/> without blocking the WPF UI thread.
/// - Synchronizes authoritative backend reachability, WebSocket authentication, ownership,
///   paired/online smartphone status, active challenge state, and last verification outcome
///   over the ACL-hardened local Named Pipe (<c>\\.\pipe\PhoneKey.AuthService.v1</c>).
/// - Routes live fingerprint authentication requests and cancellations transparently through
///   <c>REQUEST_AUTH</c> / <c>GET_AUTH_STATUS</c> / <c>CANCEL_AUTH</c> in Background Service Mode
///   without ever opening a competing Desktop WebSocket connection.
/// - Detects stale IPC responses and background service shutdown/restart cleanly (fail-closed).
/// </para>
/// </summary>
public sealed class DesktopServiceBridge : IDesktopServiceBridge
{
    private sealed record TrackedIpcAuthRequest(
        string RequestId,
        string ChallengeId,
        string WindowsAccountSid,
        int WindowsSessionId,
        string SessionBindingNonce,
        string TargetDeviceId,
        string TargetDeviceName,
        AuthenticationPurpose Purpose,
        DateTimeOffset IssuedAtUtc,
        DateTimeOffset ExpiresAtUtc);

    private static readonly TimeSpan NormalPollInterval = TimeSpan.FromMilliseconds(2000);
    private static readonly TimeSpan ActiveAuthPollInterval = TimeSpan.FromMilliseconds(400);
    private static readonly TimeSpan StaleStatusThreshold = TimeSpan.FromSeconds(15);

    private readonly ISecureIpcClient _ipcClient;
    private readonly IInternetConnectionManager _localInternetManager;
    private readonly IWindowsDeviceIdentityStore _identityStore;
    private readonly IAuthenticationEngine _localAuthEngine;
    private readonly ISettingsStore _settingsStore;
    private readonly IClock _clock;
    private readonly IInternetPairingService? _localPairingService;
    private readonly ITrustedDeviceStore? _localDeviceStore;
    private readonly IActivityHistoryStore? _localActivityStore;
    private readonly Func<string> _callerSidProvider;
    private readonly Func<int> _callerSessionIdProvider;
    private readonly ILogger<DesktopServiceBridge>? _logger;

    private readonly SemaphoreSlim _refreshGate = new(1, 1);
    private readonly SemaphoreSlim _authGate = new(1, 1);
    private readonly SemaphoreSlim _pairingGate = new(1, 1);
    private readonly object _stateLock = new();
    private int _activeIpcMutations;

    private EffectiveRelayState _currentState;
    private TrackedIpcAuthRequest? _activeIpcRequest;
    private RemoteAuthWorkflowSnapshot _ipcAuthWorkflow = new();
    private IpcPairingStatePayload? _ipcPairingState;
    private CancellationTokenSource? _monitorCts;
    private Task? _monitorTask;
    private bool _disposed;

    public event EventHandler<EffectiveRelayState>? StateChanged;
    public event EventHandler<IpcPairingStatePayload>? PairingStateChanged;

    public DesktopServiceBridge(
        ISecureIpcClient ipcClient,
        IInternetConnectionManager localInternetManager,
        IWindowsDeviceIdentityStore identityStore,
        IAuthenticationEngine localAuthEngine,
        ISettingsStore settingsStore,
        IClock clock,
        ILogger<DesktopServiceBridge>? logger = null,
        Func<string>? callerSidProvider = null,
        Func<int>? callerSessionIdProvider = null,
        IInternetPairingService? localPairingService = null,
        ITrustedDeviceStore? localDeviceStore = null,
        IActivityHistoryStore? localActivityStore = null)
    {
        _ipcClient = ipcClient ?? throw new ArgumentNullException(nameof(ipcClient));
        _localInternetManager = localInternetManager ?? throw new ArgumentNullException(nameof(localInternetManager));
        _identityStore = identityStore ?? throw new ArgumentNullException(nameof(identityStore));
        _localAuthEngine = localAuthEngine ?? throw new ArgumentNullException(nameof(localAuthEngine));
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _logger = logger;
        _callerSidProvider = callerSidProvider ?? ResolveCurrentWindowsSid;
        _callerSessionIdProvider = callerSessionIdProvider ?? (() => Process.GetCurrentProcess().SessionId);
        _localPairingService = localPairingService;
        _localDeviceStore = localDeviceStore;
        _localActivityStore = localActivityStore;

        _currentState = BuildDesktopModeState(_localInternetManager.CurrentSnapshot, serviceReachable: false, stale: false, lastSyncUtc: null);

        _localInternetManager.SnapshotChanged += (_, _) => _ = TriggerBackgroundReconcileAsync();
        _localInternetManager.PairedDeviceStatusChanged += (_, _) => _ = TriggerBackgroundReconcileAsync();
        _localInternetManager.RemoteAuthWorkflowChanged += (_, _) => _ = TriggerBackgroundReconcileAsync();
        if (_localPairingService is not null)
        {
            _localPairingService.ActiveSessionChanged += (_, _) => PublishLocalPairingStateIfDesktopMode();
            _localPairingService.PairingClaimReceived += (_, _) => PublishLocalPairingStateIfDesktopMode();
        }
    }

    public IpcPairingStatePayload? CurrentPairingState
    {
        get
        {
            lock (_stateLock)
            {
                if (_currentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
                {
                    return _ipcPairingState;
                }
            }
            return _localPairingService?.GetCurrentPairingStateSnapshot();
        }
    }

    public EffectiveRelayState CurrentState
    {
        get { lock (_stateLock) return _currentState; }
    }

    public bool HasActiveRemoteAuthentication
    {
        get
        {
            lock (_stateLock)
            {
                if (_currentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
                {
                    return _activeIpcRequest is not null ||
                           _ipcAuthWorkflow.IsInProgress ||
                           (_currentState.ServiceStatus?.HasActiveRemoteAuthentication == true);
                }
            }

            return _localInternetManager.HasActiveRemoteAuthentication;
        }
    }

    public void StartMonitoring()
    {
        lock (_stateLock)
        {
            if (_disposed || _monitorCts is not null)
            {
                return;
            }

            _monitorCts = new CancellationTokenSource();
            var token = _monitorCts.Token;
            _monitorTask = Task.Run(() => MonitorLoopAsync(token), token);
        }
    }

    public void StopMonitoring()
    {
        CancellationTokenSource? cts;
        lock (_stateLock)
        {
            cts = _monitorCts;
            _monitorCts = null;
            _monitorTask = null;
        }

        if (cts is not null)
        {
            try { cts.Cancel(); } catch { }
            cts.Dispose();
        }
    }

    public async Task<EffectiveRelayState> RefreshAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed)
        {
            return CurrentState;
        }

        await _refreshGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var localSnap = _localInternetManager.CurrentSnapshot;

            // If Desktop already owns the exclusive relay lock, remain authoritatively in Desktop Mode.
            if (localSnap.IsConnectionOwner)
            {
                var desktopOwned = BuildDesktopModeState(localSnap, serviceReachable: false, stale: false, lastSyncUtc: null);
                PublishStateIfChanged(desktopOwned);
                return desktopOwned;
            }

            // Probe PhoneKey.Service over ACL-hardened local Named Pipe with bounded timeout
            IpcServiceStatusPayload? serviceStatus = null;
            try
            {
                serviceStatus = await _ipcClient.TryGetServiceStatusAsync(timeoutMs: 1200, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                serviceStatus = null;
            }

            var now = _clock.UtcNow;

            if (serviceStatus is not { ServiceRunning: true })
            {
                // Avoid dropping Background Service Mode during a transient poll timeout
                // while an explicit IPC mutation (e.g., CREATE_PAIRING/APPROVE_PAIRING/REQUEST_AUTH) is in flight.
                if (Volatile.Read(ref _activeIpcMutations) > 0)
                {
                    lock (_stateLock)
                    {
                        if (_currentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
                        {
                            return _currentState;
                        }
                    }
                }

                HandleServiceUnavailableLocked();
                var fallbackDesktop = BuildDesktopModeState(localSnap, serviceReachable: false, stale: false, lastSyncUtc: null);
                PublishStateIfChanged(fallbackDesktop);
                return fallbackDesktop;
            }

            // Stale IPC status check
            bool isStale = serviceStatus.StatusCapturedAtUtc != default &&
                           (now - serviceStatus.StatusCapturedAtUtc).Duration() > StaleStatusThreshold;
            if (isStale)
            {
                _logger?.LogWarning(
                    "Detected stale IPC status from PhoneKey.Service (CapturedAtUtc={CapturedUtc:O}, Now={Now:O}); failing closed.",
                    serviceStatus.StatusCapturedAtUtc, now);
                HandleServiceUnavailableLocked();
                var staleFallback = BuildDesktopModeState(localSnap, serviceReachable: true, stale: true, lastSyncUtc: null);
                PublishStateIfChanged(staleFallback);
                return staleFallback;
            }

            // If we have an active IPC-routed authentication request, poll GET_AUTH_STATUS cleanly
            await PollActiveIpcRequestIfAnyAsync(cancellationToken).ConfigureAwait(false);

            // Synchronize pairing session / incoming claim state whenever service reports an active pairing session or claim
            // (enables real-time claim forwarding AND full recovery after Desktop restart!)
            bool shouldPollPairing;
            lock (_stateLock)
            {
                shouldPollPairing = serviceStatus.HasActivePairingSession
                    || serviceStatus.HasPendingPairingClaim
                    || (_ipcPairingState is not null && (_ipcPairingState.HasActiveSession || _ipcPairingState.HasPendingClaim));
            }
            if (shouldPollPairing)
            {
                await PollIpcPairingStateAsync(cancellationToken).ConfigureAwait(false);
            }

            var localIdentity = await _identityStore.LoadExistingIdentityAsync(cancellationToken).ConfigureAwait(false);
            var settings = await _settingsStore.LoadAsync(cancellationToken).ConfigureAwait(false);

            var serviceModeState = BuildBackgroundServiceModeState(serviceStatus, localIdentity, settings, now);
            PublishStateIfChanged(serviceModeState);
            return serviceModeState;
        }
        finally
        {
            _refreshGate.Release();
        }
    }

    public async Task<RemoteAuthWorkflowSnapshot> RequestFingerprintAuthenticationAsync(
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
                "Development simulation purpose is strictly prohibited for live remote fingerprint authentication.");
        }

        await _authGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            // Refresh authoritative state immediately before issuing request
            var state = await RefreshAsync(cancellationToken).ConfigureAwait(false);

            if (state.OperatingMode == PhoneKeyOperatingMode.DesktopMode)
            {
                return await _localInternetManager.RequestRemoteFingerprintAuthenticationAsync(
                    targetDeviceId, purpose, cancellationToken).ConfigureAwait(false);
            }

            // Background Service Mode: route strictly through authorized REQUEST_AUTH IPC command!
            if (!state.IsBackgroundServiceReachable || !state.ConnectionSnapshot.IsWebSocketAuthenticated)
            {
                throw new InvalidOperationException(
                    "PhoneKey Background Service is not authenticated to the relay server. Check service status before requesting fingerprint authentication.");
            }

            if (HasActiveRemoteAuthentication)
            {
                throw new InvalidOperationException(
                    "An authentication challenge is already in progress. Wait for completion or cancel it first.");
            }

            string accountSid = _callerSidProvider();
            int sessionId = _callerSessionIdProvider();
            string bindingNonce = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
            string purposeToken = ChallengePayloadCodec.EncodePurposeToken(purpose);

            Interlocked.Increment(ref _activeIpcMutations);
            IpcResponseEnvelope? resp;
            try
            {
                resp = await _ipcClient.SendAsync(
                    new IpcRequestEnvelope
                    {
                        ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                        Command = PhoneKeyIpcConstants.CmdRequestAuth,
                        WindowsAccountSid = accountSid,
                        WindowsSessionId = sessionId,
                        SessionBindingNonce = bindingNonce,
                        TargetSmartphoneDeviceId = targetDeviceId.Trim(),
                        Purpose = purposeToken
                    },
                    timeoutMs: 3000,
                    cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Decrement(ref _activeIpcMutations);
            }

            if (resp is null)
            {
                throw new InvalidOperationException(
                    "PhoneKey Background Service did not respond to REQUEST_AUTH over local IPC.");
            }

            if (!resp.Ok || resp.AuthSession is null)
            {
                string err = string.IsNullOrWhiteSpace(resp.ErrorMessage)
                    ? $"Background service rejected REQUEST_AUTH ({resp.ErrorCode ?? "UNKNOWN_ERROR"})."
                    : resp.ErrorMessage;
                throw new InvalidOperationException(err);
            }

            var auth = resp.AuthSession;
            var now = _clock.UtcNow;
            var issuedAt = auth.IssuedAtUtc ?? now;
            var expiresAt = auth.ExpiresAtUtc ?? now.AddSeconds(Math.Max(auth.RemainingSeconds, 1));

            var tracked = new TrackedIpcAuthRequest(
                auth.RequestId,
                auth.ChallengeId ?? string.Empty,
                accountSid,
                sessionId,
                bindingNonce,
                auth.TargetSmartphoneDeviceId ?? targetDeviceId,
                auth.TargetSmartphoneName ?? targetDeviceId,
                purpose,
                issuedAt,
                expiresAt);

            var workflow = MapIpcAuthToWorkflow(auth, tracked);
            lock (_stateLock)
            {
                _activeIpcRequest = auth.IsInProgress ? tracked : null;
                _ipcAuthWorkflow = workflow;
            }

            _logger?.LogInformation(
                "Routed live fingerprint authentication via Background Service IPC (RequestId={RequestId}, ChallengeId={ChallengeId}, Phone={PhoneId}).",
                tracked.RequestId, tracked.ChallengeId, tracked.TargetDeviceId);

            await RefreshAsync(cancellationToken).ConfigureAwait(false);
            return workflow;
        }
        finally
        {
            _authGate.Release();
        }
    }

    public async Task<bool> CancelActiveAuthenticationAsync(
        string? reason = null,
        CancellationToken cancellationToken = default)
    {
        await _authGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            TrackedIpcAuthRequest? active;
            PhoneKeyOperatingMode mode;
            lock (_stateLock)
            {
                active = _activeIpcRequest;
                mode = _currentState.OperatingMode;
            }

            if (mode == PhoneKeyOperatingMode.DesktopMode && active is null)
            {
                return await _localInternetManager.CancelActiveRemoteAuthenticationAsync(reason, cancellationToken)
                    .ConfigureAwait(false);
            }

            if (active is null)
            {
                return false;
            }

            string cancelReason = string.IsNullOrWhiteSpace(reason)
                ? "Cancelled from PhoneKey Desktop application"
                : reason.Trim();

            var resp = await _ipcClient.SendAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdCancelAuth,
                    RequestId = active.RequestId,
                    WindowsAccountSid = active.WindowsAccountSid,
                    WindowsSessionId = active.WindowsSessionId,
                    SessionBindingNonce = active.SessionBindingNonce,
                    CancelReason = cancelReason
                },
                timeoutMs: 2500,
                cancellationToken).ConfigureAwait(false);

            var cancelledWorkflow = resp is { Ok: true, AuthSession: not null }
                ? MapIpcAuthToWorkflow(resp.AuthSession, active)
                : new RemoteAuthWorkflowSnapshot
                {
                    State = AuthenticationState.AuthenticationCancelled,
                    AuthSessionId = active.RequestId,
                    ChallengeId = active.ChallengeId,
                    TargetDeviceId = active.TargetDeviceId,
                    TargetDeviceName = active.TargetDeviceName,
                    Purpose = active.Purpose,
                    StatusTitle = "Cancelled",
                    StatusDetail = cancelReason,
                    IsInProgress = false
                };

            lock (_stateLock)
            {
                _activeIpcRequest = null;
                _ipcAuthWorkflow = cancelledWorkflow;
            }

            await RefreshAsync(cancellationToken).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _authGate.Release();
        }
    }

    public async Task<bool> CheckAndExpireActiveAuthenticationAsync(CancellationToken cancellationToken = default)
    {
        var state = CurrentState;
        if (state.OperatingMode == PhoneKeyOperatingMode.DesktopMode)
        {
            return await _localInternetManager.CheckAndExpireActiveRemoteAuthenticationAsync(cancellationToken)
                .ConfigureAwait(false);
        }

        TrackedIpcAuthRequest? active;
        lock (_stateLock)
        {
            active = _activeIpcRequest;
        }

        if (active is null)
        {
            return false;
        }

        await RefreshAsync(cancellationToken).ConfigureAwait(false);
        return CurrentState.AuthWorkflow.State == AuthenticationState.AuthenticationExpired;
    }

    // -------------------------------------------------------------------------
    // Phase 08B Secure Pairing Coordination (Background Service IPC + Desktop fallback)
    // -------------------------------------------------------------------------

    public async Task<IpcPairingStatePayload> CreatePairingSessionAsync(
        int expiresInSeconds = 180,
        CancellationToken cancellationToken = default)
    {
        await _pairingGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = await RefreshAsync(cancellationToken).ConfigureAwait(false);

            if (state.OperatingMode == PhoneKeyOperatingMode.DesktopMode)
            {
                if (_localPairingService is null)
                {
                    throw new InvalidOperationException("Local pairing service is unavailable in Desktop Mode.");
                }
                await _localPairingService.CreatePairingSessionAsync(expiresInSeconds, cancellationToken).ConfigureAwait(false);
                var localState = _localPairingService.GetCurrentPairingStateSnapshot();
                PublishPairingStateIfChanged(localState);
                return localState;
            }

            if (!state.IsBackgroundServiceReachable || !state.ConnectionSnapshot.IsWebSocketAuthenticated)
            {
                throw new InvalidOperationException(
                    "PhoneKey Background Service is not authenticated to the relay server. Wait for reconnection before creating a pairing session.");
            }

            Interlocked.Increment(ref _activeIpcMutations);
            IpcResponseEnvelope? resp;
            try
            {
                resp = await _ipcClient.SendAsync(
                    new IpcRequestEnvelope
                    {
                        ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                        Command = PhoneKeyIpcConstants.CmdCreatePairing,
                        PairingExpiresInSeconds = Math.Clamp(expiresInSeconds, 30, 600)
                    },
                    timeoutMs: 4500,
                    cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Decrement(ref _activeIpcMutations);
            }

            if (resp is null)
            {
                throw new InvalidOperationException("PhoneKey Background Service did not respond to CREATE_PAIRING over local IPC.");
            }

            if (!resp.Ok || resp.Pairing is null)
            {
                throw new InvalidOperationException(
                    string.IsNullOrWhiteSpace(resp.ErrorMessage)
                        ? $"Background service rejected CREATE_PAIRING ({resp.ErrorCode ?? "UNKNOWN_ERROR"})."
                        : resp.ErrorMessage);
            }

            PublishPairingStateIfChanged(resp.Pairing);
            await RefreshAsync(cancellationToken).ConfigureAwait(false);
            return resp.Pairing;
        }
        finally
        {
            _pairingGate.Release();
        }
    }

    public async Task<IpcPairingStatePayload?> RefreshPairingStateAsync(CancellationToken cancellationToken = default)
    {
        var state = await RefreshAsync(cancellationToken).ConfigureAwait(false);
        if (state.OperatingMode == PhoneKeyOperatingMode.DesktopMode)
        {
            var localState = _localPairingService?.GetCurrentPairingStateSnapshot();
            if (localState is not null)
            {
                PublishPairingStateIfChanged(localState);
            }
            return localState;
        }

        return await PollIpcPairingStateAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<IpcPairingStatePayload> ApprovePendingPairingClaimAsync(
        string pairingId,
        string expectedAndroidDeviceId,
        string expectedAndroidPublicKeyFingerprint,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(pairingId) ||
            string.IsNullOrWhiteSpace(expectedAndroidDeviceId) ||
            string.IsNullOrWhiteSpace(expectedAndroidPublicKeyFingerprint))
        {
            throw new ArgumentException("PairingId, AndroidDeviceId, and AndroidPublicKeyFingerprint are required for explicit approval.");
        }

        await _pairingGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = await RefreshAsync(cancellationToken).ConfigureAwait(false);

            if (state.OperatingMode == PhoneKeyOperatingMode.DesktopMode)
            {
                if (_localPairingService is null)
                {
                    throw new InvalidOperationException("Local pairing service is unavailable in Desktop Mode.");
                }
                await _localPairingService.ApprovePendingClaimAsync(
                    pairingId.Trim(),
                    expectedAndroidDeviceId.Trim(),
                    expectedAndroidPublicKeyFingerprint.Trim(),
                    cancellationToken).ConfigureAwait(false);
                var localState = _localPairingService.GetCurrentPairingStateSnapshot();
                PublishPairingStateIfChanged(localState);
                await RefreshAsync(cancellationToken).ConfigureAwait(false);
                return localState;
            }

            Interlocked.Increment(ref _activeIpcMutations);
            IpcResponseEnvelope? resp;
            try
            {
                resp = await _ipcClient.SendAsync(
                    new IpcRequestEnvelope
                    {
                        ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                        Command = PhoneKeyIpcConstants.CmdApprovePairing,
                        PairingId = pairingId.Trim(),
                        ExpectedAndroidDeviceId = expectedAndroidDeviceId.Trim(),
                        ExpectedAndroidPublicKeyFingerprint = expectedAndroidPublicKeyFingerprint.Trim()
                    },
                    timeoutMs: 4500,
                    cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Decrement(ref _activeIpcMutations);
            }

            if (resp is null)
            {
                throw new InvalidOperationException("PhoneKey Background Service did not respond to APPROVE_PAIRING over local IPC.");
            }

            if (!resp.Ok || resp.Pairing is null)
            {
                throw new InvalidOperationException(
                    string.IsNullOrWhiteSpace(resp.ErrorMessage)
                        ? $"Background service rejected APPROVE_PAIRING ({resp.ErrorCode ?? "UNKNOWN_ERROR"})."
                        : resp.ErrorMessage);
            }

            PublishPairingStateIfChanged(resp.Pairing);
            await RefreshAsync(cancellationToken).ConfigureAwait(false);
            return resp.Pairing;
        }
        finally
        {
            _pairingGate.Release();
        }
    }

    public async Task<IpcPairingStatePayload> RejectPendingPairingClaimAsync(
        string? pairingId = null,
        CancellationToken cancellationToken = default)
    {
        await _pairingGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = CurrentState;
            if (state.OperatingMode == PhoneKeyOperatingMode.DesktopMode)
            {
                if (_localPairingService is null)
                {
                    return new IpcPairingStatePayload { Status = "Idle", StatusMessage = "No active pairing claim." };
                }
                await _localPairingService.RejectPendingClaimAsync(cancellationToken).ConfigureAwait(false);
                var localState = _localPairingService.GetCurrentPairingStateSnapshot();
                PublishPairingStateIfChanged(localState);
                return localState;
            }

            var resp = await _ipcClient.SendAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdRejectPairing,
                    PairingId = pairingId?.Trim()
                },
                timeoutMs: 4000,
                cancellationToken).ConfigureAwait(false);

            var payload = resp is { Ok: true, Pairing: not null }
                ? resp.Pairing
                : new IpcPairingStatePayload { Status = "Idle", StatusMessage = resp?.ErrorMessage ?? "Pairing claim rejected." };
            PublishPairingStateIfChanged(payload);
            await RefreshAsync(cancellationToken).ConfigureAwait(false);
            return payload;
        }
        finally
        {
            _pairingGate.Release();
        }
    }

    public async Task<IpcPairingStatePayload> CancelPairingSessionAsync(
        string? pairingId = null,
        CancellationToken cancellationToken = default)
    {
        await _pairingGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var state = CurrentState;
            if (state.OperatingMode == PhoneKeyOperatingMode.DesktopMode)
            {
                if (_localPairingService is null)
                {
                    return new IpcPairingStatePayload { Status = "Idle", StatusMessage = "Pairing session cancelled." };
                }
                await _localPairingService.CancelActiveSessionAsync(cancellationToken).ConfigureAwait(false);
                var localState = _localPairingService.GetCurrentPairingStateSnapshot();
                PublishPairingStateIfChanged(localState);
                return localState;
            }

            var resp = await _ipcClient.SendAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdCancelPairing,
                    PairingId = pairingId?.Trim()
                },
                timeoutMs: 4000,
                cancellationToken).ConfigureAwait(false);

            var payload = resp is { Ok: true, Pairing: not null }
                ? resp.Pairing
                : new IpcPairingStatePayload { Status = "Idle", StatusMessage = resp?.ErrorMessage ?? "Pairing session cancelled." };
            PublishPairingStateIfChanged(payload);
            await RefreshAsync(cancellationToken).ConfigureAwait(false);
            return payload;
        }
        finally
        {
            _pairingGate.Release();
        }
    }

    // -------------------------------------------------------------------------
    // Phase 09A Owner-Only Session 0 Storage Coordination (Devices / Activity / Settings)
    // -------------------------------------------------------------------------

    public async Task<IpcDevicesPayload?> GetDevicesSnapshotAsync(CancellationToken cancellationToken = default)
    {
        var state = CurrentState;
        if (state.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
        {
            var resp = await SendIpcMutationAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdGetDevices
                },
                timeoutMs: 2500,
                cancellationToken).ConfigureAwait(false);

            if (resp is { Ok: true, Devices: not null })
            {
                return resp.Devices;
            }

            return null;
        }

        if (_localDeviceStore is null)
        {
            return null;
        }

        bool ok = await _localDeviceStore.VerifyStoreIntegrityAsync(cancellationToken).ConfigureAwait(false);
        var settings = await _settingsStore.LoadAsync(cancellationToken).ConfigureAwait(false);
        var devices = ok ? await _localDeviceStore.GetAllAsync(cancellationToken).ConfigureAwait(false) : Array.Empty<RegisteredDevice>();
        var net = _localInternetManager.CurrentSnapshot;

        return new IpcDevicesPayload
        {
            StoreIntegrityOk = ok,
            PinnedDevices = devices.ToList(),
            SelectedRegisteredDeviceId = settings.SelectedRegisteredDeviceId,
            PairedSmartphoneIds = net.PairedSmartphoneIds.ToList(),
            OnlinePairedSmartphoneIds = net.OnlinePairedSmartphoneIds.ToList(),
            StatusMessage = ok
                ? $"Loaded {devices.Count} locally pinned smartphone record(s)."
                : "CRITICAL: Local trusted device store HMAC integrity verification failed (fail-closed)."
        };
    }

    public Task<IpcDevicesPayload> RenameDeviceAsync(
        string deviceId,
        string newDisplayName,
        CancellationToken cancellationToken = default)
        => ExecuteDeviceManagementIpcAsync(
            PhoneKeyIpcConstants.DeviceActionRename,
            deviceId,
            displayName: newDisplayName,
            enabled: null,
            cancellationToken);

    public Task<IpcDevicesPayload> SetDeviceEnabledAsync(
        string deviceId,
        bool enabled,
        CancellationToken cancellationToken = default)
        => ExecuteDeviceManagementIpcAsync(
            PhoneKeyIpcConstants.DeviceActionSetEnabled,
            deviceId,
            displayName: null,
            enabled: enabled,
            cancellationToken);

    public Task<IpcDevicesPayload> RevokeAndRemoveDeviceAsync(
        string deviceId,
        CancellationToken cancellationToken = default)
        => ExecuteDeviceManagementIpcAsync(
            PhoneKeyIpcConstants.DeviceActionRevokeRemove,
            deviceId,
            displayName: null,
            enabled: null,
            cancellationToken);

    public Task<IpcDevicesPayload> SelectPrimaryDeviceAsync(
        string deviceId,
        CancellationToken cancellationToken = default)
        => ExecuteDeviceManagementIpcAsync(
            PhoneKeyIpcConstants.DeviceActionSelectPrimary,
            deviceId,
            displayName: null,
            enabled: null,
            cancellationToken);

    public async Task<IReadOnlyList<ActivityLogEntry>?> GetActivityHistoryAsync(
        int maxCount = 200,
        CancellationToken cancellationToken = default)
    {
        var state = CurrentState;
        if (state.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
        {
            var resp = await SendIpcMutationAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdGetActivity,
                    MaxActivityCount = Math.Clamp(maxCount, 1, 200)
                },
                timeoutMs: 2500,
                cancellationToken).ConfigureAwait(false);

            return resp is { Ok: true, Activity: not null } ? resp.Activity.Entries : null;
        }

        return _localActivityStore is not null
            ? await _localActivityStore.GetRecentAsync(maxCount, cancellationToken).ConfigureAwait(false)
            : null;
    }

    public async Task ClearActivityHistoryAsync(CancellationToken cancellationToken = default)
    {
        var state = CurrentState;
        if (state.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
        {
            var resp = await SendIpcMutationAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdClearActivity
                },
                timeoutMs: 2500,
                cancellationToken).ConfigureAwait(false);

            if (resp is not { Ok: true })
            {
                throw new InvalidOperationException(
                    resp?.ErrorMessage ?? "Background service rejected CLEAR_ACTIVITY.");
            }
            return;
        }

        if (_localActivityStore is not null)
        {
            await _localActivityStore.ClearAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task<AppSettings?> GetSettingsAsync(CancellationToken cancellationToken = default)
    {
        var state = CurrentState;
        if (state.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
        {
            var resp = await SendIpcMutationAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdGetSettings
                },
                timeoutMs: 2500,
                cancellationToken).ConfigureAwait(false);

            return resp is { Ok: true } ? resp.Settings : null;
        }

        return await _settingsStore.LoadAsync(cancellationToken).ConfigureAwait(false);
    }

    public async Task<AppSettings> UpdateSettingsAsync(
        AppSettings settings,
        bool clearPinnedLocalServer = false,
        string? pendingEnrollmentToken = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);

        var state = CurrentState;
        if (state.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
        {
            var resp = await SendIpcMutationAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdUpdateSettings,
                    UpdatedSettings = settings,
                    ClearPinnedLocalServer = clearPinnedLocalServer ? true : null,
                    PendingEnrollmentToken = string.IsNullOrWhiteSpace(pendingEnrollmentToken) ? null : pendingEnrollmentToken
                },
                timeoutMs: 3500,
                cancellationToken).ConfigureAwait(false);

            if (resp is not { Ok: true, Settings: not null })
            {
                throw new InvalidOperationException(
                    resp?.ErrorMessage ?? $"Background service rejected UPDATE_SETTINGS ({resp?.ErrorCode ?? "UNKNOWN_ERROR"}).");
            }

            await RefreshAsync(cancellationToken).ConfigureAwait(false);
            return resp.Settings;
        }

        if (clearPinnedLocalServer)
        {
            settings.PinnedLocalServer = null;
        }
        settings.Normalize();
        await _settingsStore.SaveAsync(settings, cancellationToken).ConfigureAwait(false);
        return settings;
    }

    private async Task<IpcDevicesPayload> ExecuteDeviceManagementIpcAsync(
        string action,
        string deviceId,
        string? displayName,
        bool? enabled,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            throw new ArgumentException("Device ID is required.", nameof(deviceId));
        }

        var state = CurrentState;
        if (state.OperatingMode != PhoneKeyOperatingMode.BackgroundServiceMode)
        {
            throw new InvalidOperationException("Device management IPC is only required in Background Service Mode.");
        }

        var resp = await SendIpcMutationAsync(
            new IpcRequestEnvelope
            {
                ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                Command = PhoneKeyIpcConstants.CmdManageDevice,
                ManagementAction = action,
                TargetSmartphoneDeviceId = deviceId.Trim(),
                DeviceDisplayName = displayName?.Trim(),
                DeviceEnabled = enabled
            },
            timeoutMs: 4000,
            cancellationToken).ConfigureAwait(false);

        if (resp is not { Ok: true, Devices: not null })
        {
            throw new InvalidOperationException(
                resp?.ErrorMessage ?? $"Background service rejected MANAGE_DEVICE ({resp?.ErrorCode ?? "UNKNOWN_ERROR"}).");
        }

        await RefreshAsync(cancellationToken).ConfigureAwait(false);
        return resp.Devices;
    }

    private async Task<IpcResponseEnvelope?> SendIpcMutationAsync(
        IpcRequestEnvelope request,
        int timeoutMs,
        CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _activeIpcMutations);
        try
        {
            return await _ipcClient.SendAsync(request, timeoutMs, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            Interlocked.Decrement(ref _activeIpcMutations);
        }
    }

    private async Task<IpcPairingStatePayload?> PollIpcPairingStateAsync(CancellationToken cancellationToken)
    {
        try
        {
            var resp = await _ipcClient.SendAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdGetPairingStatus
                },
                timeoutMs: 1200,
                cancellationToken).ConfigureAwait(false);

            if (resp is { Ok: true, Pairing: not null })
            {
                PublishPairingStateIfChanged(resp.Pairing);
                return resp.Pairing;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Transient GET_PAIRING_STATUS poll error.");
        }

        return CurrentPairingState;
    }

    private void PublishLocalPairingStateIfDesktopMode()
    {
        if (_localPairingService is null) return;
        lock (_stateLock)
        {
            if (_currentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
            {
                return;
            }
        }
        PublishPairingStateIfChanged(_localPairingService.GetCurrentPairingStateSnapshot());
    }

    private void PublishPairingStateIfChanged(IpcPairingStatePayload next)
    {
        bool changed;
        lock (_stateLock)
        {
            changed = !ArePairingStatesEquivalent(_ipcPairingState, next);
            _ipcPairingState = next;
        }

        if (changed)
        {
            PairingStateChanged?.Invoke(this, next);
        }
    }

    private static bool ArePairingStatesEquivalent(IpcPairingStatePayload? a, IpcPairingStatePayload? b)
    {
        if (a is null && b is null) return true;
        if (a is null || b is null) return false;
        return a.HasActiveSession == b.HasActiveSession &&
               string.Equals(a.PairingId, b.PairingId, StringComparison.Ordinal) &&
               string.Equals(a.Status, b.Status, StringComparison.Ordinal) &&
               string.Equals(a.QrPayloadText, b.QrPayloadText, StringComparison.Ordinal) &&
               a.ExpiresAtUtc == b.ExpiresAtUtc &&
               a.HasPendingClaim == b.HasPendingClaim &&
               string.Equals(a.PendingAndroidDeviceId, b.PendingAndroidDeviceId, StringComparison.Ordinal) &&
               string.Equals(a.PendingAndroidDisplayName, b.PendingAndroidDisplayName, StringComparison.Ordinal) &&
               string.Equals(a.PendingAndroidPublicKeyFingerprint, b.PendingAndroidPublicKeyFingerprint, StringComparison.OrdinalIgnoreCase) &&
               string.Equals(a.LastCompletedPairingId, b.LastCompletedPairingId, StringComparison.Ordinal) &&
               string.Equals(a.LastCompletedDeviceId, b.LastCompletedDeviceId, StringComparison.Ordinal) &&
               string.Equals(a.StatusMessage, b.StatusMessage, StringComparison.Ordinal);
    }

    private async Task MonitorLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await RefreshAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger?.LogDebug(ex, "DesktopServiceBridge background poll cycle encountered a transient error.");
            }

            bool fastPoll;
            lock (_stateLock)
            {
                fastPoll = _activeIpcRequest is not null
                    || _ipcAuthWorkflow.IsInProgress
                    || (_ipcPairingState is not null && (_ipcPairingState.HasActiveSession || _ipcPairingState.HasPendingClaim));
            }

            try
            {
                await Task.Delay(fastPoll ? ActiveAuthPollInterval : NormalPollInterval, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task TriggerBackgroundReconcileAsync()
    {
        if (_disposed) return;
        try
        {
            await RefreshAsync(CancellationToken.None).ConfigureAwait(false);
        }
        catch
        {
            // Best-effort reconcile on local events
        }
    }

    private async Task PollActiveIpcRequestIfAnyAsync(CancellationToken cancellationToken)
    {
        TrackedIpcAuthRequest? active;
        lock (_stateLock)
        {
            active = _activeIpcRequest;
        }

        if (active is null)
        {
            return;
        }

        var resp = await _ipcClient.SendAsync(
            new IpcRequestEnvelope
            {
                ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                Command = PhoneKeyIpcConstants.CmdGetAuthStatus,
                RequestId = active.RequestId,
                WindowsAccountSid = active.WindowsAccountSid,
                WindowsSessionId = active.WindowsSessionId,
                SessionBindingNonce = active.SessionBindingNonce
            },
            timeoutMs: 1000,
            cancellationToken).ConfigureAwait(false);

        if (resp is null || !resp.Ok || resp.AuthSession is null)
        {
            string reason = resp?.ErrorMessage ?? "Lost IPC connection to PhoneKey Background Service during active challenge.";
            lock (_stateLock)
            {
                _activeIpcRequest = null;
                _ipcAuthWorkflow = new RemoteAuthWorkflowSnapshot
                {
                    State = AuthenticationState.ConnectionLost,
                    AuthSessionId = active.RequestId,
                    ChallengeId = active.ChallengeId,
                    TargetDeviceId = active.TargetDeviceId,
                    TargetDeviceName = active.TargetDeviceName,
                    Purpose = active.Purpose,
                    StatusTitle = "Connection Lost",
                    StatusDetail = reason,
                    IsInProgress = false
                };
            }
            return;
        }

        var updatedWorkflow = MapIpcAuthToWorkflow(resp.AuthSession, active);
        lock (_stateLock)
        {
            _ipcAuthWorkflow = updatedWorkflow;
            if (!resp.AuthSession.IsInProgress || resp.AuthSession.IsTerminal)
            {
                _activeIpcRequest = null;
            }
        }
    }

    private void HandleServiceUnavailableLocked()
    {
        lock (_stateLock)
        {
            if (_activeIpcRequest is not null)
            {
                var dropped = _activeIpcRequest;
                _activeIpcRequest = null;
                _ipcAuthWorkflow = new RemoteAuthWorkflowSnapshot
                {
                    State = AuthenticationState.ConnectionLost,
                    AuthSessionId = dropped.RequestId,
                    ChallengeId = dropped.ChallengeId,
                    TargetDeviceId = dropped.TargetDeviceId,
                    TargetDeviceName = dropped.TargetDeviceName,
                    Purpose = dropped.Purpose,
                    StatusTitle = "Connection Lost",
                    StatusDetail = "PhoneKey Background Service stopped or became unavailable during authentication (fail-closed).",
                    IsInProgress = false
                };
            }

            if (_ipcPairingState is not null && (_ipcPairingState.HasActiveSession || _ipcPairingState.HasPendingClaim))
            {
                var cleared = new IpcPairingStatePayload
                {
                    HasActiveSession = false,
                    HasPendingClaim = false,
                    Status = "ServiceUnavailable",
                    StatusMessage = "PhoneKey Background Service connection lost during pairing (fail-closed)."
                };
                _ipcPairingState = cleared;
                PairingStateChanged?.Invoke(this, cleared);
            }
        }
    }

    private EffectiveRelayState BuildDesktopModeState(
        InternetConnectionSnapshot localSnap,
        bool serviceReachable,
        bool stale,
        DateTimeOffset? lastSyncUtc)
    {
        string modeLabel = stale
            ? "Desktop Mode (Service Status Stale)"
            : (localSnap.IsConnectionOwner ? "Desktop Mode (Owns Relay)" : "Desktop Mode (Service Unavailable)");

        string sourceSummary = localSnap.IsWebSocketAuthenticated
            ? "Desktop Mode — Connected & Authenticated (Direct Relay)"
            : (stale
                ? "Desktop Mode — Background Service IPC Stale (Fail-Closed)"
                : "Desktop Mode — Background Service Unavailable");

        return new EffectiveRelayState
        {
            OperatingMode = PhoneKeyOperatingMode.DesktopMode,
            ConnectionSnapshot = localSnap,
            AuthWorkflow = _localInternetManager.CurrentRemoteAuthWorkflow,
            ServiceStatus = null,
            IsBackgroundServiceReachable = serviceReachable,
            IsBackgroundServiceOwner = false,
            IsIpcStatusStale = stale,
            LastIpcSyncUtc = lastSyncUtc,
            LastCompletedChallengeId = _localAuthEngine.LastCompletedChallenge?.ChallengeId,
            LastCompletedChallengeIssuedAtUtc = _localAuthEngine.LastCompletedChallenge?.IssuedAtUtc,
            OperatingModeLabel = modeLabel,
            ConnectionSourceSummary = sourceSummary
        };
    }

    private EffectiveRelayState BuildBackgroundServiceModeState(
        IpcServiceStatusPayload ipc,
        WindowsDeviceIdentityInfo? localIdentity,
        AppSettings settings,
        DateTimeOffset syncedUtc)
    {
        var parsedState = Enum.TryParse<InternetConnectionState>(ipc.InternetState, ignoreCase: true, out var st)
            ? st
            : (ipc.IsWebSocketAuthenticated
                ? InternetConnectionState.ConnectedAndAuthenticated
                : (ipc.IsServerReachable ? InternetConnectionState.ServerConnected : InternetConnectionState.Disconnected));

        ServerHealthStatus? health = ipc.IsServerReachable
            ? new ServerHealthStatus
            {
                Status = "ok",
                Service = "phonekey-server",
                Version = ipc.ServerVersion ?? "1.0.0",
                ProtocolVersion = ipc.ServerProtocolVersion ?? PhoneKeyProtocolConstants.CurrentProtocolVersion,
                Database = ipc.DatabaseStatus ?? "connected",
                DatabaseProvider = ipc.DatabaseProvider ?? "sqlite",
                ActiveWebSocketConnections = ipc.ServerActiveWebSocketConnections ?? 0,
                WindowsUnlockAuthority = false,
                TimestampUtc = ipc.StatusCapturedAtUtc
            }
            : null;

        WindowsDeviceIdentityInfo? effectiveIdentity = localIdentity;
        if (!string.IsNullOrWhiteSpace(ipc.WindowsDeviceId) &&
            (effectiveIdentity is null ||
             !string.Equals(effectiveIdentity.DeviceId, ipc.WindowsDeviceId, StringComparison.Ordinal)))
        {
            effectiveIdentity = new WindowsDeviceIdentityInfo
            {
                DeviceId = ipc.WindowsDeviceId,
                OwnerKey = settings.OwnerKey,
                DisplayName = Environment.MachineName,
                PublicKeyAlgorithm = PhoneKeyProtocolConstants.SupportedPublicKeyAlgorithm,
                PublicKeyFormat = PhoneKeyProtocolConstants.SupportedPublicKeyFormat,
                PublicKeySpkiBase64 = string.Empty,
                PublicKeyFingerprint = ipc.WindowsPublicKeyFingerprint ?? string.Empty,
                KeyStorageProvider = string.IsNullOrWhiteSpace(ipc.WindowsKeyStorageProvider)
                    ? "Background Service Managed"
                    : ipc.WindowsKeyStorageProvider,
                IsRegisteredOnServer = ipc.IsDeviceRegistered,
                RegisteredServerUrl = ipc.ServerBaseUrl,
                IsRevoked = parsedState == InternetConnectionState.DeviceRevoked
            };
        }

        string statusMessage = ipc.IsWebSocketAuthenticated && ipc.IsConnectionOwner
            ? $"Connected via Background Service (Session {ipc.ServiceSessionId}, Device {ipc.WindowsDeviceId ?? "Windows"})."
            : (ipc.IsServerReachable
                ? $"Background Service running ({parsedState}) — relay WebSocket not authenticated yet."
                : $"Background Service running — backend server unavailable ({ipc.LastError ?? "offline"}).");

        var synthesizedSnap = new InternetConnectionSnapshot
        {
            State = parsedState,
            ServerBaseUrl = string.IsNullOrWhiteSpace(ipc.ServerBaseUrl) ? settings.ServerBaseUrl : ipc.ServerBaseUrl,
            ConnectionMode = settings.ConnectionMode,
            IsServerReachable = ipc.IsServerReachable,
            IsDeviceRegistered = ipc.IsDeviceRegistered,
            IsSessionAuthenticated = ipc.IsSessionAuthenticated || ipc.IsWebSocketAuthenticated,
            IsWebSocketConnected = ipc.IsWebSocketAuthenticated,
            IsWebSocketAuthenticated = ipc.IsWebSocketAuthenticated,
            IsConnectionOwner = false, // Desktop NEVER claims ownership while Background Service owns the relay
            LastHealth = health,
            WindowsIdentity = effectiveIdentity,
            SessionExpiresAtUtc = ipc.SessionExpiresAtUtc,
            LastSuccessfulConnectionUtc = ipc.LastSuccessfulConnectionUtc,
            LastCommunicationUtc = ipc.LastCommunicationUtc ?? ipc.StatusCapturedAtUtc,
            PairedSmartphoneIds = ipc.PairedSmartphoneIds ?? Array.Empty<string>(),
            OnlinePairedSmartphoneIds = ipc.OnlinePairedSmartphoneIds ?? Array.Empty<string>(),
            StatusMessage = statusMessage,
            LastError = ipc.LastError
        };

        RemoteAuthWorkflowSnapshot effectiveWorkflow;
        lock (_stateLock)
        {
            if (_activeIpcRequest is not null || _ipcAuthWorkflow.State != AuthenticationState.Idle)
            {
                effectiveWorkflow = _ipcAuthWorkflow;
            }
            else
            {
                effectiveWorkflow = BuildWorkflowFromServiceStatus(ipc);
            }
        }

        string modeLabel = ipc.IsConnectionOwner
            ? $"Background Service Mode (Session {ipc.ServiceSessionId})"
            : $"Background Service Mode (Standby, Session {ipc.ServiceSessionId})";

        string sourceSummary = ipc.IsWebSocketAuthenticated && ipc.IsConnectionOwner
            ? $"Connected via Background Service (Session {ipc.ServiceSessionId})"
            : $"Background Service Mode — {parsedState}";

        return new EffectiveRelayState
        {
            OperatingMode = PhoneKeyOperatingMode.BackgroundServiceMode,
            ConnectionSnapshot = synthesizedSnap,
            AuthWorkflow = effectiveWorkflow,
            ServiceStatus = ipc,
            IsBackgroundServiceReachable = true,
            IsBackgroundServiceOwner = ipc.IsConnectionOwner,
            IsIpcStatusStale = false,
            LastIpcSyncUtc = syncedUtc,
            LastCompletedChallengeId = ipc.LastCompletedChallengeId ?? effectiveWorkflow.ChallengeId,
            LastCompletedChallengeIssuedAtUtc = ipc.LastCompletedChallengeIssuedAtUtc ?? effectiveWorkflow.IssuedAtUtc,
            OperatingModeLabel = modeLabel,
            ConnectionSourceSummary = sourceSummary,
            PairingState = _ipcPairingState
        };
    }

    private static RemoteAuthWorkflowSnapshot BuildWorkflowFromServiceStatus(IpcServiceStatusPayload ipc)
    {
        var state = Enum.TryParse<AuthenticationState>(ipc.ActiveChallengeState, ignoreCase: true, out var parsed)
            ? parsed
            : AuthenticationState.Idle;

        VerificationOutcome? lastOutcome = null;
        if (!string.IsNullOrWhiteSpace(ipc.LastVerificationStatus) &&
            Enum.TryParse<VerificationStatus>(ipc.LastVerificationStatus, ignoreCase: true, out var vStatus))
        {
            lastOutcome = new VerificationOutcome
            {
                Status = vStatus,
                Message = ipc.LastVerificationMessage ?? string.Empty,
                ChallengeId = ipc.LastCompletedChallengeId ?? ipc.ActiveChallengeId,
                SmartphoneDeviceId = ipc.PrimarySmartphoneDeviceId,
                EvaluatedAtUtc = ipc.LastVerificationAtUtc ?? ipc.StatusCapturedAtUtc,
                IsSimulationOnly = false
            };
        }

        return new RemoteAuthWorkflowSnapshot
        {
            State = state,
            ChallengeId = ipc.HasActiveRemoteAuthentication ? ipc.ActiveChallengeId : ipc.LastCompletedChallengeId,
            TargetDeviceId = ipc.PrimarySmartphoneDeviceId,
            TargetDeviceName = ipc.PrimarySmartphoneName,
            IssuedAtUtc = ipc.ActiveChallengeIssuedAtUtc,
            ExpiresAtUtc = ipc.ActiveChallengeExpiresAtUtc,
            StatusTitle = string.IsNullOrWhiteSpace(ipc.ActiveChallengeStatusTitle) ? state.ToString() : ipc.ActiveChallengeStatusTitle,
            StatusDetail = ipc.ActiveChallengeStatusDetail ?? string.Empty,
            IsInProgress = ipc.HasActiveRemoteAuthentication,
            LastOutcome = lastOutcome
        };
    }

    private static RemoteAuthWorkflowSnapshot MapIpcAuthToWorkflow(
        IpcAuthSessionStatusPayload auth,
        TrackedIpcAuthRequest tracked)
    {
        var state = Enum.TryParse<AuthenticationState>(auth.State, ignoreCase: true, out var parsed)
            ? parsed
            : (auth.IsSignatureVerified ? AuthenticationState.AuthorizationVerified : AuthenticationState.Error);

        VerificationOutcome? outcome = null;
        if (!auth.IsInProgress && auth.IsTerminal)
        {
            VerificationStatus vStatus;
            if (Enum.TryParse<VerificationStatus>(auth.VerificationStatus, ignoreCase: true, out var parsedV))
            {
                vStatus = parsedV;
            }
            else if (auth.IsSignatureVerified)
            {
                vStatus = VerificationStatus.Verified;
            }
            else
            {
                vStatus = state switch
                {
                    AuthenticationState.AuthenticationCancelled => VerificationStatus.Cancelled,
                    AuthenticationState.AuthenticationExpired => VerificationStatus.ExpiredChallenge,
                    AuthenticationState.ConnectionLost => VerificationStatus.TimedOut,
                    AuthenticationState.DeviceUnavailable => VerificationStatus.UnknownDevice,
                    _ => VerificationStatus.MalformedResponse
                };
            }

            outcome = new VerificationOutcome
            {
                Status = vStatus,
                Message = auth.IsSignatureVerified
                    ? VerificationOutcome.VerifiedUnlockPendingMessage
                    : (auth.VerificationMessage ?? auth.StatusDetail),
                ChallengeId = auth.ChallengeId ?? tracked.ChallengeId,
                SmartphoneDeviceId = auth.TargetSmartphoneDeviceId ?? tracked.TargetDeviceId,
                EvaluatedAtUtc = DateTimeOffset.UtcNow,
                IsSimulationOnly = false
            };
        }

        return new RemoteAuthWorkflowSnapshot
        {
            State = state,
            AuthSessionId = auth.RequestId,
            ChallengeId = auth.ChallengeId ?? tracked.ChallengeId,
            TargetDeviceId = auth.TargetSmartphoneDeviceId ?? tracked.TargetDeviceId,
            TargetDeviceName = auth.TargetSmartphoneName ?? tracked.TargetDeviceName,
            Purpose = tracked.Purpose,
            IssuedAtUtc = auth.IssuedAtUtc ?? tracked.IssuedAtUtc,
            ExpiresAtUtc = auth.ExpiresAtUtc ?? tracked.ExpiresAtUtc,
            StatusTitle = auth.StatusTitle,
            StatusDetail = auth.IsSignatureVerified ? auth.WindowsUnlockNotice : auth.StatusDetail,
            IsInProgress = auth.IsInProgress,
            LastOutcome = outcome
        };
    }

    private void PublishStateIfChanged(EffectiveRelayState next)
    {
        bool changed;
        lock (_stateLock)
        {
            changed = !AreStatesEquivalent(_currentState, next);
            _currentState = next;
        }

        if (changed)
        {
            StateChanged?.Invoke(this, next);
        }
    }

    private static bool AreStatesEquivalent(EffectiveRelayState a, EffectiveRelayState b)
    {
        return a.OperatingMode == b.OperatingMode &&
               a.IsBackgroundServiceReachable == b.IsBackgroundServiceReachable &&
               a.IsBackgroundServiceOwner == b.IsBackgroundServiceOwner &&
               a.IsIpcStatusStale == b.IsIpcStatusStale &&
               a.ConnectionSnapshot.State == b.ConnectionSnapshot.State &&
               a.ConnectionSnapshot.IsServerReachable == b.ConnectionSnapshot.IsServerReachable &&
               a.ConnectionSnapshot.IsDeviceRegistered == b.ConnectionSnapshot.IsDeviceRegistered &&
               a.ConnectionSnapshot.IsSessionAuthenticated == b.ConnectionSnapshot.IsSessionAuthenticated &&
               a.ConnectionSnapshot.IsWebSocketAuthenticated == b.ConnectionSnapshot.IsWebSocketAuthenticated &&
               a.ConnectionSnapshot.IsConnectionOwner == b.ConnectionSnapshot.IsConnectionOwner &&
               a.ConnectionSnapshot.OnlinePairedSmartphoneIds.SequenceEqual(b.ConnectionSnapshot.OnlinePairedSmartphoneIds, StringComparer.Ordinal) &&
               a.ConnectionSnapshot.PairedSmartphoneIds.SequenceEqual(b.ConnectionSnapshot.PairedSmartphoneIds, StringComparer.Ordinal) &&
               a.AuthWorkflow.State == b.AuthWorkflow.State &&
               a.AuthWorkflow.IsInProgress == b.AuthWorkflow.IsInProgress &&
               string.Equals(a.AuthWorkflow.ChallengeId, b.AuthWorkflow.ChallengeId, StringComparison.Ordinal) &&
               string.Equals(a.AuthWorkflow.StatusDetail, b.AuthWorkflow.StatusDetail, StringComparison.Ordinal) &&
               a.AuthWorkflow.LastOutcome?.Status == b.AuthWorkflow.LastOutcome?.Status &&
               string.Equals(a.AuthWorkflow.LastOutcome?.Message, b.AuthWorkflow.LastOutcome?.Message, StringComparison.Ordinal) &&
               string.Equals(a.LastCompletedChallengeId, b.LastCompletedChallengeId, StringComparison.Ordinal);
    }

    private static string ResolveCurrentWindowsSid()
    {
        try
        {
            return WindowsIdentity.GetCurrent().User?.Value ?? "S-1-5-21-0-0-0-1000";
        }
        catch
        {
            return "S-1-5-21-0-0-0-1000";
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        StopMonitoring();
        _refreshGate.Dispose();
        _authGate.Dispose();
        _pairingGate.Dispose();
    }
}
