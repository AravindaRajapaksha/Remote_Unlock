using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Infrastructure.Ipc;

/// <summary>
/// Session-bound background authentication coordinator serving <c>PhoneKey.Service</c>
/// independently of the WPF desktop application.
///
/// <para>
/// Security guarantees:
/// - Authorizes every caller via <see cref="IIpcCallerAuthorizer"/> before inspecting payloads.
/// - Binds each request to computer device ID, pinned smartphone device ID, Windows account SID,
///   Windows session ID, per-session binding nonce, and explicit non-simulation purpose.
/// - Rejects cross-session, cross-account, replayed, expired, or mismatched-nonce queries fail-closed.
/// - Never authorizes Windows unlocking directly (<c>WindowsUnlockAuthorized</c> is always <c>false</c>).
/// </para>
/// </summary>
public sealed class BackgroundAuthenticationCoordinator : IBackgroundAuthenticationCoordinator, IDisposable
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        MaxDepth = 6
    };

    private sealed class TrackedBoundSession
    {
        public required SessionAuthenticationBinding Binding { get; init; }
        public RemoteAuthWorkflowSnapshot LatestWorkflow { get; set; } = new();
    }

    private readonly IIpcCallerAuthorizer _authorizer;
    private readonly IInternetConnectionManager _internetManager;
    private readonly ITrustedDeviceStore _trustedDeviceStore;
    private readonly ISettingsStore _settingsStore;
    private readonly IBluetoothScanner _scanner;
    private readonly ChallengeManager _challengeManager;
    private readonly IAuthenticationEngine _authEngine;
    private readonly ISystemInfoProvider _systemInfo;
    private readonly IActivityHistoryStore _activityHistory;
    private readonly IClock _clock;
    private readonly IWindowsSessionStateMonitor? _sessionStateMonitor;
    private readonly IInternetPairingService? _pairingService;
    private readonly AppDataPaths? _paths;
    private readonly ILocalBackendSupervisorStatusProvider? _backendSupervisor;
    private readonly ILogger<BackgroundAuthenticationCoordinator>? _logger;
    private readonly DateTimeOffset _startedAtUtc;

    private readonly ConcurrentDictionary<string, TrackedBoundSession> _boundSessionsByRequestId = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, string> _requestIdByAuthSessionId = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenBindingNonces = new(StringComparer.Ordinal);
    private readonly object _syncLock = new();
    private bool _disposed;

    public BackgroundAuthenticationCoordinator(
        IIpcCallerAuthorizer authorizer,
        IInternetConnectionManager internetManager,
        ITrustedDeviceStore trustedDeviceStore,
        ISettingsStore settingsStore,
        IBluetoothScanner scanner,
        ChallengeManager challengeManager,
        IAuthenticationEngine authEngine,
        ISystemInfoProvider systemInfo,
        IActivityHistoryStore activityHistory,
        IClock clock,
        ILogger<BackgroundAuthenticationCoordinator>? logger = null,
        IWindowsSessionStateMonitor? sessionStateMonitor = null,
        IInternetPairingService? pairingService = null,
        AppDataPaths? paths = null,
        ILocalBackendSupervisorStatusProvider? backendSupervisor = null)
    {
        _authorizer = authorizer ?? throw new ArgumentNullException(nameof(authorizer));
        _internetManager = internetManager ?? throw new ArgumentNullException(nameof(internetManager));
        _trustedDeviceStore = trustedDeviceStore ?? throw new ArgumentNullException(nameof(trustedDeviceStore));
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _challengeManager = challengeManager ?? throw new ArgumentNullException(nameof(challengeManager));
        _authEngine = authEngine ?? throw new ArgumentNullException(nameof(authEngine));
        _systemInfo = systemInfo ?? throw new ArgumentNullException(nameof(systemInfo));
        _activityHistory = activityHistory ?? throw new ArgumentNullException(nameof(activityHistory));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _logger = logger;
        _sessionStateMonitor = sessionStateMonitor;
        _pairingService = pairingService;
        _paths = paths;
        _backendSupervisor = backendSupervisor;
        _startedAtUtc = _clock.UtcNow;

        _internetManager.RemoteAuthWorkflowChanged += OnRemoteAuthWorkflowChanged;
    }

    public async Task<IpcResponseEnvelope> HandleRawJsonRequestAsync(
        string rawRequestJson,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(rawRequestJson))
        {
            return IpcResponseEnvelope.Failure("EMPTY_REQUEST", "IPC request payload was empty.");
        }

        int byteCount = Encoding.UTF8.GetByteCount(rawRequestJson);
        if (byteCount > PhoneKeyIpcConstants.MaxIpcMessageBytes)
        {
            await AuditSecurityEventAsync(
                "IPC Oversized Payload Blocked",
                $"Rejected local IPC payload of {byteCount} bytes from PID {caller?.ProcessId ?? -1} (max {PhoneKeyIpcConstants.MaxIpcMessageBytes}).",
                cancellationToken);
            return IpcResponseEnvelope.Failure(
                "OVERSIZED_MESSAGE",
                $"IPC payload exceeded maximum size ({PhoneKeyIpcConstants.MaxIpcMessageBytes} bytes).");
        }

        IpcRequestEnvelope? request;
        try
        {
            request = JsonSerializer.Deserialize<IpcRequestEnvelope>(rawRequestJson, JsonOptions);
        }
        catch (JsonException)
        {
            return IpcResponseEnvelope.Failure("MALFORMED_JSON", "Malformed IPC JSON request rejected.");
        }

        if (request is null)
        {
            return IpcResponseEnvelope.Failure("MALFORMED_JSON", "IPC JSON request deserialized to null.");
        }

        return await HandleRequestAsync(request, caller, cancellationToken);
    }

    public async Task<IpcResponseEnvelope> HandleRequestAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken = default)
    {
        if (request is null)
        {
            return IpcResponseEnvelope.Failure("INVALID_REQUEST", "IPC request cannot be null.");
        }

        if (request.ProtocolVersion != PhoneKeyIpcConstants.IpcProtocolVersion)
        {
            return IpcResponseEnvelope.Failure(
                "UNSUPPORTED_IPC_PROTOCOL",
                $"Unsupported IPC protocol version '{request.ProtocolVersion}'. Expected v{PhoneKeyIpcConstants.IpcProtocolVersion}.");
        }

        var authz = _authorizer.Authorize(caller, request.Command);
        if (!authz.Allowed)
        {
            _logger?.LogWarning(
                "Denied local IPC command '{Command}' from SID={Sid} PID={Pid}: {Code} - {Reason}",
                request.Command, caller?.AccountSid ?? "unknown", caller?.ProcessId ?? -1, authz.ErrorCode, authz.Reason);

            await AuditSecurityEventAsync(
                "Unauthorized Local IPC Blocked",
                $"Denied IPC command '{request.Command}' from PID {caller?.ProcessId ?? -1} ({authz.ErrorCode}): {authz.Reason}",
                cancellationToken);

            return IpcResponseEnvelope.Failure(authz.ErrorCode, authz.Reason);
        }

        string cmd = request.Command.Trim().ToUpperInvariant();
        return cmd switch
        {
            PhoneKeyIpcConstants.CmdGetStatus => await HandleGetStatusAsync(cancellationToken),
            PhoneKeyIpcConstants.CmdRequestAuth => await HandleRequestAuthAsync(request, caller, cancellationToken),
            PhoneKeyIpcConstants.CmdGetAuthStatus => await HandleGetAuthStatusAsync(request, caller, cancellationToken),
            PhoneKeyIpcConstants.CmdCancelAuth => await HandleCancelAuthAsync(request, caller, cancellationToken),
            PhoneKeyIpcConstants.CmdCreatePairing => await HandleCreatePairingAsync(request, caller, cancellationToken),
            PhoneKeyIpcConstants.CmdGetPairingStatus => HandleGetPairingStatus(),
            PhoneKeyIpcConstants.CmdApprovePairing => await HandleApprovePairingAsync(request, caller, cancellationToken),
            PhoneKeyIpcConstants.CmdRejectPairing => await HandleRejectPairingAsync(request, caller, cancellationToken),
            PhoneKeyIpcConstants.CmdCancelPairing => await HandleCancelPairingAsync(request, caller, cancellationToken),
            PhoneKeyIpcConstants.CmdGetDevices => await HandleGetDevicesAsync(cancellationToken),
            PhoneKeyIpcConstants.CmdManageDevice => await HandleManageDeviceAsync(request, caller, cancellationToken),
            PhoneKeyIpcConstants.CmdGetActivity => await HandleGetActivityAsync(request, cancellationToken),
            PhoneKeyIpcConstants.CmdClearActivity => await HandleClearActivityAsync(caller, cancellationToken),
            PhoneKeyIpcConstants.CmdGetSettings => await HandleGetSettingsAsync(cancellationToken),
            PhoneKeyIpcConstants.CmdUpdateSettings => await HandleUpdateSettingsAsync(request, caller, cancellationToken),
            _ => IpcResponseEnvelope.Failure("UNSUPPORTED_OR_PROHIBITED_COMMAND", $"Command '{request.Command}' is not supported.")
        };
    }

    private async Task<IpcResponseEnvelope> HandleGetStatusAsync(CancellationToken cancellationToken)
    {
        var sys = _systemInfo.GetSystemInfo();
        var bt = await _scanner.GetCapabilityStatusAsync(cancellationToken);
        var net = _internetManager.CurrentSnapshot;
        var settings = await _settingsStore.LoadAsync(cancellationToken);

        bool storeOk = await _trustedDeviceStore.VerifyStoreIntegrityAsync(cancellationToken);
        var pinnedDevices = storeOk ? await _trustedDeviceStore.GetAllAsync(cancellationToken) : Array.Empty<RegisteredDevice>();
        var primary = AuthenticationPrerequisiteEvaluator.SelectBestSmartphone(
            pinnedDevices,
            settings.SelectedRegisteredDeviceId,
            net.OnlinePairedSmartphoneIds);

        var report = AuthenticationPrerequisiteEvaluator.Evaluate(
            net,
            storeOk,
            primary,
            _internetManager.HasActiveRemoteAuthentication,
            isRequestInFlight: false);

        var wf = _internetManager.CurrentRemoteAuthWorkflow;
        var lastCompleted = _authEngine.LastCompletedChallenge;
        var lastOutcome = wf.LastOutcome ?? _authEngine.LastOutcome;
        var winSession = _sessionStateMonitor?.CurrentState;
        var pairingState = _pairingService?.GetCurrentPairingStateSnapshot();
        int currentProcessSessionId = Process.GetCurrentProcess().SessionId;

        return IpcResponseEnvelope.SuccessStatus(new IpcServiceStatusPayload
        {
            ServiceRunning = true,
            StartedAtUtc = _startedAtUtc,
            StatusCapturedAtUtc = _clock.UtcNow,
            ApplicationVersion = sys.ApplicationVersion,
            ServiceSessionId = currentProcessSessionId,
            WindowsSessionState = winSession?.WireState ?? WindowsSessionLockStateWire.Unknown,
            WindowsSessionStateUpdatedAtUtc = winSession?.ObservedAtUtc,
            HostingMode = currentProcessSessionId == 0 ? "WindowsService" : "Console",
            HasActivePairingSession = pairingState?.HasActiveSession == true,
            ActivePairingId = pairingState?.PairingId,
            HasPendingPairingClaim = pairingState?.HasPendingClaim == true,
            PendingPairingAndroidDeviceId = pairingState?.PendingAndroidDeviceId,
            PendingPairingAndroidDisplayName = pairingState?.PendingAndroidDisplayName,
            PendingPairingAndroidFingerprint = pairingState?.PendingAndroidPublicKeyFingerprint,
            InternetState = net.State.ToString(),
            ServerBaseUrl = net.ServerBaseUrl,
            IsServerReachable = net.IsServerReachable,
            IsDeviceRegistered = net.IsDeviceRegistered,
            IsSessionAuthenticated = net.IsSessionAuthenticated,
            SessionExpiresAtUtc = net.SessionExpiresAtUtc,
            IsWebSocketAuthenticated = net.IsWebSocketAuthenticated,
            IsConnectionOwner = net.IsConnectionOwner,
            WindowsDeviceId = net.WindowsIdentity?.DeviceId,
            WindowsKeyStorageProvider = net.WindowsIdentity?.KeyStorageProvider,
            WindowsPublicKeyFingerprint = net.WindowsIdentity?.PublicKeyFingerprint,
            LastSuccessfulConnectionUtc = net.LastSuccessfulConnectionUtc,
            LastCommunicationUtc = net.LastCommunicationUtc,
            ServerVersion = net.LastHealth?.Version,
            DatabaseStatus = net.LastHealth?.Database,
            DatabaseProvider = net.LastHealth?.DatabaseProvider,
            ServerProtocolVersion = net.LastHealth?.ProtocolVersion,
            ServerActiveWebSocketConnections = net.LastHealth?.ActiveWebSocketConnections,
            PairedSmartphoneCount = net.PairedSmartphoneIds.Count,
            OnlinePairedSmartphoneCount = net.OnlinePairedSmartphoneIds.Count,
            PairedSmartphoneIds = net.PairedSmartphoneIds.ToList(),
            OnlinePairedSmartphoneIds = net.OnlinePairedSmartphoneIds.ToList(),
            PrimarySmartphoneDeviceId = primary?.DeviceId,
            PrimarySmartphoneName = primary?.Name,
            PrimarySmartphoneOnline = report.SmartphoneOnline,
            ReadyForLiveAuthentication = report.RequestCommandEnabled,
            BlockingReason = report.BlockingReason,
            LastError = net.LastError,
            BluetoothReady = bt.CanScanBle,
            BluetoothSummary = bt.CanScanBle ? bt.StatusSummary : "Bluetooth unavailable — Internet connection supported.",
            ActiveChallengeCount = _challengeManager.GetActiveChallenges().Count,
            HasActiveRemoteAuthentication = _internetManager.HasActiveRemoteAuthentication,
            ActiveChallengeId = wf.IsInProgress ? wf.ChallengeId : null,
            ActiveChallengeState = wf.State.ToString(),
            ActiveChallengeStatusTitle = wf.StatusTitle,
            ActiveChallengeStatusDetail = wf.StatusDetail,
            ActiveChallengeIssuedAtUtc = wf.IsInProgress ? wf.IssuedAtUtc : null,
            ActiveChallengeExpiresAtUtc = wf.IsInProgress ? wf.ExpiresAtUtc : null,
            LastCompletedChallengeId = lastCompleted?.ChallengeId ?? (!wf.IsInProgress ? wf.ChallengeId : null),
            LastCompletedChallengeIssuedAtUtc = lastCompleted?.IssuedAtUtc,
            LastVerificationStatus = lastOutcome?.Status.ToString(),
            LastVerificationMessage = lastOutcome?.Message,
            LastVerificationAtUtc = lastOutcome?.EvaluatedAtUtc,
            StorageScope = (_paths?.StorageScope ?? StorageSecurityScope.CurrentUser).ToString(),
            AuthorizedOwnerSidConfigured = !string.IsNullOrWhiteSpace(_paths?.TryLoadServiceConfig()?.AuthorizedOwnerSid),
            LocalBackendSupervisionState = (_backendSupervisor?.CurrentSnapshot.State ?? LocalBackendSupervisionState.Disabled).ToString(),
            LocalBackendManagedPid = _backendSupervisor?.CurrentSnapshot.ManagedProcessId,
            LocalBackendRestartCount = _backendSupervisor?.CurrentSnapshot.RestartCount ?? 0,
            LocalBackendStatusMessage = _backendSupervisor?.CurrentSnapshot.StatusMessage
        });
    }

    private async Task<IpcResponseEnvelope> HandleRequestAuthAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.WindowsAccountSid) ||
            !request.WindowsAccountSid.Trim().StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            return IpcResponseEnvelope.Failure("INVALID_ACCOUNT_BINDING", "A valid Windows account SID is required for session-bound authentication.");
        }

        if (request.WindowsSessionId is null || request.WindowsSessionId.Value < 0)
        {
            return IpcResponseEnvelope.Failure("INVALID_SESSION_BINDING", "A valid non-negative Windows session ID is required.");
        }

        string bindingNonce = request.SessionBindingNonce?.Trim() ?? string.Empty;
        if (bindingNonce.Length < 16 || bindingNonce.Length > 128)
        {
            return IpcResponseEnvelope.Failure(
                "INVALID_SESSION_NONCE",
                "A fresh per-session binding nonce (16–128 characters) is required to bind the authentication request.");
        }

        string accountSid = request.WindowsAccountSid.Trim();
        int sessionId = request.WindowsSessionId.Value;

        // Prevent horizontal privilege escalation: non-SYSTEM callers can only request auth for their own SID & session.
        if (!caller.IsLocalSystem)
        {
            if (!string.Equals(caller.AccountSid, accountSid, StringComparison.OrdinalIgnoreCase))
            {
                await AuditSecurityEventAsync(
                    "IPC Account Impersonation Blocked",
                    $"Caller SID '{caller.AccountSid}' attempted to request auth for different account SID '{accountSid}'.",
                    cancellationToken);
                return IpcResponseEnvelope.Failure(
                    "ACCOUNT_IMPERSONATION_BLOCKED",
                    "Non-SYSTEM IPC callers cannot request authentication for a different Windows account.");
            }

            if (caller.SessionId != sessionId)
            {
                await AuditSecurityEventAsync(
                    "IPC Cross-Session Request Blocked",
                    $"Caller in Session {caller.SessionId} attempted to request auth for Session {sessionId}.",
                    cancellationToken);
                return IpcResponseEnvelope.Failure(
                    "SESSION_IMPERSONATION_BLOCKED",
                    "Non-SYSTEM IPC callers cannot request authentication for a different Windows session.");
            }
        }

        AuthenticationPurpose purpose = AuthenticationPurpose.WorkstationUnlock;
        if (!string.IsNullOrWhiteSpace(request.Purpose))
        {
            if (!ChallengePayloadCodec.TryParsePurposeToken(request.Purpose, out purpose))
            {
                return IpcResponseEnvelope.Failure("INVALID_PURPOSE", $"Unsupported authentication purpose '{request.Purpose}'.");
            }
        }

        if (purpose == AuthenticationPurpose.DevelopmentSimulation)
        {
            await AuditSecurityEventAsync(
                "Simulator IPC Request Blocked",
                $"Blocked attempt to execute DevelopmentSimulation purpose over background authentication IPC (PID {caller.ProcessId}).",
                cancellationToken);
            return IpcResponseEnvelope.Failure(
                "SIMULATOR_PROHIBITED",
                "Development simulation cannot authorize background service or lock-screen authentication.");
        }

        // Prevent session binding nonce replay (bounded TTL retention for long-lived Session 0 uptime)
        EvictExpiredBindingNonces();
        if (!_seenBindingNonces.TryAdd(bindingNonce, _clock.UtcNow.AddHours(2)))
        {
            await AuditSecurityEventAsync(
                "IPC Binding Nonce Replay Blocked",
                $"Rejected duplicate SessionBindingNonce from PID {caller.ProcessId} (Session {sessionId}).",
                cancellationToken);
            return IpcResponseEnvelope.Failure(
                "BINDING_NONCE_REPLAYED",
                "Session binding nonce has already been used. Generate a fresh nonce for every request.");
        }

        bool storeIntegrityOk = await _trustedDeviceStore.VerifyStoreIntegrityAsync(cancellationToken);
        if (!storeIntegrityOk)
        {
            return IpcResponseEnvelope.Failure(
                "TRUSTED_STORE_INTEGRITY_FAILED",
                "Trusted device store failed HMAC integrity verification (fail-closed).");
        }

        var settings = await _settingsStore.LoadAsync(cancellationToken);
        var pinnedDevices = await _trustedDeviceStore.GetAllAsync(cancellationToken);
        var netSnap = _internetManager.CurrentSnapshot;

        RegisteredDevice? target;
        if (!string.IsNullOrWhiteSpace(request.TargetSmartphoneDeviceId))
        {
            target = pinnedDevices.FirstOrDefault(d =>
                string.Equals(d.DeviceId, request.TargetSmartphoneDeviceId.Trim(), StringComparison.Ordinal));
            if (target is null)
            {
                return IpcResponseEnvelope.Failure(
                    "DEVICE_NOT_TRUSTED",
                    $"Requested smartphone '{request.TargetSmartphoneDeviceId}' is not locally pinned and trusted.");
            }
        }
        else
        {
            target = AuthenticationPrerequisiteEvaluator.SelectBestSmartphone(
                pinnedDevices,
                settings.SelectedRegisteredDeviceId,
                netSnap.OnlinePairedSmartphoneIds);
        }

        var prereq = AuthenticationPrerequisiteEvaluator.Evaluate(
            netSnap,
            storeIntegrityOk,
            target,
            _internetManager.HasActiveRemoteAuthentication,
            isRequestInFlight: false);

        if (!prereq.RequestCommandEnabled || target is null)
        {
            return IpcResponseEnvelope.Failure("PREREQUISITES_NOT_MET", prereq.BlockingReason);
        }

        try
        {
            var workflow = await _internetManager.RequestRemoteFingerprintAuthenticationAsync(
                target.DeviceId,
                purpose,
                cancellationToken);

            string requestId = $"ipcreq_{Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant()}";
            var binding = new SessionAuthenticationBinding
            {
                RequestId = requestId,
                ChallengeId = workflow.ChallengeId ?? string.Empty,
                AuthSessionId = workflow.AuthSessionId ?? string.Empty,
                WindowsDeviceId = netSnap.WindowsIdentity?.DeviceId ?? _systemInfo.GetSystemInfo().LaptopDeviceId,
                SmartphoneDeviceId = target.DeviceId,
                SmartphoneDisplayName = target.Name,
                WindowsAccountSid = accountSid,
                WindowsSessionId = sessionId,
                SessionBindingNonce = bindingNonce,
                Purpose = purpose,
                CallerAccountSid = caller.AccountSid,
                CreatedAtUtc = _clock.UtcNow,
                ExpiresAtUtc = workflow.ExpiresAtUtc ?? _clock.UtcNow.AddSeconds(60)
            };

            var tracked = new TrackedBoundSession
            {
                Binding = binding,
                LatestWorkflow = workflow
            };

            lock (_syncLock)
            {
                EvictOldCompletedSessionsLocked();
                _boundSessionsByRequestId[requestId] = tracked;
                if (!string.IsNullOrWhiteSpace(binding.AuthSessionId))
                {
                    _requestIdByAuthSessionId[binding.AuthSessionId] = requestId;
                }
            }

            _logger?.LogInformation(
                "Issued session-bound IPC auth request {RequestId} (Challenge={ChallengeId}, AccountSid={AccountSid}, SessionId={SessionId}, Phone={PhoneId}).",
                requestId, binding.ChallengeId, binding.WindowsAccountSid, binding.WindowsSessionId, binding.SmartphoneDeviceId);

            return IpcResponseEnvelope.SuccessAuth(BuildAuthPayload(tracked));
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Session-bound IPC authentication request failed closed.");
            return IpcResponseEnvelope.Failure("AUTH_REQUEST_FAILED", ex.Message);
        }
    }

    private async Task<IpcResponseEnvelope> HandleGetAuthStatusAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken)
    {
        var validation = ValidateBoundSessionLookup(request, caller, out var tracked);
        if (validation is not null || tracked is null)
        {
            await AuditSecurityEventAsync(
                "IPC Session Binding Rejection",
                $"Rejected GET_AUTH_STATUS for request '{request.RequestId ?? "null"}' from PID {caller.ProcessId}: {validation?.ErrorCode}",
                cancellationToken);
            return validation ?? IpcResponseEnvelope.Failure("SESSION_NOT_FOUND", "Bound authentication session not found.");
        }

        // Proactively evaluate expiration against authoritative clock
        if (tracked.LatestWorkflow.IsInProgress && _clock.UtcNow >= tracked.Binding.ExpiresAtUtc)
        {
            await _internetManager.CheckAndExpireActiveRemoteAuthenticationAsync(cancellationToken);
            SyncTrackedWorkflow(tracked);
        }

        return IpcResponseEnvelope.SuccessAuth(BuildAuthPayload(tracked));
    }

    private async Task<IpcResponseEnvelope> HandleCancelAuthAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken)
    {
        var validation = ValidateBoundSessionLookup(request, caller, out var tracked);
        if (validation is not null || tracked is null)
        {
            await AuditSecurityEventAsync(
                "IPC Cancel Binding Rejection",
                $"Rejected CANCEL_AUTH for request '{request.RequestId ?? "null"}' from PID {caller.ProcessId}: {validation?.ErrorCode}",
                cancellationToken);
            return validation ?? IpcResponseEnvelope.Failure("SESSION_NOT_FOUND", "Bound authentication session not found.");
        }

        string reason = string.IsNullOrWhiteSpace(request.CancelReason)
            ? "Cancelled by local authentication client"
            : request.CancelReason.Trim();

        if (tracked.LatestWorkflow.IsInProgress)
        {
            await _internetManager.CancelActiveRemoteAuthenticationAsync(reason, cancellationToken);
            SyncTrackedWorkflow(tracked);
        }

        return IpcResponseEnvelope.SuccessAuth(BuildAuthPayload(tracked));
    }

    // -------------------------------------------------------------------------
    // Phase 08B Secure Background Service Mode Pairing Coordination
    // -------------------------------------------------------------------------

    private async Task<IpcResponseEnvelope> HandleCreatePairingAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken)
    {
        if (_pairingService is null)
        {
            return IpcResponseEnvelope.Failure(
                "PAIRING_SERVICE_UNAVAILABLE",
                "Pairing coordination service is not registered in PhoneKey.Service.");
        }

        var net = _internetManager.CurrentSnapshot;
        if (!net.IsConnectionOwner || !net.IsWebSocketAuthenticated)
        {
            return IpcResponseEnvelope.Failure(
                "SERVICE_RELAY_NOT_AUTHENTICATED",
                $"PhoneKey Background Service is not authenticated to the relay server (state: {net.State}). Connect the backend first.");
        }

        int expiresInSeconds = Math.Clamp(request.PairingExpiresInSeconds ?? 180, 30, 600);
        try
        {
            var session = await _pairingService.CreatePairingSessionAsync(expiresInSeconds, cancellationToken);
            _logger?.LogInformation(
                "Created QR pairing session {PairingId} via local IPC for owner PID {Pid} (expires {ExpiresAtUtc:O}).",
                session.PairingId, caller.ProcessId, session.ExpiresAtUtc);
            return IpcResponseEnvelope.SuccessPairing(_pairingService.GetCurrentPairingStateSnapshot());
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "IPC CREATE_PAIRING failed.");
            return IpcResponseEnvelope.Failure("CREATE_PAIRING_FAILED", ex.Message);
        }
    }

    private IpcResponseEnvelope HandleGetPairingStatus()
    {
        if (_pairingService is null)
        {
            return IpcResponseEnvelope.Failure(
                "PAIRING_SERVICE_UNAVAILABLE",
                "Pairing coordination service is not registered in PhoneKey.Service.");
        }

        return IpcResponseEnvelope.SuccessPairing(_pairingService.GetCurrentPairingStateSnapshot());
    }

    private async Task<IpcResponseEnvelope> HandleApprovePairingAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken)
    {
        if (_pairingService is null)
        {
            return IpcResponseEnvelope.Failure(
                "PAIRING_SERVICE_UNAVAILABLE",
                "Pairing coordination service is not registered in PhoneKey.Service.");
        }

        if (string.IsNullOrWhiteSpace(request.PairingId) ||
            string.IsNullOrWhiteSpace(request.ExpectedAndroidDeviceId) ||
            string.IsNullOrWhiteSpace(request.ExpectedAndroidPublicKeyFingerprint))
        {
            await AuditSecurityEventAsync(
                "IPC Incomplete Pairing Approval Blocked",
                $"Rejected APPROVE_PAIRING from PID {caller.ProcessId} missing PairingId, ExpectedAndroidDeviceId, or ExpectedAndroidPublicKeyFingerprint.",
                cancellationToken);
            return IpcResponseEnvelope.Failure(
                "INVALID_PAIRING_APPROVAL",
                "APPROVE_PAIRING requires explicit PairingId, ExpectedAndroidDeviceId, and ExpectedAndroidPublicKeyFingerprint.");
        }

        try
        {
            var registered = await _pairingService.ApprovePendingClaimAsync(
                request.PairingId.Trim(),
                request.ExpectedAndroidDeviceId.Trim(),
                request.ExpectedAndroidPublicKeyFingerprint.Trim(),
                cancellationToken);

            _logger?.LogInformation(
                "Explicitly approved pairing {PairingId} for smartphone {DeviceId} via IPC (PID {Pid}).",
                request.PairingId, registered.DeviceId, caller.ProcessId);

            return IpcResponseEnvelope.SuccessPairing(_pairingService.GetCurrentPairingStateSnapshot());
        }
        catch (InvalidOperationException ex)
        {
            await AuditSecurityEventAsync(
                "IPC Pairing Approval Rejected",
                $"Rejected APPROVE_PAIRING for session '{request.PairingId}' from PID {caller.ProcessId}: {ex.Message}",
                cancellationToken);
            return IpcResponseEnvelope.Failure("PAIRING_APPROVAL_REJECTED", ex.Message);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "IPC APPROVE_PAIRING failed for session {PairingId}.", request.PairingId);
            return IpcResponseEnvelope.Failure("PAIRING_APPROVAL_FAILED", ex.Message);
        }
    }

    private async Task<IpcResponseEnvelope> HandleRejectPairingAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken)
    {
        if (_pairingService is null)
        {
            return IpcResponseEnvelope.Failure(
                "PAIRING_SERVICE_UNAVAILABLE",
                "Pairing coordination service is not registered in PhoneKey.Service.");
        }

        var current = _pairingService.GetCurrentPairingStateSnapshot();
        if (!string.IsNullOrWhiteSpace(request.PairingId) &&
            current.HasActiveSession &&
            !string.Equals(current.PairingId, request.PairingId.Trim(), StringComparison.Ordinal))
        {
            return IpcResponseEnvelope.Failure(
                "PAIRING_SESSION_MISMATCH",
                $"Cannot reject pairing '{request.PairingId}'; active session is '{current.PairingId}'.");
        }

        try
        {
            await _pairingService.RejectPendingClaimAsync(cancellationToken);
            _logger?.LogInformation("Explicitly rejected pairing claim via IPC (PID {Pid}).", caller.ProcessId);
            return IpcResponseEnvelope.SuccessPairing(_pairingService.GetCurrentPairingStateSnapshot());
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "IPC REJECT_PAIRING failed.");
            return IpcResponseEnvelope.Failure("REJECT_PAIRING_FAILED", ex.Message);
        }
    }

    private async Task<IpcResponseEnvelope> HandleCancelPairingAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken)
    {
        if (_pairingService is null)
        {
            return IpcResponseEnvelope.Failure(
                "PAIRING_SERVICE_UNAVAILABLE",
                "Pairing coordination service is not registered in PhoneKey.Service.");
        }

        var current = _pairingService.GetCurrentPairingStateSnapshot();
        if (!string.IsNullOrWhiteSpace(request.PairingId) &&
            current.HasActiveSession &&
            !string.Equals(current.PairingId, request.PairingId.Trim(), StringComparison.Ordinal))
        {
            return IpcResponseEnvelope.Failure(
                "PAIRING_SESSION_MISMATCH",
                $"Cannot cancel pairing '{request.PairingId}'; active session is '{current.PairingId}'.");
        }

        try
        {
            await _pairingService.CancelActiveSessionAsync(cancellationToken);
            _logger?.LogInformation("Cancelled active QR pairing session via IPC (PID {Pid}).", caller.ProcessId);
            return IpcResponseEnvelope.SuccessPairing(_pairingService.GetCurrentPairingStateSnapshot());
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "IPC CANCEL_PAIRING failed.");
            return IpcResponseEnvelope.Failure("CANCEL_PAIRING_FAILED", ex.Message);
        }
    }

    // -------------------------------------------------------------------------
    // Phase 09A Owner-Only Session 0 Storage Coordination (Devices / Activity / Settings)
    // -------------------------------------------------------------------------

    private async Task<IpcResponseEnvelope> HandleGetDevicesAsync(CancellationToken cancellationToken)
    {
        bool storeOk = await _trustedDeviceStore.VerifyStoreIntegrityAsync(cancellationToken);
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        var net = _internetManager.CurrentSnapshot;

        if (!storeOk)
        {
            return IpcResponseEnvelope.SuccessDevices(new IpcDevicesPayload
            {
                StoreIntegrityOk = false,
                PinnedDevices = Array.Empty<RegisteredDevice>(),
                SelectedRegisteredDeviceId = settings.SelectedRegisteredDeviceId,
                PairedSmartphoneIds = net.PairedSmartphoneIds.ToList(),
                OnlinePairedSmartphoneIds = net.OnlinePairedSmartphoneIds.ToList(),
                StatusMessage = "CRITICAL: Service trusted device store HMAC integrity verification failed (fail-closed)."
            });
        }

        var pinned = await _trustedDeviceStore.GetAllAsync(cancellationToken);
        return IpcResponseEnvelope.SuccessDevices(new IpcDevicesPayload
        {
            StoreIntegrityOk = true,
            PinnedDevices = pinned.ToList(),
            SelectedRegisteredDeviceId = settings.SelectedRegisteredDeviceId,
            PairedSmartphoneIds = net.PairedSmartphoneIds.ToList(),
            OnlinePairedSmartphoneIds = net.OnlinePairedSmartphoneIds.ToList(),
            StatusMessage = $"Loaded {pinned.Count} trusted smartphone record(s) from PhoneKey Background Service."
        });
    }

    private async Task<IpcResponseEnvelope> HandleManageDeviceAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken)
    {
        string action = request.ManagementAction?.Trim().ToUpperInvariant() ?? string.Empty;
        string deviceId = request.TargetSmartphoneDeviceId?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(action) || string.IsNullOrWhiteSpace(deviceId))
        {
            return IpcResponseEnvelope.Failure(
                "INVALID_DEVICE_MANAGEMENT_REQUEST",
                "MANAGE_DEVICE requires ManagementAction and TargetSmartphoneDeviceId.");
        }

        bool storeOk = await _trustedDeviceStore.VerifyStoreIntegrityAsync(cancellationToken);
        if (!storeOk)
        {
            return IpcResponseEnvelope.Failure(
                "TRUSTED_STORE_INTEGRITY_FAILED",
                "Service trusted device store failed HMAC integrity verification (fail-closed).");
        }

        var regService = new DeviceRegistrationService(_trustedDeviceStore, _clock, _activityHistory);
        var net = _internetManager.CurrentSnapshot;

        try
        {
            switch (action)
            {
                case PhoneKeyIpcConstants.DeviceActionRename:
                {
                    string newName = request.DeviceDisplayName?.Trim() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(newName))
                    {
                        return IpcResponseEnvelope.Failure("INVALID_DEVICE_NAME", "New device name cannot be empty.");
                    }

                    await regService.RenameDeviceAsync(deviceId, newName, cancellationToken);
                    if (net.IsSessionAuthenticated)
                    {
                        try { await _internetManager.RenameServerDeviceAsync(deviceId, newName, cancellationToken); }
                        catch { /* Local-only device or transient server offline */ }
                    }

                    _logger?.LogInformation("Owner PID {Pid} renamed device {DeviceId} via IPC.", caller.ProcessId, deviceId);
                    break;
                }

                case PhoneKeyIpcConstants.DeviceActionSetEnabled:
                {
                    if (request.DeviceEnabled is null)
                    {
                        return IpcResponseEnvelope.Failure("INVALID_DEVICE_STATE", "DeviceEnabled flag is required.");
                    }

                    bool nextEnabled = request.DeviceEnabled.Value;
                    await regService.SetDeviceEnabledAsync(deviceId, nextEnabled, cancellationToken);
                    if (net.IsSessionAuthenticated)
                    {
                        try { await _internetManager.SetServerDeviceEnabledAsync(deviceId, nextEnabled, cancellationToken); }
                        catch { /* Local-only device */ }
                    }

                    _logger?.LogInformation(
                        "Owner PID {Pid} set device {DeviceId} Enabled={Enabled} via IPC.",
                        caller.ProcessId, deviceId, nextEnabled);
                    break;
                }

                case PhoneKeyIpcConstants.DeviceActionRevokeRemove:
                {
                    if (net.IsSessionAuthenticated)
                    {
                        try { await _internetManager.RevokeServerDeviceAsync(deviceId, "Revoked by owner via Windows PhoneKey IPC", cancellationToken); }
                        catch { /* Local-only device */ }
                    }

                    await regService.RemoveDeviceAsync(deviceId, cancellationToken);
                    var currentSettings = await _settingsStore.LoadAsync(cancellationToken);
                    if (string.Equals(currentSettings.SelectedRegisteredDeviceId, deviceId, StringComparison.Ordinal))
                    {
                        currentSettings.SelectedRegisteredDeviceId = null;
                        await _settingsStore.SaveAsync(currentSettings, cancellationToken);
                    }

                    _logger?.LogInformation("Owner PID {Pid} revoked and removed device {DeviceId} via IPC.", caller.ProcessId, deviceId);
                    break;
                }

                case PhoneKeyIpcConstants.DeviceActionSelectPrimary:
                {
                    var existing = await _trustedDeviceStore.GetByIdAsync(deviceId, cancellationToken);
                    if (existing is null)
                    {
                        return IpcResponseEnvelope.Failure("DEVICE_NOT_FOUND", $"Trusted device '{deviceId}' was not found.");
                    }

                    var currentSettings = await _settingsStore.LoadAsync(cancellationToken);
                    if (!string.Equals(currentSettings.SelectedRegisteredDeviceId, deviceId, StringComparison.Ordinal))
                    {
                        currentSettings.SelectedRegisteredDeviceId = deviceId;
                        await _settingsStore.SaveAsync(currentSettings, cancellationToken);
                    }
                    break;
                }

                default:
                    return IpcResponseEnvelope.Failure("UNSUPPORTED_MANAGEMENT_ACTION", $"Unsupported device action '{action}'.");
            }

            return await HandleGetDevicesAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "IPC MANAGE_DEVICE ({Action}) failed for {DeviceId}.", action, deviceId);
            return IpcResponseEnvelope.Failure("MANAGE_DEVICE_FAILED", ex.Message);
        }
    }

    private async Task<IpcResponseEnvelope> HandleGetActivityAsync(
        IpcRequestEnvelope request,
        CancellationToken cancellationToken)
    {
        int maxCount = Math.Clamp(request.MaxActivityCount ?? 100, 1, 200);
        var entries = await _activityHistory.GetRecentAsync(maxCount, cancellationToken);
        return IpcResponseEnvelope.SuccessActivity(new IpcActivityPayload
        {
            Entries = entries.ToList(),
            StatusMessage = $"Loaded {entries.Count} activity log entry(ies) from PhoneKey Background Service."
        });
    }

    private async Task<IpcResponseEnvelope> HandleClearActivityAsync(
        IpcCallerIdentity caller,
        CancellationToken cancellationToken)
    {
        await _activityHistory.ClearAsync(cancellationToken);
        _logger?.LogInformation("Owner PID {Pid} cleared service activity history via IPC.", caller.ProcessId);
        return IpcResponseEnvelope.SuccessActivity(new IpcActivityPayload
        {
            Entries = Array.Empty<ActivityLogEntry>(),
            StatusMessage = "Service activity history cleared."
        });
    }

    private async Task<IpcResponseEnvelope> HandleGetSettingsAsync(CancellationToken cancellationToken)
    {
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        return IpcResponseEnvelope.SuccessSettings(settings);
    }

    private async Task<IpcResponseEnvelope> HandleUpdateSettingsAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken)
    {
        var current = await _settingsStore.LoadAsync(cancellationToken);

        if (request.ClearPinnedLocalServer == true && request.UpdatedSettings is null)
        {
            current.PinnedLocalServer = null;
            await _settingsStore.SaveAsync(current, cancellationToken);
            _logger?.LogInformation("Owner PID {Pid} cleared pinned Local Wi-Fi server certificate via IPC.", caller.ProcessId);
            return IpcResponseEnvelope.SuccessSettings(current);
        }

        if (request.UpdatedSettings is null)
        {
            return IpcResponseEnvelope.Failure("MISSING_SETTINGS", "UPDATE_SETTINGS requires UpdatedSettings or ClearPinnedLocalServer.");
        }

        var next = request.UpdatedSettings;
        next.SettingsSchemaVersion = AppSettings.CurrentSettingsSchemaVersion;
        if (request.ClearPinnedLocalServer == true)
        {
            next.PinnedLocalServer = null;
        }
        else if (next.PinnedLocalServer is null && current.PinnedLocalServer is not null)
        {
            // Preserve server-side pinned TLS trust unless ClearPinnedLocalServer was explicitly requested
            next.PinnedLocalServer = current.PinnedLocalServer;
        }

        next.Normalize();

        if (!string.IsNullOrWhiteSpace(next.ServerBaseUrl) &&
            !ServerUrlPolicy.TryValidateAndResolve(
                next.ServerBaseUrl,
                next.AllowInsecureLoopbackHttp,
                out _,
                out string urlErr,
                connectionProfile: next.ConnectionProfile))
        {
            return IpcResponseEnvelope.Failure("INVALID_SERVER_URL", urlErr);
        }

        string previousUrl = (current.ServerBaseUrl ?? string.Empty).Trim().TrimEnd('/');
        string targetUrl = (next.ServerBaseUrl ?? string.Empty).Trim().TrimEnd('/');
        bool serverChanged = !string.IsNullOrWhiteSpace(previousUrl) &&
                             !string.IsNullOrWhiteSpace(targetUrl) &&
                             !string.Equals(previousUrl, targetUrl, StringComparison.OrdinalIgnoreCase);

        await _settingsStore.SaveAsync(next, cancellationToken);

        if (!string.IsNullOrWhiteSpace(request.PendingEnrollmentToken))
        {
            _internetManager.SetPendingEnrollmentToken(request.PendingEnrollmentToken);
        }

        if (serverChanged)
        {
            await _internetManager.PrepareServerMigrationAsync(targetUrl, next.OwnerKey, cancellationToken);
        }

        if (_authEngine is AuthenticationEngine concreteEngine)
        {
            concreteEngine.UpdateRequestCooldown(TimeSpan.FromSeconds(next.AuthRequestCooldownSeconds));
        }

        _logger?.LogInformation("Owner PID {Pid} updated service settings via IPC (ServerChanged={ServerChanged}).", caller.ProcessId, serverChanged);
        return IpcResponseEnvelope.SuccessSettings(next);
    }

    private void EvictExpiredBindingNonces()
    {
        if (_seenBindingNonces.Count < 256)
        {
            return;
        }

        var now = _clock.UtcNow;
        foreach (var kvp in _seenBindingNonces)
        {
            if (kvp.Value <= now)
            {
                _seenBindingNonces.TryRemove(kvp.Key, out _);
            }
        }
    }

    private IpcResponseEnvelope? ValidateBoundSessionLookup(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        out TrackedBoundSession? tracked)
    {
        tracked = null;

        if (string.IsNullOrWhiteSpace(request.RequestId))
        {
            return IpcResponseEnvelope.Failure("MISSING_REQUEST_ID", "RequestId is required.");
        }

        if (!_boundSessionsByRequestId.TryGetValue(request.RequestId.Trim(), out var candidate))
        {
            return IpcResponseEnvelope.Failure("SESSION_NOT_FOUND", "No session-bound authentication request matches this RequestId.");
        }

        if (string.IsNullOrWhiteSpace(request.WindowsAccountSid) ||
            !string.Equals(candidate.Binding.WindowsAccountSid, request.WindowsAccountSid.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            return IpcResponseEnvelope.Failure(
                "SESSION_BINDING_MISMATCH",
                "Windows account SID does not match the account bound to this authentication request.");
        }

        if (request.WindowsSessionId is null || candidate.Binding.WindowsSessionId != request.WindowsSessionId.Value)
        {
            return IpcResponseEnvelope.Failure(
                "SESSION_BINDING_MISMATCH",
                "Windows session ID does not match the session bound to this authentication request (cross-session transfer prohibited).");
        }

        if (!ConstantTimeEqualsUtf8(candidate.Binding.SessionBindingNonce, request.SessionBindingNonce?.Trim() ?? string.Empty))
        {
            return IpcResponseEnvelope.Failure(
                "SESSION_BINDING_MISMATCH",
                "Session binding nonce mismatch (fail-closed).");
        }

        if (!caller.IsLocalSystem &&
            !string.Equals(candidate.Binding.CallerAccountSid, caller.AccountSid, StringComparison.OrdinalIgnoreCase))
        {
            return IpcResponseEnvelope.Failure(
                "CALLER_BINDING_MISMATCH",
                "Caller security identifier does not match the creator of this authentication session.");
        }

        tracked = candidate;
        return null;
    }

    private void OnRemoteAuthWorkflowChanged(object? sender, RemoteAuthWorkflowSnapshot workflow)
    {
        if (string.IsNullOrWhiteSpace(workflow.AuthSessionId))
        {
            return;
        }

        if (_requestIdByAuthSessionId.TryGetValue(workflow.AuthSessionId, out string? requestId) &&
            _boundSessionsByRequestId.TryGetValue(requestId, out var tracked))
        {
            lock (_syncLock)
            {
                tracked.LatestWorkflow = workflow;
            }
        }
    }

    private void SyncTrackedWorkflow(TrackedBoundSession tracked)
    {
        var current = _internetManager.CurrentRemoteAuthWorkflow;
        if (string.Equals(current.AuthSessionId, tracked.Binding.AuthSessionId, StringComparison.Ordinal))
        {
            lock (_syncLock)
            {
                tracked.LatestWorkflow = current;
            }
        }
    }

    private IpcAuthSessionStatusPayload BuildAuthPayload(TrackedBoundSession tracked)
    {
        RemoteAuthWorkflowSnapshot wf;
        lock (_syncLock)
        {
            wf = tracked.LatestWorkflow;
        }

        int remainingSeconds = 0;
        if (wf.IsInProgress)
        {
            var rem = tracked.Binding.ExpiresAtUtc - _clock.UtcNow;
            remainingSeconds = rem > TimeSpan.Zero ? (int)Math.Ceiling(rem.TotalSeconds) : 0;
        }

        bool isVerified = wf.State == AuthenticationState.AuthorizationVerified &&
                          wf.LastOutcome is { Status: VerificationStatus.Verified, IsSimulationOnly: false };

        bool isTerminal = !wf.IsInProgress && wf.State is
            AuthenticationState.AuthorizationVerified or
            AuthenticationState.AuthorizationRejected or
            AuthenticationState.AuthenticationCancelled or
            AuthenticationState.AuthenticationExpired or
            AuthenticationState.ConnectionLost or
            AuthenticationState.DeviceUnavailable or
            AuthenticationState.Error;

        string unlockNotice = isVerified
            ? "PhoneKey fingerprint signature verified (Protocol v1). Supported Windows credential serialization is not enabled for this account type — use Windows Hello, PIN, or password to unlock."
            : wf.StatusDetail;

        string? derivedVerificationStatus = wf.LastOutcome?.Status.ToString() ?? (isTerminal
            ? wf.State switch
            {
                AuthenticationState.AuthenticationCancelled => VerificationStatus.Cancelled.ToString(),
                AuthenticationState.AuthenticationExpired => VerificationStatus.ExpiredChallenge.ToString(),
                AuthenticationState.ConnectionLost => VerificationStatus.TimedOut.ToString(),
                AuthenticationState.DeviceUnavailable => VerificationStatus.UnknownDevice.ToString(),
                AuthenticationState.AuthorizationVerified => VerificationStatus.Verified.ToString(),
                _ => null
            }
            : null);

        string? derivedVerificationMessage = wf.LastOutcome?.Message ?? (isTerminal ? wf.StatusDetail : null);

        return new IpcAuthSessionStatusPayload
        {
            RequestId = tracked.Binding.RequestId,
            ChallengeId = tracked.Binding.ChallengeId,
            TargetSmartphoneDeviceId = tracked.Binding.SmartphoneDeviceId,
            TargetSmartphoneName = tracked.Binding.SmartphoneDisplayName,
            State = wf.State.ToString(),
            StatusTitle = wf.StatusTitle,
            StatusDetail = wf.StatusDetail,
            IssuedAtUtc = tracked.Binding.CreatedAtUtc,
            ExpiresAtUtc = tracked.Binding.ExpiresAtUtc,
            RemainingSeconds = remainingSeconds,
            IsInProgress = wf.IsInProgress,
            IsSignatureVerified = isVerified,
            IsTerminal = isTerminal,
            VerificationStatus = derivedVerificationStatus,
            VerificationMessage = derivedVerificationMessage,
            WindowsUnlockNotice = unlockNotice
        };
    }

    private void EvictOldCompletedSessionsLocked()
    {
        if (_boundSessionsByRequestId.Count < 64)
        {
            return;
        }

        var cutoff = _clock.UtcNow.AddMinutes(-15);
        foreach (var kvp in _boundSessionsByRequestId)
        {
            if (!kvp.Value.LatestWorkflow.IsInProgress && kvp.Value.Binding.ExpiresAtUtc < cutoff)
            {
                _boundSessionsByRequestId.TryRemove(kvp.Key, out _);
                if (!string.IsNullOrWhiteSpace(kvp.Value.Binding.AuthSessionId))
                {
                    _requestIdByAuthSessionId.TryRemove(kvp.Value.Binding.AuthSessionId, out _);
                }
            }
        }
    }

    private static bool ConstantTimeEqualsUtf8(string expected, string actual)
    {
        byte[] a = Encoding.UTF8.GetBytes(expected);
        byte[] b = Encoding.UTF8.GetBytes(actual);
        return a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b);
    }

    private async Task AuditSecurityEventAsync(string title, string detail, CancellationToken ct)
    {
        try
        {
            await _activityHistory.RecordAsync(
                ActivityCategory.Security,
                ActivityOutcome.Warning,
                title,
                detail,
                null,
                ct);
        }
        catch
        {
            // Best-effort audit
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _internetManager.RemoteAuthWorkflowChanged -= OnRemoteAuthWorkflowChanged;
        _disposed = true;
    }
}
