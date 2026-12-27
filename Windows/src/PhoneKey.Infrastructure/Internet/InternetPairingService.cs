using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Manages short-lived single-use QR-code pairing sessions with the PhoneKey backend server.
///
/// <para>
/// Security guarantees:
/// - Pairing sessions are short-lived and single-use; QR payloads contain zero private keys or long-lived tokens.
/// - Incoming Android pairing claims (<c>PAIRING_CLAIM_RECEIVED</c>) ALWAYS require explicit Windows user inspection and approval.
/// - Re-computes SHA-256 fingerprint locally from the received X.509 SPKI public key and rejects mismatches.
/// - Refuses silent public-key substitution if a locally trusted smartphone with the same device ID already exists with a different key fingerprint.
/// - Signs explicit Windows pairing confirmation with the local CNG/DPAPI Windows identity key.
/// </para>
/// </summary>
public sealed class InternetPairingService : IInternetPairingService
{
    private readonly IInternetConnectionManager _connectionManager;
    private readonly IBackendApiClient _apiClient;
    private readonly ISettingsStore _settingsStore;
    private readonly IWindowsDeviceIdentityStore _identityStore;
    private readonly ITrustedDeviceStore _trustedDeviceStore;
    private readonly DeviceRegistrationService _deviceRegistrationService;
    private readonly IActivityHistoryStore _activityHistory;
    private readonly IClock _clock;
    private readonly ILogger<InternetPairingService>? _logger;
    private readonly object _lock = new();
    private readonly SemaphoreSlim _approvalGate = new(1, 1);
    private readonly HashSet<string> _terminatedPairingIds = new(StringComparer.Ordinal);

    private PairingSessionInfo? _activeSession;
    private DateTimeOffset? _activeSessionCreatedAtUtc;
    private IncomingPairingClaim? _pendingClaim;
    private string? _lastCompletedPairingId;
    private string? _lastCompletedDeviceId;
    private string? _lastCompletedDeviceName;
    private string? _lastCompletedFingerprint;
    private DateTimeOffset? _lastCompletedAtUtc;
    private string _lastStatusMessage = "Ready to create a short-lived QR pairing session.";

    public InternetPairingService(
        IInternetConnectionManager connectionManager,
        IBackendApiClient apiClient,
        ISettingsStore settingsStore,
        IWindowsDeviceIdentityStore identityStore,
        ITrustedDeviceStore trustedDeviceStore,
        DeviceRegistrationService deviceRegistrationService,
        IActivityHistoryStore activityHistory,
        IClock clock,
        ILogger<InternetPairingService>? logger = null)
    {
        _connectionManager = connectionManager ?? throw new ArgumentNullException(nameof(connectionManager));
        _apiClient = apiClient ?? throw new ArgumentNullException(nameof(apiClient));
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _identityStore = identityStore ?? throw new ArgumentNullException(nameof(identityStore));
        _trustedDeviceStore = trustedDeviceStore ?? throw new ArgumentNullException(nameof(trustedDeviceStore));
        _deviceRegistrationService = deviceRegistrationService ?? throw new ArgumentNullException(nameof(deviceRegistrationService));
        _activityHistory = activityHistory ?? throw new ArgumentNullException(nameof(activityHistory));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _logger = logger;

        _connectionManager.PairingNotificationReceived += OnPairingNotificationReceived;
    }

    public event EventHandler<IncomingPairingClaim>? PairingClaimReceived;
    public event EventHandler<PairingSessionInfo?>? ActiveSessionChanged;

    public PairingSessionInfo? ActiveSession
    {
        get
        {
            ExpireSessionIfNeeded();
            lock (_lock) return _activeSession;
        }
    }

    public IncomingPairingClaim? PendingClaim
    {
        get
        {
            ExpireSessionIfNeeded();
            lock (_lock) return _pendingClaim;
        }
    }

    public IpcPairingStatePayload GetCurrentPairingStateSnapshot()
    {
        ExpireSessionIfNeeded();
        lock (_lock)
        {
            int remaining = 0;
            if (_activeSession is not null)
            {
                var rem = _activeSession.ExpiresAtUtc - _clock.UtcNow;
                remaining = rem > TimeSpan.Zero ? (int)Math.Ceiling(rem.TotalSeconds) : 0;
            }

            string status = _activeSession is null
                ? (_lastCompletedDeviceId is not null ? "Completed" : "Idle")
                : (_pendingClaim is not null ? "CLAIM_RECEIVED" : _activeSession.Status);

            return new IpcPairingStatePayload
            {
                HasActiveSession = _activeSession is not null,
                PairingId = _activeSession?.PairingId,
                Status = status,
                QrPayloadText = _activeSession?.QrPayloadJson,
                CreatedAtUtc = _activeSessionCreatedAtUtc,
                ExpiresAtUtc = _activeSession?.ExpiresAtUtc,
                RemainingSeconds = remaining,
                HasPendingClaim = _pendingClaim is not null,
                PendingAndroidDeviceId = _pendingClaim?.AndroidDeviceId,
                PendingAndroidDisplayName = _pendingClaim?.AndroidDisplayName,
                PendingAndroidPublicKeySpkiBase64 = _pendingClaim?.AndroidPublicKeySpkiBase64,
                PendingAndroidPublicKeyFingerprint = _pendingClaim?.AndroidPublicKeyFingerprint,
                PendingClaimReceivedAtUtc = _pendingClaim?.ReceivedAtUtc,
                LastCompletedPairingId = _lastCompletedPairingId,
                LastCompletedDeviceId = _lastCompletedDeviceId,
                LastCompletedDeviceName = _lastCompletedDeviceName,
                LastCompletedPublicKeyFingerprint = _lastCompletedFingerprint,
                LastCompletedAtUtc = _lastCompletedAtUtc,
                StatusMessage = _lastStatusMessage
            };
        }
    }

    private void ExpireSessionIfNeeded()
    {
        bool expiredNow = false;
        string? expiredId = null;
        lock (_lock)
        {
            if (_activeSession is not null && _activeSession.IsExpired(_clock.UtcNow))
            {
                expiredId = _activeSession.PairingId;
                _terminatedPairingIds.Add(expiredId);
                _activeSession = null;
                _pendingClaim = null;
                _lastStatusMessage = $"Pairing session '{expiredId}' expired. Create a new QR session.";
                expiredNow = true;
            }
        }

        if (expiredNow)
        {
            ActiveSessionChanged?.Invoke(this, null);
        }
    }

    public async Task<PairingSessionInfo> CreatePairingSessionAsync(
        int expiresInSeconds = 180,
        CancellationToken cancellationToken = default)
    {
        var settings = await _settingsStore.LoadAsync(cancellationToken);
        if (!ServerUrlPolicy.TryValidateAndResolve(
                settings.ServerBaseUrl,
                settings.AllowInsecureLoopbackHttp,
                out var endpoints,
                out string policyError,
                connectionProfile: settings.ConnectionProfile) || endpoints is null)
        {
            throw new InvalidOperationException(policyError);
        }

        string token = await _connectionManager.GetValidAccessTokenAsync(cancellationToken);
        var session = await _apiClient.CreatePairingSessionAsync(
            endpoints.HttpBaseUri,
            token,
            Math.Clamp(expiresInSeconds, 30, 600),
            TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds),
            cancellationToken);

        lock (_lock)
        {
            if (_activeSession is not null)
            {
                _terminatedPairingIds.Add(_activeSession.PairingId);
            }
            _activeSession = session;
            _activeSessionCreatedAtUtc = _clock.UtcNow;
            _pendingClaim = null;
            _lastStatusMessage = $"Short-lived QR pairing session '{session.PairingId}' created. Scan QR in PhoneKey Android.";
        }

        ActiveSessionChanged?.Invoke(this, session);

        // NEVER log pairingSecret in activity history or logs!
        await _activityHistory.RecordAsync(
            ActivityCategory.Pairing,
            ActivityOutcome.Info,
            "Pairing Session Created",
            $"Created short-lived QR pairing session '{session.PairingId}' (expires {session.ExpiresAtUtc:HH:mm:ss} UTC).",
            null,
            cancellationToken);

        return session;
    }

    public Task<RegisteredDevice> ApprovePendingClaimAsync(CancellationToken cancellationToken = default)
        => ApprovePendingClaimInternalAsync(null, null, null, cancellationToken);

    public Task<RegisteredDevice> ApprovePendingClaimAsync(
        string expectedPairingId,
        string expectedAndroidDeviceId,
        string expectedAndroidPublicKeyFingerprint,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(expectedPairingId) ||
            string.IsNullOrWhiteSpace(expectedAndroidDeviceId) ||
            string.IsNullOrWhiteSpace(expectedAndroidPublicKeyFingerprint))
        {
            throw new InvalidOperationException(
                "Explicit pairing approval requires PairingId, AndroidDeviceId, and AndroidPublicKeyFingerprint binding.");
        }

        return ApprovePendingClaimInternalAsync(
            expectedPairingId.Trim(),
            expectedAndroidDeviceId.Trim(),
            expectedAndroidPublicKeyFingerprint.Trim(),
            cancellationToken);
    }

    private async Task<RegisteredDevice> ApprovePendingClaimInternalAsync(
        string? expectedPairingId,
        string? expectedAndroidDeviceId,
        string? expectedAndroidPublicKeyFingerprint,
        CancellationToken cancellationToken)
    {
        await _approvalGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ExpireSessionIfNeeded();

            PairingSessionInfo? session;
            IncomingPairingClaim? claim;
            lock (_lock)
            {
                session = _activeSession;
                claim = _pendingClaim;
            }

            if (session is null || claim is null)
            {
                throw new InvalidOperationException("No pending Android pairing claim is awaiting approval.");
            }

            lock (_lock)
            {
                if (_terminatedPairingIds.Contains(session.PairingId))
                {
                    throw new InvalidOperationException(
                        $"Pairing session '{session.PairingId}' has already been consumed, cancelled, or expired (replay prevented).");
                }
            }

            if (session.IsExpired(_clock.UtcNow))
            {
                ClearSessionState(session.PairingId, $"Pairing session '{session.PairingId}' expired before approval.");
                throw new InvalidOperationException("Pairing session has expired. Create a new QR pairing session.");
            }

            if (expectedPairingId is not null &&
                !string.Equals(session.PairingId, expectedPairingId, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"Pairing session mismatch: expected '{expectedPairingId}', active session is '{session.PairingId}'.");
            }

            if (expectedAndroidDeviceId is not null &&
                !string.Equals(claim.AndroidDeviceId, expectedAndroidDeviceId, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"Android device ID mismatch: expected '{expectedAndroidDeviceId}', pending claim is for '{claim.AndroidDeviceId}'.");
            }

            if (expectedAndroidPublicKeyFingerprint is not null &&
                !string.Equals(claim.AndroidPublicKeyFingerprint, expectedAndroidPublicKeyFingerprint, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "Android public key fingerprint mismatch between approved UI display and pending claim (fail-closed).");
            }

            // 1. Validate Android public key SPKI and verify SHA-256 fingerprint locally (never trust server blindly)
            var validatedKey = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(
                claim.AndroidPublicKeySpkiBase64,
                _clock.UtcNow,
                attestationVerified: false);

            if (!string.Equals(validatedKey.FingerprintSha256, claim.AndroidPublicKeyFingerprint, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "Security check failed: claimed Android public key fingerprint does not match the X.509 SPKI key bytes.");
            }

            // 2. Refuse silent key substitution for an already-pinned smartphone device ID
            var existingTrusted = await _trustedDeviceStore.GetByIdAsync(claim.AndroidDeviceId, cancellationToken);
            if (existingTrusted is not null &&
                !string.Equals(existingTrusted.PublicKey.FingerprintSha256, validatedKey.FingerprintSha256, StringComparison.OrdinalIgnoreCase))
            {
                await _activityHistory.RecordAsync(
                    ActivityCategory.Security,
                    ActivityOutcome.Failure,
                    "Silent Key Substitution Blocked",
                    $"Refused pairing for '{claim.AndroidDeviceId}' because its public key fingerprint differs from the locally pinned key. Remove the old device explicitly first.",
                    claim.AndroidDisplayName,
                    cancellationToken);

                throw new InvalidOperationException(
                    $"Refused silent public-key replacement for '{claim.AndroidDeviceId}'. Remove the existing trusted device explicitly before re-pairing with a new key.");
            }

            var identity = await _identityStore.LoadExistingIdentityAsync(cancellationToken)
                ?? throw new InvalidOperationException("Windows device identity is not initialized.");

            var settings = await _settingsStore.LoadAsync(cancellationToken);
            if (!ServerUrlPolicy.TryValidateAndResolve(
                    settings.ServerBaseUrl,
                    settings.AllowInsecureLoopbackHttp,
                    out var endpoints,
                    out string policyError,
                    connectionProfile: settings.ConnectionProfile) || endpoints is null)
            {
                throw new InvalidOperationException(policyError);
            }

            // 3. Sign Windows explicit approval PoP binding pairingId + windowsDeviceId + androidDeviceId + fingerprint
            byte[] confirmPayload = ProofOfPossessionCodec.EncodePairingConfirmPayload(
                session.PairingId,
                identity.DeviceId,
                claim.AndroidDeviceId,
                validatedKey.FingerprintSha256);

            byte[] approvalSignature = await _identityStore.SignCanonicalDataAsync(confirmPayload, cancellationToken);
            string token = await _connectionManager.GetValidAccessTokenAsync(cancellationToken);

            var confirmed = await _apiClient.ConfirmPairingSessionAsync(
                endpoints.HttpBaseUri,
                token,
                session.PairingId,
                claim.AndroidDeviceId,
                validatedKey.FingerprintSha256,
                Convert.ToBase64String(approvalSignature),
                TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds),
                cancellationToken);

            // 4. Re-verify server's confirmed key matches what user explicitly approved
            var confirmedKey = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(
                confirmed.AndroidPublicKeySpkiBase64,
                _clock.UtcNow,
                attestationVerified: false);

            if (!string.Equals(confirmedKey.FingerprintSha256, validatedKey.FingerprintSha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("Server returned a mismatched Android public key after pairing confirmation.");
            }

            // 5. Independently retain approved Android public key in local HMAC-protected Windows trusted-device store
            //    (preserves all existing trusted device records!).
            var registered = await _deviceRegistrationService.RegisterWithApprovedPublicKeyAsync(
                confirmed.AndroidDeviceId,
                claim.AndroidDisplayName,
                confirmed.AndroidPublicKeySpkiBase64,
                bluetoothAddress: null,
                attestationVerified: false,
                cancellationToken);

            // 6. Persist newly approved smartphone as the active target so Authentication immediately selects it
            settings.SelectedRegisteredDeviceId = registered.DeviceId;
            await _settingsStore.SaveAsync(settings, cancellationToken);

            // 7. Mark pairing session consumed atomically (preventing duplicate approval / replay)
            lock (_lock)
            {
                _terminatedPairingIds.Add(session.PairingId);
                _lastCompletedPairingId = confirmed.PairingId;
                _lastCompletedDeviceId = registered.DeviceId;
                _lastCompletedDeviceName = registered.Name;
                _lastCompletedFingerprint = registered.PublicKey.FingerprintSha256;
                _lastCompletedAtUtc = _clock.UtcNow;
                _activeSession = null;
                _pendingClaim = null;
                _lastStatusMessage = $"Approved and locally pinned '{registered.Name}' ({registered.DeviceId}).";
            }
            ActiveSessionChanged?.Invoke(this, null);

            // 8. Synchronize live PairedSmartphoneIds & OnlinePairedSmartphoneIds from the server right away
            try
            {
                await _connectionManager.RefreshServerDevicesAsync(cancellationToken);
            }
            catch (Exception ex)
            {
                _logger?.LogDebug(ex, "Post-pairing device list refresh skipped.");
            }

            await _activityHistory.RecordAsync(
                ActivityCategory.Pairing,
                ActivityOutcome.Success,
                "Pairing Approved",
                $"Explicitly approved pairing '{confirmed.PairingId}' with smartphone '{registered.Name}' ({registered.DeviceId}). Public key pinned locally.",
                registered.Name,
                cancellationToken);

            return registered;
        }
        finally
        {
            _approvalGate.Release();
        }
    }

    public async Task CancelActiveSessionAsync(CancellationToken cancellationToken = default)
    {
        PairingSessionInfo? session;
        lock (_lock)
        {
            session = _activeSession;
        }

        if (session is null)
        {
            ClearSessionState();
            return;
        }

        try
        {
            var settings = await _settingsStore.LoadAsync(cancellationToken);
            if (ServerUrlPolicy.TryValidateAndResolve(
                    settings.ServerBaseUrl,
                    settings.AllowInsecureLoopbackHttp,
                    out var endpoints,
                    out _,
                    connectionProfile: settings.ConnectionProfile) && endpoints is not null)
            {
                string token = await _connectionManager.GetValidAccessTokenAsync(cancellationToken);
                await _apiClient.CancelPairingSessionAsync(
                    endpoints.HttpBaseUri,
                    token,
                    session.PairingId,
                    TimeSpan.FromSeconds(settings.InternetConnectionTimeoutSeconds),
                    cancellationToken);
            }
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Server-side cancel for pairing session {PairingId} returned an error (session may already be expired).", session.PairingId);
        }
        finally
        {
            ClearSessionState(session.PairingId, $"Pairing session '{session.PairingId}' cancelled.");
            await _activityHistory.RecordAsync(
                ActivityCategory.Pairing,
                ActivityOutcome.Warning,
                "Pairing Cancelled",
                $"Cancelled QR pairing session '{session.PairingId}'.",
                null,
                CancellationToken.None);
        }
    }

    public void RejectPendingClaim()
    {
        _ = RejectPendingClaimAsync(CancellationToken.None);
    }

    public async Task RejectPendingClaimAsync(CancellationToken cancellationToken = default)
    {
        IncomingPairingClaim? claim;
        string? sessionId;
        lock (_lock)
        {
            claim = _pendingClaim;
            sessionId = _activeSession?.PairingId;
            _pendingClaim = null;
        }

        if (claim is not null)
        {
            await _activityHistory.RecordAsync(
                ActivityCategory.Pairing,
                ActivityOutcome.Warning,
                "Pairing Claim Rejected",
                $"User explicitly rejected pairing claim from '{claim.AndroidDisplayName}' ({claim.AndroidDeviceId}).",
                claim.AndroidDisplayName,
                cancellationToken);
            await CancelActiveSessionAsync(cancellationToken);
            lock (_lock)
            {
                if (!string.IsNullOrWhiteSpace(sessionId))
                {
                    _terminatedPairingIds.Add(sessionId);
                }
                _lastStatusMessage = $"Rejected pairing claim from '{claim.AndroidDisplayName}' and cancelled session.";
            }
        }
        else if (!string.IsNullOrWhiteSpace(sessionId))
        {
            await CancelActiveSessionAsync(cancellationToken);
        }
    }

    private void OnPairingNotificationReceived(object? sender, PairingNotificationEvent evt)
    {
        if (string.Equals(evt.Event, "PAIRING_CLAIM_RECEIVED", StringComparison.Ordinal))
        {
            ExpireSessionIfNeeded();

            PairingSessionInfo? current;
            IncomingPairingClaim? existingClaim;
            bool isTerminated;
            lock (_lock)
            {
                current = _activeSession;
                existingClaim = _pendingClaim;
                isTerminated = _terminatedPairingIds.Contains(evt.PairingId);
            }

            if (isTerminated ||
                current is null ||
                !string.Equals(current.PairingId, evt.PairingId, StringComparison.Ordinal) ||
                current.IsExpired(_clock.UtcNow))
            {
                _logger?.LogWarning("Ignoring stale, consumed, or expired PAIRING_CLAIM_RECEIVED for session {PairingId}.", evt.PairingId);
                return;
            }

            if (string.IsNullOrWhiteSpace(evt.AndroidDeviceId) ||
                string.IsNullOrWhiteSpace(evt.AndroidPublicKeySpkiBase64) ||
                string.IsNullOrWhiteSpace(evt.AndroidPublicKeyFingerprint))
            {
                _logger?.LogWarning("Ignoring incomplete PAIRING_CLAIM_RECEIVED notification.");
                return;
            }

            if (existingClaim is not null)
            {
                bool sameClaim =
                    string.Equals(existingClaim.AndroidDeviceId, evt.AndroidDeviceId, StringComparison.Ordinal) &&
                    string.Equals(existingClaim.AndroidPublicKeyFingerprint, evt.AndroidPublicKeyFingerprint, StringComparison.OrdinalIgnoreCase);

                if (sameClaim)
                {
                    _logger?.LogDebug("Ignoring duplicate PAIRING_CLAIM_RECEIVED for session {PairingId} and device {DeviceId}.",
                        evt.PairingId, evt.AndroidDeviceId);
                }
                else
                {
                    _logger?.LogWarning(
                        "Rejected conflicting second PAIRING_CLAIM_RECEIVED for session {PairingId}: existing={Existing}, incoming={Incoming}.",
                        evt.PairingId, existingClaim.AndroidDeviceId, evt.AndroidDeviceId);
                    _ = _activityHistory.RecordAsync(
                        ActivityCategory.Security,
                        ActivityOutcome.Warning,
                        "Conflicting Pairing Claim Rejected",
                        $"Rejected conflicting claim from '{evt.AndroidDeviceId}' while claim from '{existingClaim.AndroidDeviceId}' is pending on session '{evt.PairingId}'.",
                        evt.AndroidDisplayName,
                        CancellationToken.None);
                }
                return;
            }

            try
            {
                var validated = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(
                    evt.AndroidPublicKeySpkiBase64,
                    _clock.UtcNow,
                    attestationVerified: false);

                if (!string.Equals(validated.FingerprintSha256, evt.AndroidPublicKeyFingerprint, StringComparison.OrdinalIgnoreCase))
                {
                    _logger?.LogWarning("Rejected PAIRING_CLAIM_RECEIVED with mismatched SPKI fingerprint.");
                    return;
                }
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Rejected PAIRING_CLAIM_RECEIVED with invalid Android public key.");
                return;
            }

            var claim = new IncomingPairingClaim
            {
                PairingId = evt.PairingId,
                WindowsDeviceId = evt.WindowsDeviceId,
                AndroidDeviceId = evt.AndroidDeviceId,
                AndroidDisplayName = evt.AndroidDisplayName ?? evt.AndroidDeviceId,
                AndroidPublicKeySpkiBase64 = evt.AndroidPublicKeySpkiBase64,
                AndroidPublicKeyFingerprint = evt.AndroidPublicKeyFingerprint,
                ReceivedAtUtc = _clock.UtcNow
            };

            lock (_lock)
            {
                _pendingClaim = claim;
                _activeSession = current with { Status = "CLAIM_RECEIVED" };
                _lastStatusMessage = $"Incoming pairing request from '{claim.AndroidDisplayName}' ({claim.AndroidDeviceId}). Explicit approval required.";
            }

            ActiveSessionChanged?.Invoke(this, ActiveSession);
            PairingClaimReceived?.Invoke(this, claim);
        }
        else if (string.Equals(evt.Event, "PAIRING_CANCELLED", StringComparison.Ordinal))
        {
            ClearSessionState(evt.PairingId, $"Pairing session '{evt.PairingId}' was cancelled.");
        }
    }

    private void ClearSessionState(string? terminatedPairingId = null, string? statusMessage = null)
    {
        lock (_lock)
        {
            if (!string.IsNullOrWhiteSpace(terminatedPairingId))
            {
                _terminatedPairingIds.Add(terminatedPairingId);
            }
            _activeSession = null;
            _pendingClaim = null;
            if (!string.IsNullOrWhiteSpace(statusMessage))
            {
                _lastStatusMessage = statusMessage;
            }
        }
        ActiveSessionChanged?.Invoke(this, null);
    }
}
