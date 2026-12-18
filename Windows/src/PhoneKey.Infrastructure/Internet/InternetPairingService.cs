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

    private PairingSessionInfo? _activeSession;
    private IncomingPairingClaim? _pendingClaim;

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
        get { lock (_lock) return _activeSession; }
    }

    public IncomingPairingClaim? PendingClaim
    {
        get { lock (_lock) return _pendingClaim; }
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
            _activeSession = session;
            _pendingClaim = null;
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

    public async Task<RegisteredDevice> ApprovePendingClaimAsync(CancellationToken cancellationToken = default)
    {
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

        if (session.IsExpired(_clock.UtcNow))
        {
            ClearSessionState();
            throw new InvalidOperationException("Pairing session has expired. Create a new QR pairing session.");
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

        // 7. Synchronize live PairedSmartphoneIds & OnlinePairedSmartphoneIds from the server right away
        try
        {
            await _connectionManager.RefreshServerDevicesAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Post-pairing device list refresh skipped.");
        }

        ClearSessionState();

        await _activityHistory.RecordAsync(
            ActivityCategory.Pairing,
            ActivityOutcome.Success,
            "Pairing Approved",
            $"Explicitly approved pairing '{confirmed.PairingId}' with smartphone '{registered.Name}' ({registered.DeviceId}). Public key pinned locally.",
            registered.Name,
            cancellationToken);

        return registered;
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
            ClearSessionState();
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
        IncomingPairingClaim? claim;
        lock (_lock)
        {
            claim = _pendingClaim;
            _pendingClaim = null;
        }

        if (claim is not null)
        {
            _ = _activityHistory.RecordAsync(
                ActivityCategory.Pairing,
                ActivityOutcome.Warning,
                "Pairing Claim Rejected",
                $"User explicitly rejected pairing claim from '{claim.AndroidDisplayName}' ({claim.AndroidDeviceId}).",
                claim.AndroidDisplayName,
                CancellationToken.None);
            _ = CancelActiveSessionAsync(CancellationToken.None);
        }
    }

    private void OnPairingNotificationReceived(object? sender, PairingNotificationEvent evt)
    {
        if (string.Equals(evt.Event, "PAIRING_CLAIM_RECEIVED", StringComparison.Ordinal))
        {
            PairingSessionInfo? current;
            lock (_lock)
            {
                current = _activeSession;
            }

            if (current is null ||
                !string.Equals(current.PairingId, evt.PairingId, StringComparison.Ordinal) ||
                current.IsExpired(_clock.UtcNow))
            {
                _logger?.LogWarning("Ignoring PAIRING_CLAIM_RECEIVED for unknown or expired session {PairingId}.", evt.PairingId);
                return;
            }

            if (string.IsNullOrWhiteSpace(evt.AndroidDeviceId) ||
                string.IsNullOrWhiteSpace(evt.AndroidPublicKeySpkiBase64) ||
                string.IsNullOrWhiteSpace(evt.AndroidPublicKeyFingerprint))
            {
                _logger?.LogWarning("Ignoring incomplete PAIRING_CLAIM_RECEIVED notification.");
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
            }

            ActiveSessionChanged?.Invoke(this, ActiveSession);
            PairingClaimReceived?.Invoke(this, claim);
        }
        else if (string.Equals(evt.Event, "PAIRING_CANCELLED", StringComparison.Ordinal))
        {
            ClearSessionState();
        }
    }

    private void ClearSessionState()
    {
        lock (_lock)
        {
            _activeSession = null;
            _pendingClaim = null;
        }
        ActiveSessionChanged?.Invoke(this, null);
    }
}
