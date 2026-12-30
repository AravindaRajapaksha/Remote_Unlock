using System.Collections.Concurrent;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Core.Authentication;

/// <summary>
/// Core cryptographic challenge-response authentication engine.
///
/// <para>
/// Security principles enforced on every verification:
/// - Fail closed on every error, malformed payload, or integrity violation.
/// - Atomic single-use challenge consumption (concurrent replay resistant).
/// - Strict protocol version, signature algorithm, device trust, enabled state, and purpose validation.
/// - Never authorizes Windows unlocking directly; emits explicit Phase status text.
/// </para>
/// </summary>
public sealed class AuthenticationEngine : IAuthenticationEngine
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        MaxDepth = 8
    };

    private readonly ChallengeManager _challengeManager;
    private readonly ITrustedDeviceStore _trustedDeviceStore;
    private readonly ISignatureVerificationService _signatureVerifier;
    private readonly IPhoneKeyTransport? _transport;
    private readonly IActivityHistoryStore? _activityHistory;
    private readonly IClock _clock;
    private readonly ILogger<AuthenticationEngine>? _logger;
    private readonly bool _isSimulationEngine;
    private TimeSpan _requestCooldown;

    private readonly ConcurrentDictionary<string, DateTimeOffset> _lastRequestPerDevice = new(StringComparer.Ordinal);
    private readonly object _stateLock = new();

    private AuthenticationState _currentState = AuthenticationState.Idle;
    private AuthenticationChallenge? _currentChallenge;
    private AuthenticationChallenge? _lastCompletedChallenge;
    private VerificationOutcome? _lastOutcome;

    public event EventHandler<AuthenticationState>? StateChanged;

    public AuthenticationEngine(
        ChallengeManager challengeManager,
        ITrustedDeviceStore trustedDeviceStore,
        ISignatureVerificationService signatureVerifier,
        IClock clock,
        IPhoneKeyTransport? transport = null,
        IActivityHistoryStore? activityHistory = null,
        ILogger<AuthenticationEngine>? logger = null,
        bool isSimulationEngine = false,
        TimeSpan? requestCooldown = null)
    {
        _challengeManager = challengeManager ?? throw new ArgumentNullException(nameof(challengeManager));
        _trustedDeviceStore = trustedDeviceStore ?? throw new ArgumentNullException(nameof(trustedDeviceStore));
        _signatureVerifier = signatureVerifier ?? throw new ArgumentNullException(nameof(signatureVerifier));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _transport = transport;
        _activityHistory = activityHistory;
        _logger = logger;
        _isSimulationEngine = isSimulationEngine;
        _requestCooldown = requestCooldown ?? TimeSpan.Zero;
    }

    public AuthenticationState CurrentState
    {
        get { lock (_stateLock) return _currentState; }
    }

    public AuthenticationChallenge? CurrentChallenge
    {
        get
        {
            lock (_stateLock)
            {
                if (_currentChallenge is null)
                {
                    return null;
                }

                if (!_challengeManager.TryGetActiveChallenge(_currentChallenge.ChallengeId, out _))
                {
                    _lastCompletedChallenge = _currentChallenge;
                    _currentChallenge = null;
                    return null;
                }

                return _currentChallenge;
            }
        }
    }

    public AuthenticationChallenge? LastCompletedChallenge
    {
        get { lock (_stateLock) return _lastCompletedChallenge; }
    }

    public VerificationOutcome? LastOutcome
    {
        get { lock (_stateLock) return _lastOutcome; }
    }

    public void UpdateRequestCooldown(TimeSpan cooldown)
    {
        lock (_stateLock)
        {
            _requestCooldown = cooldown < TimeSpan.Zero ? TimeSpan.Zero : cooldown;
        }
    }

    public async Task<AuthenticationChallenge> IssueChallengeAsync(
        string laptopDeviceId,
        string smartphoneDeviceId,
        AuthenticationPurpose purpose,
        TimeSpan? lifetime = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!_isSimulationEngine && purpose == AuthenticationPurpose.DevelopmentSimulation)
        {
            throw new InvalidOperationException("Development simulation purpose is prohibited on the production authentication engine.");
        }

        TimeSpan cooldown;
        lock (_stateLock)
        {
            cooldown = _requestCooldown;
        }

        if (cooldown > TimeSpan.Zero &&
            _lastRequestPerDevice.TryGetValue(smartphoneDeviceId, out var lastIssued) &&
            (_clock.UtcNow - lastIssued) < cooldown)
        {
            throw new InvalidOperationException(
                $"Authentication request cooldown active. Please wait before issuing another request for '{smartphoneDeviceId}'.");
        }

        var challenge = _challengeManager.CreateChallenge(laptopDeviceId, smartphoneDeviceId, purpose, lifetime);
        if (_lastRequestPerDevice.Count > 256)
        {
            var pruneCutoff = _clock.UtcNow - (cooldown > TimeSpan.FromMinutes(10) ? cooldown : TimeSpan.FromMinutes(10));
            foreach (var kvp in _lastRequestPerDevice)
            {
                if (kvp.Value < pruneCutoff)
                {
                    _lastRequestPerDevice.TryRemove(kvp.Key, out _);
                }
            }
        }
        _lastRequestPerDevice[smartphoneDeviceId] = _clock.UtcNow;

        lock (_stateLock)
        {
            _currentChallenge = challenge;
        }
        SetState(AuthenticationState.AuthenticationRequested);

        _logger?.LogInformation(
            "Issued challenge {ChallengeId} for device {DeviceId} (Purpose={Purpose}, ExpiresUtc={ExpiresUtc}).",
            challenge.ChallengeId, challenge.SmartphoneDeviceId, challenge.Purpose, challenge.ExpiresAtUtc);

        await RecordActivityAsync(
            _isSimulationEngine ? ActivityCategory.Simulator : ActivityCategory.Authentication,
            ActivityOutcome.Info,
            "Authentication Requested",
            $"Issued single-use challenge {challenge.ChallengeId} (expires in {(int)(challenge.ExpiresAtUtc - challenge.IssuedAtUtc).TotalSeconds}s).",
            smartphoneDeviceId,
            cancellationToken);

        return challenge;
    }

    public async Task<VerificationOutcome> VerifyRawResponseJsonAsync(
        string rawResponseJson,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(rawResponseJson))
        {
            return await FinalizeFailureAsync(
                VerificationStatus.MalformedResponse,
                AuthenticationState.AuthorizationRejected,
                "Incoming authentication response was empty.",
                null, null, cancellationToken);
        }

        int byteCount = Encoding.UTF8.GetByteCount(rawResponseJson);
        if (byteCount > PhoneKeyProtocolConstants.MaxResponseMessageBytes)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.OversizedMessage,
                AuthenticationState.AuthorizationRejected,
                $"Authentication response exceeded maximum size limit ({PhoneKeyProtocolConstants.MaxResponseMessageBytes} bytes).",
                null, null, cancellationToken);
        }

        AuthenticationResponse? parsed;
        try
        {
            parsed = JsonSerializer.Deserialize<AuthenticationResponse>(rawResponseJson, JsonOptions);
        }
        catch (JsonException)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.MalformedResponse,
                AuthenticationState.AuthorizationRejected,
                "Malformed JSON authentication response rejected.",
                null, null, cancellationToken);
        }

        if (parsed is null)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.MalformedResponse,
                AuthenticationState.AuthorizationRejected,
                "Authentication response deserialized to null.",
                null, null, cancellationToken);
        }

        return await VerifyResponseAsync(parsed, cancellationToken);
    }

    public async Task<VerificationOutcome> VerifyResponseAsync(
        AuthenticationResponse response,
        CancellationToken cancellationToken = default)
    {
        if (response is null)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.MalformedResponse,
                AuthenticationState.AuthorizationRejected,
                "Authentication response cannot be null.",
                null, null, cancellationToken);
        }

        SetState(AuthenticationState.VerifyingSignature);

        // 1. Protocol version check
        if (response.ProtocolVersion != PhoneKeyProtocolConstants.CurrentProtocolVersion)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.UnsupportedProtocolVersion,
                AuthenticationState.AuthorizationRejected,
                $"Unsupported protocol version '{response.ProtocolVersion}'. Expected version {PhoneKeyProtocolConstants.CurrentProtocolVersion}.",
                response.ChallengeId, response.SmartphoneDeviceId, cancellationToken);
        }

        // 2. Signature algorithm check
        if (!string.Equals(
                response.SignatureAlgorithm,
                PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
                StringComparison.Ordinal))
        {
            return await FinalizeFailureAsync(
                VerificationStatus.UnsupportedSignatureAlgorithm,
                AuthenticationState.AuthorizationRejected,
                $"Unsupported signature algorithm '{response.SignatureAlgorithm}'.",
                response.ChallengeId, response.SmartphoneDeviceId, cancellationToken);
        }

        // 3. Field bounds & format validation
        if (string.IsNullOrWhiteSpace(response.ChallengeId) ||
            response.ChallengeId.Length > PhoneKeyProtocolConstants.MaxChallengeIdLength ||
            string.IsNullOrWhiteSpace(response.SmartphoneDeviceId) ||
            response.SmartphoneDeviceId.Length > PhoneKeyProtocolConstants.MaxDeviceIdLength ||
            string.IsNullOrWhiteSpace(response.SignatureBase64))
        {
            return await FinalizeFailureAsync(
                VerificationStatus.MalformedResponse,
                AuthenticationState.AuthorizationRejected,
                "Authentication response is missing required fields or exceeds field length limits.",
                response.ChallengeId, response.SmartphoneDeviceId, cancellationToken);
        }

        byte[] signatureBytes;
        try
        {
            signatureBytes = Convert.FromBase64String(response.SignatureBase64.Trim());
        }
        catch (FormatException)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.MalformedResponse,
                AuthenticationState.AuthorizationRejected,
                "Digital signature field is not valid Base64.",
                response.ChallengeId, response.SmartphoneDeviceId, cancellationToken);
        }

        if (signatureBytes.Length == 0 || signatureBytes.Length > PhoneKeyProtocolConstants.MaxSignatureLengthBytes)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.MalformedResponse,
                AuthenticationState.AuthorizationRejected,
                "Digital signature length is invalid for ECDSA P-256 DER encoding.",
                response.ChallengeId, response.SmartphoneDeviceId, cancellationToken);
        }

        // 4. Atomic single-use challenge consumption (prevents race/replay attacks)
        var consumeResult = _challengeManager.TryConsumeChallenge(response.ChallengeId, out var challenge);
        if (consumeResult != ChallengeConsumptionResult.Consumed || challenge is null)
        {
            return consumeResult switch
            {
                ChallengeConsumptionResult.Expired => await FinalizeFailureAsync(
                    VerificationStatus.ExpiredChallenge,
                    AuthenticationState.AuthenticationExpired,
                    "Authentication challenge has expired and cannot be verified.",
                    response.ChallengeId, response.SmartphoneDeviceId, cancellationToken),

                ChallengeConsumptionResult.AlreadyConsumed => await FinalizeFailureAsync(
                    VerificationStatus.ChallengeAlreadyConsumed,
                    AuthenticationState.AuthorizationRejected,
                    "Replay attempt rejected: challenge has already been consumed.",
                    response.ChallengeId, response.SmartphoneDeviceId, cancellationToken),

                ChallengeConsumptionResult.Cancelled => await FinalizeFailureAsync(
                    VerificationStatus.Cancelled,
                    AuthenticationState.AuthenticationCancelled,
                    "Authentication challenge was cancelled prior to verification.",
                    response.ChallengeId, response.SmartphoneDeviceId, cancellationToken),

                _ => await FinalizeFailureAsync(
                    VerificationStatus.ChallengeNotFound,
                    AuthenticationState.AuthorizationRejected,
                    "Challenge ID does not match any active authentication request.",
                    response.ChallengeId, response.SmartphoneDeviceId, cancellationToken)
            };
        }

        // 5. Purpose authorization guard
        if (!_isSimulationEngine && challenge.Purpose == AuthenticationPurpose.DevelopmentSimulation)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.UnauthorizedPurpose,
                AuthenticationState.AuthorizationRejected,
                "Simulated authentication purpose is not authorized for production verification.",
                challenge.ChallengeId, response.SmartphoneDeviceId, cancellationToken);
        }

        // 6. Bind response smartphone identity strictly to the issued challenge's target device
        if (!string.Equals(
                challenge.SmartphoneDeviceId,
                response.SmartphoneDeviceId.Trim(),
                StringComparison.Ordinal))
        {
            return await FinalizeFailureAsync(
                VerificationStatus.DeviceIdentityMismatch,
                AuthenticationState.AuthorizationRejected,
                "Response smartphone device ID does not match the device bound to the issued challenge.",
                challenge.ChallengeId, response.SmartphoneDeviceId, cancellationToken);
        }

        // 7. Load trusted device from tamper-protected store
        RegisteredDevice? device;
        try
        {
            device = await _trustedDeviceStore.GetByIdAsync(challenge.SmartphoneDeviceId, cancellationToken);
        }
        catch (TrustedStoreIntegrityException ex)
        {
            _logger?.LogError(ex, "Trusted device store failed integrity check during verification.");
            return await FinalizeFailureAsync(
                VerificationStatus.IntegrityError,
                AuthenticationState.Error,
                "Trusted device store failed integrity verification. Authentication halted (fail-closed).",
                challenge.ChallengeId, response.SmartphoneDeviceId, cancellationToken);
        }

        if (device is null)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.UnknownDevice,
                AuthenticationState.AuthorizationRejected,
                $"Smartphone device '{challenge.SmartphoneDeviceId}' is not a registered trusted device.",
                challenge.ChallengeId, response.SmartphoneDeviceId, cancellationToken);
        }

        if (!_isSimulationEngine && device.IsSimulated)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.UnknownDevice,
                AuthenticationState.AuthorizationRejected,
                "Simulated devices are strictly prohibited in production authentication.",
                challenge.ChallengeId, device.DeviceId, cancellationToken);
        }

        if (!device.IsEnabled)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.DisabledDevice,
                AuthenticationState.AuthorizationRejected,
                $"Registered device '{device.Name}' is currently disabled.",
                challenge.ChallengeId, device.DeviceId, cancellationToken);
        }

        // 8. Cryptographic ECDSA P-256 DER signature verification over deterministic binary payload
        bool valid = _signatureVerifier.VerifyChallengeSignature(challenge, device.PublicKey, signatureBytes);
        if (!valid)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.InvalidSignature,
                AuthenticationState.AuthorizationRejected,
                "Cryptographic ECDSA P-256 signature verification failed.",
                challenge.ChallengeId, device.Name, cancellationToken);
        }

        // 9. Record verified timestamp (public metadata only — never triggers Windows unlock)
        if (!_isSimulationEngine)
        {
            try
            {
                var updated = device with { LastVerifiedAuthUtc = _clock.UtcNow };
                await _trustedDeviceStore.SaveOrUpdateAsync(updated, cancellationToken);
            }
            catch (Exception ex)
            {
                _logger?.LogWarning(ex, "Failed to update LastVerifiedAuthUtc metadata after verification.");
            }
        }

        var outcome = new VerificationOutcome
        {
            Status = VerificationStatus.Verified,
            Message = _isSimulationEngine
                ? VerificationOutcome.SimulatedVerifiedMessage
                : VerificationOutcome.VerifiedUnlockPendingMessage,
            ChallengeId = challenge.ChallengeId,
            SmartphoneDeviceId = device.DeviceId,
            EvaluatedAtUtc = _clock.UtcNow,
            IsSimulationOnly = _isSimulationEngine
        };

        lock (_stateLock)
        {
            if (_currentChallenge is not null &&
                string.Equals(_currentChallenge.ChallengeId, challenge.ChallengeId, StringComparison.Ordinal))
            {
                _lastCompletedChallenge = _currentChallenge;
                _currentChallenge = null;
            }
            else
            {
                _lastCompletedChallenge = challenge;
            }
            _lastOutcome = outcome;
        }
        SetState(AuthenticationState.AuthorizationVerified);

        await RecordActivityAsync(
            _isSimulationEngine ? ActivityCategory.Simulator : ActivityCategory.Authentication,
            ActivityOutcome.Success,
            _isSimulationEngine ? "Simulated Authorization Verified" : "Authorization Verified",
            outcome.Message,
            device.Name,
            cancellationToken);

        return outcome;
    }

    public async Task<VerificationOutcome> ExecuteTransportAuthenticationAsync(
        string laptopDeviceId,
        RegisteredDevice targetDevice,
        AuthenticationPurpose purpose,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(targetDevice);

        if (_transport is null || !_transport.IsProtocolSupportedByPeer)
        {
            return await FinalizeFailureAsync(
                VerificationStatus.UnsupportedProtocolVersion,
                AuthenticationState.DeviceUnavailable,
                _transport?.TransportStatusMessage
                    ?? "No compatible PhoneKey BLE transport is connected. Android Phase 02 BLE peripheral integration is pending.",
                null, targetDevice.Name, cancellationToken);
        }

        var challenge = await IssueChallengeAsync(
            laptopDeviceId,
            targetDevice.DeviceId,
            purpose,
            timeout,
            cancellationToken);

        SetState(AuthenticationState.WaitingForPhoneApproval);

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        try
        {
            var response = await _transport.ExchangeChallengeAsync(
                targetDevice,
                challenge,
                timeout,
                timeoutCts.Token);

            return await VerifyResponseAsync(response, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            _challengeManager.CancelChallenge(challenge.ChallengeId);
            return await FinalizeFailureAsync(
                VerificationStatus.Cancelled,
                AuthenticationState.AuthenticationCancelled,
                "Authentication request was cancelled.",
                challenge.ChallengeId, targetDevice.Name, CancellationToken.None);
        }
        catch (OperationCanceledException)
        {
            _challengeManager.CancelChallenge(challenge.ChallengeId);
            return await FinalizeFailureAsync(
                VerificationStatus.TimedOut,
                AuthenticationState.AuthenticationExpired,
                $"Authentication request timed out after {(int)timeout.TotalSeconds}s awaiting phone response.",
                challenge.ChallengeId, targetDevice.Name, CancellationToken.None);
        }
        catch (TimeoutException ex)
        {
            _challengeManager.CancelChallenge(challenge.ChallengeId);
            return await FinalizeFailureAsync(
                VerificationStatus.TimedOut,
                AuthenticationState.AuthenticationExpired,
                $"Connection timed out: {ex.Message}",
                challenge.ChallengeId, targetDevice.Name, CancellationToken.None);
        }
        catch (Exception ex)
        {
            _challengeManager.CancelChallenge(challenge.ChallengeId);
            _logger?.LogError(ex, "Transport failure during challenge exchange.");
            return await FinalizeFailureAsync(
                VerificationStatus.MalformedResponse,
                AuthenticationState.ConnectionLost,
                $"Transport error during authentication: {ex.Message}",
                challenge.ChallengeId, targetDevice.Name, CancellationToken.None);
        }
    }

    public bool CancelActiveAuthentication(string? reason = null, bool recordActivity = true)
    {
        AuthenticationChallenge? active;
        lock (_stateLock)
        {
            active = _currentChallenge;
        }

        if (active is null)
        {
            return false;
        }

        string effectiveReason = string.IsNullOrWhiteSpace(reason)
            ? "Authentication request cancelled by user."
            : reason.Trim();

        bool cancelled = _challengeManager.CancelChallenge(active.ChallengeId);
        if (cancelled)
        {
            lock (_stateLock)
            {
                if (_currentChallenge is not null &&
                    string.Equals(_currentChallenge.ChallengeId, active.ChallengeId, StringComparison.Ordinal))
                {
                    _lastCompletedChallenge = _currentChallenge;
                    _currentChallenge = null;
                }
                _lastOutcome = new VerificationOutcome
                {
                    Status = VerificationStatus.Cancelled,
                    Message = effectiveReason,
                    ChallengeId = active.ChallengeId,
                    SmartphoneDeviceId = active.SmartphoneDeviceId,
                    EvaluatedAtUtc = _clock.UtcNow,
                    IsSimulationOnly = _isSimulationEngine
                };
            }
            SetState(AuthenticationState.AuthenticationCancelled);
            if (recordActivity)
            {
                _ = RecordActivityAsync(
                    _isSimulationEngine ? ActivityCategory.Simulator : ActivityCategory.Authentication,
                    ActivityOutcome.Warning,
                    "Authentication Cancelled",
                    $"Challenge {active.ChallengeId} was cancelled: {effectiveReason}",
                    active.SmartphoneDeviceId,
                    CancellationToken.None);
            }
        }

        return cancelled;
    }

    public bool MarkActiveChallengeExpired(string? challengeId = null, string? reason = null, bool recordActivity = false)
    {
        AuthenticationChallenge? active;
        lock (_stateLock)
        {
            active = _currentChallenge;
        }

        if (active is null)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(challengeId) &&
            !string.Equals(active.ChallengeId, challengeId, StringComparison.Ordinal))
        {
            return false;
        }

        _challengeManager.CancelChallenge(active.ChallengeId);
        string effectiveReason = string.IsNullOrWhiteSpace(reason)
            ? $"Challenge {active.ChallengeId} expired before a valid signed response was received."
            : reason.Trim();

        lock (_stateLock)
        {
            if (_currentChallenge is not null &&
                string.Equals(_currentChallenge.ChallengeId, active.ChallengeId, StringComparison.Ordinal))
            {
                _lastCompletedChallenge = _currentChallenge;
                _currentChallenge = null;
            }
            _lastOutcome = new VerificationOutcome
            {
                Status = VerificationStatus.ExpiredChallenge,
                Message = effectiveReason,
                ChallengeId = active.ChallengeId,
                SmartphoneDeviceId = active.SmartphoneDeviceId,
                EvaluatedAtUtc = _clock.UtcNow,
                IsSimulationOnly = _isSimulationEngine
            };
        }

        SetState(AuthenticationState.AuthenticationExpired);
        if (recordActivity)
        {
            _ = RecordActivityAsync(
                _isSimulationEngine ? ActivityCategory.Simulator : ActivityCategory.Authentication,
                ActivityOutcome.Warning,
                "Authentication Challenge Expired",
                effectiveReason,
                active.SmartphoneDeviceId,
                CancellationToken.None);
        }

        return true;
    }

    private async Task<VerificationOutcome> FinalizeFailureAsync(
        VerificationStatus status,
        AuthenticationState nextState,
        string message,
        string? challengeId,
        string? deviceLabel,
        CancellationToken cancellationToken)
    {
        var outcome = new VerificationOutcome
        {
            Status = status,
            Message = message,
            ChallengeId = challengeId,
            SmartphoneDeviceId = deviceLabel,
            EvaluatedAtUtc = _clock.UtcNow,
            IsSimulationOnly = _isSimulationEngine
        };

        lock (_stateLock)
        {
            if (_currentChallenge is not null &&
                (string.Equals(_currentChallenge.ChallengeId, challengeId, StringComparison.Ordinal) ||
                 !_challengeManager.TryGetActiveChallenge(_currentChallenge.ChallengeId, out _)))
            {
                _lastCompletedChallenge = _currentChallenge;
                _currentChallenge = null;
            }
            _lastOutcome = outcome;
        }
        SetState(nextState);

        string eventName = status switch
        {
            VerificationStatus.InvalidSignature => "Invalid Signature Detected",
            VerificationStatus.ExpiredChallenge => "Challenge Expired",
            VerificationStatus.Cancelled => "Authentication Cancelled",
            VerificationStatus.ChallengeAlreadyConsumed => "Replay Attempt Blocked",
            _ => "Authorization Rejected"
        };

        await RecordActivityAsync(
            _isSimulationEngine ? ActivityCategory.Simulator : ActivityCategory.Security,
            status == VerificationStatus.Cancelled ? ActivityOutcome.Warning : ActivityOutcome.Failure,
            eventName,
            message,
            deviceLabel,
            cancellationToken);

        return outcome;
    }

    private void SetState(AuthenticationState state)
    {
        lock (_stateLock)
        {
            if (_currentState == state)
            {
                return;
            }
            _currentState = state;
        }

        StateChanged?.Invoke(this, state);
    }

    private async Task RecordActivityAsync(
        ActivityCategory category,
        ActivityOutcome outcome,
        string eventName,
        string description,
        string? deviceName,
        CancellationToken cancellationToken)
    {
        if (_activityHistory is null)
        {
            return;
        }

        try
        {
            await _activityHistory.RecordAsync(
                category,
                outcome,
                eventName,
                description,
                deviceName,
                cancellationToken);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Failed to record authentication activity entry.");
        }
    }
}
