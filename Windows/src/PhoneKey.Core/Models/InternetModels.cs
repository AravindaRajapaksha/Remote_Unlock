using System.Net;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Core.Models;

/// <summary>
/// Parsed response from <c>GET /api/v1/health</c> on the PhoneKey backend server.
/// </summary>
public sealed record ServerHealthStatus
{
    public required string Status { get; init; }
    public required string Service { get; init; }
    public required string Version { get; init; }
    public required int ProtocolVersion { get; init; }
    public required string Database { get; init; }
    public string DatabaseProvider { get; init; } = "unknown";
    public int ActiveWebSocketConnections { get; init; }
    public bool WindowsUnlockAuthority { get; init; }
    public DateTimeOffset TimestampUtc { get; init; }

    public bool IsHealthy =>
        string.Equals(Status, "ok", StringComparison.OrdinalIgnoreCase) &&
        string.Equals(Service, "phonekey-server", StringComparison.OrdinalIgnoreCase) &&
        string.Equals(Database, "connected", StringComparison.OrdinalIgnoreCase);

    public bool IsProtocolCompatible => ProtocolVersion == PhoneKeyProtocolConstants.CurrentProtocolVersion;
}

/// <summary>
/// Persistent non-sensitive metadata about this Windows machine's cryptographic PhoneKey identity.
/// Private keys are NEVER represented in this model and NEVER leave Windows CNG / DPAPI storage.
/// </summary>
public sealed record WindowsDeviceIdentityInfo
{
    public required string DeviceId { get; init; }
    public required string OwnerKey { get; init; }
    public required string DisplayName { get; init; }
    public required string PublicKeyAlgorithm { get; init; }
    public required string PublicKeyFormat { get; init; }
    public required string PublicKeySpkiBase64 { get; init; }
    public required string PublicKeyFingerprint { get; init; }
    public required string KeyStorageProvider { get; init; }
    public bool IsRegisteredOnServer { get; init; }
    public string? RegisteredServerUrl { get; init; }
    public DateTimeOffset? RegisteredAtUtc { get; init; }
    public bool IsRevoked { get; init; }
}

/// <summary>
/// Short-lived authenticated backend device session token issued via PoP verification.
/// Never include SessionToken in URLs, logs, or UI bindings.
/// </summary>
public sealed record IssuedDeviceSession
{
    public required string SessionId { get; init; }
    public required string SessionToken { get; init; }
    public required DateTimeOffset ExpiresAtUtc { get; init; }
    public string? ServerUrl { get; init; }
}

/// <summary>
/// Server-side login challenge returned by <c>POST /api/v1/auth/session/challenge</c>.
/// </summary>
public sealed record SessionLoginChallenge
{
    public required string NonceId { get; init; }
    public required string NonceBase64 { get; init; }
    public required DateTimeOffset ExpiresAtUtc { get; init; }
}

/// <summary>
/// Registered device summary returned by <c>GET /api/v1/devices</c>.
/// </summary>
public sealed record ServerDeviceSummary
{
    public required string DeviceId { get; init; }
    public required string DisplayName { get; init; }
    public required string DeviceType { get; init; }
    public required string PublicKeyAlgorithm { get; init; }
    public required string PublicKeyFormat { get; init; }
    public required string PublicKeyFingerprint { get; init; }
    public bool IsEnabled { get; init; }
    public bool IsRevoked { get; init; }
    public DateTimeOffset? RevokedAtUtc { get; init; }
    public DateTimeOffset? LastSeenAtUtc { get; init; }
    public DateTimeOffset RegisteredAtUtc { get; init; }
    public bool IsOnline { get; init; }
    public IReadOnlyList<string> PairedWithDeviceIds { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Result of registering this Windows device via <c>POST /api/v1/devices/register</c>.
/// </summary>
public sealed record DeviceRegistrationApiResult
{
    public required ServerDeviceSummary Device { get; init; }
    public required IssuedDeviceSession Session { get; init; }
}

/// <summary>
/// QR payload created by <c>POST /api/v1/pairing/sessions</c> — contains ONLY short-lived pairing
/// metadata and Windows public key fingerprint (never private keys or long-lived session tokens).
/// </summary>
public sealed record PairingQrPayload
{
    public required int ProtocolVersion { get; init; }
    public required string PairingId { get; init; }
    public required string PairingSecret { get; init; }
    public required string WindowsDeviceId { get; init; }
    public required string WindowsDisplayName { get; init; }
    public required string WindowsPublicKeyFingerprint { get; init; }
    public required DateTimeOffset ExpiresAtUtc { get; init; }
}

/// <summary>
/// Active short-lived single-use QR pairing session created by Windows.
/// </summary>
public sealed record PairingSessionInfo
{
    public required string PairingId { get; init; }
    public required string PairingSecret { get; init; }
    public required DateTimeOffset ExpiresAtUtc { get; init; }
    public required PairingQrPayload QrPayload { get; init; }
    public required string QrPayloadJson { get; init; }
    public string Status { get; init; } = "PENDING";

    public bool IsExpired(DateTimeOffset utcNow) => utcNow >= ExpiresAtUtc;
}

/// <summary>
/// Incoming pairing claim received over WebSocket (<c>PAIRING_CLAIM_RECEIVED</c>) awaiting explicit
/// Windows user inspection and cryptographic approval.
/// </summary>
public sealed record IncomingPairingClaim
{
    public required string PairingId { get; init; }
    public required string WindowsDeviceId { get; init; }
    public required string AndroidDeviceId { get; init; }
    public required string AndroidDisplayName { get; init; }
    public required string AndroidPublicKeySpkiBase64 { get; init; }
    public required string AndroidPublicKeyFingerprint { get; init; }
    public DateTimeOffset ReceivedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Result of confirming a claimed pairing session via <c>POST /api/v1/pairing/sessions/:pairingId/confirm</c>.
/// </summary>
public sealed record PairingConfirmationResult
{
    public required string PairingId { get; init; }
    public required string LinkId { get; init; }
    public required string WindowsDeviceId { get; init; }
    public required string AndroidDeviceId { get; init; }
    public required string AndroidPublicKeySpkiBase64 { get; init; }
    public required string AndroidPublicKeyFingerprint { get; init; }
    public required DateTimeOffset PairedAtUtc { get; init; }
}

/// <summary>
/// Authentication session status returned by <c>GET /api/v1/auth-sessions/:authSessionId</c>.
/// </summary>
public sealed record RemoteAuthSessionStatus
{
    public required string AuthSessionId { get; init; }
    public required string WindowsDeviceId { get; init; }
    public required string AndroidDeviceId { get; init; }
    public required int ProtocolVersion { get; init; }
    public required string Purpose { get; init; }
    public required string Status { get; init; }
    public string? ChallengeId { get; init; }
    public string? VerificationOutcome { get; init; }
    public string? VerificationMessage { get; init; }
    public DateTimeOffset ExpiresAtUtc { get; init; }
    public DateTimeOffset? CompletedAtUtc { get; init; }
    public DateTimeOffset CreatedAtUtc { get; init; }
}

/// <summary>
/// Complete immutable snapshot of live internet backend connectivity, registration, session,
/// WebSocket authentication, and paired smartphone status. Clearly separates each security state.
/// </summary>
public sealed record InternetConnectionSnapshot
{
    public InternetConnectionState State { get; init; } = InternetConnectionState.Disconnected;
    public string ServerBaseUrl { get; init; } = PhoneKeyProtocolConstants.DefaultDevelopmentServerUrl;
    public ConnectionMode ConnectionMode { get; init; } = ConnectionMode.Internet;
    public bool IsServerReachable { get; init; }
    public bool IsDeviceRegistered { get; init; }
    public bool IsSessionAuthenticated { get; init; }
    public bool IsWebSocketConnected { get; init; }
    public bool IsWebSocketAuthenticated { get; init; }
    public bool IsConnectionOwner { get; init; }
    public ServerHealthStatus? LastHealth { get; init; }
    public WindowsDeviceIdentityInfo? WindowsIdentity { get; init; }
    public DateTimeOffset? SessionExpiresAtUtc { get; init; }
    public DateTimeOffset? LastSuccessfulConnectionUtc { get; init; }
    public DateTimeOffset? LastCommunicationUtc { get; init; }
    public IReadOnlyList<string> PairedSmartphoneIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> OnlinePairedSmartphoneIds { get; init; } = Array.Empty<string>();
    public string StatusMessage { get; init; } = "Disconnected";
    public string? LastError { get; init; }
}

public sealed record DeviceOnlineStatusEvent
{
    public required string DeviceId { get; init; }
    public string? DeviceType { get; init; }
    public string? DisplayName { get; init; }
    public bool IsOnline { get; init; }
    public bool IsRevoked { get; init; }
    public DateTimeOffset? LastSeenAtUtc { get; init; }
}

public sealed record PairingNotificationEvent
{
    public required string Event { get; init; }
    public required string PairingId { get; init; }
    public required string WindowsDeviceId { get; init; }
    public string? AndroidDeviceId { get; init; }
    public string? AndroidDisplayName { get; init; }
    public string? AndroidPublicKeySpkiBase64 { get; init; }
    public string? AndroidPublicKeyFingerprint { get; init; }
    public string? WindowsPublicKeyFingerprint { get; init; }
}

public sealed record RemoteAuthRequestEvent
{
    public required string CorrelationId { get; init; }
    public required string AuthSessionId { get; init; }
    public required string AndroidDeviceId { get; init; }
    public required string AndroidDisplayName { get; init; }
    public required string PurposeWire { get; init; }
    public required DateTimeOffset ExpiresAtUtc { get; init; }
    public bool IsSimulated { get; init; }
}

public sealed record RemoteAuthResponseEvent
{
    public required string CorrelationId { get; init; }
    public required string AuthSessionId { get; init; }
    public required AuthenticationResponse Response { get; init; }
}

public sealed record RemoteAuthLifecycleEvent
{
    public required string CorrelationId { get; init; }
    public required string AuthSessionId { get; init; }
    public required string EventType { get; init; }
    public string? CancelledByDeviceId { get; init; }
    public string? Message { get; init; }
}

public sealed record WebSocketServerErrorEvent
{
    public required string CorrelationId { get; init; }
    public required string Code { get; init; }
    public required string Message { get; init; }
    public string? AuthSessionId { get; init; }
}

public sealed record WebSocketAuthAckEvent
{
    public required string DeviceId { get; init; }
    public required string DeviceType { get; init; }
    public required string DisplayName { get; init; }
    public IReadOnlyList<string> PairedDeviceIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> OnlinePairedDeviceIds { get; init; } = Array.Empty<string>();
}

/// <summary>
/// Structured exception for HTTP errors returned by the PhoneKey backend API.
/// </summary>
public sealed class BackendApiException : Exception
{
    public HttpStatusCode StatusCode { get; }
    public string ErrorCode { get; }
    public string ServerMessage { get; }

    public BackendApiException(HttpStatusCode statusCode, string errorCode, string serverMessage, Exception? inner = null)
        : base($"[{errorCode}] {serverMessage} (HTTP {(int)statusCode})", inner)
    {
        StatusCode = statusCode;
        ErrorCode = errorCode;
        ServerMessage = serverMessage;
    }
}

/// <summary>
/// Live immutable snapshot of an active or recently completed remote cryptographic fingerprint
/// authentication workflow over the authenticated PhoneKey relay.
/// </summary>
public sealed record RemoteAuthWorkflowSnapshot
{
    public AuthenticationState State { get; init; } = AuthenticationState.Idle;
    public string? AuthSessionId { get; init; }
    public string? ChallengeId { get; init; }
    public string? TargetDeviceId { get; init; }
    public string? TargetDeviceName { get; init; }
    public AuthenticationPurpose? Purpose { get; init; }
    public DateTimeOffset? IssuedAtUtc { get; init; }
    public DateTimeOffset? ExpiresAtUtc { get; init; }
    public string StatusTitle { get; init; } = "Ready";
    public string StatusDetail { get; init; } = "Ready to request remote fingerprint authorization.";
    public VerificationOutcome? LastOutcome { get; init; }
    public bool IsInProgress { get; init; }
}

/// <summary>
/// Transparent, auditable snapshot of every mandatory security prerequisite governing whether
/// live remote fingerprint authentication can be requested.
/// </summary>
public sealed record AuthenticationPrerequisiteReport
{
    public bool BackendAuthenticated { get; init; }
    public bool WindowsRegistrationValid { get; init; }
    public bool TrustedStoreIntegrityVerified { get; init; }
    public bool SmartphoneSelected { get; init; }
    public string? SelectedDeviceId { get; init; }
    public string? SelectedDeviceName { get; init; }
    public bool SmartphoneOnline { get; init; }
    public bool SmartphoneEnabled { get; init; }
    public bool PublicKeyPinned { get; init; }
    public bool BiometricSigningKeyEnrolled { get; init; }
    public bool LiveProtocolSupported { get; init; }
    public bool ActiveChallengeInProgress { get; init; }
    public bool RequestCommandEnabled { get; init; }
    public string BlockingReason { get; init; } = "None — ready to request live fingerprint authorization.";
    public string ConnectionSummary { get; init; } = string.Empty;
}
