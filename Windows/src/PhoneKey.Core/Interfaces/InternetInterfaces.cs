using PhoneKey.Core.Authentication;
using PhoneKey.Core.Models;

namespace PhoneKey.Core.Interfaces;

/// <summary>
/// Manages this Windows computer's persistent cryptographic device identity (ECDSA P-256).
/// Private keys are protected at rest via Windows CNG / DPAPI and are NEVER exported in plaintext
/// or transmitted over the network.
/// </summary>
public interface IWindowsDeviceIdentityStore
{
    Task<WindowsDeviceIdentityInfo> GetOrCreateIdentityAsync(
        string ownerKey,
        string displayName,
        CancellationToken cancellationToken = default);

    Task<WindowsDeviceIdentityInfo?> LoadExistingIdentityAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Signs a canonical byte buffer with this Windows machine's protected ECDSA P-256 private key
    /// using RFC 3279 ASN.1 DER signature encoding (<c>SHA256withECDSA</c>).
    /// </summary>
    Task<byte[]> SignCanonicalDataAsync(byte[] canonicalData, CancellationToken cancellationToken = default);

    Task MarkRegisteredAsync(string serverUrl, DateTimeOffset registeredAtUtc, CancellationToken cancellationToken = default);

    Task MarkRevokedAsync(CancellationToken cancellationToken = default);

    Task ResetRegistrationStateAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Secure DPAPI-protected local store for short-lived PhoneKey backend session credentials.
/// Never stores plaintext session tokens on disk or exposes them to logs.
/// </summary>
public interface IInternetSessionStore
{
    Task<IssuedDeviceSession?> LoadAsync(CancellationToken cancellationToken = default);
    Task SaveAsync(IssuedDeviceSession session, CancellationToken cancellationToken = default);
    Task ClearAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Typed REST API client matching the exact implemented PhoneKey backend endpoints under <c>/api/v1</c>.
/// </summary>
public interface IBackendApiClient
{
    Task<ServerHealthStatus> GetHealthAsync(Uri baseUri, TimeSpan timeout, CancellationToken cancellationToken = default);

    Task<DeviceRegistrationApiResult> RegisterWindowsDeviceAsync(
        Uri baseUri,
        string ownerKey,
        string? ownerDisplayName,
        string deviceId,
        string displayName,
        string publicKeySpkiBase64,
        string timestampUtcIso,
        string nonceBase64,
        string proofOfPossessionSignatureBase64,
        TimeSpan timeout,
        CancellationToken cancellationToken = default,
        string? enrollmentToken = null);

    Task<SessionLoginChallenge> RequestSessionLoginChallengeAsync(
        Uri baseUri,
        string deviceId,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task<IssuedDeviceSession> VerifySessionLoginAsync(
        Uri baseUri,
        string deviceId,
        string nonceId,
        string signatureBase64,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task<IssuedDeviceSession> RotateSessionAsync(
        Uri baseUri,
        string bearerToken,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task RevokeCurrentSessionAsync(
        Uri baseUri,
        string bearerToken,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ServerDeviceSummary>> ListDevicesAsync(
        Uri baseUri,
        string bearerToken,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task<ServerDeviceSummary> UpdateDeviceAsync(
        Uri baseUri,
        string bearerToken,
        string targetDeviceId,
        string? displayName,
        bool? isEnabled,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task<DateTimeOffset> RevokeDeviceAsync(
        Uri baseUri,
        string bearerToken,
        string targetDeviceId,
        string? reason,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task<PairingSessionInfo> CreatePairingSessionAsync(
        Uri baseUri,
        string bearerToken,
        int? expiresInSeconds,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task<PairingConfirmationResult> ConfirmPairingSessionAsync(
        Uri baseUri,
        string bearerToken,
        string pairingId,
        string androidDeviceId,
        string androidPublicKeyFingerprint,
        string approvalSignatureBase64,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task CancelPairingSessionAsync(
        Uri baseUri,
        string bearerToken,
        string pairingId,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    Task<RemoteAuthSessionStatus> GetAuthSessionStatusAsync(
        Uri baseUri,
        string bearerToken,
        string authSessionId,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Authenticated real-time WebSocket client connected to <c>/ws</c> on the PhoneKey backend.
/// Prevents duplicate connections, authenticates strictly via in-band <c>DEVICE_AUTH</c> (never URLs),
/// enforces 8KB message caps and protocol version 1, and supports heartbeat keepalive.
/// </summary>
public interface IPhoneKeyWebSocketClient : IAsyncDisposable
{
    event EventHandler<WebSocketAuthAckEvent>? Authenticated;
    event EventHandler<DeviceOnlineStatusEvent>? DeviceStatusReceived;
    event EventHandler<PairingNotificationEvent>? PairingNotificationReceived;
    event EventHandler<RemoteAuthRequestEvent>? AuthSessionRequested;
    event EventHandler<RemoteAuthResponseEvent>? AuthResponseReceived;
    event EventHandler<RemoteAuthLifecycleEvent>? AuthLifecycleReceived;
    event EventHandler<WebSocketServerErrorEvent>? ServerErrorReceived;
    event EventHandler<string>? Disconnected;

    bool IsConnected { get; }
    bool IsAuthenticated { get; }
    DateTimeOffset? LastActivityUtc { get; }

    Task<WebSocketAuthAckEvent> ConnectAndAuthenticateAsync(
        Uri webSocketUri,
        string sessionToken,
        TimeSpan connectTimeout,
        CancellationToken cancellationToken = default);

    Task SendAuthChallengeAsync(
        string authSessionId,
        AuthenticationChallenge challenge,
        string correlationId,
        CancellationToken cancellationToken = default);

    Task SendAuthVerificationResultAsync(
        string authSessionId,
        bool verified,
        string status,
        string message,
        string correlationId,
        CancellationToken cancellationToken = default);

    Task SendAuthCancelAsync(
        string authSessionId,
        string? reason,
        string correlationId,
        CancellationToken cancellationToken = default);

    Task SendSessionRefreshAsync(
        string newSessionToken,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    Task SendWindowsSessionStateAsync(
        WindowsSessionLockState sessionState,
        DateTimeOffset observedAtUtc,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    Task DisconnectAsync(string reason = "Client disconnecting", CancellationToken cancellationToken = default);
}

/// <summary>
/// Cross-process single-owner coordination lock so PhoneKey.App and PhoneKey.Service do not compete
/// for the same device WebSocket session simultaneously.
/// </summary>
public interface IConnectionOwnershipCoordinator : IDisposable
{
    bool HasOwnership { get; }
    bool TryAcquireOwnership();
    void ReleaseOwnership();
    string? GetCurrentOwnerSummary();
}

/// <summary>
/// High-level coordinator managing backend health probes, Windows device PoP registration,
/// short-lived session authentication/rotation, authenticated WebSocket lifecycle, bounded
/// exponential reconnection with jitter, and remote cryptographic challenge-response handling.
/// </summary>
public interface IInternetConnectionManager : IAsyncDisposable
{
    event EventHandler<InternetConnectionSnapshot>? SnapshotChanged;
    event EventHandler<DeviceOnlineStatusEvent>? PairedDeviceStatusChanged;
    event EventHandler<PairingNotificationEvent>? PairingNotificationReceived;
    event EventHandler<VerificationOutcome>? RemoteAuthenticationCompleted;
    event EventHandler<RemoteAuthWorkflowSnapshot>? RemoteAuthWorkflowChanged;

    InternetConnectionSnapshot CurrentSnapshot { get; }
    RemoteAuthWorkflowSnapshot CurrentRemoteAuthWorkflow { get; }
    bool HasActiveRemoteAuthentication { get; }

    Task<ServerHealthStatus?> TestServerConnectionAsync(CancellationToken cancellationToken = default);
    Task<WindowsDeviceIdentityInfo> EnsureRegisteredAsync(CancellationToken cancellationToken = default);
    Task<InternetConnectionSnapshot> ConnectAsync(CancellationToken cancellationToken = default);
    Task DisconnectAsync(CancellationToken cancellationToken = default);

    Task<IReadOnlyList<ServerDeviceSummary>> RefreshServerDevicesAsync(CancellationToken cancellationToken = default);
    Task<ServerDeviceSummary> RenameServerDeviceAsync(string targetDeviceId, string newName, CancellationToken cancellationToken = default);
    Task<ServerDeviceSummary> SetServerDeviceEnabledAsync(string targetDeviceId, bool enabled, CancellationToken cancellationToken = default);
    Task RevokeServerDeviceAsync(string targetDeviceId, string? reason = null, CancellationToken cancellationToken = default);
    Task<bool> RotateSessionAsync(CancellationToken cancellationToken = default);
    Task<string> GetValidAccessTokenAsync(CancellationToken cancellationToken = default);

    Task<RemoteAuthWorkflowSnapshot> RequestRemoteFingerprintAuthenticationAsync(
        string targetDeviceId,
        AuthenticationPurpose purpose = AuthenticationPurpose.WorkstationUnlock,
        CancellationToken cancellationToken = default);

    Task<bool> CancelActiveRemoteAuthenticationAsync(
        string? reason = null,
        CancellationToken cancellationToken = default);

    Task<bool> CheckAndExpireActiveRemoteAuthenticationAsync(CancellationToken cancellationToken = default);

    void SetPendingEnrollmentToken(string? enrollmentToken) { }

    Task PrepareServerMigrationAsync(
        string newServerBaseUrl,
        string? newOwnerKey = null,
        CancellationToken cancellationToken = default) => Task.CompletedTask;

    WindowsSessionLockState CurrentWindowsSessionState => WindowsSessionLockState.Unknown;

    Task PublishWindowsSessionStateAsync(
        WindowsSessionStateSnapshot snapshot,
        CancellationToken cancellationToken = default) => Task.CompletedTask;
}

/// <summary>
/// Manages secure short-lived QR-code pairing sessions with explicit Windows cryptographic approval
/// and local public-key pinning (refusing silent key substitution).
/// </summary>
public interface IInternetPairingService
{
    event EventHandler<IncomingPairingClaim>? PairingClaimReceived;
    event EventHandler<PairingSessionInfo?>? ActiveSessionChanged;

    PairingSessionInfo? ActiveSession { get; }
    IncomingPairingClaim? PendingClaim { get; }
    IpcPairingStatePayload GetCurrentPairingStateSnapshot() => new() { Status = "Idle" };

    Task<PairingSessionInfo> CreatePairingSessionAsync(int expiresInSeconds = 180, CancellationToken cancellationToken = default);
    Task<RegisteredDevice> ApprovePendingClaimAsync(CancellationToken cancellationToken = default);
    Task<RegisteredDevice> ApprovePendingClaimAsync(
        string expectedPairingId,
        string expectedAndroidDeviceId,
        string expectedAndroidPublicKeyFingerprint,
        CancellationToken cancellationToken = default)
        => ApprovePendingClaimAsync(cancellationToken);
    Task CancelActiveSessionAsync(CancellationToken cancellationToken = default);
    void RejectPendingClaim();
    Task RejectPendingClaimAsync(CancellationToken cancellationToken = default)
    {
        RejectPendingClaim();
        return Task.CompletedTask;
    }
}
