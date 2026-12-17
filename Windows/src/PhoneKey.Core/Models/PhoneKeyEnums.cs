namespace PhoneKey.Core.Models;

/// <summary>
/// Exhaustive authentication workflow states reflected across the PhoneKey desktop UI and worker service.
/// </summary>
public enum AuthenticationState
{
    Idle,
    DeviceUnavailable,
    DeviceDetected,
    Connecting,
    Connected,
    AuthenticationRequested,
    WaitingForPhoneApproval,
    VerifyingSignature,
    AuthorizationVerified,
    AuthorizationRejected,
    AuthenticationCancelled,
    AuthenticationExpired,
    ConnectionLost,
    Error
}

/// <summary>
/// Explicitly bounded set of cryptographic authentication purposes bound into every signed challenge.
/// </summary>
public enum AuthenticationPurpose
{
    WorkstationUnlock,
    SessionVerification,
    DevicePairingConfirmation,
    DevelopmentSimulation
}

/// <summary>
/// Standardized verification outcomes returned by the cryptographic authentication engine.
/// </summary>
public enum VerificationStatus
{
    Verified,
    InvalidSignature,
    UnknownDevice,
    DisabledDevice,
    ExpiredChallenge,
    ChallengeAlreadyConsumed,
    ChallengeNotFound,
    DeviceIdentityMismatch,
    UnsupportedProtocolVersion,
    UnsupportedSignatureAlgorithm,
    MalformedResponse,
    OversizedMessage,
    UnauthorizedPurpose,
    Cancelled,
    TimedOut,
    RateLimited,
    IntegrityError
}

/// <summary>
/// Connection state of a registered or discovered BLE device.
/// </summary>
public enum DeviceConnectionState
{
    Disconnected,
    Scanning,
    Detected,
    Connecting,
    Connected,
    Unavailable
}

/// <summary>
/// Categories for structured authentication, internet, pairing, and Bluetooth activity history events.
/// </summary>
public enum ActivityCategory
{
    System,
    Internet,
    Pairing,
    Bluetooth,
    Device,
    Authentication,
    Security,
    Simulator
}

/// <summary>
/// Selected communication transport mode for the Windows PhoneKey client.
/// </summary>
public enum ConnectionMode
{
    Internet,
    Bluetooth,
    Auto
}

/// <summary>
/// Exhaustive connection lifecycle states for the PhoneKey Internet backend transport.
/// Every state reflects real backend communication and authentication results.
/// </summary>
public enum InternetConnectionState
{
    NotConfigured,
    Disconnected,
    Connecting,
    ServerUnavailable,
    ServerConnected,
    RegistrationRequired,
    Registering,
    AuthenticationRequired,
    Authenticating,
    ConnectedAndAuthenticated,
    Reconnecting,
    SessionExpired,
    DeviceRevoked,
    ConnectionError
}

/// <summary>
/// Outcome severity for activity history entries.
/// </summary>
public enum ActivityOutcome
{
    Info,
    Success,
    Warning,
    Failure
}
