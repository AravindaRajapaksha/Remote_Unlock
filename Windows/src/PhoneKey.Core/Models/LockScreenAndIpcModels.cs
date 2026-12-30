using PhoneKey.Core.Protocol;

namespace PhoneKey.Core.Models;

/// <summary>
/// Supported and strictly bounded local Named Pipe IPC commands for <c>PhoneKey.Service</c>.
///
/// <para>
/// Security invariant: PhoneKey NEVER exposes a generic privileged unlock command (such as
/// <c>UNLOCK_WINDOWS</c>, <c>INJECT_CREDENTIAL</c>, or <c>GET_PASSWORD</c>). Any unrecognized
/// or prohibited command is immediately rejected fail-closed and audited.
/// </para>
/// </summary>
public static class PhoneKeyIpcConstants
{
    public const int IpcProtocolVersion = 1;
    public const string AuthServicePipeName = "PhoneKey.AuthService.v1";
    public const string LegacyStatusPipeName = "PhoneKey.LocalStatus.v1";
    public const int MaxIpcMessageBytes = 4096;
    public const int DefaultIpcTimeoutMs = 5000;

    public const string CmdGetStatus = "GET_STATUS";
    public const string CmdRequestAuth = "REQUEST_AUTH";
    public const string CmdGetAuthStatus = "GET_AUTH_STATUS";
    public const string CmdCancelAuth = "CANCEL_AUTH";

    // Phase 08B secure Background Service Mode QR pairing coordination commands
    public const string CmdCreatePairing = "CREATE_PAIRING";
    public const string CmdGetPairingStatus = "GET_PAIRING_STATUS";
    public const string CmdApprovePairing = "APPROVE_PAIRING";
    public const string CmdRejectPairing = "REJECT_PAIRING";
    public const string CmdCancelPairing = "CANCEL_PAIRING";

    // Phase 09A owner-only Session 0 storage coordination commands (prevent %ProgramData% vs %LOCALAPPDATA% split-brain)
    public const string CmdGetDevices = "GET_DEVICES";
    public const string CmdManageDevice = "MANAGE_DEVICE";
    public const string CmdGetActivity = "GET_ACTIVITY";
    public const string CmdClearActivity = "CLEAR_ACTIVITY";
    public const string CmdGetSettings = "GET_SETTINGS";
    public const string CmdUpdateSettings = "UPDATE_SETTINGS";

    public const string DeviceActionRename = "RENAME";
    public const string DeviceActionSetEnabled = "SET_ENABLED";
    public const string DeviceActionRevokeRemove = "REVOKE_REMOVE";
    public const string DeviceActionSelectPrimary = "SELECT_PRIMARY";

    /// <summary>
    /// Isolated Phase 07 native C++ Credential Provider V2 prototype CLSID.
    /// Kept UNREGISTERED on host computers until architecture review and isolated VM validation.
    /// </summary>
    public const string PrototypeCredentialProviderClsid = "{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}";
}

public enum IpcClientRole
{
    Denied = 0,
    DesktopStatusReader = 1,
    CredentialProviderPrototype = 2
}

/// <summary>
/// Authoritative Windows interactive session lock state detected via documented Win32 WTS APIs
/// (<c>WTSQuerySessionInformation(WTSSessionInfoEx)</c>), <c>ServiceBase.OnSessionChange</c>,
/// and <c>SystemEvents.SessionSwitch</c>.
/// </summary>
public enum WindowsSessionLockState
{
    Unknown = 0,
    Unlocked = 1,
    Locked = 2,
    Disconnected = 3
}

public static class WindowsSessionLockStateWire
{
    public const string Locked = "LOCKED";
    public const string Unlocked = "UNLOCKED";
    public const string Disconnected = "DISCONNECTED";
    public const string Unknown = "UNKNOWN";

    public static string ToWire(WindowsSessionLockState state) => state switch
    {
        WindowsSessionLockState.Locked => Locked,
        WindowsSessionLockState.Unlocked => Unlocked,
        WindowsSessionLockState.Disconnected => Disconnected,
        _ => Unknown
    };

    public static WindowsSessionLockState FromWire(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return WindowsSessionLockState.Unknown;
        }

        return value.Trim().ToUpperInvariant() switch
        {
            Locked => WindowsSessionLockState.Locked,
            Unlocked => WindowsSessionLockState.Unlocked,
            Disconnected => WindowsSessionLockState.Disconnected,
            _ => WindowsSessionLockState.Unknown
        };
    }
}

public sealed record WindowsSessionStateSnapshot
{
    public required WindowsSessionLockState State { get; init; }
    public string WireState => WindowsSessionLockStateWire.ToWire(State);
    public int? ActiveConsoleSessionId { get; init; }
    public bool IsServiceRunningInSessionZero { get; init; }
    public string Source { get; init; } = "WTSSessionInfoEx";
    public DateTimeOffset ObservedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}

/// <summary>
/// Explicit operating mode of the PhoneKey Desktop application so the UI never conflates
/// local direct relay ownership with Background Service IPC control mode.
/// </summary>
public enum PhoneKeyOperatingMode
{
    /// <summary>
    /// Background service is unavailable (or desktop already holds exclusive ownership).
    /// Desktop app directly manages its own relay connection and ownership lock.
    /// </summary>
    DesktopMode = 0,

    /// <summary>
    /// Background service is reachable via ACL-hardened IPC and acts as the authoritative
    /// relay owner; Desktop acts as a non-competing control &amp; monitoring interface.
    /// </summary>
    BackgroundServiceMode = 1
}

/// <summary>
/// Verified OS identity of a local Named Pipe caller obtained from pipe impersonation
/// and <c>GetNamedPipeClientProcessId</c>.
/// </summary>
public sealed record IpcCallerIdentity
{
    public required string AccountSid { get; init; }
    public string AccountName { get; init; } = string.Empty;
    public int ProcessId { get; init; }
    public int SessionId { get; init; }
    public bool IsLocalSystem { get; init; }
    public bool IsAdministrator { get; init; }
    public bool IsAuthorizedOwner { get; init; }
    public string? ExecutablePath { get; init; }
}

public sealed record IpcAuthorizationResult
{
    public required bool Allowed { get; init; }
    public IpcClientRole GrantedRole { get; init; } = IpcClientRole.Denied;
    public string ErrorCode { get; init; } = string.Empty;
    public string Reason { get; init; } = string.Empty;

    public static IpcAuthorizationResult Allow(IpcClientRole role, string reason) => new()
    {
        Allowed = true,
        GrantedRole = role,
        Reason = reason
    };

    public static IpcAuthorizationResult Deny(string errorCode, string reason) => new()
    {
        Allowed = false,
        GrantedRole = IpcClientRole.Denied,
        ErrorCode = errorCode,
        Reason = reason
    };
}

/// <summary>
/// Binds every background-service authentication request to the exact computer, smartphone,
/// Windows user SID, Windows logon session ID, per-session binding nonce, and purpose so an
/// authorization result cannot be transferred across accounts or sessions.
/// </summary>
public sealed record SessionAuthenticationBinding
{
    public required string RequestId { get; init; }
    public required string ChallengeId { get; init; }
    public required string AuthSessionId { get; init; }
    public required string WindowsDeviceId { get; init; }
    public required string SmartphoneDeviceId { get; init; }
    public required string SmartphoneDisplayName { get; init; }
    public required string WindowsAccountSid { get; init; }
    public required int WindowsSessionId { get; init; }
    public required string SessionBindingNonce { get; init; }
    public required AuthenticationPurpose Purpose { get; init; }
    public required string CallerAccountSid { get; init; }
    public required DateTimeOffset CreatedAtUtc { get; init; }
    public required DateTimeOffset ExpiresAtUtc { get; init; }
}

public sealed record IpcRequestEnvelope
{
    public int ProtocolVersion { get; init; } = PhoneKeyIpcConstants.IpcProtocolVersion;
    public string Command { get; init; } = string.Empty;
    public string? RequestId { get; init; }
    public string? WindowsAccountSid { get; init; }
    public int? WindowsSessionId { get; init; }
    public string? SessionBindingNonce { get; init; }
    public string? TargetSmartphoneDeviceId { get; init; }
    public string? Purpose { get; init; }
    public string? CancelReason { get; init; }

    // Pairing coordination fields (bound explicitly on APPROVE_PAIRING to prevent TOCTOU/wrong-device approval)
    public int? PairingExpiresInSeconds { get; init; }
    public string? PairingId { get; init; }
    public string? ExpectedAndroidDeviceId { get; init; }
    public string? ExpectedAndroidPublicKeyFingerprint { get; init; }

    // Phase 09A owner-only device, activity, and settings management fields
    public string? ManagementAction { get; init; }
    public string? DeviceDisplayName { get; init; }
    public bool? DeviceEnabled { get; init; }
    public int? MaxActivityCount { get; init; }
    public AppSettings? UpdatedSettings { get; init; }
    public bool? ClearPinnedLocalServer { get; init; }
    public string? PendingEnrollmentToken { get; init; }
}

public sealed record IpcServiceStatusPayload
{
    public bool ServiceRunning { get; init; }
    public DateTimeOffset StartedAtUtc { get; init; }
    public DateTimeOffset StatusCapturedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public string ApplicationVersion { get; init; } = string.Empty;
    public int ServiceSessionId { get; init; }
    public string InternetState { get; init; } = string.Empty;
    public string ServerBaseUrl { get; init; } = string.Empty;
    public bool IsServerReachable { get; init; }
    public bool IsDeviceRegistered { get; init; }
    public bool IsSessionAuthenticated { get; init; }
    public DateTimeOffset? SessionExpiresAtUtc { get; init; }
    public bool IsWebSocketAuthenticated { get; init; }
    public bool IsConnectionOwner { get; init; }
    public string? WindowsDeviceId { get; init; }
    public string? WindowsKeyStorageProvider { get; init; }
    public string? WindowsPublicKeyFingerprint { get; init; }
    public DateTimeOffset? LastSuccessfulConnectionUtc { get; init; }
    public DateTimeOffset? LastCommunicationUtc { get; init; }
    public string? ServerVersion { get; init; }
    public string? DatabaseStatus { get; init; }
    public string? DatabaseProvider { get; init; }
    public int? ServerProtocolVersion { get; init; }
    public int? ServerActiveWebSocketConnections { get; init; }
    public int PairedSmartphoneCount { get; init; }
    public int OnlinePairedSmartphoneCount { get; init; }
    public IReadOnlyList<string> PairedSmartphoneIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> OnlinePairedSmartphoneIds { get; init; } = Array.Empty<string>();
    public string? PrimarySmartphoneDeviceId { get; init; }
    public string? PrimarySmartphoneName { get; init; }
    public bool PrimarySmartphoneOnline { get; init; }
    public bool ReadyForLiveAuthentication { get; init; }
    public string BlockingReason { get; init; } = string.Empty;
    public string? LastError { get; init; }
    public bool BluetoothReady { get; init; }
    public string BluetoothSummary { get; init; } = string.Empty;
    public int ActiveChallengeCount { get; init; }
    public bool HasActiveRemoteAuthentication { get; init; }
    public string? ActiveChallengeId { get; init; }
    public string? ActiveChallengeState { get; init; }
    public string? ActiveChallengeStatusTitle { get; init; }
    public string? ActiveChallengeStatusDetail { get; init; }
    public DateTimeOffset? ActiveChallengeIssuedAtUtc { get; init; }
    public DateTimeOffset? ActiveChallengeExpiresAtUtc { get; init; }
    public string? LastCompletedChallengeId { get; init; }
    public DateTimeOffset? LastCompletedChallengeIssuedAtUtc { get; init; }
    public string? LastVerificationStatus { get; init; }
    public string? LastVerificationMessage { get; init; }
    public DateTimeOffset? LastVerificationAtUtc { get; init; }
    public string WindowsSessionState { get; init; } = WindowsSessionLockStateWire.Unknown;
    public DateTimeOffset? WindowsSessionStateUpdatedAtUtc { get; init; }
    public string HostingMode { get; init; } = "Console";
    public string StorageScope { get; init; } = nameof(StorageSecurityScope.CurrentUser);
    public bool AuthorizedOwnerSidConfigured { get; init; }
    public string LocalBackendSupervisionState { get; init; } = nameof(Models.LocalBackendSupervisionState.Disabled);
    public int? LocalBackendManagedPid { get; init; }
    public int LocalBackendRestartCount { get; init; }
    public string? LocalBackendStatusMessage { get; init; }

    // Authoritative Background Service pairing coordination summary (for instant Desktop recovery)
    public bool HasActivePairingSession { get; init; }
    public string? ActivePairingId { get; init; }
    public bool HasPendingPairingClaim { get; init; }
    public string? PendingPairingAndroidDeviceId { get; init; }
    public string? PendingPairingAndroidDisplayName { get; init; }
    public string? PendingPairingAndroidFingerprint { get; init; }

    // Always false in Phase 07/08B: server and IPC never act as a Windows logon bypass authority.
    public bool WindowsUnlockImplemented => false;
    public bool WindowsUnlockAuthority => false;
}

/// <summary>
/// Authoritative pairing session and pending-claim state managed by <c>PhoneKey.Service</c>
/// over ACL-hardened local Named Pipe IPC so <c>PhoneKey.App</c> can display QR codes and
/// explicit user approval prompts without taking WebSocket ownership away from the service.
/// </summary>
public sealed record IpcPairingStatePayload
{
    public bool HasActiveSession { get; init; }
    public string? PairingId { get; init; }
    public string Status { get; init; } = "Idle";
    public string? QrPayloadText { get; init; }
    public DateTimeOffset? CreatedAtUtc { get; init; }
    public DateTimeOffset? ExpiresAtUtc { get; init; }
    public int RemainingSeconds { get; init; }

    public bool HasPendingClaim { get; init; }
    public string? PendingAndroidDeviceId { get; init; }
    public string? PendingAndroidDisplayName { get; init; }
    public string? PendingAndroidPublicKeySpkiBase64 { get; init; }
    public string? PendingAndroidPublicKeyFingerprint { get; init; }
    public DateTimeOffset? PendingClaimReceivedAtUtc { get; init; }

    public string? LastCompletedPairingId { get; init; }
    public string? LastCompletedDeviceId { get; init; }
    public string? LastCompletedDeviceName { get; init; }
    public string? LastCompletedPublicKeyFingerprint { get; init; }
    public DateTimeOffset? LastCompletedAtUtc { get; init; }

    public string StatusMessage { get; init; } = string.Empty;
}

public sealed record IpcAuthSessionStatusPayload
{
    public required string RequestId { get; init; }
    public string? ChallengeId { get; init; }
    public string? TargetSmartphoneDeviceId { get; init; }
    public string? TargetSmartphoneName { get; init; }
    public required string State { get; init; }
    public required string StatusTitle { get; init; }
    public required string StatusDetail { get; init; }
    public DateTimeOffset? IssuedAtUtc { get; init; }
    public DateTimeOffset? ExpiresAtUtc { get; init; }
    public int RemainingSeconds { get; init; }
    public bool IsInProgress { get; init; }
    public bool IsSignatureVerified { get; init; }
    public bool IsTerminal { get; init; }
    public string? VerificationStatus { get; init; }
    public string? VerificationMessage { get; init; }

    /// <summary>
    /// Explicitly false: a verified PhoneKey signature alone NEVER grants Windows logon authorization.
    /// </summary>
    public bool WindowsUnlockAuthorized => false;

    public string WindowsUnlockNotice { get; init; } =
        "PhoneKey signature verified only. Supported Windows credential serialization is not enabled for this account type.";
}

/// <summary>
/// Unified authoritative snapshot consumed by Desktop ViewModels (Dashboard, Connections,
/// Devices, Authentication) reflecting either Background Service Mode (via IPC) or Desktop Mode.
/// </summary>
public sealed record EffectiveRelayState
{
    public required PhoneKeyOperatingMode OperatingMode { get; init; }
    public required InternetConnectionSnapshot ConnectionSnapshot { get; init; }
    public required RemoteAuthWorkflowSnapshot AuthWorkflow { get; init; }
    public IpcServiceStatusPayload? ServiceStatus { get; init; }
    public bool IsBackgroundServiceReachable { get; init; }
    public bool IsBackgroundServiceOwner { get; init; }
    public bool IsIpcStatusStale { get; init; }
    public DateTimeOffset? LastIpcSyncUtc { get; init; }
    public string? LastCompletedChallengeId { get; init; }
    public DateTimeOffset? LastCompletedChallengeIssuedAtUtc { get; init; }
    public string OperatingModeLabel { get; init; } = "Desktop Mode";
    public string ConnectionSourceSummary { get; init; } = "Desktop Mode (Direct Relay)";
    public IpcPairingStatePayload? PairingState { get; init; }
}

public sealed record IpcDevicesPayload
{
    public bool StoreIntegrityOk { get; init; }
    public IReadOnlyList<RegisteredDevice> PinnedDevices { get; init; } = Array.Empty<RegisteredDevice>();
    public string? SelectedRegisteredDeviceId { get; init; }
    public IReadOnlyList<string> PairedSmartphoneIds { get; init; } = Array.Empty<string>();
    public IReadOnlyList<string> OnlinePairedSmartphoneIds { get; init; } = Array.Empty<string>();
    public string StatusMessage { get; init; } = string.Empty;
}

public sealed record IpcActivityPayload
{
    public IReadOnlyList<ActivityLogEntry> Entries { get; init; } = Array.Empty<ActivityLogEntry>();
    public string StatusMessage { get; init; } = string.Empty;
}

public sealed record IpcResponseEnvelope
{
    public int ProtocolVersion { get; init; } = PhoneKeyIpcConstants.IpcProtocolVersion;
    public bool Ok { get; init; }
    public string? ErrorCode { get; init; }
    public string? ErrorMessage { get; init; }
    public IpcServiceStatusPayload? Status { get; init; }
    public IpcAuthSessionStatusPayload? AuthSession { get; init; }
    public IpcPairingStatePayload? Pairing { get; init; }
    public IpcDevicesPayload? Devices { get; init; }
    public IpcActivityPayload? Activity { get; init; }
    public AppSettings? Settings { get; init; }

    public static IpcResponseEnvelope SuccessStatus(IpcServiceStatusPayload status) => new()
    {
        Ok = true,
        Status = status
    };

    public static IpcResponseEnvelope SuccessAuth(IpcAuthSessionStatusPayload auth) => new()
    {
        Ok = true,
        AuthSession = auth
    };

    public static IpcResponseEnvelope SuccessPairing(IpcPairingStatePayload pairing) => new()
    {
        Ok = true,
        Pairing = pairing
    };

    public static IpcResponseEnvelope SuccessDevices(IpcDevicesPayload devices) => new()
    {
        Ok = true,
        Devices = devices
    };

    public static IpcResponseEnvelope SuccessActivity(IpcActivityPayload activity) => new()
    {
        Ok = true,
        Activity = activity
    };

    public static IpcResponseEnvelope SuccessSettings(AppSettings settings) => new()
    {
        Ok = true,
        Settings = settings
    };

    public static IpcResponseEnvelope Failure(string errorCode, string errorMessage) => new()
    {
        Ok = false,
        ErrorCode = errorCode,
        ErrorMessage = errorMessage
    };
}

/// <summary>
/// Truthful runtime diagnostics for Windows lock-screen integration readiness.
/// Never claims "Windows Unlock Ready" without a validated, supported Windows authentication mechanism.
/// </summary>
public sealed record WindowsIntegrationStatusSnapshot
{
    public required string WindowsAuthenticationIntegration { get; init; }
    public required string BackgroundServiceStatus { get; init; }
    public required string CredentialProviderStatus { get; init; }
    public required string AuthenticationCompatibility { get; init; }
    public required string RecoveryReadiness { get; init; }

    public string WindowsEdition { get; init; } = string.Empty;
    public string AccountContext { get; init; } = string.Empty;
    public bool IsDomainOrEntraJoined { get; init; }
    public bool LsaRunAsPplEnabled { get; init; }
    public int StandardCredentialProviderCount { get; init; }
    public bool PrototypeRegisteredOnHost { get; init; }
    public bool PrototypeBinaryBuilt { get; init; }
    public bool BackgroundServiceReachable { get; init; }
    public bool BackgroundServiceOwnsConnection { get; init; }
    public bool IsolatedTestVmAvailable { get; init; }

    /// <summary>
    /// Always false in Phase 07 because passwordless unlock for standalone local/consumer MSA accounts
    /// without storing passwords/PINs is unsupported on Windows 11 and the prototype is unregistered.
    /// </summary>
    public bool WindowsUnlockReady => false;
}
