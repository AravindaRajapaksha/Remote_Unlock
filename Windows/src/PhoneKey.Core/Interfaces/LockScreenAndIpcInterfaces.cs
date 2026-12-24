using PhoneKey.Core.Models;

namespace PhoneKey.Core.Interfaces;

/// <summary>
/// Evaluates whether a local Named Pipe caller is authorized to execute a specific IPC command.
/// Enforces least-privilege access control and prevents untrusted local processes from
/// impersonating authentication clients.
/// </summary>
public interface IIpcCallerAuthorizer
{
    IpcAuthorizationResult Authorize(IpcCallerIdentity caller, string command);
}

/// <summary>
/// Processes strictly validated, session-bound IPC requests for <c>PhoneKey.Service</c>
/// independently of the WPF desktop application.
/// </summary>
public interface IBackgroundAuthenticationCoordinator
{
    Task<IpcResponseEnvelope> HandleRequestAsync(
        IpcRequestEnvelope request,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken = default);

    Task<IpcResponseEnvelope> HandleRawJsonRequestAsync(
        string rawRequestJson,
        IpcCallerIdentity caller,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Bounded asynchronous client for communicating with <c>PhoneKey.Service</c> over the
/// ACL-hardened local Named Pipe (<c>\\.\pipe\PhoneKey.AuthService.v1</c>).
/// </summary>
public interface ISecureIpcClient
{
    Task<IpcResponseEnvelope?> SendAsync(
        IpcRequestEnvelope request,
        int timeoutMs = 1500,
        CancellationToken cancellationToken = default);

    Task<IpcServiceStatusPayload?> TryGetServiceStatusAsync(
        int timeoutMs = 500,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// Authoritative Desktop-to-Background-Service integration bridge (Phase 07C).
///
/// <para>
/// Automatically selects between <see cref="PhoneKeyOperatingMode.BackgroundServiceMode"/>
/// (when <c>PhoneKey.Service</c> is reachable over ACL-hardened IPC and owns or manages the relay)
/// and <see cref="PhoneKeyOperatingMode.DesktopMode"/> (when the service is stopped/unavailable).
/// Routes live fingerprint authentication requests and cancellations transparently through IPC in
/// Background Service Mode without ever creating a competing relay WebSocket.
/// </para>
/// </summary>
public interface IDesktopServiceBridge : IDisposable
{
    event EventHandler<EffectiveRelayState>? StateChanged;

    EffectiveRelayState CurrentState { get; }
    bool HasActiveRemoteAuthentication { get; }

    void StartMonitoring();
    void StopMonitoring();

    Task<EffectiveRelayState> RefreshAsync(CancellationToken cancellationToken = default);

    Task<RemoteAuthWorkflowSnapshot> RequestFingerprintAuthenticationAsync(
        string targetDeviceId,
        AuthenticationPurpose purpose = AuthenticationPurpose.WorkstationUnlock,
        CancellationToken cancellationToken = default);

    Task<bool> CancelActiveAuthenticationAsync(
        string? reason = null,
        CancellationToken cancellationToken = default);

    Task<bool> CheckAndExpireActiveAuthenticationAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Dynamically inspects host Windows 11 account compatibility, LSA protection, standard sign-in
/// providers, background service IPC health, and unregistered prototype safety status.
/// </summary>
public interface IWindowsIntegrationDiagnosticsService
{
    Task<WindowsIntegrationStatusSnapshot> GetIntegrationStatusAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Monitors the Windows interactive console session lock/unlock/disconnect state using
/// documented Windows Terminal Services APIs (<c>WTSQuerySessionInformation(WTSSessionInfoEx)</c>)
/// and Windows Service <c>OnSessionChange</c> events.
/// </summary>
public interface IWindowsSessionStateMonitor : IDisposable
{
    event EventHandler<WindowsSessionStateSnapshot>? SessionStateChanged;

    WindowsSessionStateSnapshot CurrentState { get; }
    bool IsRunningInWindowsServiceSession { get; }

    WindowsSessionStateSnapshot RefreshNow();

    void NotifySessionEvent(
        WindowsSessionLockState reportedState,
        int? sessionId = null,
        string source = "SessionChangeEvent");

    void Start();
    void Stop();
}
