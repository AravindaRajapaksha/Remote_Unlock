using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Infrastructure.System;

/// <summary>
/// Low-level result returned by a single Win32 WTS console session state probe.
/// </summary>
public sealed record WtsSessionProbeResult
{
    public required bool QuerySucceeded { get; init; }
    public int? ActiveConsoleSessionId { get; init; }
    public int? ConnectState { get; init; }
    public int? SessionFlags { get; init; }
    public string Source { get; init; } = "WTSSessionInfoEx";
}

/// <summary>
/// Detects Windows session lock, unlock, disconnected, and unknown states using documented
/// Win32 Terminal Services APIs (<c>WTSGetActiveConsoleSessionId</c> +
/// <c>WTSQuerySessionInformationW(WTSSessionInfoEx)</c>) and real-time Windows Service
/// <c>OnSessionChange</c> notifications.
///
/// <para>
/// Verified Windows 11 x64 <c>WTSINFOEXW</c> binary layout:
/// - Offset 0  : <c>DWORD Level</c> (1)
/// - Offset 4  : 4-byte alignment padding for 8-byte aligned <c>WTSINFOEX_LEVEL1_W</c>
/// - Offset 8  : <c>ULONG SessionId</c>
/// - Offset 12 : <c>WTS_CONNECTSTATE_CLASS SessionState</c> (0=Active, 4=Disconnected, 8=Down, 9=Init)
/// - Offset 16 : <c>LONG SessionFlags</c> (0=WTS_SESSIONSTATE_LOCK, 1=WTS_SESSIONSTATE_UNLOCK, -1=UNKNOWN)
/// </para>
/// </summary>
public sealed class WindowsSessionStateMonitor : IWindowsSessionStateMonitor
{
    private const uint NoActiveConsoleSession = 0xFFFFFFFF;
    private const int WtsInfoClassSessionInfoEx = 25;

    // Documented WTS_CONNECTSTATE_CLASS values (WtsApi32.h)
    public const int WtsConnectStateActive = 0;
    public const int WtsConnectStateConnected = 1;
    public const int WtsConnectStateDisconnected = 4;
    public const int WtsConnectStateDown = 8;
    public const int WtsConnectStateInit = 9;

    // Documented Windows 8/10/11 WTSINFOEX_LEVEL1_W.SessionFlags values (WtsApi32.h)
    public const int WtsSessionFlagsLocked = 0;
    public const int WtsSessionFlagsUnlocked = 1;
    public const int WtsSessionFlagsUnknown = -1;

    private readonly IClock _clock;
    private readonly Func<WtsSessionProbeResult> _probeFunc;
    private readonly TimeSpan _pollInterval;
    private readonly ILogger<WindowsSessionStateMonitor>? _logger;
    private readonly object _gate = new();

    private Timer? _pollTimer;
    private WindowsSessionStateSnapshot _currentState;
    private bool _started;
    private bool _disposed;

    public WindowsSessionStateMonitor(
        IClock clock,
        ILogger<WindowsSessionStateMonitor>? logger = null)
        : this(clock, ProbeWin32ConsoleSession, TimeSpan.FromMilliseconds(1500), logger)
    {
    }

    /// <summary>
    /// Testable constructor allowing deterministic simulation of Win32 WTS states without P/Invoke.
    /// </summary>
    public WindowsSessionStateMonitor(
        IClock clock,
        Func<WtsSessionProbeResult> probeFunc,
        TimeSpan pollInterval,
        ILogger<WindowsSessionStateMonitor>? logger = null)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _probeFunc = probeFunc ?? throw new ArgumentNullException(nameof(probeFunc));
        _pollInterval = pollInterval < TimeSpan.FromMilliseconds(100)
            ? TimeSpan.FromMilliseconds(100)
            : pollInterval;
        _logger = logger;

        IsRunningInWindowsServiceSession = SafeGetCurrentSessionId() == 0;
        _currentState = EvaluateProbe(_probeFunc(), IsRunningInWindowsServiceSession, _clock.UtcNow);
    }

    public event EventHandler<WindowsSessionStateSnapshot>? SessionStateChanged;

    public bool IsRunningInWindowsServiceSession { get; }

    public WindowsSessionStateSnapshot CurrentState
    {
        get
        {
            lock (_gate)
            {
                return _currentState;
            }
        }
    }

    public void Start()
    {
        lock (_gate)
        {
            if (_disposed || _started)
            {
                return;
            }
            _started = true;
            _pollTimer = new Timer(OnPollTimerTick, null, _pollInterval, _pollInterval);
        }

        RefreshNow();
        _logger?.LogInformation(
            "Windows session state monitor started (InitialState={State}, ActiveConsoleSessionId={SessionId}, SessionZero={SessionZero}).",
            CurrentState.WireState,
            CurrentState.ActiveConsoleSessionId?.ToString() ?? "none",
            IsRunningInWindowsServiceSession);
    }

    public void Stop()
    {
        Timer? toDispose;
        lock (_gate)
        {
            _started = false;
            toDispose = _pollTimer;
            _pollTimer = null;
        }
        toDispose?.Dispose();
    }

    public WindowsSessionStateSnapshot RefreshNow()
    {
        WtsSessionProbeResult probe;
        try
        {
            probe = _probeFunc();
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Win32 WTS session probe threw an exception; reporting Unknown.");
            probe = new WtsSessionProbeResult { QuerySucceeded = false, Source = "WTSSessionInfoEx.Error" };
        }

        var next = EvaluateProbe(probe, IsRunningInWindowsServiceSession, _clock.UtcNow);
        return ApplyTransition(next);
    }

    public void NotifySessionEvent(
        WindowsSessionLockState reportedState,
        int? sessionId = null,
        string source = "SessionChangeEvent")
    {
        var next = new WindowsSessionStateSnapshot
        {
            State = reportedState,
            ActiveConsoleSessionId = sessionId ?? CurrentState.ActiveConsoleSessionId,
            IsServiceRunningInSessionZero = IsRunningInWindowsServiceSession,
            Source = string.IsNullOrWhiteSpace(source) ? "SessionChangeEvent" : source,
            ObservedAtUtc = _clock.UtcNow
        };
        ApplyTransition(next);
    }

    /// <summary>
    /// Pure classification function converting a WTS probe into a canonical
    /// <see cref="WindowsSessionStateSnapshot"/>. Exposed internally for deterministic testing.
    /// </summary>
    public static WindowsSessionStateSnapshot EvaluateProbe(
        WtsSessionProbeResult probe,
        bool isSessionZero,
        DateTimeOffset observedAtUtc)
    {
        if (!probe.QuerySucceeded)
        {
            return new WindowsSessionStateSnapshot
            {
                State = WindowsSessionLockState.Unknown,
                ActiveConsoleSessionId = probe.ActiveConsoleSessionId,
                IsServiceRunningInSessionZero = isSessionZero,
                Source = probe.Source,
                ObservedAtUtc = observedAtUtc
            };
        }

        if (probe.ActiveConsoleSessionId is null || probe.ActiveConsoleSessionId.Value < 0)
        {
            return new WindowsSessionStateSnapshot
            {
                State = WindowsSessionLockState.Disconnected,
                ActiveConsoleSessionId = null,
                IsServiceRunningInSessionZero = isSessionZero,
                Source = probe.Source,
                ObservedAtUtc = observedAtUtc
            };
        }

        if (probe.ConnectState is WtsConnectStateDisconnected or WtsConnectStateDown or WtsConnectStateInit)
        {
            return new WindowsSessionStateSnapshot
            {
                State = WindowsSessionLockState.Disconnected,
                ActiveConsoleSessionId = probe.ActiveConsoleSessionId,
                IsServiceRunningInSessionZero = isSessionZero,
                Source = probe.Source,
                ObservedAtUtc = observedAtUtc
            };
        }

        WindowsSessionLockState lockState = probe.SessionFlags switch
        {
            WtsSessionFlagsLocked => WindowsSessionLockState.Locked,
            WtsSessionFlagsUnlocked => WindowsSessionLockState.Unlocked,
            _ => WindowsSessionLockState.Unknown
        };

        return new WindowsSessionStateSnapshot
        {
            State = lockState,
            ActiveConsoleSessionId = probe.ActiveConsoleSessionId,
            IsServiceRunningInSessionZero = isSessionZero,
            Source = probe.Source,
            ObservedAtUtc = observedAtUtc
        };
    }

    private WindowsSessionStateSnapshot ApplyTransition(WindowsSessionStateSnapshot candidate)
    {
        bool changed;
        WindowsSessionStateSnapshot previous;
        lock (_gate)
        {
            previous = _currentState;
            changed = previous.State != candidate.State ||
                      previous.ActiveConsoleSessionId != candidate.ActiveConsoleSessionId;
            if (changed)
            {
                _currentState = candidate;
            }
            else
            {
                return _currentState;
            }
        }

        _logger?.LogInformation(
            "Windows session state transition: {Previous} -> {Current} (ConsoleSessionId={SessionId}, Source={Source}).",
            previous.WireState,
            candidate.WireState,
            candidate.ActiveConsoleSessionId?.ToString() ?? "none",
            candidate.Source);

        SessionStateChanged?.Invoke(this, candidate);
        return candidate;
    }

    private void OnPollTimerTick(object? _)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            RefreshNow();
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Non-fatal error polling Windows session state.");
        }
    }

    private static WtsSessionProbeResult ProbeWin32ConsoleSession()
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WtsSessionProbeResult { QuerySucceeded = false, Source = "NonWindows" };
        }

        uint activeSession = WTSGetActiveConsoleSessionId();
        if (activeSession == NoActiveConsoleSession)
        {
            return new WtsSessionProbeResult
            {
                QuerySucceeded = true,
                ActiveConsoleSessionId = null,
                ConnectState = WtsConnectStateDisconnected,
                SessionFlags = WtsSessionFlagsUnknown,
                Source = "WTSGetActiveConsoleSessionId"
            };
        }

        int sessionId = unchecked((int)activeSession);
        if (!WTSQuerySessionInformationW(
                IntPtr.Zero,
                sessionId,
                WtsInfoClassSessionInfoEx,
                out IntPtr buffer,
                out int bytesReturned) ||
            buffer == IntPtr.Zero)
        {
            return new WtsSessionProbeResult
            {
                QuerySucceeded = false,
                ActiveConsoleSessionId = sessionId,
                Source = "WTSSessionInfoEx.QueryFailed"
            };
        }

        try
        {
            if (bytesReturned < 20)
            {
                return new WtsSessionProbeResult
                {
                    QuerySucceeded = false,
                    ActiveConsoleSessionId = sessionId,
                    Source = "WTSSessionInfoEx.ShortBuffer"
                };
            }

            int level = Marshal.ReadInt32(buffer, 0);
            if (level != 1)
            {
                return new WtsSessionProbeResult
                {
                    QuerySucceeded = false,
                    ActiveConsoleSessionId = sessionId,
                    Source = $"WTSSessionInfoEx.UnsupportedLevel({level})"
                };
            }

            // Verified x64/x86 natural alignment: Level (0..3), pad (4..7), SessionId (8..11),
            // SessionState (12..15), SessionFlags (16..19).
            int queriedSessionId = Marshal.ReadInt32(buffer, 8);
            int connectState = Marshal.ReadInt32(buffer, 12);
            int sessionFlags = Marshal.ReadInt32(buffer, 16);

            return new WtsSessionProbeResult
            {
                QuerySucceeded = true,
                ActiveConsoleSessionId = queriedSessionId >= 0 ? queriedSessionId : sessionId,
                ConnectState = connectState,
                SessionFlags = sessionFlags,
                Source = "WTSSessionInfoEx"
            };
        }
        finally
        {
            WTSFreeMemory(buffer);
        }
    }

    private static int SafeGetCurrentSessionId()
    {
        try
        {
            return Process.GetCurrentProcess().SessionId;
        }
        catch
        {
            return -1;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
        }

        Stop();
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQuerySessionInformationW(
        IntPtr hServer,
        int sessionId,
        int wtsInfoClass,
        out IntPtr ppBuffer,
        out int pBytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pointer);
}
