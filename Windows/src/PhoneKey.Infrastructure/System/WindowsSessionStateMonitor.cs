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

    // Documented Win32 WM_WTSSESSION_CHANGE constants (WinUser.h / WtsApi32.h)
    private const uint WmClose = 0x0010;
    private const uint WmDestroy = 0x0002;
    private const uint WmWtsSessionChange = 0x02B1;
    private const int NotifyForAllSessions = 1;
    private const int WtsConsoleConnect = 0x1;
    private const int WtsConsoleDisconnect = 0x2;
    private const int WtsRemoteDisconnect = 0x4;
    private const int WtsSessionLock = 0x7;
    private const int WtsSessionUnlock = 0x8;

    private readonly IClock _clock;
    private readonly Func<WtsSessionProbeResult> _probeFunc;
    private readonly TimeSpan _pollInterval;
    private readonly bool _enableNativeSessionEvents;
    private readonly ILogger<WindowsSessionStateMonitor>? _logger;
    private readonly object _gate = new();

    private Timer? _pollTimer;
    private WindowsSessionStateSnapshot _currentState;
    private WindowsSessionLockState? _authoritativeEventOverride;
    private int? _authoritativeEventSessionId;
    private Thread? _wtsMessageThread;
    private IntPtr _wtsMessageHwnd;
    private WndProcDelegate? _wndProcDelegate;
    private bool _started;
    private bool _disposed;

    public WindowsSessionStateMonitor(
        IClock clock,
        ILogger<WindowsSessionStateMonitor>? logger = null)
        : this(clock, ProbeWin32ConsoleSession, TimeSpan.FromMilliseconds(1500), logger, enableNativeSessionEvents: true)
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
        : this(clock, probeFunc, pollInterval, logger, enableNativeSessionEvents: false)
    {
    }

    private WindowsSessionStateMonitor(
        IClock clock,
        Func<WtsSessionProbeResult> probeFunc,
        TimeSpan pollInterval,
        ILogger<WindowsSessionStateMonitor>? logger,
        bool enableNativeSessionEvents)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _probeFunc = probeFunc ?? throw new ArgumentNullException(nameof(probeFunc));
        _pollInterval = pollInterval < TimeSpan.FromMilliseconds(100)
            ? TimeSpan.FromMilliseconds(100)
            : pollInterval;
        _enableNativeSessionEvents = enableNativeSessionEvents;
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
        bool startNativeListener;
        lock (_gate)
        {
            if (_disposed || _started)
            {
                return;
            }
            _started = true;
            _pollTimer = new Timer(OnPollTimerTick, null, _pollInterval, _pollInterval);
            startNativeListener = _enableNativeSessionEvents && OperatingSystem.IsWindows() && !IsRunningInWindowsServiceSession;
        }

        if (startNativeListener)
        {
            StartWtsSessionNotificationThread();
        }

        RefreshNow();
        _logger?.LogInformation(
            "Windows session state monitor started (InitialState={State}, ActiveConsoleSessionId={SessionId}, SessionZero={SessionZero}, NativeWtsEvents={NativeEvents}).",
            CurrentState.WireState,
            CurrentState.ActiveConsoleSessionId?.ToString() ?? "none",
            IsRunningInWindowsServiceSession,
            startNativeListener);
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
        StopWtsSessionNotificationThread();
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

        // Preserve authoritative real-time OS lock notifications (WTS_SESSION_LOCK via
        // WTSRegisterSessionNotification in Console mode or ServiceBase.OnSessionChange in Session 0)
        // when WTSSessionInfoEx returns stale SessionFlags=1 on Windows 11. Never rely on
        // OpenInputDesktop/Secure Desktop heuristics because UAC prompts switch desktops without locking.
        lock (_gate)
        {
            if (_authoritativeEventOverride == WindowsSessionLockState.Locked)
            {
                bool consoleSwitchedToDifferentSession =
                    _authoritativeEventSessionId.HasValue &&
                    next.ActiveConsoleSessionId.HasValue &&
                    next.ActiveConsoleSessionId.Value != _authoritativeEventSessionId.Value;

                if (next.State == WindowsSessionLockState.Disconnected || consoleSwitchedToDifferentSession)
                {
                    _authoritativeEventOverride = null;
                    _authoritativeEventSessionId = null;
                }
                else if (next.State == WindowsSessionLockState.Unlocked)
                {
                    next = next with
                    {
                        State = WindowsSessionLockState.Locked,
                        ActiveConsoleSessionId = _authoritativeEventSessionId ?? next.ActiveConsoleSessionId,
                        Source = "WTSRegisterSessionNotification.Held"
                    };
                }
            }
        }

        return ApplyTransition(next);
    }

    public void NotifySessionEvent(
        WindowsSessionLockState reportedState,
        int? sessionId = null,
        string source = "SessionChangeEvent")
    {
        lock (_gate)
        {
            if (reportedState == WindowsSessionLockState.Locked)
            {
                _authoritativeEventOverride = WindowsSessionLockState.Locked;
                _authoritativeEventSessionId = sessionId ?? _currentState.ActiveConsoleSessionId;
            }
            else if (reportedState is WindowsSessionLockState.Unlocked or WindowsSessionLockState.Disconnected)
            {
                _authoritativeEventOverride = null;
                _authoritativeEventSessionId = null;
            }
        }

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
            int effectiveSessionId = queriedSessionId >= 0 ? queriedSessionId : sessionId;

            return new WtsSessionProbeResult
            {
                QuerySucceeded = true,
                ActiveConsoleSessionId = effectiveSessionId,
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

    private void StartWtsSessionNotificationThread()
    {
        lock (_gate)
        {
            if (_wtsMessageThread is not null)
            {
                return;
            }
            _wndProcDelegate = WtsMessageWindowProc;
            _wtsMessageThread = new Thread(RunWtsMessageLoop)
            {
                Name = "PhoneKey.WtsSessionListener",
                IsBackground = true
            };
            _wtsMessageThread.Start();
        }
    }

    private void StopWtsSessionNotificationThread()
    {
        IntPtr hwnd;
        Thread? thread;
        lock (_gate)
        {
            hwnd = _wtsMessageHwnd;
            thread = _wtsMessageThread;
            _wtsMessageThread = null;
        }

        if (hwnd != IntPtr.Zero)
        {
            try { PostMessageW(hwnd, WmClose, IntPtr.Zero, IntPtr.Zero); } catch { /* ignore */ }
        }
        if (thread is not null && thread.IsAlive)
        {
            try { thread.Join(500); } catch { /* ignore */ }
        }
    }

    private void RunWtsMessageLoop()
    {
        string className = $"PhoneKeySessionMonitor_{Environment.ProcessId}_{Guid.NewGuid():N}";
        IntPtr hInstance = GetModuleHandleW(null);
        IntPtr hwnd = IntPtr.Zero;
        bool registeredWts = false;

        try
        {
            var wc = new WndClassExW
            {
                cbSize = (uint)Marshal.SizeOf<WndClassExW>(),
                lpfnWndProc = Marshal.GetFunctionPointerForDelegate(_wndProcDelegate!),
                hInstance = hInstance,
                lpszClassName = className
            };

            ushort atom = RegisterClassExW(ref wc);
            if (atom == 0)
            {
                _logger?.LogDebug("RegisterClassExW failed for WTS session listener (Win32={Err}).", Marshal.GetLastWin32Error());
                return;
            }

            // HWND_MESSAGE = -3 creates a lightweight message-only window with zero visible UI
            hwnd = CreateWindowExW(0, className, string.Empty, 0, 0, 0, 0, 0, new IntPtr(-3), IntPtr.Zero, hInstance, IntPtr.Zero);
            if (hwnd == IntPtr.Zero)
            {
                _logger?.LogDebug("CreateWindowExW failed for WTS session listener (Win32={Err}).", Marshal.GetLastWin32Error());
                return;
            }

            lock (_gate)
            {
                _wtsMessageHwnd = hwnd;
            }

            registeredWts = WTSRegisterSessionNotification(hwnd, NotifyForAllSessions);
            if (!registeredWts)
            {
                _logger?.LogDebug("WTSRegisterSessionNotification failed (Win32={Err}); relying on polling/InputDesktop.", Marshal.GetLastWin32Error());
                DestroyWindow(hwnd);
                return;
            }

            _logger?.LogInformation("Native Win32 WTSRegisterSessionNotification listener active (Console SessionId={SessionId}).", SafeGetCurrentSessionId());

            while (GetMessageW(out Win32Msg msg, IntPtr.Zero, 0, 0) > 0)
            {
                TranslateMessage(ref msg);
                DispatchMessageW(ref msg);
            }
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Non-fatal error in Win32 WTS session notification listener.");
        }
        finally
        {
            if (registeredWts && hwnd != IntPtr.Zero)
            {
                try { WTSUnRegisterSessionNotification(hwnd); } catch { /* ignore */ }
            }
            lock (_gate)
            {
                if (_wtsMessageHwnd == hwnd)
                {
                    _wtsMessageHwnd = IntPtr.Zero;
                }
            }
            try { UnregisterClassW(className, hInstance); } catch { /* ignore */ }
        }
    }

    private IntPtr WtsMessageWindowProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
    {
        if (msg == WmWtsSessionChange)
        {
            int reason = wParam.ToInt32();
            int sessionId = lParam.ToInt32();
            switch (reason)
            {
                case WtsSessionLock:
                    NotifySessionEvent(WindowsSessionLockState.Locked, sessionId, "WTSRegisterSessionNotification(SessionLock)");
                    break;
                case WtsSessionUnlock:
                    NotifySessionEvent(WindowsSessionLockState.Unlocked, sessionId, "WTSRegisterSessionNotification(SessionUnlock)");
                    break;
                case WtsConsoleDisconnect:
                case WtsRemoteDisconnect:
                    NotifySessionEvent(WindowsSessionLockState.Disconnected, sessionId, "WTSRegisterSessionNotification(Disconnect)");
                    break;
                case WtsConsoleConnect:
                    lock (_gate)
                    {
                        _authoritativeEventOverride = null;
                        _authoritativeEventSessionId = null;
                    }
                    RefreshNow();
                    break;
            }
            return IntPtr.Zero;
        }

        if (msg == WmClose)
        {
            DestroyWindow(hwnd);
            return IntPtr.Zero;
        }

        if (msg == WmDestroy)
        {
            PostQuitMessage(0);
            return IntPtr.Zero;
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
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

    private delegate IntPtr WndProcDelegate(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WndClassExW
    {
        public uint cbSize;
        public uint style;
        public IntPtr lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public IntPtr hInstance;
        public IntPtr hIcon;
        public IntPtr hCursor;
        public IntPtr hbrBackground;
        public string? lpszMenuName;
        public string lpszClassName;
        public IntPtr hIconSm;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Msg
    {
        public IntPtr hwnd;
        public uint message;
        public IntPtr wParam;
        public IntPtr lParam;
        public uint time;
        public int ptX;
        public int ptY;
    }

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string? lpModuleName);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSQuerySessionInformationW(
        IntPtr hServer,
        int sessionId,
        int wtsInfoClass,
        out IntPtr ppBuffer,
        out int pBytesReturned);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr pointer);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSRegisterSessionNotification(IntPtr hWnd, int dwFlags);

    [DllImport("wtsapi32.dll", SetLastError = true)]
    private static extern bool WTSUnRegisterSessionNotification(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ushort RegisterClassExW([In] ref WndClassExW lpwcx);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool UnregisterClassW(string lpClassName, IntPtr hInstance);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateWindowExW(
        uint dwExStyle, string lpClassName, string lpWindowName, uint dwStyle,
        int x, int y, int nWidth, int nHeight, IntPtr hWndParent, IntPtr hMenu,
        IntPtr hInstance, IntPtr lpParam);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyWindow(IntPtr hWnd);

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern void PostQuitMessage(int nExitCode);

    [DllImport("user32.dll")]
    private static extern int GetMessageW(out Win32Msg lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll")]
    private static extern bool TranslateMessage([In] ref Win32Msg lpMsg);

    [DllImport("user32.dll")]
    private static extern IntPtr DispatchMessageW([In] ref Win32Msg lpMsg);

    [DllImport("user32.dll")]
    private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
}
