using System.Runtime.Versioning;
using System.ServiceProcess;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Service.Hosting;

/// <summary>
/// Custom <see cref="WindowsServiceLifetime"/> enabling real-time Win32 SCM
/// <c>SERVICE_CONTROL_SESSIONCHANGE</c> delivery (<see cref="ServiceBase.OnSessionChange"/>)
/// so <c>PhoneKeyBackgroundService</c> detects Win + L lock, unlock, and console disconnect
/// immediately even when hosted in Windows Session 0.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PhoneKeyWindowsServiceLifetime : WindowsServiceLifetime
{
    private readonly IWindowsSessionStateMonitor _sessionMonitor;
    private readonly ILogger<PhoneKeyWindowsServiceLifetime> _logger;

    public PhoneKeyWindowsServiceLifetime(
        IHostEnvironment environment,
        IHostApplicationLifetime applicationLifetime,
        ILoggerFactory loggerFactory,
        IOptions<HostOptions> optionsAccessor,
        IOptions<WindowsServiceLifetimeOptions> windowsServiceOptionsAccessor,
        IWindowsSessionStateMonitor sessionMonitor)
        : base(environment, applicationLifetime, loggerFactory, optionsAccessor, windowsServiceOptionsAccessor)
    {
        _sessionMonitor = sessionMonitor ?? throw new ArgumentNullException(nameof(sessionMonitor));
        _logger = loggerFactory.CreateLogger<PhoneKeyWindowsServiceLifetime>();
        CanHandleSessionChangeEvent = true;
    }

    protected override void OnSessionChange(SessionChangeDescription changeDescription)
    {
        base.OnSessionChange(changeDescription);

        // ConsoleConnect can occur while the Windows sign-in/lock screen is still active
        // (e.g., Fast User Switching or monitor/console reconnect). Query authoritative WTS state
        // rather than blindly marking the session Unlocked.
        if (changeDescription.Reason == SessionChangeReason.ConsoleConnect)
        {
            var refreshed = _sessionMonitor.RefreshNow();
            _logger.LogInformation(
                "Windows SCM OnSessionChange received: Reason=ConsoleConnect, SessionId={SessionId} -> refreshed WTS state {State}.",
                changeDescription.SessionId,
                refreshed.State);
            return;
        }

        WindowsSessionLockState? mapped = changeDescription.Reason switch
        {
            SessionChangeReason.SessionLock => WindowsSessionLockState.Locked,
            SessionChangeReason.SessionUnlock => WindowsSessionLockState.Unlocked,
            SessionChangeReason.SessionLogon => WindowsSessionLockState.Unlocked,
            SessionChangeReason.ConsoleDisconnect => WindowsSessionLockState.Disconnected,
            SessionChangeReason.SessionLogoff => WindowsSessionLockState.Disconnected,
            _ => null
        };

        if (mapped.HasValue)
        {
            _logger.LogInformation(
                "Windows SCM OnSessionChange received: Reason={Reason}, SessionId={SessionId} -> {State}.",
                changeDescription.Reason,
                changeDescription.SessionId,
                mapped.Value);

            _sessionMonitor.NotifySessionEvent(
                mapped.Value,
                changeDescription.SessionId,
                $"ServiceBase.OnSessionChange({changeDescription.Reason})");
        }
    }
}
