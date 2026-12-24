using System.Diagnostics;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Service.Workers;

/// <summary>
/// Long-running background worker coordinating single-owner authenticated WebSocket relay
/// connectivity, bounded automatic reconnection, challenge lifecycle maintenance,
/// trusted-device HMAC integrity verification, and optional BLE monitoring.
///
/// <para>
/// Ownership policy (Phase 07B):
/// - Uses <see cref="IConnectionOwnershipCoordinator"/> (OS exclusive lock) so only ONE PhoneKey
///   process (either <c>PhoneKey.Service</c> or <c>PhoneKey.App</c>, never duplicates) owns the
///   active backend WebSocket session at any moment.
/// - Whenever NO other process holds ownership, <c>PhoneKey.Service</c> acquires exclusive
///   ownership (<c>Owner=True</c>), loads the existing Windows device identity, authenticates a
///   short-lived session via ECDSA P-256 Proof-of-Possession, and establishes the authenticated
///   WebSocket relay connection independently of the WPF desktop application.
/// - If another process already owns the connection (e.g., an active Desktop App or an already-running
///   first service instance), this worker remains strictly in standby (<c>Owner=False</c>,
///   <c>WebSocketAuthenticated=False</c>) and retries acquisition with bounded backoff so it can
///   seamlessly take over once the previous owner disconnects or exits.
/// - On shutdown, disconnects cleanly and unconditionally releases exclusive ownership.
/// </para>
/// </summary>
public sealed class PhoneKeyBackgroundWorker : BackgroundService
{
    private readonly ILogger<PhoneKeyBackgroundWorker> _logger;
    private readonly ISystemInfoProvider _systemInfo;
    private readonly IBluetoothScanner _scanner;
    private readonly ITrustedDeviceStore _deviceStore;
    private readonly ISettingsStore _settingsStore;
    private readonly ChallengeManager _challengeManager;
    private readonly IActivityHistoryStore _activityHistory;
    private readonly IInternetConnectionManager _internetManager;
    private readonly IConnectionOwnershipCoordinator _ownershipCoordinator;
    private readonly IWindowsSessionStateMonitor? _sessionStateMonitor;
    private readonly ReconnectBackoffPolicy _retryPolicy = new(
        baseDelay: TimeSpan.FromSeconds(2),
        maxDelay: TimeSpan.FromSeconds(30),
        jitterRatio: 0.2);

    private int _retryAttempt;

    public PhoneKeyBackgroundWorker(
        ILogger<PhoneKeyBackgroundWorker> logger,
        ISystemInfoProvider systemInfo,
        IBluetoothScanner scanner,
        ITrustedDeviceStore deviceStore,
        ISettingsStore settingsStore,
        ChallengeManager challengeManager,
        IActivityHistoryStore activityHistory,
        IInternetConnectionManager internetManager,
        IConnectionOwnershipCoordinator ownershipCoordinator,
        IWindowsSessionStateMonitor? sessionStateMonitor = null)
    {
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _systemInfo = systemInfo ?? throw new ArgumentNullException(nameof(systemInfo));
        _scanner = scanner ?? throw new ArgumentNullException(nameof(scanner));
        _deviceStore = deviceStore ?? throw new ArgumentNullException(nameof(deviceStore));
        _settingsStore = settingsStore ?? throw new ArgumentNullException(nameof(settingsStore));
        _challengeManager = challengeManager ?? throw new ArgumentNullException(nameof(challengeManager));
        _activityHistory = activityHistory ?? throw new ArgumentNullException(nameof(activityHistory));
        _internetManager = internetManager ?? throw new ArgumentNullException(nameof(internetManager));
        _ownershipCoordinator = ownershipCoordinator ?? throw new ArgumentNullException(nameof(ownershipCoordinator));
        _sessionStateMonitor = sessionStateMonitor;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var sys = _systemInfo.GetSystemInfo();
        int sessionId = Process.GetCurrentProcess().SessionId;

        _logger.LogInformation(
            "PhoneKey Background Service started (v{Version}, Host={Computer}, PID={Pid}, SessionId={SessionId}).",
            sys.ApplicationVersion, sys.ComputerName, Environment.ProcessId, sessionId);

        if (sessionId == 0)
        {
            _logger.LogWarning(
                "Running in Windows Session 0. Internet HTTPS/WSS transport operates normally, while WinRT Bluetooth APIs " +
                "have restricted radio visibility in Session 0.");
        }

        _logger.LogInformation("Windows unlock integration status: NOT IMPLEMENTED (windowsUnlockAuthority=false; credential bypass strictly prohibited).");

        _sessionStateMonitor?.Start();
        var initialSession = _sessionStateMonitor?.CurrentState;
        if (initialSession is not null)
        {
            _logger.LogInformation(
                "Windows session monitor active | State={SessionState} | ConsoleSessionId={ConsoleId} | Source={Source}",
                initialSession.WireState,
                initialSession.ActiveConsoleSessionId?.ToString() ?? "none",
                initialSession.Source);
        }

        try
        {
            await _activityHistory.RecordAsync(
                ActivityCategory.System,
                ActivityOutcome.Info,
                "Background Service Started",
                $"PhoneKey worker started on {sys.ComputerName} (PID={Environment.ProcessId}, Session={sessionId}).",
                null,
                stoppingToken);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogDebug(ex, "Non-fatal error recording background service start activity.");
        }

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                TimeSpan nextDelay = TimeSpan.FromSeconds(30);

                try
                {
                    nextDelay = await RunSingleCycleAsync(stoppingToken);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _retryAttempt++;
                    nextDelay = _retryPolicy.ComputeDelay(_retryAttempt);
                    _logger.LogError(
                        ex,
                        "Unhandled exception inside PhoneKeyBackgroundWorker cycle; retrying safely in {DelaySeconds:F1}s.",
                        nextDelay.TotalSeconds);
                }

                try
                {
                    await Task.Delay(nextDelay, stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        finally
        {
            _logger.LogInformation("PhoneKey Background Service shutting down; disconnecting relay and releasing exclusive ownership...");
            try
            {
                _sessionStateMonitor?.Stop();
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Non-fatal error stopping Windows session state monitor on shutdown.");
            }
            try
            {
                await _internetManager.DisconnectAsync(CancellationToken.None);
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Error during graceful Internet relay disconnect on shutdown.");
            }

            // Guaranteed fail-safe ownership release even if DisconnectAsync threw or was bypassed
            _ownershipCoordinator.ReleaseOwnership();

            try
            {
                await _scanner.StopScanAsync(CancellationToken.None);
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "Optional BLE scanner stop on shutdown skipped.");
            }

            _logger.LogInformation(
                "PhoneKey Background Service stopped cleanly (Owner={Owner}, WebSocketAuthenticated={WsAuth}).",
                _ownershipCoordinator.HasOwnership,
                _internetManager.CurrentSnapshot.IsWebSocketAuthenticated);
        }
    }

    /// <summary>
    /// Executes one maintenance, ownership-acquisition, and heartbeat cycle.
    /// Exposed internally for deterministic lifecycle &amp; ownership unit testing.
    /// </summary>
    internal async Task<TimeSpan> RunSingleCycleAsync(CancellationToken stoppingToken)
    {
        int purged = _challengeManager.PurgeExpiredChallenges();
        if (purged > 0)
        {
            _logger.LogDebug("Purged {Count} expired authentication challenge slot(s).", purged);
        }

        bool storeOk = await _deviceStore.VerifyStoreIntegrityAsync(stoppingToken);
        if (!storeOk)
        {
            _logger.LogError(
                "Trusted device store HMAC integrity verification FAILED. Refusing to trust stored devices.");
        }

        var settings = await _settingsStore.LoadAsync(stoppingToken);
        var current = _internetManager.CurrentSnapshot;
        TimeSpan nextCycleDelay = TimeSpan.FromSeconds(30);

        if (settings.ConnectionMode != ConnectionMode.Bluetooth)
        {
            // Detect configured ServerBaseUrl migration so background service cleanly switches relays
            // without staying split-brain on an older development server WebSocket.
            string configuredUrl = (settings.ServerBaseUrl ?? string.Empty).Trim().TrimEnd('/');
            string connectedUrl = (current.ServerBaseUrl ?? string.Empty).Trim().TrimEnd('/');
            if (current.IsWebSocketAuthenticated &&
                current.IsConnectionOwner &&
                !string.IsNullOrWhiteSpace(configuredUrl) &&
                !string.Equals(configuredUrl, connectedUrl, StringComparison.OrdinalIgnoreCase))
            {
                _logger.LogInformation(
                    "Detected server configuration change in Background Service ({OldUrl} -> {NewUrl}). Migrating cleanly...",
                    connectedUrl, configuredUrl);
                await _internetManager.PrepareServerMigrationAsync(configuredUrl, settings.OwnerKey, stoppingToken);
                current = _internetManager.CurrentSnapshot;
            }

            if (current.IsWebSocketAuthenticated && current.IsConnectionOwner)
            {
                // Healthy authenticated owner — verify HTTP health without disturbing WebSocket ownership
                _retryAttempt = 0;
                await _internetManager.TestServerConnectionAsync(stoppingToken);
            }
            else if (current.State == InternetConnectionState.Reconnecting && current.IsConnectionOwner)
            {
                // InternetConnectionManager's own bounded reconnect loop is already actively recovering
                _logger.LogInformation(
                    "Background service owns connection and internal WebSocket reconnect loop is active (State={State}).",
                    current.State);
                nextCycleDelay = TimeSpan.FromSeconds(10);
            }
            else if (current.State is InternetConnectionState.DeviceRevoked or InternetConnectionState.NotConfigured)
            {
                _logger.LogWarning(
                    "Background service cannot connect relay while state is {State}: {Message}",
                    current.State, current.StatusMessage);
                nextCycleDelay = TimeSpan.FromSeconds(30);
            }
            else
            {
                // Attempt to acquire exclusive ownership & establish authenticated WebSocket relay
                // whenever no other PhoneKey process currently holds ownership.
                var snap = await _internetManager.ConnectAsync(stoppingToken);
                if (snap.IsWebSocketAuthenticated && snap.IsConnectionOwner)
                {
                    _retryAttempt = 0;
                    _logger.LogInformation(
                        "Background service established authenticated relay connection | Owner={Owner} | HttpServerReachable={HttpReachable} | WebSocketAuthenticated={WsAuth} | DeviceId={DeviceId} | Paired={Paired} (Online={Online})",
                        snap.IsConnectionOwner,
                        snap.IsServerReachable,
                        snap.IsWebSocketAuthenticated,
                        snap.WindowsIdentity?.DeviceId ?? "unknown",
                        snap.PairedSmartphoneIds.Count,
                        snap.OnlinePairedSmartphoneIds.Count);
                }
                else
                {
                    _retryAttempt++;
                    nextCycleDelay = _retryPolicy.ComputeDelay(_retryAttempt);

                    if (!snap.IsConnectionOwner && snap.State == InternetConnectionState.Disconnected)
                    {
                        // Another PhoneKey process holds exclusive ownership — probe HTTP status only
                        // while staying strictly Owner=False and WebSocketAuthenticated=False.
                        await _internetManager.TestServerConnectionAsync(stoppingToken);
                        string holder = _ownershipCoordinator.GetCurrentOwnerSummary() ?? "another PhoneKey instance";
                        _logger.LogInformation(
                            "Standby mode: exclusive ownership held by {Holder} | Owner=False | WebSocketAuthenticated=False | HttpServerReachable={HttpReachable} | Next ownership check in {RetrySec:F1}s.",
                            holder,
                            _internetManager.CurrentSnapshot.IsServerReachable,
                            nextCycleDelay.TotalSeconds);
                    }
                    else
                    {
                        _logger.LogWarning(
                            "Relay connection attempt #{Attempt} did not complete | State={State} | Owner={Owner} | HttpServerReachable={HttpReachable} | WebSocketAuthenticated={WsAuth} | Reason={Reason} | Retrying in {RetrySec:F1}s.",
                            _retryAttempt,
                            snap.State,
                            snap.IsConnectionOwner,
                            snap.IsServerReachable,
                            snap.IsWebSocketAuthenticated,
                            snap.LastError ?? snap.StatusMessage,
                            nextCycleDelay.TotalSeconds);
                    }
                }
            }
        }

        var capability = await _scanner.GetCapabilityStatusAsync(stoppingToken);
        var netSnap = _internetManager.CurrentSnapshot;

        var sessionSnap = _sessionStateMonitor?.RefreshNow();

        // Explicitly distinguish HTTP reachability from Authenticated WebSocket connectivity & ownership
        _logger.LogInformation(
            "Health heartbeat | HttpServerReachable={HttpReachable} | WebSocketAuthenticated={WsAuth} | RelayState={RelayState} | Owner={Owner} | WindowsSession={WinSession} | DeviceId={DeviceId} | Paired={Paired} (Online={Online}) | Bluetooth={BtSummary} | ActiveChallenges={ActiveCount}",
            netSnap.IsServerReachable,
            netSnap.IsWebSocketAuthenticated,
            netSnap.State,
            netSnap.IsConnectionOwner,
            sessionSnap?.WireState ?? WindowsSessionLockStateWire.Unknown,
            netSnap.WindowsIdentity?.DeviceId ?? "unregistered",
            netSnap.PairedSmartphoneIds.Count,
            netSnap.OnlinePairedSmartphoneIds.Count,
            capability.CanScanBle ? capability.StatusSummary : "Bluetooth unavailable — Internet connection supported.",
            _challengeManager.GetActiveChallenges().Count);

        if (settings.AutomaticDiscoveryEnabled && capability.CanScanBle && !_scanner.IsScanning)
        {
            _logger.LogInformation("Automatic BLE discovery enabled — running bounded scan cycle.");
            await _scanner.StartScanAsync(
                TimeSpan.FromSeconds(Math.Min(settings.ScanDurationSeconds, 10)),
                stoppingToken);
        }

        return nextCycleDelay;
    }
}
