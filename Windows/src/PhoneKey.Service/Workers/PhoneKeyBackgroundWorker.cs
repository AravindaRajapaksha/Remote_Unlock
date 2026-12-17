using System.Diagnostics;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Service.Workers;

/// <summary>
/// Long-running background worker coordinating Internet backend health monitoring,
/// single-owner backend WebSocket management (when configured), challenge lifecycle
/// maintenance, trusted-device HMAC integrity verification, and optional BLE monitoring.
///
/// <para>
/// Ownership rule: Uses <see cref="IConnectionOwnershipCoordinator"/> (OS exclusive lock)
/// so <c>PhoneKey.Service</c> and <c>PhoneKey.App</c> never compete for the same backend
/// WebSocket session simultaneously. By default (<c>PreferBackgroundServiceConnection = false</c>),
/// the worker monitors health &amp; integrity while the desktop app owns the active WebSocket;
/// when <c>PreferBackgroundServiceConnection = true</c>, the background worker owns the
/// authenticated WebSocket and exposes live state to the desktop app via the ACL-protected
/// local Named Pipe (<c>\\.\pipe\PhoneKey.LocalStatus.v1</c>).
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

    public PhoneKeyBackgroundWorker(
        ILogger<PhoneKeyBackgroundWorker> logger,
        ISystemInfoProvider systemInfo,
        IBluetoothScanner scanner,
        ITrustedDeviceStore deviceStore,
        ISettingsStore settingsStore,
        ChallengeManager challengeManager,
        IActivityHistoryStore activityHistory,
        IInternetConnectionManager internetManager)
    {
        _logger = logger;
        _systemInfo = systemInfo;
        _scanner = scanner;
        _deviceStore = deviceStore;
        _settingsStore = settingsStore;
        _challengeManager = challengeManager;
        _activityHistory = activityHistory;
        _internetManager = internetManager;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var sys = _systemInfo.GetSystemInfo();
        int sessionId = Process.GetCurrentProcess().SessionId;

        _logger.LogInformation(
            "PhoneKey Background Service started (v{Version}, Host={Computer}, SessionId={SessionId}).",
            sys.ApplicationVersion, sys.ComputerName, sessionId);

        if (sessionId == 0)
        {
            _logger.LogWarning(
                "Running in Windows Session 0. Internet HTTPS/WSS transport operates normally, while WinRT Bluetooth APIs " +
                "have restricted radio visibility in Session 0.");
        }

        _logger.LogInformation("Windows unlock integration status: NOT IMPLEMENTED (credential bypass strictly prohibited).");

        await _activityHistory.RecordAsync(
            ActivityCategory.System,
            ActivityOutcome.Info,
            "Background Service Started",
            $"PhoneKey worker started on {sys.ComputerName} (Session {sessionId}).",
            null,
            stoppingToken);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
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

                // Single-owner internet backend connection management
                if (settings.PreferBackgroundServiceConnection)
                {
                    if (!_internetManager.CurrentSnapshot.IsWebSocketAuthenticated &&
                        _internetManager.CurrentSnapshot.State is not InternetConnectionState.DeviceRevoked
                            and not InternetConnectionState.NotConfigured
                            and not InternetConnectionState.Reconnecting)
                    {
                        var snap = await _internetManager.ConnectAsync(stoppingToken);
                        _logger.LogInformation(
                            "Worker Internet Relay State={State} | Owner={Owner} | Message={Message}",
                            snap.State, snap.IsConnectionOwner, snap.StatusMessage);
                    }
                }
                else
                {
                    if (_internetManager.CurrentSnapshot.IsConnectionOwner)
                    {
                        await _internetManager.DisconnectAsync(stoppingToken);
                    }
                    await _internetManager.TestServerConnectionAsync(stoppingToken);
                }

                var capability = await _scanner.GetCapabilityStatusAsync(stoppingToken);
                var netSnap = _internetManager.CurrentSnapshot;

                _logger.LogInformation(
                    "Health heartbeat | Internet={InternetState} (Owner={Owner}) | Bluetooth={BtSummary} | ActiveChallenges={ActiveCount}",
                    netSnap.State,
                    netSnap.IsConnectionOwner,
                    capability.CanScanBle ? capability.StatusSummary : "Bluetooth unavailable — Internet connection supported.",
                    _challengeManager.GetActiveChallenges().Count);

                if (settings.AutomaticDiscoveryEnabled && capability.CanScanBle && !_scanner.IsScanning)
                {
                    _logger.LogInformation("Automatic BLE discovery enabled — running bounded scan cycle.");
                    await _scanner.StartScanAsync(
                        TimeSpan.FromSeconds(Math.Min(settings.ScanDurationSeconds, 10)),
                        stoppingToken);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Unhandled exception inside PhoneKeyBackgroundWorker cycle; continuing safely.");
            }

            try
            {
                await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        await _internetManager.DisconnectAsync(CancellationToken.None);
        await _scanner.StopScanAsync(CancellationToken.None);
        _logger.LogInformation("PhoneKey Background Service stopped cleanly.");
    }
}
