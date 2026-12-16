using System.Diagnostics;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Service.Workers;

/// <summary>
/// Long-running background worker coordinating Bluetooth capability checks, challenge lifecycle
/// maintenance, trusted-device integrity verification, and optional background BLE monitoring.
///
/// <para>
/// Session 0 note: Windows Services run in Session 0, where certain WinRT Bluetooth / radio
/// prompts behave differently than in an interactive user desktop session. Bluetooth transport
/// remains abstracted behind <see cref="IBluetoothScanner"/> and <see cref="IPhoneKeyTransport"/>
/// so interactive helper processes can bridge BLE when needed.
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

    public PhoneKeyBackgroundWorker(
        ILogger<PhoneKeyBackgroundWorker> logger,
        ISystemInfoProvider systemInfo,
        IBluetoothScanner scanner,
        ITrustedDeviceStore deviceStore,
        ISettingsStore settingsStore,
        ChallengeManager challengeManager,
        IActivityHistoryStore activityHistory)
    {
        _logger = logger;
        _systemInfo = systemInfo;
        _scanner = scanner;
        _deviceStore = deviceStore;
        _settingsStore = settingsStore;
        _challengeManager = challengeManager;
        _activityHistory = activityHistory;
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
                "Running in Windows Session 0. WinRT Bluetooth Low Energy APIs may have restricted radio visibility; " +
                "interactive user-session transport delegation is recommended for production BLE operations.");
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

                var capability = await _scanner.GetCapabilityStatusAsync(stoppingToken);
                var settings = await _settingsStore.LoadAsync(stoppingToken);

                _logger.LogInformation(
                    "Health heartbeat | Bluetooth={BtSummary} | ActiveChallenges={ActiveCount} | AutoDiscovery={AutoDiscovery}",
                    capability.StatusSummary,
                    _challengeManager.GetActiveChallenges().Count,
                    settings.AutomaticDiscoveryEnabled);

                if (settings.AutomaticDiscoveryEnabled && capability.CanScanBle && !_scanner.IsScanning)
                {
                    _logger.LogInformation("Automatic discovery enabled — running bounded BLE scan cycle.");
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

        await _scanner.StopScanAsync(CancellationToken.None);
        _logger.LogInformation("PhoneKey Background Service stopped cleanly.");
    }
}
