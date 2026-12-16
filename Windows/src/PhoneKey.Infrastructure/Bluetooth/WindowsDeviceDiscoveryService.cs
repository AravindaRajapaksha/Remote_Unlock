using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Infrastructure.Bluetooth;

/// <summary>
/// Orchestrates BLE scanning, matches advertisements against registered devices (when Bluetooth
/// address metadata is known), feeds <see cref="ProximityEvaluator"/>, and records audit history.
/// </summary>
public sealed class WindowsDeviceDiscoveryService : IDeviceDiscoveryService, IDisposable
{
    private readonly IBluetoothScanner _scanner;
    private readonly ITrustedDeviceStore _deviceStore;
    private readonly ProximityEvaluator _proximityEvaluator;
    private readonly IActivityHistoryStore _activityHistory;
    private readonly ILogger<WindowsDeviceDiscoveryService>? _logger;

    private IReadOnlyList<RegisteredDevice> _cachedRegisteredDevices = Array.Empty<RegisteredDevice>();

    public event EventHandler<DiscoveredBluetoothDevice>? DeviceUpdated;
    public event EventHandler<ProximitySnapshot>? ProximityUpdated;

    public WindowsDeviceDiscoveryService(
        IBluetoothScanner scanner,
        ITrustedDeviceStore deviceStore,
        ProximityEvaluator proximityEvaluator,
        IActivityHistoryStore activityHistory,
        ILogger<WindowsDeviceDiscoveryService>? logger = null)
    {
        _scanner = scanner;
        _deviceStore = deviceStore;
        _proximityEvaluator = proximityEvaluator;
        _activityHistory = activityHistory;
        _logger = logger;

        _scanner.DeviceDiscovered += OnScannerDeviceDiscovered;
        _scanner.ScanStopped += OnScannerStopped;
    }

    public Task<BluetoothCapabilityStatus> RefreshCapabilitiesAsync(CancellationToken cancellationToken = default)
        => _scanner.GetCapabilityStatusAsync(cancellationToken);

    public async Task StartDiscoveryAsync(TimeSpan duration, CancellationToken cancellationToken = default)
    {
        try
        {
            _cachedRegisteredDevices = await _deviceStore.GetAllAsync(cancellationToken);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Unable to load registered devices prior to scan.");
            _cachedRegisteredDevices = Array.Empty<RegisteredDevice>();
        }

        await _activityHistory.RecordAsync(
            ActivityCategory.Bluetooth,
            ActivityOutcome.Info,
            "Bluetooth Scan Started",
            $"Started BLE advertisement scan for {(int)duration.TotalSeconds} seconds.",
            null,
            cancellationToken);

        await _scanner.StartScanAsync(duration, cancellationToken);
    }

    public async Task StopDiscoveryAsync(CancellationToken cancellationToken = default)
    {
        await _scanner.StopScanAsync(cancellationToken);
    }

    public IReadOnlyList<DiscoveredBluetoothDevice> GetDiscoveredDevices()
        => _scanner.GetDiscoveredDevices();

    private void OnScannerDeviceDiscovered(object? sender, DiscoveredBluetoothDevice discovered)
    {
        DeviceUpdated?.Invoke(this, discovered);

        // Match only against explicitly registered devices with matching BLE address
        var matched = _cachedRegisteredDevices.FirstOrDefault(d =>
            !string.IsNullOrWhiteSpace(d.BluetoothAddress) &&
            string.Equals(d.BluetoothAddress, discovered.DeviceIdentifier, StringComparison.OrdinalIgnoreCase));

        if (matched is not null)
        {
            var snapshot = _proximityEvaluator.AddSample(
                matched.DeviceId,
                matched.Name,
                discovered.SignalStrengthDbm);
            ProximityUpdated?.Invoke(this, snapshot);
        }
    }

    private void OnScannerStopped(object? sender, string reason)
    {
        int count = _scanner.GetDiscoveredDevices().Count;
        _ = _activityHistory.RecordAsync(
            ActivityCategory.Bluetooth,
            ActivityOutcome.Info,
            "Bluetooth Scan Completed",
            $"{reason} Discovered {count} BLE advertisement source(s).");
    }

    public void Dispose()
    {
        _scanner.DeviceDiscovered -= OnScannerDeviceDiscovered;
        _scanner.ScanStopped -= OnScannerStopped;
    }
}
