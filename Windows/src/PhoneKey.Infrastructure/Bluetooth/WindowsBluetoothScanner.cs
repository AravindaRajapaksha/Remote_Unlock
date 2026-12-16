using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Devices.Radios;

namespace PhoneKey.Infrastructure.Bluetooth;

/// <summary>
/// Genuine Windows 10/11 Bluetooth Low Energy capability inspector and advertisement scanner
/// powered by <c>Windows.Devices.Bluetooth</c> and <c>Windows.Devices.Bluetooth.Advertisement</c>.
///
/// <para>
/// Never fabricates devices or connections. Handles disabled radios, missing hardware,
/// Session 0 / permission restrictions, and scan timeouts gracefully without throwing unhandled exceptions.
/// </para>
/// </summary>
public sealed class WindowsBluetoothScanner : IBluetoothScanner, IDisposable
{
    private readonly ILogger<WindowsBluetoothScanner>? _logger;
    private readonly IClock _clock;
    private readonly ConcurrentDictionary<ulong, DiscoveredBluetoothDevice> _discovered = new();
    private readonly object _watcherLock = new();

    private BluetoothLEAdvertisementWatcher? _watcher;
    private CancellationTokenSource? _scanTimeoutCts;
    private bool _isScanning;
    private bool _disposed;

    public event EventHandler<DiscoveredBluetoothDevice>? DeviceDiscovered;
    public event EventHandler<BluetoothCapabilityStatus>? CapabilityChanged;
    public event EventHandler<string>? ScanStopped;

    public bool IsScanning
    {
        get { lock (_watcherLock) return _isScanning; }
    }

    public WindowsBluetoothScanner(IClock clock, ILogger<WindowsBluetoothScanner>? logger = null)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _logger = logger;
    }

    public async Task<BluetoothCapabilityStatus> GetCapabilityStatusAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            BluetoothAdapter? adapter = await BluetoothAdapter.GetDefaultAsync().AsTask(cancellationToken);
            if (adapter is null)
            {
                // On Windows 10/11, BluetoothAdapter.GetDefaultAsync() can return null when the
                // Bluetooth radio is simply switched off in Settings. Check Radio.GetRadiosAsync()
                // to distinguish "Bluetooth Off" from "No Bluetooth Hardware".
                try
                {
                    var radios = await Radio.GetRadiosAsync().AsTask(cancellationToken);
                    var btRadio = radios.FirstOrDefault(r => r.Kind == RadioKind.Bluetooth);
                    if (btRadio is not null)
                    {
                        bool radioOn = btRadio.State == RadioState.On;
                        return PublishCapability(new BluetoothCapabilityStatus
                        {
                            HasBluetoothHardware = true,
                            IsBluetoothEnabled = radioOn,
                            IsLowEnergySupported = false,
                            IsCentralRoleSupported = false,
                            IsScanning = false,
                            StatusSummary = radioOn
                                ? "Bluetooth radio is on, but default BLE adapter could not be opened."
                                : "Bluetooth hardware detected, but Bluetooth is turned off.",
                            DiagnosticError = radioOn
                                ? null
                                : $"Bluetooth radio state is '{btRadio.State}'. Turn on Bluetooth in Windows Settings.",
                            CheckedAtUtc = _clock.UtcNow
                        });
                    }
                }
                catch (Exception radioEx)
                {
                    _logger?.LogDebug(radioEx, "Unable to enumerate Windows radios when default Bluetooth adapter was null.");
                }

                return PublishCapability(new BluetoothCapabilityStatus
                {
                    HasBluetoothHardware = false,
                    IsBluetoothEnabled = false,
                    IsLowEnergySupported = false,
                    IsCentralRoleSupported = false,
                    IsScanning = IsScanning,
                    StatusSummary = "No Bluetooth adapter detected on this machine.",
                    CheckedAtUtc = _clock.UtcNow
                });
            }

            bool radioEnabled = false;
            string? radioDiag = null;
            try
            {
                Radio? radio = await adapter.GetRadioAsync().AsTask(cancellationToken);
                if (radio is not null)
                {
                    radioEnabled = radio.State == RadioState.On;
                    if (!radioEnabled)
                    {
                        radioDiag = $"Bluetooth radio state is '{radio.State}'. Enable Bluetooth in Windows Settings.";
                    }
                }
                else
                {
                    radioDiag = "Bluetooth radio handle could not be queried (possibly restricted in current session).";
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or COMException)
            {
                radioDiag = $"Unable to query Bluetooth radio state: {ex.Message}";
                _logger?.LogWarning(ex, "Bluetooth radio state query restricted.");
            }

            bool bleSupported = adapter.IsLowEnergySupported;
            bool centralSupported = adapter.IsCentralRoleSupported;
            string formattedAddress = FormatBluetoothAddress(adapter.BluetoothAddress);

            string summary;
            if (!bleSupported)
            {
                summary = "Bluetooth hardware detected, but Bluetooth Low Energy (BLE) is not supported.";
            }
            else if (!centralSupported)
            {
                summary = "BLE hardware detected, but Central role scanning is not supported.";
            }
            else if (!radioEnabled)
            {
                summary = "Bluetooth adapter detected, but Bluetooth is turned off.";
            }
            else if (IsScanning)
            {
                summary = "Bluetooth Low Energy ready — scanning active.";
            }
            else
            {
                summary = "Bluetooth Low Energy ready (Central role supported).";
            }

            return PublishCapability(new BluetoothCapabilityStatus
            {
                HasBluetoothHardware = true,
                IsBluetoothEnabled = radioEnabled,
                IsLowEnergySupported = bleSupported,
                IsCentralRoleSupported = centralSupported,
                IsScanning = IsScanning,
                AdapterAddress = formattedAddress,
                StatusSummary = summary,
                DiagnosticError = radioDiag,
                CheckedAtUtc = _clock.UtcNow
            });
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Failed to inspect Windows Bluetooth capabilities.");
            return PublishCapability(new BluetoothCapabilityStatus
            {
                HasBluetoothHardware = false,
                IsBluetoothEnabled = false,
                IsLowEnergySupported = false,
                IsCentralRoleSupported = false,
                IsScanning = false,
                StatusSummary = "Bluetooth capability inspection failed.",
                DiagnosticError = ex.Message,
                CheckedAtUtc = _clock.UtcNow
            });
        }
    }

    public async Task StartScanAsync(TimeSpan duration, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var capability = await GetCapabilityStatusAsync(cancellationToken);
        if (!capability.CanScanBle)
        {
            throw new InvalidOperationException(capability.DiagnosticError ?? capability.StatusSummary);
        }

        await StopScanAsync(cancellationToken);

        TimeSpan effectiveDuration = duration < TimeSpan.FromSeconds(3)
            ? TimeSpan.FromSeconds(3)
            : (duration > TimeSpan.FromSeconds(60) ? TimeSpan.FromSeconds(60) : duration);

        lock (_watcherLock)
        {
            _watcher = new BluetoothLEAdvertisementWatcher
            {
                ScanningMode = BluetoothLEScanningMode.Active
            };
            _watcher.Received += OnAdvertisementReceived;
            _watcher.Stopped += OnWatcherStopped;

            _scanTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

            try
            {
                _watcher.Start();
                _isScanning = true;
            }
            catch (Exception ex)
            {
                CleanupWatcherLocked();
                _logger?.LogError(ex, "Failed to start Windows BLE advertisement watcher.");
                throw new InvalidOperationException($"Unable to start BLE scan: {ex.Message}", ex);
            }
        }

        _ = GetCapabilityStatusAsync(CancellationToken.None);

        // Automatically stop after configured scan duration
        var timeoutToken = _scanTimeoutCts.Token;
        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(effectiveDuration, timeoutToken);
                await StopScanAsync(CancellationToken.None);
            }
            catch (OperationCanceledException)
            {
                // Stopped manually or cancelled cleanly.
            }
        }, CancellationToken.None);
    }

    public Task StopScanAsync(CancellationToken cancellationToken = default)
    {
        bool wasScanning;
        lock (_watcherLock)
        {
            wasScanning = _isScanning;
            _scanTimeoutCts?.Cancel();
            if (_watcher is not null)
            {
                try
                {
                    if (_watcher.Status is BluetoothLEAdvertisementWatcherStatus.Started or BluetoothLEAdvertisementWatcherStatus.Created)
                    {
                        _watcher.Stop();
                    }
                }
                catch (Exception ex)
                {
                    _logger?.LogDebug(ex, "Error while stopping BLE advertisement watcher.");
                }
            }
            CleanupWatcherLocked();
        }

        if (wasScanning)
        {
            ScanStopped?.Invoke(this, "Bluetooth scan stopped.");
            _ = GetCapabilityStatusAsync(CancellationToken.None);
        }

        return Task.CompletedTask;
    }

    public IReadOnlyList<DiscoveredBluetoothDevice> GetDiscoveredDevices()
        => _discovered.Values
            .OrderByDescending(d => d.AdvertisesPhoneKeyService)
            .ThenByDescending(d => d.HasAdvertisedName)
            .ThenByDescending(d => d.SignalStrengthDbm)
            .ToList();

    public void ClearDiscoveredDevices() => _discovered.Clear();

    private void OnAdvertisementReceived(
        BluetoothLEAdvertisementWatcher sender,
        BluetoothLEAdvertisementReceivedEventArgs args)
    {
        try
        {
            ulong address = args.BluetoothAddress;
            string formattedId = FormatBluetoothAddress(address);
            string advertisedName = args.Advertisement?.LocalName?.Trim() ?? string.Empty;
            var serviceUuids = args.Advertisement?.ServiceUuids?.ToList() ?? new List<Guid>();
            bool advertisesPhoneKey = serviceUuids.Contains(BleProtocolContract.ProposedServiceUuid);
            var now = _clock.UtcNow;

            var updated = _discovered.AddOrUpdate(
                address,
                _ => new DiscoveredBluetoothDevice
                {
                    DeviceIdentifier = formattedId,
                    BluetoothAddressRaw = address,
                    Name = string.IsNullOrEmpty(advertisedName) ? $"BLE Device ({formattedId[^8..]})" : advertisedName,
                    HasAdvertisedName = !string.IsNullOrEmpty(advertisedName),
                    SignalStrengthDbm = args.RawSignalStrengthInDBm,
                    IsConnectable = args.IsConnectable,
                    AdvertisesPhoneKeyService = advertisesPhoneKey,
                    AdvertisedServiceUuids = serviceUuids,
                    FirstSeenUtc = now,
                    LastSeenUtc = now
                },
                (_, existing) =>
                {
                    bool hasName = !string.IsNullOrEmpty(advertisedName) || existing.HasAdvertisedName;
                    string resolvedName = !string.IsNullOrEmpty(advertisedName) ? advertisedName : existing.Name;
                    var mergedUuids = existing.AdvertisedServiceUuids
                        .Concat(serviceUuids)
                        .Distinct()
                        .ToList();

                    return existing with
                    {
                        Name = resolvedName,
                        HasAdvertisedName = hasName,
                        SignalStrengthDbm = args.RawSignalStrengthInDBm,
                        IsConnectable = args.IsConnectable || existing.IsConnectable,
                        AdvertisesPhoneKeyService = existing.AdvertisesPhoneKeyService || advertisesPhoneKey,
                        AdvertisedServiceUuids = mergedUuids,
                        LastSeenUtc = now
                    };
                });

            DeviceDiscovered?.Invoke(this, updated);
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Error processing BLE advertisement packet.");
        }
    }

    private void OnWatcherStopped(
        BluetoothLEAdvertisementWatcher sender,
        BluetoothLEAdvertisementWatcherStoppedEventArgs args)
    {
        string reason = args.Error == BluetoothError.Success
            ? "BLE scan completed."
            : $"BLE scan stopped due to Windows Bluetooth status: {args.Error}.";

        lock (_watcherLock)
        {
            CleanupWatcherLocked();
        }

        ScanStopped?.Invoke(this, reason);
        _ = GetCapabilityStatusAsync(CancellationToken.None);
    }

    private BluetoothCapabilityStatus PublishCapability(BluetoothCapabilityStatus status)
    {
        CapabilityChanged?.Invoke(this, status);
        return status;
    }

    private void CleanupWatcherLocked()
    {
        _isScanning = false;
        if (_watcher is not null)
        {
            _watcher.Received -= OnAdvertisementReceived;
            _watcher.Stopped -= OnWatcherStopped;
            _watcher = null;
        }
        _scanTimeoutCts?.Dispose();
        _scanTimeoutCts = null;
    }

    public static string FormatBluetoothAddress(ulong address)
    {
        byte[] bytes = BitConverter.GetBytes(address);
        return $"{bytes[5]:X2}:{bytes[4]:X2}:{bytes[3]:X2}:{bytes[2]:X2}:{bytes[1]:X2}:{bytes[0]:X2}";
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _ = StopScanAsync();
    }
}
