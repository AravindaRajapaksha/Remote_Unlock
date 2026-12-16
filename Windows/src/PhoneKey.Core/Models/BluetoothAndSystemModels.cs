namespace PhoneKey.Core.Models;

/// <summary>
/// Dynamically retrieved telemetry for the local Windows laptop.
/// </summary>
public sealed record LaptopSystemInfo
{
    public required string LaptopDeviceId { get; init; }
    public required string ComputerName { get; init; }
    public required string WindowsVersion { get; init; }
    public required string SystemArchitecture { get; init; }
    public required string ApplicationVersion { get; init; }
    public required string RuntimeFramework { get; init; }
}

/// <summary>
/// Live snapshot of Windows Bluetooth adapter and BLE capabilities.
/// </summary>
public sealed record BluetoothCapabilityStatus
{
    public bool HasBluetoothHardware { get; init; }
    public bool IsBluetoothEnabled { get; init; }
    public bool IsLowEnergySupported { get; init; }
    public bool IsCentralRoleSupported { get; init; }
    public bool IsScanning { get; init; }
    public string? AdapterAddress { get; init; }
    public required string StatusSummary { get; init; }
    public string? DiagnosticError { get; init; }
    public DateTimeOffset CheckedAtUtc { get; init; } = DateTimeOffset.UtcNow;

    public bool CanScanBle => HasBluetoothHardware && IsBluetoothEnabled && IsLowEnergySupported;
}

/// <summary>
/// Real BLE device discovered via Windows BLE advertisement watching.
/// </summary>
public sealed record DiscoveredBluetoothDevice
{
    public required string DeviceIdentifier { get; init; }
    public required ulong BluetoothAddressRaw { get; init; }
    public required string Name { get; init; }
    public bool HasAdvertisedName { get; init; }
    public short SignalStrengthDbm { get; init; }
    public bool IsConnectable { get; init; }
    public bool AdvertisesPhoneKeyService { get; init; }
    public IReadOnlyList<Guid> AdvertisedServiceUuids { get; init; } = Array.Empty<Guid>();
    public DateTimeOffset FirstSeenUtc { get; init; }
    public DateTimeOffset LastSeenUtc { get; init; }
}

/// <summary>
/// Snapshot produced by the BLE signal-averaging proximity monitor.
/// RSSI is treated strictly as an approximate discovery signal, never as proof of physical proximity.
/// </summary>
public sealed record ProximitySnapshot
{
    public string? TargetDeviceId { get; init; }
    public string? TargetDeviceName { get; init; }
    public bool IsNearbyCandidate { get; init; }
    public double? AveragedRssiDbm { get; init; }
    public int SampleCount { get; init; }
    public int ThresholdDbm { get; init; }
    public bool IsStable { get; init; }
    public DateTimeOffset? LastSampleUtc { get; init; }
    public required string StatusMessage { get; init; }
}
