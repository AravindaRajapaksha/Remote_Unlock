using PhoneKey.Core.Authentication;
using PhoneKey.Core.Models;

namespace PhoneKey.Core.Interfaces;

/// <summary>
/// Represents a PhoneKey-capable peripheral device identity over Bluetooth Low Energy.
/// </summary>
public interface IPhoneKeyDevice
{
    string DeviceIdentifier { get; }
    string DisplayName { get; }
    ulong BluetoothAddressRaw { get; }
    bool IsConnectable { get; }
    short LastSignalStrengthDbm { get; }
    DateTimeOffset LastSeenUtc { get; }
}

/// <summary>
/// Platform-abstracted BLE advertisement scanner and adapter capability inspector.
/// </summary>
public interface IBluetoothScanner
{
    event EventHandler<DiscoveredBluetoothDevice>? DeviceDiscovered;
    event EventHandler<BluetoothCapabilityStatus>? CapabilityChanged;
    event EventHandler<string>? ScanStopped;

    bool IsScanning { get; }

    Task<BluetoothCapabilityStatus> GetCapabilityStatusAsync(CancellationToken cancellationToken = default);
    Task StartScanAsync(TimeSpan duration, CancellationToken cancellationToken = default);
    Task StopScanAsync(CancellationToken cancellationToken = default);
    IReadOnlyList<DiscoveredBluetoothDevice> GetDiscoveredDevices();
    void ClearDiscoveredDevices();
}

/// <summary>
/// Manages a single BLE GATT link to a target PhoneKey device (pending Phase 02 Android peripheral support).
/// </summary>
public interface IBluetoothConnection : IAsyncDisposable
{
    string DeviceIdentifier { get; }
    DeviceConnectionState State { get; }
    bool IsPhoneKeyServiceDiscovered { get; }

    Task ConnectAsync(TimeSpan timeout, CancellationToken cancellationToken = default);
    Task DisconnectAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Application-level challenge-response transport over BLE GATT characteristics.
/// </summary>
public interface IPhoneKeyTransport
{
    bool IsProtocolSupportedByPeer { get; }
    string TransportStatusMessage { get; }

    Task<AuthenticationResponse> ExchangeChallengeAsync(
        RegisteredDevice targetDevice,
        AuthenticationChallenge challenge,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);
}

/// <summary>
/// High-level discovery orchestrator coordinating BLE scanning with registered-device matching.
/// </summary>
public interface IDeviceDiscoveryService
{
    event EventHandler<DiscoveredBluetoothDevice>? DeviceUpdated;
    event EventHandler<ProximitySnapshot>? ProximityUpdated;

    Task<BluetoothCapabilityStatus> RefreshCapabilitiesAsync(CancellationToken cancellationToken = default);
    Task StartDiscoveryAsync(TimeSpan duration, CancellationToken cancellationToken = default);
    Task StopDiscoveryAsync(CancellationToken cancellationToken = default);
    IReadOnlyList<DiscoveredBluetoothDevice> GetDiscoveredDevices();
}

/// <summary>
/// Secure user-approved pairing &amp; public-key registration workflow abstraction.
/// </summary>
public interface IPairingService
{
    bool IsInteractiveBlePairingAvailable { get; }
    string AvailabilityNotice { get; }

    Task<PairingWorkflowResult> BeginPairingAsync(
        string deviceIdentifier,
        string displayName,
        CancellationToken cancellationToken = default);
}

public sealed record PairingWorkflowResult
{
    public bool Succeeded { get; init; }
    public bool PendingAndroidSupport { get; init; }
    public required string Message { get; init; }
    public RegisteredDevice? RegisteredDevice { get; init; }
}
