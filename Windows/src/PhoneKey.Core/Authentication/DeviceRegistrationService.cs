using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Core.Authentication;

/// <summary>
/// High-level trusted smartphone registration and lifecycle manager.
/// Enforces explicit public-key validation, rejects simulated keys in production storage,
/// and records audit history for every trust change.
/// </summary>
public sealed class DeviceRegistrationService
{
    private readonly ITrustedDeviceStore _store;
    private readonly IActivityHistoryStore? _activityHistory;
    private readonly IClock _clock;

    public DeviceRegistrationService(
        ITrustedDeviceStore store,
        IClock clock,
        IActivityHistoryStore? activityHistory = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _activityHistory = activityHistory;
    }

    public Task<IReadOnlyList<RegisteredDevice>> GetRegisteredDevicesAsync(CancellationToken ct = default)
        => _store.GetAllAsync(ct);

    /// <summary>
    /// Registers a smartphone using a validated X.509 SubjectPublicKeyInfo ECDSA P-256 public key
    /// after explicit user approval. Never trusts nearby Bluetooth devices automatically.
    /// </summary>
    public async Task<RegisteredDevice> RegisterWithApprovedPublicKeyAsync(
        string deviceId,
        string displayName,
        string subjectPublicKeyInfoBase64,
        string? bluetoothAddress = null,
        bool attestationVerified = false,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            throw new ArgumentException("Device ID is required.", nameof(deviceId));
        }

        if (string.IsNullOrWhiteSpace(displayName))
        {
            throw new ArgumentException("Device display name is required.", nameof(displayName));
        }

        var now = _clock.UtcNow;
        var publicKey = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(
            subjectPublicKeyInfoBase64,
            now,
            attestationVerified);

        var device = new RegisteredDevice
        {
            DeviceId = deviceId.Trim(),
            Name = displayName.Trim(),
            BluetoothAddress = string.IsNullOrWhiteSpace(bluetoothAddress) ? null : bluetoothAddress.Trim(),
            PublicKey = publicKey,
            RegisteredAtUtc = now,
            IsEnabled = true,
            ConnectionState = DeviceConnectionState.Disconnected,
            IsSimulated = false
        };

        await _store.SaveOrUpdateAsync(device, ct);

        if (_activityHistory is not null)
        {
            await _activityHistory.RecordAsync(
                ActivityCategory.Device,
                ActivityOutcome.Success,
                "Device Registered",
                $"Registered trusted device '{device.Name}' (Public Key SHA-256: {publicKey.FingerprintSha256[..23]}...).",
                device.Name,
                ct);
        }

        return device;
    }

    public async Task<RegisteredDevice?> RenameDeviceAsync(string deviceId, string newName, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(newName))
        {
            throw new ArgumentException("New device name cannot be empty.", nameof(newName));
        }

        var existing = await _store.GetByIdAsync(deviceId, ct);
        if (existing is null)
        {
            return null;
        }

        var updated = existing with { Name = newName.Trim() };
        await _store.SaveOrUpdateAsync(updated, ct);

        if (_activityHistory is not null)
        {
            await _activityHistory.RecordAsync(
                ActivityCategory.Device,
                ActivityOutcome.Info,
                "Device Renamed",
                $"Renamed device '{existing.Name}' to '{updated.Name}'.",
                updated.Name,
                ct);
        }

        return updated;
    }

    public async Task<RegisteredDevice?> SetDeviceEnabledAsync(string deviceId, bool enabled, CancellationToken ct = default)
    {
        var existing = await _store.GetByIdAsync(deviceId, ct);
        if (existing is null)
        {
            return null;
        }

        var updated = existing with { IsEnabled = enabled };
        await _store.SaveOrUpdateAsync(updated, ct);

        if (_activityHistory is not null)
        {
            await _activityHistory.RecordAsync(
                ActivityCategory.Device,
                ActivityOutcome.Info,
                enabled ? "Device Enabled" : "Device Disabled",
                $"Trusted device '{updated.Name}' was {(enabled ? "enabled" : "disabled")}.",
                updated.Name,
                ct);
        }

        return updated;
    }

    public async Task<bool> RemoveDeviceAsync(string deviceId, CancellationToken ct = default)
    {
        var existing = await _store.GetByIdAsync(deviceId, ct);
        bool removed = await _store.RemoveAsync(deviceId, ct);

        if (removed && _activityHistory is not null)
        {
            await _activityHistory.RecordAsync(
                ActivityCategory.Device,
                ActivityOutcome.Warning,
                "Device Removed",
                $"Removed trusted device '{existing?.Name ?? deviceId}' and purged its stored public key.",
                existing?.Name ?? deviceId,
                ct);
        }

        return removed;
    }
}
