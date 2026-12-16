using PhoneKey.Core.Models;

namespace PhoneKey.Core.Interfaces;

/// <summary>
/// Abstraction over wall-clock UTC time enabling deterministic expiration testing.
/// </summary>
public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemClock : IClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

/// <summary>
/// Tamper-protected local store for user-approved trusted smartphones (public keys only).
/// </summary>
public interface ITrustedDeviceStore
{
    Task<IReadOnlyList<RegisteredDevice>> GetAllAsync(CancellationToken cancellationToken = default);
    Task<RegisteredDevice?> GetByIdAsync(string deviceId, CancellationToken cancellationToken = default);
    Task SaveOrUpdateAsync(RegisteredDevice device, CancellationToken cancellationToken = default);
    Task<bool> RemoveAsync(string deviceId, CancellationToken cancellationToken = default);
    Task<bool> VerifyStoreIntegrityAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Bounded local audit log store for non-sensitive authentication and Bluetooth events.
/// </summary>
public interface IActivityHistoryStore
{
    event EventHandler<ActivityLogEntry>? EntryRecorded;

    Task<IReadOnlyList<ActivityLogEntry>> GetRecentAsync(int maxCount = 500, CancellationToken cancellationToken = default);
    Task RecordAsync(
        ActivityCategory category,
        ActivityOutcome outcome,
        string eventName,
        string description,
        string? deviceName = null,
        CancellationToken cancellationToken = default);
    Task ClearAsync(CancellationToken cancellationToken = default);
}

/// <summary>
/// Persistent application settings store.
/// </summary>
public interface ISettingsStore
{
    Task<AppSettings> LoadAsync(CancellationToken cancellationToken = default);
    Task SaveAsync(AppSettings settings, CancellationToken cancellationToken = default);
}

/// <summary>
/// Manages optional per-user Windows sign-in startup registration (disabled by default).
/// </summary>
public interface IStartupManager
{
    bool IsLaunchOnSignInEnabled();
    void SetLaunchOnSignIn(bool enabled);
}

/// <summary>
/// Provides live telemetry about the local Windows machine.
/// </summary>
public interface ISystemInfoProvider
{
    LaptopSystemInfo GetSystemInfo();
}

/// <summary>
/// Raised when trusted-device storage fails HMAC integrity verification.
/// </summary>
public sealed class TrustedStoreIntegrityException : Exception
{
    public TrustedStoreIntegrityException(string message) : base(message) { }
    public TrustedStoreIntegrityException(string message, Exception innerException) : base(message, innerException) { }
}
