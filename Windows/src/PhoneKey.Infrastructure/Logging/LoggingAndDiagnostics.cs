using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Infrastructure.Logging;

/// <summary>
/// Simple, thread-safe daily rolling file logger writing non-sensitive operational logs to
/// <c>%LOCALAPPDATA%\NuranovaSolutions\PhoneKey\logs\</c>.
/// </summary>
public sealed class FileLoggerProvider : ILoggerProvider
{
    private readonly AppDataPaths _paths;
    private readonly object _writeLock = new();

    public FileLoggerProvider(AppDataPaths paths)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
    }

    public ILogger CreateLogger(string categoryName) => new FileLogger(categoryName, _paths.LogsDirectory, _writeLock);

    public void Dispose() { }

    private sealed class FileLogger : ILogger
    {
        private readonly string _category;
        private readonly string _logsDir;
        private readonly object _writeLock;

        public FileLogger(string category, string logsDir, object writeLock)
        {
            _category = category;
            _logsDir = logsDir;
            _writeLock = writeLock;
        }

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Information;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!IsEnabled(logLevel))
            {
                return;
            }

            string message = formatter(state, exception);
            string line = $"{DateTimeOffset.UtcNow:O} [{logLevel}] [{_category}] {message}";
            if (exception is not null)
            {
                line += Environment.NewLine + exception;
            }

            string filePath = Path.Combine(_logsDir, $"phonekey-{DateTime.UtcNow:yyyyMMdd}.log");
            try
            {
                lock (_writeLock)
                {
                    Directory.CreateDirectory(_logsDir);
                    File.AppendAllText(filePath, line + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch
            {
                // Logging must never crash the application.
            }
        }
    }
}

/// <summary>
/// Exports non-sensitive diagnostics snapshots (system telemetry, Bluetooth capability, store
/// integrity check, and recent activity summary) for troubleshooting.
/// </summary>
public sealed class DiagnosticsExporter
{
    private readonly AppDataPaths _paths;
    private readonly ISystemInfoProvider _systemInfo;
    private readonly IBluetoothScanner _scanner;
    private readonly ITrustedDeviceStore _deviceStore;
    private readonly IActivityHistoryStore _activityStore;
    private readonly IInternetConnectionManager? _internetConnection;

    public DiagnosticsExporter(
        AppDataPaths paths,
        ISystemInfoProvider systemInfo,
        IBluetoothScanner scanner,
        ITrustedDeviceStore deviceStore,
        IActivityHistoryStore activityStore,
        IInternetConnectionManager? internetConnection = null)
    {
        _paths = paths;
        _systemInfo = systemInfo;
        _scanner = scanner;
        _deviceStore = deviceStore;
        _activityStore = activityStore;
        _internetConnection = internetConnection;
    }

    public async Task<string> ExportNonSensitiveDiagnosticsAsync(CancellationToken ct = default)
    {
        var sys = _systemInfo.GetSystemInfo();
        var bt = await _scanner.GetCapabilityStatusAsync(ct);
        bool storeIntegrityOk = await _deviceStore.VerifyStoreIntegrityAsync(ct);
        var devices = storeIntegrityOk ? await _deviceStore.GetAllAsync(ct) : Array.Empty<PhoneKey.Core.Models.RegisteredDevice>();
        var recentEvents = await _activityStore.GetRecentAsync(50, ct);
        var net = _internetConnection?.CurrentSnapshot;

        var snapshot = new
        {
            GeneratedAtUtc = DateTimeOffset.UtcNow,
            Product = "PhoneKey (Nuranova Solutions)",
            Note = "Non-sensitive diagnostics snapshot. Contains no private keys, session tokens, pairing secrets, passwords, or biometric data.",
            System = sys,
            Internet = net is null ? null : new
            {
                State = net.State.ToString(),
                net.ServerBaseUrl,
                ConnectionMode = net.ConnectionMode.ToString(),
                net.IsServerReachable,
                net.IsDeviceRegistered,
                net.IsSessionAuthenticated,
                net.IsWebSocketConnected,
                net.IsWebSocketAuthenticated,
                net.IsConnectionOwner,
                ServerVersion = net.LastHealth?.Version,
                Database = net.LastHealth?.Database,
                DatabaseProvider = net.LastHealth?.DatabaseProvider,
                ProtocolVersion = net.LastHealth?.ProtocolVersion,
                WindowsDeviceId = net.WindowsIdentity?.DeviceId,
                WindowsPublicKeyFingerprint = net.WindowsIdentity?.PublicKeyFingerprint,
                KeyStorageProvider = net.WindowsIdentity?.KeyStorageProvider,
                PairedSmartphoneCount = net.PairedSmartphoneIds.Count,
                OnlinePairedSmartphoneCount = net.OnlinePairedSmartphoneIds.Count,
                net.LastSuccessfulConnectionUtc,
                net.StatusMessage
            },
            Bluetooth = bt,
            TrustedStore = new
            {
                IntegrityVerified = storeIntegrityOk,
                RegisteredDeviceCount = devices.Count,
                Devices = devices.Select(d => new
                {
                    d.DeviceId,
                    d.Name,
                    d.IsEnabled,
                    d.RegisteredAtUtc,
                    d.LastVerifiedAuthUtc,
                    PublicKeyAlgorithm = d.PublicKey.Algorithm,
                    PublicKeyFingerprint = d.PublicKey.FingerprintSha256,
                    d.PublicKey.AttestationVerified
                })
            },
            WindowsUnlockStatus = "Not Implemented (Credential Provider intentionally deferred to reviewed later phase)",
            AndroidIntegrationStatus = "Active (Phase 06 live remote fingerprint challenge-response over authenticated relay)",
            RecentActivityCount = recentEvents.Count,
            RecentActivity = recentEvents
        };

        string filePath = Path.Combine(
            _paths.LogsDirectory,
            $"diagnostics-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.json");

        string json = JsonSerializer.Serialize(snapshot, new JsonSerializerOptions { WriteIndented = true });
        await File.WriteAllTextAsync(filePath, json, Encoding.UTF8, ct);
        return filePath;
    }
}
