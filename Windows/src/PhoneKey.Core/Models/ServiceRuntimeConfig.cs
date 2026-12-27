namespace PhoneKey.Core.Models;

/// <summary>
/// Controls how Windows CNG device identity keys and DPAPI secrets are scoped at rest.
/// </summary>
public enum StorageSecurityScope
{
    /// <summary>
    /// Standard per-user Console / Desktop Mode (<c>%LOCALAPPDATA%\NuranovaSolutions\PhoneKey</c>):
    /// CurrentUser non-exportable CNG key + CurrentUser DPAPI.
    /// </summary>
    CurrentUser = 0,

    /// <summary>
    /// Hardened Windows Session 0 Virtual Service Account Mode
    /// (<c>NT SERVICE\PhoneKeyBackgroundService</c> under ACL-hardened
    /// <c>C:\ProgramData\NuranovaSolutions\PhoneKey</c>):
    /// Machine-scoped non-exportable CNG key with explicit service-SID DACL +
    /// LocalMachine DPAPI protected by strict NTFS directory ACLs.
    /// </summary>
    ServiceMachineScoped = 1
}

public enum LocalBackendSupervisionState
{
    Disabled = 0,
    AdoptingExternal = 1,
    Starting = 2,
    RunningManaged = 3,
    Restarting = 4,
    PortConflictExternal = 5,
    Faulted = 6,
    Stopped = 7
}

public sealed record LocalBackendSupervisorSnapshot
{
    public LocalBackendSupervisionState State { get; init; } = LocalBackendSupervisionState.Disabled;
    public int? ManagedProcessId { get; init; }
    public int Port { get; init; } = 8443;
    public int RestartCount { get; init; }
    public DateTimeOffset? LastHealthyUtc { get; init; }
    public string StatusMessage { get; init; } = "Local Wi-Fi backend supervision disabled.";
    public string? LastError { get; init; }
}

/// <summary>
/// Read-only status provider implemented by the Session 0 Local Wi-Fi backend supervisor
/// so Named Pipe IPC and diagnostics report live pre-logon backend state accurately.
/// </summary>
public interface ILocalBackendSupervisorStatusProvider
{
    LocalBackendSupervisorSnapshot CurrentSnapshot { get; }
}

public sealed class LocalBackendSupervisorConfig
{
    public bool Enabled { get; set; }
    public string NodeExecutablePath { get; set; } = string.Empty;
    public string ServerDirectory { get; set; } = string.Empty;
    public string EntryScriptRelativePath { get; set; } = "scripts/start-local-wifi.mjs";
    public string? DatabaseUrl { get; set; }
    public string? LocalTlsDirectory { get; set; }
    public string? PublicTlsInfoDirectory { get; set; }
    public string? LogDirectory { get; set; }
    public int Port { get; set; } = 8443;
    public string BindAddress { get; set; } = "0.0.0.0";
    public int HealthCheckIntervalSeconds { get; set; } = 15;
    public int MaxRestartBackoffSeconds { get; set; } = 60;

    public void Normalize()
    {
        if (Port < 1024 || Port > 65535) Port = 8443;
        if (string.IsNullOrWhiteSpace(BindAddress)) BindAddress = "0.0.0.0";
        if (string.IsNullOrWhiteSpace(EntryScriptRelativePath)) EntryScriptRelativePath = "scripts/start-local-wifi.mjs";
        DatabaseUrl = string.IsNullOrWhiteSpace(DatabaseUrl) ? null : DatabaseUrl.Trim();
        LocalTlsDirectory = string.IsNullOrWhiteSpace(LocalTlsDirectory) ? null : LocalTlsDirectory.Trim();
        PublicTlsInfoDirectory = string.IsNullOrWhiteSpace(PublicTlsInfoDirectory) ? null : PublicTlsInfoDirectory.Trim();
        LogDirectory = string.IsNullOrWhiteSpace(LogDirectory) ? null : LogDirectory.Trim();
        HealthCheckIntervalSeconds = Math.Clamp(HealthCheckIntervalSeconds, 5, 120);
        MaxRestartBackoffSeconds = Math.Clamp(MaxRestartBackoffSeconds, 10, 300);
    }
}

public sealed class ServiceMigrationManifest
{
    public int SchemaVersion { get; set; } = 1;
    public DateTimeOffset MigratedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public string SourceUserDataDirectory { get; set; } = string.Empty;
    public string TargetServiceDataDirectory { get; set; } = string.Empty;
    public StorageSecurityScope TargetStorageScope { get; set; } = StorageSecurityScope.ServiceMachineScoped;
    public string? PreservedUserDeviceId { get; set; }
    public string? PreservedUserPublicKeyFingerprint { get; set; }
    public List<string> PreservedTrustedDeviceIds { get; set; } = new();
    public bool PreservedRemoteAuthConsentRecorded { get; set; }
    public bool RequiresExplicitServiceIdentityPairing { get; set; }
    public bool RollbackSupported { get; set; } = true;
    public string Notes { get; set; } = string.Empty;
}

/// <summary>
/// Service-owned runtime security &amp; supervision configuration persisted in
/// <c>service-config.json</c> under the ACL-hardened service data directory.
/// </summary>
public sealed class PhoneKeyServiceConfig
{
    public const int CurrentSchemaVersion = 1;

    public int SchemaVersion { get; set; } = CurrentSchemaVersion;
    public string HostingMode { get; set; } = "Console";
    public StorageSecurityScope StorageScope { get; set; } = StorageSecurityScope.CurrentUser;

    /// <summary>
    /// Explicit Windows SID of the interactive human device owner authorized to control the
    /// Session 0 background service over Named Pipe IPC (<c>PhoneKey.App</c>).
    /// </summary>
    public string? AuthorizedOwnerSid { get; set; }

    /// <summary>
    /// Human-readable audit label of the authorized owner account (e.g., <c>WORKSTATION\username</c>).
    /// </summary>
    public string? AuthorizedOwnerAccount { get; set; }

    /// <summary>
    /// Optional executable allowlist for mutating IPC commands (<c>REQUEST_AUTH</c>,
    /// <c>CANCEL_AUTH</c>, pairing commands). Read-only <c>GET_STATUS</c> still permits
    /// authorized diagnostics callers.
    /// </summary>
    public List<string> AllowedIpcExecutables { get; set; } = new()
    {
        "PhoneKey.exe",
        "PhoneKey.Cli.exe",
        "LogonUI.exe"
    };

    public LocalBackendSupervisorConfig LocalBackendSupervision { get; set; } = new();

    /// <summary>
    /// Non-negotiable security invariant: always false (PhoneKey does not bypass Windows logon).
    /// </summary>
    public bool WindowsUnlockAuthority => false;
}

public sealed record ServiceMigrationResult
{
    public required bool Succeeded { get; init; }
    public required string Message { get; init; }
    public ServiceMigrationManifest? Manifest { get; init; }
    public int MigratedTrustedDeviceCount { get; init; }
    public bool RequiresExplicitServiceIdentityPairing { get; init; }
}

public sealed record RollbackReadinessReport
{
    public required bool ReadyForRollback { get; init; }
    public required string SourceUserDataDirectory { get; init; }
    public bool SettingsPresent { get; init; }
    public bool TrustedStoreIntegrityVerified { get; init; }
    public int PreservedTrustedDeviceCount { get; init; }
    public string? PreservedUserDeviceId { get; init; }
    public bool PreservedUserPrivateKeyAccessible { get; init; }
    public string Summary { get; init; } = string.Empty;
}
