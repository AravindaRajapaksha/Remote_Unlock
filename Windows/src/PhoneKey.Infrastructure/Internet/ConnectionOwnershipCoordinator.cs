using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Cross-process and cross-session single-owner coordination lock combining:
/// 1. An OS-enforced exclusive lock file (<c>connection-owner.lock</c>, <see cref="FileShare.None"/>), and
/// 2. A kernel-enforced named <see cref="EventWaitHandle"/> (<c>Global\PhoneKey.RelayOwnership.v1</c>
///    in Session 0, or test-scoped <c>Local\...</c> in isolated tests) so Session 0
///    <c>PhoneKeyBackgroundService</c> and Session 1+ <c>PhoneKey.App</c> NEVER compete for the
///    same backend WebSocket session even when they store data in different directories
///    (<c>%ProgramData%</c> vs <c>%LOCALAPPDATA%</c>).
///
/// <para>
/// Unlike a thread-affine <see cref="Mutex"/>, both the <see cref="FileStream"/> lock and named
/// <see cref="EventWaitHandle"/> are safe across <c>async/await</c> continuations and are
/// automatically released by the Windows kernel if the owning process crashes unexpectedly.
/// </para>
/// </summary>
public sealed class ConnectionOwnershipCoordinator : IConnectionOwnershipCoordinator
{
    public const string GlobalRelayOwnershipEventName = @"Global\PhoneKey.RelayOwnership.v1";

    private sealed record OwnerMetadata(int Pid, string ProcessName, int SessionId, DateTimeOffset AcquiredAtUtc);

    private readonly string _lockFilePath;
    private readonly string _metadataFilePath;
    private readonly string? _globalEventName;
    private readonly SecurityIdentifier? _authorizedOwnerSid;
    private readonly ILogger<ConnectionOwnershipCoordinator>? _logger;
    private readonly object _lock = new();
    private FileStream? _lockStream;
    private EventWaitHandle? _globalOwnershipHandle;
    private bool _disposed;

    public ConnectionOwnershipCoordinator(
        AppDataPaths paths,
        ILogger<ConnectionOwnershipCoordinator>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _lockFilePath = Path.Combine(paths.RootDirectory, "connection-owner.lock");
        _metadataFilePath = Path.Combine(paths.RootDirectory, "connection-owner.meta.json");
        _logger = logger;

        var svcCfg = paths.TryLoadServiceConfig();
        if (svcCfg is not null && ServiceDirectorySecurity.TryParseSid(svcCfg.AuthorizedOwnerSid, out var parsedSid))
        {
            _authorizedOwnerSid = parsedSid;
        }

        if (!string.IsNullOrWhiteSpace(paths.GlobalCoordinationScope))
        {
            _globalEventName = $"Local\\PhoneKey.RelayOwnership.{paths.GlobalCoordinationScope}";
        }
        else if (IsDefaultProductionPath(paths.RootDirectory))
        {
            _globalEventName = GlobalRelayOwnershipEventName;
        }
    }

    public bool HasOwnership
    {
        get
        {
            lock (_lock) return _lockStream is not null;
        }
    }

    public bool TryAcquireOwnership()
    {
        lock (_lock)
        {
            if (_disposed)
            {
                _logger?.LogWarning("Connection ownership acquisition refused because coordinator is disposed.");
                return false;
            }

            if (_lockStream is not null)
            {
                return true;
            }

            EventWaitHandle? acquiredGlobalHandle = null;
            if (!TryAcquireCrossSessionCoordination(out acquiredGlobalHandle))
            {
                return false;
            }

            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_lockFilePath)!);
                var stream = new FileStream(
                    _lockFilePath,
                    FileMode.OpenOrCreate,
                    FileAccess.ReadWrite,
                    FileShare.None,
                    bufferSize: 64,
                    FileOptions.DeleteOnClose);

                using var currentProc = Process.GetCurrentProcess();
                var meta = new OwnerMetadata(
                    currentProc.Id,
                    currentProc.ProcessName,
                    currentProc.SessionId,
                    DateTimeOffset.UtcNow);

                byte[] pidBytes = Encoding.UTF8.GetBytes(
                    $"pid={meta.Pid};process={meta.ProcessName};session={meta.SessionId};utc={meta.AcquiredAtUtc:O}");
                stream.SetLength(0);
                stream.Write(pidBytes, 0, pidBytes.Length);
                stream.Flush();

                _lockStream = stream;
                _globalOwnershipHandle = acquiredGlobalHandle;
                WriteOwnerMetadataSafe(meta);

                _logger?.LogInformation(
                    "Acquired exclusive PhoneKey relay connection ownership (PID={Pid}, Process={Process}, Session={Session}, Lock={LockPath}, CrossSessionHandle={GlobalHeld}).",
                    meta.Pid, meta.ProcessName, meta.SessionId, _lockFilePath, _globalOwnershipHandle is not null);

                return true;
            }
            catch (IOException)
            {
                acquiredGlobalHandle?.Dispose();
                string existingOwner = GetCurrentOwnerSummary() ?? "another PhoneKey process";
                _logger?.LogInformation(
                    "Exclusive PhoneKey relay connection ownership is currently held by {ExistingOwner}. Remaining Owner=False.",
                    existingOwner);
                return false;
            }
            catch (UnauthorizedAccessException ex)
            {
                acquiredGlobalHandle?.Dispose();
                _logger?.LogWarning(ex, "UnauthorizedAccessException acquiring connection ownership lock at {LockPath}.", _lockFilePath);
                return false;
            }
        }
    }

    public void ReleaseOwnership()
    {
        lock (_lock)
        {
            if (_lockStream is null && _globalOwnershipHandle is null)
            {
                return;
            }

            try
            {
                DeleteOwnerMetadataSafe();
                _lockStream?.Dispose();
                _globalOwnershipHandle?.Dispose();
                _logger?.LogInformation(
                    "Released exclusive PhoneKey relay connection ownership (PID={Pid}, Lock={LockPath}).",
                    Environment.ProcessId, _lockFilePath);
            }
            catch (Exception ex)
            {
                _logger?.LogDebug(ex, "Best-effort ownership lock release encountered an error.");
            }
            finally
            {
                _lockStream = null;
                _globalOwnershipHandle = null;
            }
        }
    }

    public string? GetCurrentOwnerSummary()
    {
        try
        {
            if (!File.Exists(_metadataFilePath))
            {
                return null;
            }

            string json = File.ReadAllText(_metadataFilePath, Encoding.UTF8);
            var meta = JsonSerializer.Deserialize<OwnerMetadata>(json);
            if (meta is null)
            {
                return null;
            }

            return $"{meta.ProcessName} (PID={meta.Pid}, Session={meta.SessionId}, Since={meta.AcquiredAtUtc:HH:mm:ss} UTC)";
        }
        catch
        {
            return null;
        }
    }

    private bool TryAcquireCrossSessionCoordination(out EventWaitHandle? acquiredHandle)
    {
        acquiredHandle = null;
        if (string.IsNullOrWhiteSpace(_globalEventName) || !OperatingSystem.IsWindows())
        {
            return true;
        }

        // First check if a cross-session owner (e.g., Session 0 Windows Service) already holds the kernel event.
        try
        {
            if (EventWaitHandle.TryOpenExisting(_globalEventName, out var existing))
            {
                existing.Dispose();
                _logger?.LogInformation(
                    "Cross-session PhoneKey relay ownership kernel handle '{HandleName}' is already held by another session/service. Remaining Owner=False.",
                    _globalEventName);
                return false;
            }
        }
        catch (UnauthorizedAccessException)
        {
            // Object exists in Session 0 with restricted DACL -> Session 0 service owns the relay!
            _logger?.LogInformation(
                "Cross-session PhoneKey relay ownership kernel handle '{HandleName}' is held by a privileged Session 0 service. Remaining Owner=False.",
                _globalEventName);
            return false;
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Non-fatal check on cross-session kernel handle '{HandleName}'.", _globalEventName);
        }

        bool isGlobalNamespace = _globalEventName.StartsWith(@"Global\", StringComparison.OrdinalIgnoreCase);
        if (isGlobalNamespace && SafeGetCurrentSessionId() != 0)
        {
            // Standard non-elevated Session 1+ desktop users typically lack SeCreateGlobalPrivilege;
            // we already confirmed no Session 0 Global\ owner exists, so fall through to the local file lock.
            return true;
        }

        try
        {
            var security = BuildCrossSessionEventSecurity();
            var handle = EventWaitHandleAcl.Create(
                initialState: false,
                mode: EventResetMode.ManualReset,
                name: _globalEventName,
                createdNew: out bool createdNew,
                eventSecurity: security);

            if (!createdNew)
            {
                handle.Dispose();
                _logger?.LogInformation(
                    "Cross-session PhoneKey relay ownership kernel handle '{HandleName}' was already created concurrently. Remaining Owner=False.",
                    _globalEventName);
                return false;
            }

            acquiredHandle = handle;
            return true;
        }
        catch (UnauthorizedAccessException ex)
        {
            if (isGlobalNamespace)
            {
                _logger?.LogDebug(ex, "Unable to create Global\\ kernel ownership event in current privilege context; relying on directory lock.");
                return true;
            }
            return false;
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Unexpected error creating cross-session kernel handle '{HandleName}'.", _globalEventName);
            return !isGlobalNamespace ? false : true;
        }
    }

    private EventWaitHandleSecurity BuildCrossSessionEventSecurity()
    {
        var security = new EventWaitHandleSecurity();
        security.AddAccessRule(new EventWaitHandleAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            EventWaitHandleRights.FullControl,
            AccessControlType.Deny));
        security.AddAccessRule(new EventWaitHandleAccessRule(
            new SecurityIdentifier(WellKnownSidType.AnonymousSid, null),
            EventWaitHandleRights.FullControl,
            AccessControlType.Deny));

        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        security.AddAccessRule(new EventWaitHandleAccessRule(systemSid, EventWaitHandleRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new EventWaitHandleAccessRule(adminsSid, EventWaitHandleRights.FullControl, AccessControlType.Allow));

        var currentSid = WindowsIdentity.GetCurrent().User;
        if (currentSid is not null && !currentSid.Equals(systemSid) && !currentSid.Equals(adminsSid))
        {
            security.AddAccessRule(new EventWaitHandleAccessRule(currentSid, EventWaitHandleRights.FullControl, AccessControlType.Allow));
        }

        if (_authorizedOwnerSid is not null &&
            !_authorizedOwnerSid.Equals(systemSid) &&
            !_authorizedOwnerSid.Equals(adminsSid) &&
            (currentSid is null || !_authorizedOwnerSid.Equals(currentSid)))
        {
            security.AddAccessRule(new EventWaitHandleAccessRule(
                _authorizedOwnerSid,
                EventWaitHandleRights.Synchronize | EventWaitHandleRights.ReadPermissions,
                AccessControlType.Allow));
        }

        return security;
    }

    private static bool IsDefaultProductionPath(string rootDirectory)
    {
        string normalized = Path.GetFullPath(rootDirectory).TrimEnd('\\');
        return string.Equals(normalized, Path.GetFullPath(AppDataPaths.DefaultUserDataDirectory).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase) ||
               string.Equals(normalized, Path.GetFullPath(AppDataPaths.DefaultServiceProgramDataDirectory).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
    }

    private static int SafeGetCurrentSessionId()
    {
        try
        {
            using var proc = Process.GetCurrentProcess();
            return proc.SessionId;
        }
        catch
        {
            return -1;
        }
    }

    private void WriteOwnerMetadataSafe(OwnerMetadata meta)
    {
        try
        {
            string json = JsonSerializer.Serialize(meta);
            File.WriteAllText(_metadataFilePath, json, Encoding.UTF8);
        }
        catch
        {
            // Companion diagnostics metadata must never interfere with OS lock exclusivity.
        }
    }

    private void DeleteOwnerMetadataSafe()
    {
        try
        {
            if (File.Exists(_metadataFilePath))
            {
                File.Delete(_metadataFilePath);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
        }
        ReleaseOwnership();
    }
}
