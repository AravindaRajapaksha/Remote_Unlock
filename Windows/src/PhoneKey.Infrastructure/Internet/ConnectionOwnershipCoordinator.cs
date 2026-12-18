using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Cross-process single-owner coordination lock using an OS-enforced exclusive lock file
/// (<c>connection-owner.lock</c>, <see cref="FileShare.None"/>) so <c>PhoneKey.App</c> and
/// <c>PhoneKey.Service</c> (or duplicate service instances) never compete for the same active
/// backend WebSocket session simultaneously.
///
/// <para>
/// Unlike a thread-affine <see cref="Mutex"/>, an exclusive <see cref="FileStream"/> lock works
/// safely across async/await continuations and is automatically released by the Windows kernel
/// if the owning process terminates abruptly. A companion read-only metadata file
/// (<c>connection-owner.meta.json</c>) records the owning PID, process name, session ID, and UTC
/// timestamp purely for operator diagnostics.
/// </para>
/// </summary>
public sealed class ConnectionOwnershipCoordinator : IConnectionOwnershipCoordinator
{
    private sealed record OwnerMetadata(int Pid, string ProcessName, int SessionId, DateTimeOffset AcquiredAtUtc);

    private readonly string _lockFilePath;
    private readonly string _metadataFilePath;
    private readonly ILogger<ConnectionOwnershipCoordinator>? _logger;
    private readonly object _lock = new();
    private FileStream? _lockStream;
    private bool _disposed;

    public ConnectionOwnershipCoordinator(
        AppDataPaths paths,
        ILogger<ConnectionOwnershipCoordinator>? logger = null)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _lockFilePath = Path.Combine(paths.RootDirectory, "connection-owner.lock");
        _metadataFilePath = Path.Combine(paths.RootDirectory, "connection-owner.meta.json");
        _logger = logger;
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
                WriteOwnerMetadataSafe(meta);

                _logger?.LogInformation(
                    "Acquired exclusive PhoneKey relay connection ownership (PID={Pid}, Process={Process}, Session={Session}, Lock={LockPath}).",
                    meta.Pid, meta.ProcessName, meta.SessionId, _lockFilePath);

                return true;
            }
            catch (IOException)
            {
                string existingOwner = GetCurrentOwnerSummary() ?? "another PhoneKey process";
                _logger?.LogInformation(
                    "Exclusive PhoneKey relay connection ownership is currently held by {ExistingOwner}. Remaining Owner=False.",
                    existingOwner);
                return false;
            }
            catch (UnauthorizedAccessException ex)
            {
                _logger?.LogWarning(ex, "UnauthorizedAccessException acquiring connection ownership lock at {LockPath}.", _lockFilePath);
                return false;
            }
        }
    }

    public void ReleaseOwnership()
    {
        lock (_lock)
        {
            if (_lockStream is null)
            {
                return;
            }

            try
            {
                DeleteOwnerMetadataSafe();
                _lockStream.Dispose();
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

            ReleaseOwnership();
            _disposed = true;
        }
    }
}
