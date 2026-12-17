using System.Text;
using PhoneKey.Core.Interfaces;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Cross-process single-owner coordination lock using an OS-enforced exclusive lock file
/// (<c>connection-owner.lock</c>, <see cref="FileShare.None"/>) so <c>PhoneKey.App</c> and
/// <c>PhoneKey.Service</c> never compete for the same active backend WebSocket session.
///
/// <para>
/// Unlike <see cref="Mutex"/>, an exclusive <see cref="FileStream"/> lock has no thread affinity
/// across async continuations and is automatically released by Windows if a process exits abruptly.
/// </para>
/// </summary>
public sealed class ConnectionOwnershipCoordinator : IConnectionOwnershipCoordinator
{
    private readonly string _lockFilePath;
    private readonly object _lock = new();
    private FileStream? _lockStream;
    private bool _disposed;

    public ConnectionOwnershipCoordinator(AppDataPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _lockFilePath = Path.Combine(paths.RootDirectory, "connection-owner.lock");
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

                byte[] pidBytes = Encoding.UTF8.GetBytes($"pid={Environment.ProcessId};utc={DateTimeOffset.UtcNow:O}");
                stream.SetLength(0);
                stream.Write(pidBytes, 0, pidBytes.Length);
                stream.Flush();

                _lockStream = stream;
                return true;
            }
            catch (IOException)
            {
                // Another PhoneKey process currently holds exclusive connection ownership.
                return false;
            }
            catch (UnauthorizedAccessException)
            {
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
                _lockStream.Dispose();
            }
            catch
            {
                // Best-effort release
            }
            finally
            {
                _lockStream = null;
            }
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
