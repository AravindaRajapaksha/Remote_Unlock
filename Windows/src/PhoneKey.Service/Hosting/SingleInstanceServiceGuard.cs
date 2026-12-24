using System.Diagnostics;
using System.Text;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Service.Hosting;

/// <summary>
/// OS-enforced single-instance guard preventing duplicate <c>PhoneKey.Service</c> processes
/// (for example, accidentally launching Console Mode while Windows Service Mode is already active).
/// Automatically released by the Windows kernel if the process terminates abruptly.
/// </summary>
public sealed class SingleInstanceServiceGuard : IDisposable
{
    private readonly string _lockFilePath;
    private FileStream? _lockStream;

    public SingleInstanceServiceGuard(AppDataPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _lockFilePath = Path.Combine(paths.RootDirectory, "phonekey-service-instance.lock");
    }

    public bool TryAcquire()
    {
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

            using var proc = Process.GetCurrentProcess();
            byte[] content = Encoding.UTF8.GetBytes(
                $"pid={proc.Id};session={proc.SessionId};utc={DateTimeOffset.UtcNow:O}");
            stream.SetLength(0);
            stream.Write(content, 0, content.Length);
            stream.Flush();
            _lockStream = stream;
            return true;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        var s = Interlocked.Exchange(ref _lockStream, null);
        if (s is not null)
        {
            try { s.Dispose(); } catch { /* ignore */ }
        }
    }
}
