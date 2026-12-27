using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;

namespace PhoneKey.Service.Hosting;

/// <summary>
/// OS-enforced single-instance guard preventing duplicate <c>PhoneKey.Service</c> processes
/// across both the same data directory and across Windows sessions (for example, preventing a
/// Console Mode instance in Session 1 from starting while the Session 0 Windows Service is
/// already running under <c>%ProgramData%</c>). Automatically released by the Windows kernel
/// if the process terminates abruptly.
/// </summary>
public sealed class SingleInstanceServiceGuard : IDisposable
{
    public const string GlobalServiceInstanceEventName = @"Global\PhoneKey.ServiceInstance.v1";

    private readonly string _lockFilePath;
    private readonly string? _globalEventName;
    private readonly SecurityIdentifier? _authorizedOwnerSid;
    private FileStream? _lockStream;
    private EventWaitHandle? _globalHandle;

    public SingleInstanceServiceGuard(AppDataPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _lockFilePath = Path.Combine(paths.RootDirectory, "phonekey-service-instance.lock");

        var svcCfg = paths.TryLoadServiceConfig();
        if (svcCfg is not null && ServiceDirectorySecurity.TryParseSid(svcCfg.AuthorizedOwnerSid, out var parsedSid))
        {
            _authorizedOwnerSid = parsedSid;
        }

        if (!string.IsNullOrWhiteSpace(paths.GlobalCoordinationScope))
        {
            _globalEventName = $"Local\\PhoneKey.ServiceInstance.{paths.GlobalCoordinationScope}";
        }
        else if (IsDefaultProductionPath(paths.RootDirectory))
        {
            _globalEventName = GlobalServiceInstanceEventName;
        }
    }

    public bool TryAcquire()
    {
        if (_lockStream is not null)
        {
            return true;
        }

        EventWaitHandle? acquiredGlobal = null;
        if (!TryAcquireGlobalGuard(out acquiredGlobal))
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

            using var proc = Process.GetCurrentProcess();
            byte[] content = Encoding.UTF8.GetBytes(
                $"pid={proc.Id};session={proc.SessionId};utc={DateTimeOffset.UtcNow:O}");
            stream.SetLength(0);
            stream.Write(content, 0, content.Length);
            stream.Flush();
            _lockStream = stream;
            _globalHandle = acquiredGlobal;
            return true;
        }
        catch (IOException)
        {
            acquiredGlobal?.Dispose();
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            acquiredGlobal?.Dispose();
            return false;
        }
    }

    private bool TryAcquireGlobalGuard(out EventWaitHandle? acquiredHandle)
    {
        acquiredHandle = null;
        if (string.IsNullOrWhiteSpace(_globalEventName) || !OperatingSystem.IsWindows())
        {
            return true;
        }

        try
        {
            if (EventWaitHandle.TryOpenExisting(_globalEventName, out var existing))
            {
                existing.Dispose();
                return false;
            }
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch
        {
            // Ignore probe errors
        }

        bool isGlobal = _globalEventName.StartsWith(@"Global\", StringComparison.OrdinalIgnoreCase);
        if (isGlobal && SafeGetCurrentSessionId() != 0)
        {
            return true;
        }

        try
        {
            var sec = new EventWaitHandleSecurity();
            sec.AddAccessRule(new EventWaitHandleAccessRule(
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                EventWaitHandleRights.FullControl,
                AccessControlType.Allow));
            sec.AddAccessRule(new EventWaitHandleAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                EventWaitHandleRights.FullControl,
                AccessControlType.Allow));
            var curSid = WindowsIdentity.GetCurrent().User;
            if (curSid is not null)
            {
                sec.AddAccessRule(new EventWaitHandleAccessRule(curSid, EventWaitHandleRights.FullControl, AccessControlType.Allow));
            }
            if (_authorizedOwnerSid is not null && (curSid is null || !_authorizedOwnerSid.Equals(curSid)))
            {
                sec.AddAccessRule(new EventWaitHandleAccessRule(
                    _authorizedOwnerSid,
                    EventWaitHandleRights.Synchronize | EventWaitHandleRights.ReadPermissions,
                    AccessControlType.Allow));
            }

            var handle = EventWaitHandleAcl.Create(
                initialState: false,
                mode: EventResetMode.ManualReset,
                name: _globalEventName,
                createdNew: out bool createdNew,
                eventSecurity: sec);
            if (!createdNew)
            {
                handle.Dispose();
                return false;
            }
            acquiredHandle = handle;
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return isGlobal;
        }
        catch
        {
            return isGlobal;
        }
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

    public void Dispose()
    {
        var s = Interlocked.Exchange(ref _lockStream, null);
        var g = Interlocked.Exchange(ref _globalHandle, null);
        if (s is not null)
        {
            try { s.Dispose(); } catch { /* ignore */ }
        }
        if (g is not null)
        {
            try { g.Dispose(); } catch { /* ignore */ }
        }
    }
}
