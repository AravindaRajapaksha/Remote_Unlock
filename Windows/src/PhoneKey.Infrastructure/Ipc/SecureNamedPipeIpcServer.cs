using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Infrastructure.Ipc;

/// <summary>
/// Hardened Windows Named Pipe IPC server (<c>\\.\pipe\PhoneKey.AuthService.v1</c>).
///
/// <para>
/// Security controls:
/// - Explicit Win32 DACL denying <c>NT AUTHORITY\NETWORK</c> and <c>ANONYMOUS LOGON</c>,
///   and allowing ONLY <c>LocalSystem</c>, <c>BUILTIN\Administrators</c>, and the authorized owner SID.
/// - Extracts real client OS identity via <c>RunAsClient</c> + <c>GetNamedPipeClientProcessId</c>.
/// - Enforces bounded request size (<c>&lt;= 4096 bytes</c>) and strict per-connection timeouts.
/// - Never opens a network socket and never exposes a generic Windows unlock command.
/// </para>
/// </summary>
public sealed class SecureNamedPipeIpcServer
{
    public const int MaxConcurrentConnections = 4;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly IBackgroundAuthenticationCoordinator _coordinator;
    private readonly ILogger<SecureNamedPipeIpcServer>? _logger;
    private readonly string _pipeName;
    private readonly SecurityIdentifier? _authorizedOwnerSid;

    public SecureNamedPipeIpcServer(
        IBackgroundAuthenticationCoordinator coordinator,
        ILogger<SecureNamedPipeIpcServer>? logger = null,
        string pipeName = PhoneKeyIpcConstants.AuthServicePipeName,
        SecurityIdentifier? authorizedOwnerSid = null)
    {
        _coordinator = coordinator ?? throw new ArgumentNullException(nameof(coordinator));
        _logger = logger;
        _pipeName = string.IsNullOrWhiteSpace(pipeName) ? PhoneKeyIpcConstants.AuthServicePipeName : pipeName;
        _authorizedOwnerSid = authorizedOwnerSid ?? WindowsIdentity.GetCurrent().User;
    }

    public string PipeName => _pipeName;
    public SecurityIdentifier? AuthorizedOwnerSid => _authorizedOwnerSid;

    public PipeSecurity BuildHardenedPipeSecurity()
    {
        var security = new PipeSecurity();

        // Explicit DENY rules first for defense-in-depth (prevent remote SMB pipe access & anonymous callers)
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));

        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AnonymousSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Deny));

        // Explicit ALLOW rules ONLY for LocalSystem (LogonUI / Service), Administrators,
        // the running service principal SID, and the explicitly configured authorized owner SID.
        var localSystemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        security.AddAccessRule(new PipeAccessRule(
            localSystemSid,
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        security.AddAccessRule(new PipeAccessRule(
            adminsSid,
            PipeAccessRights.ReadWrite,
            AccessControlType.Allow));

        var currentProcessSid = WindowsIdentity.GetCurrent().User;
        if (currentProcessSid is not null &&
            !currentProcessSid.Equals(localSystemSid) &&
            !currentProcessSid.Equals(adminsSid))
        {
            security.AddAccessRule(new PipeAccessRule(
                currentProcessSid,
                PipeAccessRights.FullControl,
                AccessControlType.Allow));
        }

        if (_authorizedOwnerSid is not null &&
            !_authorizedOwnerSid.Equals(localSystemSid) &&
            !_authorizedOwnerSid.Equals(adminsSid) &&
            (currentProcessSid is null || !_authorizedOwnerSid.Equals(currentProcessSid)))
        {
            security.AddAccessRule(new PipeAccessRule(
                _authorizedOwnerSid,
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));
        }

        return security;
    }

    public async Task RunLoopAsync(CancellationToken stoppingToken)
    {
        _logger?.LogInformation(
            "Hardened local IPC pipe listening: \\\\.\\pipe\\{PipeName} (MaxConcurrent={MaxConcurrent})",
            _pipeName,
            MaxConcurrentConnections);

        using var connectionSlots = new SemaphoreSlim(MaxConcurrentConnections, MaxConcurrentConnections);
        var activeHandlers = new ConcurrentDictionary<Task, byte>();

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                await connectionSlots.WaitAsync(stoppingToken);
                NamedPipeServerStream? server = null;
                bool handedOff = false;

                try
                {
                    var security = BuildHardenedPipeSecurity();
                    server = NamedPipeServerStreamAcl.Create(
                        _pipeName,
                        PipeDirection.InOut,
                        maxNumberOfServerInstances: MaxConcurrentConnections,
                        PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous,
                        inBufferSize: PhoneKeyIpcConstants.MaxIpcMessageBytes,
                        outBufferSize: PhoneKeyIpcConstants.MaxIpcMessageBytes * 4,
                        security);

                    await server.WaitForConnectionAsync(stoppingToken);

                    // Dispatch connected pipe client concurrently so 450ms-1200ms status polls
                    // never block behind long-running pairing or authentication IPC calls.
                    var connectedPipe = server;
                    handedOff = true;
                    Task handlerTask = Task.Run(async () =>
                    {
                        try
                        {
                            await HandleClientConnectionAsync(connectedPipe, stoppingToken);
                        }
                        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                        {
                            // Normal shutdown
                        }
                        catch (Exception ex)
                        {
                            _logger?.LogWarning(ex, "Local IPC named pipe client handler error; failing closed.");
                        }
                        finally
                        {
                            await connectedPipe.DisposeAsync();
                            connectionSlots.Release();
                        }
                    }, CancellationToken.None);

                    activeHandlers[handlerTask] = 0;
                    _ = handlerTask.ContinueWith(
                        t => activeHandlers.TryRemove(t, out _),
                        CancellationToken.None,
                        TaskContinuationOptions.ExecuteSynchronously,
                        TaskScheduler.Default);
                }
                catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger?.LogWarning(ex, "Local IPC named pipe accept cycle error; continuing fail-closed.");
                    try
                    {
                        await Task.Delay(TimeSpan.FromMilliseconds(250), stoppingToken);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                }
                finally
                {
                    if (!handedOff)
                    {
                        if (server is not null)
                        {
                            await server.DisposeAsync();
                        }
                        connectionSlots.Release();
                    }
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
            // Normal shutdown
        }
        finally
        {
            var pending = activeHandlers.Keys.ToArray();
            if (pending.Length > 0)
            {
                try
                {
                    await Task.WhenAll(pending).WaitAsync(TimeSpan.FromSeconds(2));
                }
                catch
                {
                    // Bounded shutdown drain
                }
            }
        }
    }

    private async Task HandleClientConnectionAsync(NamedPipeServerStream server, CancellationToken stoppingToken)
    {
        using var connCts = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        connCts.CancelAfter(PhoneKeyIpcConstants.DefaultIpcTimeoutMs);

        string? rawRequest = await ReadBoundedLineAsync(server, PhoneKeyIpcConstants.MaxIpcMessageBytes + 128, connCts.Token);
        if (rawRequest is null)
        {
            return;
        }

        // Impersonate ONLY after reading at least one byte from client (Win32 ImpersonateNamedPipeClient requirement)
        var caller = ExtractVerifiedCallerIdentity(server);

        IpcResponseEnvelope response;
        if (string.Equals(rawRequest.Trim(), "STATUS", StringComparison.OrdinalIgnoreCase))
        {
            response = await _coordinator.HandleRequestAsync(
                new IpcRequestEnvelope
                {
                    ProtocolVersion = PhoneKeyIpcConstants.IpcProtocolVersion,
                    Command = PhoneKeyIpcConstants.CmdGetStatus
                },
                caller,
                connCts.Token);
        }
        else
        {
            response = await _coordinator.HandleRawJsonRequestAsync(rawRequest, caller, connCts.Token);
        }

        string responseJson = JsonSerializer.Serialize(response, JsonOptions);
        byte[] outBytes = Encoding.UTF8.GetBytes(responseJson + "\n");
        await server.WriteAsync(outBytes, connCts.Token);
        await server.FlushAsync(connCts.Token);
    }

    private IpcCallerIdentity ExtractVerifiedCallerIdentity(NamedPipeServerStream server)
    {
        int clientPid = -1;
        int clientSessionId = -1;
        string? exePath = null;
        uint rawClientPid = 0;

        try
        {
            if (GetNamedPipeClientProcessId(server.SafePipeHandle.DangerousGetHandle(), out rawClientPid) && rawClientPid > 0)
            {
                clientPid = unchecked((int)rawClientPid);
                if (ProcessIdToSessionId(rawClientPid, out uint sidVal))
                {
                    clientSessionId = unchecked((int)sidVal);
                }

                // Attempt limited image-path query directly first (succeeds for same-principal or LocalSystem callers).
                exePath = TryQueryProcessImagePath(rawClientPid);
            }
        }
        catch
        {
            // Best-effort PID extraction
        }

        string accountSid = string.Empty;
        string accountName = string.Empty;
        bool isLocalSystem = false;
        bool isAdmin = false;
        bool isOwner = false;

        try
        {
            server.RunAsClient(() =>
            {
                using var id = WindowsIdentity.GetCurrent();
                accountSid = id.User?.Value ?? string.Empty;
                accountName = id.Name ?? string.Empty;
                isLocalSystem = id.IsSystem;
                var principal = new WindowsPrincipal(id);
                isAdmin = principal.IsInRole(WindowsBuiltInRole.Administrator);
                isOwner = _authorizedOwnerSid is not null &&
                          id.User is not null &&
                          id.User.Equals(_authorizedOwnerSid);

                // Under least-privilege Virtual Service Accounts (NT SERVICE\PhoneKeyBackgroundService),
                // opening an interactive user's process directly throws Access Denied because the service
                // deliberately holds zero SeDebugPrivilege. Querying PROCESS_QUERY_LIMITED_INFORMATION while
                // impersonating the connecting client resolves the kernel image path safely without elevating.
                if (rawClientPid > 0)
                {
                    if (clientSessionId < 0 && ProcessIdToSessionId(rawClientPid, out uint impSessionId))
                    {
                        clientSessionId = unchecked((int)impSessionId);
                    }
                    if (string.IsNullOrWhiteSpace(exePath))
                    {
                        exePath = TryQueryProcessImagePath(rawClientPid);
                    }
                }
            });
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Failed to impersonate local IPC client to verify SID; failing closed.");
        }

        return new IpcCallerIdentity
        {
            AccountSid = accountSid,
            AccountName = accountName,
            ProcessId = clientPid,
            SessionId = clientSessionId,
            IsLocalSystem = isLocalSystem,
            IsAdministrator = isAdmin,
            IsAuthorizedOwner = isOwner,
            ExecutablePath = exePath
        };
    }

    private static string? TryQueryProcessImagePath(uint pid)
    {
        const uint ProcessQueryLimitedInformation = 0x1000;
        IntPtr handle = OpenProcess(ProcessQueryLimitedInformation, inheritHandle: false, pid);
        if (handle == IntPtr.Zero)
        {
            return null;
        }

        try
        {
            var sb = new StringBuilder(1024);
            uint size = (uint)sb.Capacity;
            if (QueryFullProcessImageNameW(handle, 0, sb, ref size) && size > 0)
            {
                return sb.ToString(0, (int)size);
            }
            return null;
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    private static async Task<string?> ReadBoundedLineAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        var buffer = new List<byte>(256);
        var single = new byte[1];
        while (true)
        {
            int read = await stream.ReadAsync(single.AsMemory(0, 1), ct);
            if (read == 0)
            {
                return buffer.Count == 0 ? null : Encoding.UTF8.GetString(buffer.ToArray());
            }

            byte b = single[0];
            if (b == (byte)'\n')
            {
                return Encoding.UTF8.GetString(buffer.ToArray()).TrimEnd('\r');
            }

            buffer.Add(b);
            if (buffer.Count > maxBytes)
            {
                // Return the oversized buffer so coordinator audits and rejects with OVERSIZED_MESSAGE
                return Encoding.UTF8.GetString(buffer.ToArray());
            }
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(IntPtr pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool inheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageNameW(IntPtr hProcess, uint dwFlags, StringBuilder lpExeName, ref uint lpdwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
