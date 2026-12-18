using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Ipc;

namespace PhoneKey.Service.Workers;

/// <summary>
/// Hosts the ACL-hardened local Windows Named Pipe IPC server (<c>\\.\pipe\PhoneKey.AuthService.v1</c>)
/// inside <c>PhoneKey.Service</c> so lock-screen prototypes and desktop diagnostics can communicate
/// with the background service safely without opening any network port or exposing a Windows unlock bypass.
/// </summary>
public sealed class LocalIpcStatusHost : BackgroundService
{
    public const string PipeName = PhoneKeyIpcConstants.AuthServicePipeName;

    private readonly SecureNamedPipeIpcServer _ipcServer;
    private readonly ILogger<LocalIpcStatusHost> _logger;

    public LocalIpcStatusHost(
        IBackgroundAuthenticationCoordinator coordinator,
        ILogger<LocalIpcStatusHost> logger,
        ILogger<SecureNamedPipeIpcServer>? serverLogger = null)
    {
        _logger = logger;
        _ipcServer = new SecureNamedPipeIpcServer(coordinator, serverLogger, PipeName);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "Starting ACL-hardened PhoneKey background authentication IPC host on \\\\.\\pipe\\{PipeName} (windowsUnlockAuthority=false).",
            PipeName);

        await _ipcServer.RunLoopAsync(stoppingToken);

        _logger.LogInformation("PhoneKey local IPC host stopped cleanly.");
    }
}
