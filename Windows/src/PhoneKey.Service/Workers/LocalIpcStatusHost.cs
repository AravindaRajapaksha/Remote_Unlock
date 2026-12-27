using System.Security.Principal;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Ipc;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;

namespace PhoneKey.Service.Workers;

/// <summary>
/// Hosts the ACL-hardened local Windows Named Pipe IPC server (<c>\\.\pipe\PhoneKey.AuthService.v1</c>)
/// inside <c>PhoneKey.Service</c> so the desktop UI and diagnostics can communicate with the
/// Session 0 background service safely without opening any network port or exposing a Windows unlock bypass.
/// </summary>
public sealed class LocalIpcStatusHost : BackgroundService
{
    public const string PipeName = PhoneKeyIpcConstants.AuthServicePipeName;

    private readonly SecureNamedPipeIpcServer _ipcServer;
    private readonly ILogger<LocalIpcStatusHost> _logger;

    public LocalIpcStatusHost(
        IBackgroundAuthenticationCoordinator coordinator,
        AppDataPaths paths,
        ILogger<LocalIpcStatusHost> logger,
        ILogger<SecureNamedPipeIpcServer>? serverLogger = null)
    {
        _logger = logger;

        SecurityIdentifier? authorizedOwnerSid = null;
        var serviceConfig = paths.TryLoadServiceConfig();
        if (serviceConfig is not null &&
            ServiceDirectorySecurity.TryParseSid(serviceConfig.AuthorizedOwnerSid, out var parsedSid))
        {
            authorizedOwnerSid = parsedSid;
        }

        _ipcServer = new SecureNamedPipeIpcServer(coordinator, serverLogger, PipeName, authorizedOwnerSid);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation(
            "Starting ACL-hardened PhoneKey background authentication IPC host on \\\\.\\pipe\\{PipeName} (AuthorizedOwnerSid={OwnerSid}, windowsUnlockAuthority=false).",
            PipeName,
            _ipcServer.AuthorizedOwnerSid?.Value ?? "CurrentProcessUser");

        await _ipcServer.RunLoopAsync(stoppingToken);

        _logger.LogInformation("PhoneKey local IPC host stopped cleanly.");
    }
}
