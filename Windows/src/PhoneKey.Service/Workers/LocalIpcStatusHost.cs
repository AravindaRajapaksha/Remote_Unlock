using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;

namespace PhoneKey.Service.Workers;

/// <summary>
/// Access-controlled local Windows Named Pipe IPC endpoint (<c>PhoneKey.LocalStatus.v1</c>).
///
/// <para>
/// Security controls:
/// - No TCP/UDP network listener is ever opened.
/// - Pipe ACL restricts access strictly to the current Windows user SID and LocalSystem.
/// - Exposes only non-sensitive service health status (never private keys, nonces, or credentials).
/// </para>
/// </summary>
public sealed class LocalIpcStatusHost : BackgroundService
{
    public const string PipeName = "PhoneKey.LocalStatus.v1";

    private readonly ILogger<LocalIpcStatusHost> _logger;
    private readonly IBluetoothScanner _scanner;
    private readonly ChallengeManager _challengeManager;
    private readonly ISystemInfoProvider _systemInfo;
    private readonly IInternetConnectionManager _internetManager;
    private readonly DateTimeOffset _startedAtUtc = DateTimeOffset.UtcNow;

    public LocalIpcStatusHost(
        ILogger<LocalIpcStatusHost> logger,
        IBluetoothScanner scanner,
        ChallengeManager challengeManager,
        ISystemInfoProvider systemInfo,
        IInternetConnectionManager internetManager)
    {
        _logger = logger;
        _scanner = scanner;
        _challengeManager = challengeManager;
        _systemInfo = systemInfo;
        _internetManager = internetManager;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("Access-controlled local IPC named pipe ready: \\\\.\\pipe\\{PipeName}", PipeName);

        while (!stoppingToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                var security = BuildCurrentUserPipeSecurity();
                server = NamedPipeServerStreamAcl.Create(
                    PipeName,
                    PipeDirection.InOut,
                    maxNumberOfServerInstances: 2,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: 512,
                    outBufferSize: 2048,
                    security);

                await server.WaitForConnectionAsync(stoppingToken);

                using var reader = new StreamReader(server, Encoding.UTF8, leaveOpen: true);
                using var writer = new StreamWriter(server, Encoding.UTF8, leaveOpen: true) { AutoFlush = true };

                string? command = await reader.ReadLineAsync(stoppingToken);
                if (string.Equals(command?.Trim(), "STATUS", StringComparison.OrdinalIgnoreCase))
                {
                    var bt = await _scanner.GetCapabilityStatusAsync(stoppingToken);
                    var sys = _systemInfo.GetSystemInfo();
                    var net = _internetManager.CurrentSnapshot;
                    string response = JsonSerializer.Serialize(new
                    {
                        ServiceRunning = true,
                        StartedAtUtc = _startedAtUtc,
                        ApplicationVersion = sys.ApplicationVersion,
                        InternetState = net.State.ToString(),
                        ServerBaseUrl = net.ServerBaseUrl,
                        IsServerReachable = net.IsServerReachable,
                        IsDeviceRegistered = net.IsDeviceRegistered,
                        IsWebSocketAuthenticated = net.IsWebSocketAuthenticated,
                        IsConnectionOwner = net.IsConnectionOwner,
                        WindowsDeviceId = net.WindowsIdentity?.DeviceId,
                        PairedSmartphoneCount = net.PairedSmartphoneIds.Count,
                        OnlinePairedSmartphoneCount = net.OnlinePairedSmartphoneIds.Count,
                        BluetoothReady = bt.CanScanBle,
                        BluetoothSummary = bt.CanScanBle ? bt.StatusSummary : "Bluetooth unavailable — Internet connection supported.",
                        ActiveChallengeCount = _challengeManager.GetActiveChallenges().Count,
                        WindowsUnlockImplemented = false
                    });
                    await writer.WriteLineAsync(response);
                }
                else
                {
                    await writer.WriteLineAsync("{\"error\":\"Unsupported IPC command\"}");
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Local IPC named pipe cycle encountered an error; retrying safely.");
                await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken);
            }
            finally
            {
                if (server is not null)
                {
                    await server.DisposeAsync();
                }
            }
        }
    }

    private static PipeSecurity BuildCurrentUserPipeSecurity()
    {
        var security = new PipeSecurity();
        var currentUser = WindowsIdentity.GetCurrent().User;
        if (currentUser is not null)
        {
            security.AddAccessRule(new PipeAccessRule(
                currentUser,
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));
        }

        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl,
            AccessControlType.Allow));

        return security;
    }
}
