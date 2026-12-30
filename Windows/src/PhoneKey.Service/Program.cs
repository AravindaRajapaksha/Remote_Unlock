using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Configuration;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;
using PhoneKey.Service.Hosting;
using PhoneKey.Service.Workers;

string? customDataDir = null;
for (int i = 0; i < args.Length; i++)
{
    if (string.Equals(args[i], "--data-dir", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
    {
        customDataDir = args[i + 1].Trim('"');
        break;
    }
    if (args[i].StartsWith("--data-dir=", StringComparison.OrdinalIgnoreCase))
    {
        customDataDir = args[i].Substring("--data-dir=".Length).Trim('"');
        break;
    }
}

var builder = Host.CreateApplicationBuilder(args);

bool isWindowsService = WindowsServiceHelpers.IsWindowsService();

// In Windows Service Mode, default to ACL-hardened %ProgramData%\NuranovaSolutions\PhoneKey
// if --data-dir was not explicitly provided.
if (isWindowsService && string.IsNullOrWhiteSpace(customDataDir))
{
    customDataDir = AppDataPaths.DefaultServiceProgramDataDirectory;
}

builder.Services.AddPhoneKeyServices(customDataDir);

if (isWindowsService)
{
    builder.Services.Configure<WindowsServiceLifetimeOptions>(options =>
    {
        options.ServiceName = "PhoneKeyBackgroundService";
    });
    builder.Services.AddSingleton<IHostLifetime, PhoneKeyWindowsServiceLifetime>();
}
else
{
    builder.Services.AddWindowsService(options =>
    {
        options.ServiceName = "PhoneKeyBackgroundService";
    });
}

// Register pre-logon Local Wi-Fi backend supervisor BEFORE PhoneKeyBackgroundWorker so
// self-hosted HTTPS/WSS backend becomes reachable before interactive user sign-in.
builder.Services.AddSingleton<LocalWifiBackendSupervisor>();
builder.Services.AddSingleton<ILocalBackendSupervisorStatusProvider>(
    sp => sp.GetRequiredService<LocalWifiBackendSupervisor>());
builder.Services.AddHostedService(sp => sp.GetRequiredService<LocalWifiBackendSupervisor>());
builder.Services.AddHostedService<PhoneKeyBackgroundWorker>();
builder.Services.AddHostedService<LocalIpcStatusHost>();

builder.Logging.ClearProviders();
if (!isWindowsService)
{
    builder.Logging.AddConsole();
}
else
{
    builder.Logging.AddEventLog(settings =>
    {
        settings.LogName = "Application";
        settings.SourceName = "PhoneKeyBackgroundService";
    });
}

var host = builder.Build();

var paths = host.Services.GetRequiredService<AppDataPaths>();
var startupLogger = host.Services.GetRequiredService<ILoggerFactory>().CreateLogger("PhoneKey.Service.Startup");

using var singleInstanceGuard = new SingleInstanceServiceGuard(paths);
if (!singleInstanceGuard.TryAcquire())
{
    startupLogger.LogWarning(
        "Another PhoneKey.Service instance is already running (DataDir='{DataDir}'). Preventing duplicate service instance.",
        paths.RootDirectory);
    return;
}

if (paths.StorageScope == StorageSecurityScope.ServiceMachineScoped && OperatingSystem.IsWindows())
{
    bool aclOk = ServiceDirectorySecurity.VerifyHardenedServiceDirectoryAcl(paths.RootDirectory, out string aclSummary);
    if (aclOk)
    {
        startupLogger.LogInformation("Service directory ACL check passed: {AclSummary}", aclSummary);
    }
    else
    {
        // Fail closed: LocalMachine DPAPI protection in Session 0 relies strictly on hardened NTFS ACLs.
        startupLogger.LogCritical(
            "Service directory ACL verification FAILED ({DataDir}): {AclSummary}. Refusing to start PhoneKey.Service fail-closed.",
            paths.RootDirectory,
            aclSummary);
        Environment.ExitCode = 1;
        return;
    }
}

var svcCfg = paths.TryLoadServiceConfig();
startupLogger.LogInformation(
    "PhoneKey.Service starting in {Mode} mode (DataDir={DataDir}, StorageScope={Scope}, BackendSupervision={BackendSup}, SessionId={SessionId}, PID={Pid}).",
    isWindowsService ? "WindowsService" : "Console",
    paths.RootDirectory,
    paths.StorageScope,
    svcCfg?.LocalBackendSupervision?.Enabled ?? false,
    Environment.ProcessId > 0 ? System.Diagnostics.Process.GetCurrentProcess().SessionId : -1,
    Environment.ProcessId);

await host.RunAsync();
