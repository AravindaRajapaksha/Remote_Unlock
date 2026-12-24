using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.Extensions.Logging;
using PhoneKey.Infrastructure.Configuration;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Service.Hosting;
using PhoneKey.Service.Workers;

string? customDataDir = null;
for (int i = 0; i < args.Length; i++)
{
    if (string.Equals(args[i], "--data-dir", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
    {
        customDataDir = args[i + 1];
        break;
    }
}

var builder = Host.CreateApplicationBuilder(args);

bool isWindowsService = WindowsServiceHelpers.IsWindowsService();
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
        "Another PhoneKey.Service instance is already running for data directory '{DataDir}'. Preventing duplicate service instance.",
        paths.RootDirectory);
    return;
}

startupLogger.LogInformation(
    "PhoneKey.Service starting in {Mode} mode (DataDir={DataDir}, SessionId={SessionId}, PID={Pid}).",
    isWindowsService ? "WindowsService" : "Console",
    paths.RootDirectory,
    Environment.ProcessId > 0 ? System.Diagnostics.Process.GetCurrentProcess().SessionId : -1,
    Environment.ProcessId);

await host.RunAsync();
