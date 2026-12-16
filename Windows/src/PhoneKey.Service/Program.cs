using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PhoneKey.Infrastructure.Configuration;
using PhoneKey.Service.Workers;

var builder = Host.CreateApplicationBuilder(args);

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "PhoneKeyBackgroundService";
});

builder.Services.AddPhoneKeyServices();
builder.Services.AddHostedService<PhoneKeyBackgroundWorker>();
builder.Services.AddHostedService<LocalIpcStatusHost>();

builder.Logging.ClearProviders();
builder.Logging.AddConsole();

var host = builder.Build();
await host.RunAsync();
