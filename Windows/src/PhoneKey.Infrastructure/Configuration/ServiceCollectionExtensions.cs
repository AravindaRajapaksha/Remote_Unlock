using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Infrastructure.Bluetooth;
using PhoneKey.Infrastructure.Logging;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;

namespace PhoneKey.Infrastructure.Configuration;

/// <summary>
/// Shared dependency injection composition root used consistently by PhoneKey.App,
/// PhoneKey.Service, and PhoneKey.Cli.
/// </summary>
public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddPhoneKeyServices(
        this IServiceCollection services,
        string? customDataDirectory = null)
    {
        var paths = new AppDataPaths(customDataDirectory);
        services.AddSingleton(paths);
        services.AddSingleton<IClock, SystemClock>();
        services.AddSingleton<ISystemInfoProvider, WindowsSystemInfoProvider>();
        services.AddSingleton<IStartupManager, WindowsStartupManager>();

        // Storage & logging
        services.AddSingleton<ITrustedDeviceStore, IntegrityProtectedTrustedDeviceStore>();
        services.AddSingleton<ISettingsStore, JsonSettingsStore>();
        services.AddSingleton<IActivityHistoryStore, JsonActivityHistoryStore>();
        services.AddSingleton<ILoggerProvider>(sp => new FileLoggerProvider(sp.GetRequiredService<AppDataPaths>()));
        services.AddSingleton<DiagnosticsExporter>();

        // Cryptography & core authentication
        services.AddSingleton<ISignatureVerificationService, EcdsaP256SignatureVerifier>();
        services.AddSingleton<ChallengeManager>();
        services.AddSingleton<IChallengeManager>(sp => sp.GetRequiredService<ChallengeManager>());
        services.AddSingleton<DeviceRegistrationService>();
        services.AddSingleton<ProximityEvaluator>(sp => new ProximityEvaluator(sp.GetRequiredService<IClock>()));

        // Bluetooth & pending Android Phase 02 transport
        services.AddSingleton<IBluetoothScanner, WindowsBluetoothScanner>();
        services.AddSingleton<IDeviceDiscoveryService, WindowsDeviceDiscoveryService>();
        services.AddSingleton<IPhoneKeyTransport, PendingPhoneKeyTransport>();
        services.AddSingleton<IPairingService, PendingPairingService>();

        // Production AuthenticationEngine (strictly rejects simulated devices & purposes)
        services.AddSingleton<IAuthenticationEngine>(sp => new AuthenticationEngine(
            sp.GetRequiredService<ChallengeManager>(),
            sp.GetRequiredService<ITrustedDeviceStore>(),
            sp.GetRequiredService<ISignatureVerificationService>(),
            sp.GetRequiredService<IClock>(),
            sp.GetRequiredService<IPhoneKeyTransport>(),
            sp.GetRequiredService<IActivityHistoryStore>(),
            sp.GetService<ILogger<AuthenticationEngine>>(),
            isSimulationEngine: false));

        return services;
    }
}
