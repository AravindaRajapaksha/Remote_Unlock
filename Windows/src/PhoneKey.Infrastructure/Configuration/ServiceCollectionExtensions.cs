using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Infrastructure.Bluetooth;
using PhoneKey.Infrastructure.Internet;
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

        // Optional Bluetooth transport (BLE hardware is NOT required in Internet mode)
        services.AddSingleton<IBluetoothScanner, WindowsBluetoothScanner>();
        services.AddSingleton<IDeviceDiscoveryService, WindowsDeviceDiscoveryService>();
        services.AddSingleton<IPhoneKeyTransport, PendingPhoneKeyTransport>();
        services.AddSingleton<IPairingService, PendingPairingService>();

        // Production AuthenticationEngine (strictly rejects simulated devices & purposes)
        services.AddSingleton<AuthenticationEngine>(sp =>
        {
            var settings = sp.GetRequiredService<ISettingsStore>().LoadAsync().GetAwaiter().GetResult();
            return new AuthenticationEngine(
                sp.GetRequiredService<ChallengeManager>(),
                sp.GetRequiredService<ITrustedDeviceStore>(),
                sp.GetRequiredService<ISignatureVerificationService>(),
                sp.GetRequiredService<IClock>(),
                sp.GetRequiredService<IPhoneKeyTransport>(),
                sp.GetRequiredService<IActivityHistoryStore>(),
                sp.GetService<ILogger<AuthenticationEngine>>(),
                isSimulationEngine: false,
                requestCooldown: TimeSpan.FromSeconds(settings.AuthRequestCooldownSeconds));
        });
        services.AddSingleton<IAuthenticationEngine>(sp => sp.GetRequiredService<AuthenticationEngine>());

        // Phase 04 Internet Transport, Device Identity, Session Management & QR Pairing
        services.AddSingleton<IWindowsDeviceIdentityStore, WindowsDeviceIdentityStore>();
        services.AddSingleton<IInternetSessionStore, DpapiSessionTokenStore>();
        services.AddSingleton<IBackendApiClient, PhoneKeyBackendApiClient>();
        services.AddSingleton<IPhoneKeyWebSocketClient, PhoneKeyWebSocketClient>();
        services.AddSingleton<IConnectionOwnershipCoordinator, ConnectionOwnershipCoordinator>();
        services.AddSingleton<IInternetConnectionManager, InternetConnectionManager>();
        services.AddSingleton<IInternetPairingService, InternetPairingService>();

        return services;
    }
}
