using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Bluetooth;
using PhoneKey.Infrastructure.Internet;
using PhoneKey.Infrastructure.Ipc;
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
        services.AddSingleton<IWindowsSessionStateMonitor, WindowsSessionStateMonitor>();

        // Storage & logging
        services.AddSingleton<ITrustedDeviceStore, IntegrityProtectedTrustedDeviceStore>();
        services.AddSingleton<ISettingsStore, JsonSettingsStore>();
        services.AddSingleton<IActivityHistoryStore, JsonActivityHistoryStore>();
        services.AddSingleton<StartupDiagnosticLogger>();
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

        // Production AuthenticationEngine (strictly rejects simulated devices & purposes).
        // CRITICAL: Never perform synchronous .GetAwaiter().GetResult() I/O inside a DI factory,
        // because resolving on the WPF STA UI thread deadlocks DispatcherSynchronizationContext.
        // Persisted AuthRequestCooldownSeconds is applied asynchronously in MainViewModel.InitializeAsync().
        services.AddSingleton<AuthenticationEngine>(sp => new AuthenticationEngine(
            sp.GetRequiredService<ChallengeManager>(),
            sp.GetRequiredService<ITrustedDeviceStore>(),
            sp.GetRequiredService<ISignatureVerificationService>(),
            sp.GetRequiredService<IClock>(),
            sp.GetRequiredService<IPhoneKeyTransport>(),
            sp.GetRequiredService<IActivityHistoryStore>(),
            sp.GetService<ILogger<AuthenticationEngine>>(),
            isSimulationEngine: false,
            requestCooldown: TimeSpan.FromSeconds(new AppSettings().AuthRequestCooldownSeconds)));
        services.AddSingleton<IAuthenticationEngine>(sp => sp.GetRequiredService<AuthenticationEngine>());

        // Phase 04/08A Internet Transport, Local Wi-Fi Pinned TLS, Device Identity, Session Management & QR Pairing
        services.AddSingleton<FileBackedLocalTlsPinProvider>();
        services.AddSingleton<ILocalWifiServerMonitor>(_ => new LocalWifiServerMonitor());
        services.AddSingleton<IWindowsDeviceIdentityStore, WindowsDeviceIdentityStore>();
        services.AddSingleton<IInternetSessionStore, DpapiSessionTokenStore>();
        services.AddSingleton<IBackendApiClient>(sp =>
        {
            var pinProvider = sp.GetRequiredService<FileBackedLocalTlsPinProvider>();
            return new PhoneKeyBackendApiClient(customHandler: null, localTlsContextProvider: pinProvider.GetCurrentContext);
        });
        services.AddSingleton<IPhoneKeyWebSocketClient>(sp =>
        {
            var pinProvider = sp.GetRequiredService<FileBackedLocalTlsPinProvider>();
            return new PhoneKeyWebSocketClient(
                sp.GetService<ILogger<PhoneKeyWebSocketClient>>(),
                pinProvider.GetCurrentContext);
        });
        services.AddSingleton<IConnectionOwnershipCoordinator, ConnectionOwnershipCoordinator>();
        services.AddSingleton<IInternetConnectionManager, InternetConnectionManager>();
        services.AddSingleton<IInternetPairingService, InternetPairingService>();

        // Phase 07/07C/09A Secure Background Service IPC, Operating Mode Bridge & Read-Only Host Diagnostics
        var loadedSvcConfig = paths.TryLoadServiceConfig();
        bool isHardenedWindowsService =
            loadedSvcConfig is not null &&
            string.Equals(loadedSvcConfig.HostingMode, "WindowsService", StringComparison.OrdinalIgnoreCase);

        IReadOnlyList<string>? ipcExecutableAllowlist =
            isHardenedWindowsService && loadedSvcConfig!.AllowedIpcExecutables.Count > 0
                ? loadedSvcConfig.AllowedIpcExecutables
                : null;

        IReadOnlyList<string>? ipcDirectoryAllowlist = null;
        if (isHardenedWindowsService)
        {
            string baseDir = AppContext.BaseDirectory;
            string installRoot = AppDataPaths.DefaultServiceInstallRoot;
            if (!string.IsNullOrWhiteSpace(baseDir) &&
                baseDir.StartsWith(installRoot, StringComparison.OrdinalIgnoreCase))
            {
                ipcDirectoryAllowlist = new[]
                {
                    installRoot,
                    Environment.SystemDirectory
                };
            }
        }

        services.AddSingleton<IIpcCallerAuthorizer>(_ => new IpcCallerAuthorizer(ipcExecutableAllowlist, ipcDirectoryAllowlist));
        services.AddSingleton<IBackgroundAuthenticationCoordinator>(sp => new BackgroundAuthenticationCoordinator(
            sp.GetRequiredService<IIpcCallerAuthorizer>(),
            sp.GetRequiredService<IInternetConnectionManager>(),
            sp.GetRequiredService<ITrustedDeviceStore>(),
            sp.GetRequiredService<ISettingsStore>(),
            sp.GetRequiredService<IBluetoothScanner>(),
            sp.GetRequiredService<ChallengeManager>(),
            sp.GetRequiredService<IAuthenticationEngine>(),
            sp.GetRequiredService<ISystemInfoProvider>(),
            sp.GetRequiredService<IActivityHistoryStore>(),
            sp.GetRequiredService<IClock>(),
            sp.GetService<ILogger<BackgroundAuthenticationCoordinator>>(),
            sp.GetService<IWindowsSessionStateMonitor>(),
            sp.GetService<IInternetPairingService>(),
            sp.GetRequiredService<AppDataPaths>(),
            sp.GetService<ILocalBackendSupervisorStatusProvider>()));
        services.AddSingleton(_ => new SecureNamedPipeIpcClient(PhoneKeyIpcConstants.AuthServicePipeName));
        services.AddSingleton<ISecureIpcClient>(sp => sp.GetRequiredService<SecureNamedPipeIpcClient>());
        services.AddSingleton<IDesktopServiceBridge>(sp => new DesktopServiceBridge(
            sp.GetRequiredService<ISecureIpcClient>(),
            sp.GetRequiredService<IInternetConnectionManager>(),
            sp.GetRequiredService<IWindowsDeviceIdentityStore>(),
            sp.GetRequiredService<IAuthenticationEngine>(),
            sp.GetRequiredService<ISettingsStore>(),
            sp.GetRequiredService<IClock>(),
            sp.GetService<ILogger<DesktopServiceBridge>>(),
            localPairingService: sp.GetService<IInternetPairingService>(),
            localDeviceStore: sp.GetService<ITrustedDeviceStore>(),
            localActivityStore: sp.GetService<IActivityHistoryStore>()));
        services.AddSingleton<IWindowsIntegrationDiagnosticsService, WindowsIntegrationDiagnosticsService>();
        services.AddSingleton<ServiceMigrationCoordinator>();

        return services;
    }
}
