using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Configuration;
using PhoneKey.Infrastructure.Logging;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Cli;

/// <summary>
/// Command-line diagnostic and testing tool for PhoneKey Windows.
/// Shares the exact same core authentication engine, internet backend transport,
/// CNG/DPAPI device identity, Bluetooth scanner, and integrity-protected storage
/// as the WPF desktop application and Worker Service.
/// </summary>
public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        var services = new ServiceCollection();
        services.AddLogging(builder =>
        {
            builder.SetMinimumLevel(LogLevel.Warning);
        });
        services.AddPhoneKeyServices();

        await using var provider = services.BuildServiceProvider();

        if (args.Length == 0 || IsHelpArg(args[0]))
        {
            PrintUsage();
            return 0;
        }

        string command = args[0].Trim().ToLowerInvariant();
        string[] subArgs = args.Skip(1).ToArray();

        try
        {
            return command switch
            {
                "status" => await RunStatusAsync(provider),
                "version" => RunVersion(provider),
                "server-health" => await RunServerHealthAsync(provider),
                "register" => await RunRegisterAsync(provider),
                "connect" => await RunConnectAsync(provider, subArgs),
                "devices" => await RunDevicesAsync(provider),
                "scan" => await RunScanAsync(provider, subArgs),
                "generate-challenge" => RunGenerateChallenge(provider, subArgs),
                "test-auth" => await RunTestAuthAsync(provider),
                "diagnostics" => await RunDiagnosticsAsync(provider, subArgs),
                "migrate-service" => await RunMigrateServiceAsync(provider, subArgs),
                "verify-rollback" => await RunVerifyRollbackAsync(provider, subArgs),
                "service-status" => await RunServiceStatusAsync(provider),
                "verify-acl" => RunVerifyAcl(subArgs),
                _ => PrintUnknownCommand(command)
            };
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("Operation cancelled.");
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }

    private static async Task<int> RunStatusAsync(IServiceProvider provider)
    {
        var sys = provider.GetRequiredService<ISystemInfoProvider>().GetSystemInfo();
        var scanner = provider.GetRequiredService<IBluetoothScanner>();
        var store = provider.GetRequiredService<ITrustedDeviceStore>();
        var startup = provider.GetRequiredService<IStartupManager>();
        var settingsStore = provider.GetRequiredService<ISettingsStore>();
        var identityStore = provider.GetRequiredService<IWindowsDeviceIdentityStore>();
        var internetManager = provider.GetRequiredService<IInternetConnectionManager>();

        var settings = await settingsStore.LoadAsync();
        var identity = await identityStore.LoadExistingIdentityAsync();
        var health = await internetManager.TestServerConnectionAsync();
        var bt = await scanner.GetCapabilityStatusAsync();
        bool integrityOk = await store.VerifyStoreIntegrityAsync();
        var devices = integrityOk ? await store.GetAllAsync() : Array.Empty<RegisteredDevice>();

        Console.WriteLine("=== PhoneKey System Status ===");
        Console.WriteLine($"Application          : PhoneKey v{sys.ApplicationVersion} (Nuranova Solutions)");
        Console.WriteLine($"Computer Name        : {sys.ComputerName}");
        Console.WriteLine($"Windows Version      : {sys.WindowsVersion}");
        Console.WriteLine($"Architecture         : {sys.SystemArchitecture}");
        Console.WriteLine($"Runtime              : {sys.RuntimeFramework}");
        Console.WriteLine($"Launch on Sign-In    : {(startup.IsLaunchOnSignInEnabled() ? "Enabled" : "Disabled")}");
        Console.WriteLine();
        Console.WriteLine("=== Internet Backend Status (Primary) ===");
        Console.WriteLine($"Connection Mode      : {settings.ConnectionMode}");
        Console.WriteLine($"Server Base URL      : {settings.ServerBaseUrl}");
        Console.WriteLine($"Server Health        : {(health is not null && health.IsHealthy ? $"ONLINE (v{health.Version}, DB: {health.Database}/{health.DatabaseProvider}, ActiveWS: {health.ActiveWebSocketConnections})" : internetManager.CurrentSnapshot.StatusMessage)}");
        Console.WriteLine($"Windows Unlock Auth  : {(health?.WindowsUnlockAuthority ?? false)}");
        Console.WriteLine($"Windows Device ID    : {identity?.DeviceId ?? "Not Initialized"}");
        Console.WriteLine($"Device Registered    : {(identity?.IsRegisteredOnServer == true ? $"Yes ({identity.RegisteredServerUrl})" : "No")}");
        Console.WriteLine($"Key Protection       : {identity?.KeyStorageProvider ?? "Windows CNG (initialized on register)"}");
        Console.WriteLine($"Remote Auth Enabled  : {(settings.IsRemoteAuthorizationAuthorized ? "Enabled (Explicit Opt-In Consent Recorded)" : (settings.RemoteAuthorizationEnabled ? "Blocked (Consent Required)" : "Disabled (Safe Default)"))}");
        Console.WriteLine();
        Console.WriteLine("=== Optional Bluetooth Status ===");
        Console.WriteLine($"Hardware Present     : {(bt.HasBluetoothHardware ? "Yes" : "No")}");
        Console.WriteLine($"Summary              : {(bt.CanScanBle ? bt.StatusSummary : "Bluetooth unavailable — Internet connection supported.")}");
        Console.WriteLine();
        Console.WriteLine("=== Security & Integration Status ===");
        Console.WriteLine($"Trusted Store HMAC   : {(integrityOk ? "VERIFIED" : "INTEGRITY FAILURE (FAIL-CLOSED)")}");
        Console.WriteLine($"Locally Pinned Phones: {devices.Count}");
        Console.WriteLine("Android Client       : Phase 06 Live Internet/QR/Keystore Biometric Signing Active");
        Console.WriteLine("Windows Unlock       : Windows unlock integration is not implemented.");
        return integrityOk ? 0 : 1;
    }

    private static async Task<int> RunServerHealthAsync(IServiceProvider provider)
    {
        var internetManager = provider.GetRequiredService<IInternetConnectionManager>();
        var health = await internetManager.TestServerConnectionAsync();
        if (health is null)
        {
            Console.Error.WriteLine($"Server health check failed: {internetManager.CurrentSnapshot.LastError ?? internetManager.CurrentSnapshot.StatusMessage}");
            return 1;
        }

        Console.WriteLine("=== PhoneKey Backend Health ===");
        Console.WriteLine($"Server URL               : {internetManager.CurrentSnapshot.ServerBaseUrl}");
        Console.WriteLine($"Status                   : {health.Status}");
        Console.WriteLine($"Service                  : {health.Service}");
        Console.WriteLine($"Version                  : {health.Version}");
        Console.WriteLine($"Protocol Version         : v{health.ProtocolVersion} ({(health.IsProtocolCompatible ? "Compatible" : "INCOMPATIBLE")})");
        Console.WriteLine($"Database                 : {health.Database} ({health.DatabaseProvider})");
        Console.WriteLine($"Active WebSocket Clients : {health.ActiveWebSocketConnections}");
        Console.WriteLine($"Windows Unlock Authority : {health.WindowsUnlockAuthority}");
        Console.WriteLine($"Server Timestamp (UTC)   : {health.TimestampUtc:O}");
        return health.IsHealthy && health.IsProtocolCompatible ? 0 : 1;
    }

    private static async Task<int> RunRegisterAsync(IServiceProvider provider)
    {
        var internetManager = provider.GetRequiredService<IInternetConnectionManager>();
        var identity = await internetManager.EnsureRegisteredAsync();
        Console.WriteLine("=== Windows Device Registration Verified ===");
        Console.WriteLine($"Device ID          : {identity.DeviceId}");
        Console.WriteLine($"Owner Key          : {identity.OwnerKey}");
        Console.WriteLine($"Display Name       : {identity.DisplayName}");
        Console.WriteLine($"Registered Server  : {identity.RegisteredServerUrl}");
        Console.WriteLine($"Key Storage        : {identity.KeyStorageProvider}");
        Console.WriteLine($"Public Key SHA-256 : {identity.PublicKeyFingerprint}");
        return 0;
    }

    private static async Task<int> RunConnectAsync(IServiceProvider provider, string[] args)
    {
        int holdSeconds = 5;
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i] is "--seconds" or "-s" && int.TryParse(args[i + 1], out int parsed))
            {
                holdSeconds = Math.Clamp(parsed, 1, 300);
            }
        }

        var internetManager = provider.GetRequiredService<IInternetConnectionManager>();
        Console.WriteLine("Connecting and authenticating Windows client to PhoneKey backend...");
        var snap = await internetManager.ConnectAsync();

        Console.WriteLine($"State                     : {snap.State}");
        Console.WriteLine($"Server URL                : {snap.ServerBaseUrl}");
        Console.WriteLine($"Windows Device ID         : {snap.WindowsIdentity?.DeviceId ?? "None"}");
        Console.WriteLine($"WebSocket Authenticated   : {snap.IsWebSocketAuthenticated}");
        Console.WriteLine($"Paired Smartphones        : {snap.PairedSmartphoneIds.Count} (Online: {snap.OnlinePairedSmartphoneIds.Count})");
        Console.WriteLine($"Status                    : {snap.StatusMessage}");

        if (!snap.IsWebSocketAuthenticated)
        {
            Console.Error.WriteLine($"Connection failed: {snap.LastError ?? snap.StatusMessage}");
            return 1;
        }

        var healthDuring = await internetManager.TestServerConnectionAsync();
        if (healthDuring is not null)
        {
            Console.WriteLine($"Live Health Active WS     : {healthDuring.ActiveWebSocketConnections}");
        }

        Console.WriteLine($"Holding authenticated WebSocket open for {holdSeconds}s...");
        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(holdSeconds), cts.Token);
        }
        catch (OperationCanceledException)
        {
            // Clean interrupt
        }

        await internetManager.DisconnectAsync();
        await Task.Delay(250);
        var healthAfter = await internetManager.TestServerConnectionAsync();
        Console.WriteLine($"Disconnected cleanly. Post-disconnect Active WS: {healthAfter?.ActiveWebSocketConnections.ToString() ?? "Unknown"}");
        return 0;
    }

    private static int RunVersion(IServiceProvider provider)
    {
        var sys = provider.GetRequiredService<ISystemInfoProvider>().GetSystemInfo();
        Console.WriteLine($"PhoneKey Windows CLI v{sys.ApplicationVersion}");
        Console.WriteLine("Publisher : Nuranova Solutions");
        Console.WriteLine("Tagline   : Your Phone. Your Key.");
        Console.WriteLine($"Runtime   : {sys.RuntimeFramework}");
        Console.WriteLine($"Protocol  : v{PhoneKeyProtocolConstants.CurrentProtocolVersion} ({PhoneKeyProtocolConstants.SupportedSignatureAlgorithm}, {PhoneKeyProtocolConstants.SupportedPublicKeyFormat})");
        return 0;
    }

    private static async Task<int> RunDevicesAsync(IServiceProvider provider)
    {
        var store = provider.GetRequiredService<ITrustedDeviceStore>();
        bool integrityOk = await store.VerifyStoreIntegrityAsync();
        if (!integrityOk)
        {
            Console.Error.WriteLine("CRITICAL: Trusted device store failed HMAC integrity verification.");
            return 1;
        }

        var devices = await store.GetAllAsync();
        Console.WriteLine($"=== Locally Pinned Trusted Smartphones ({devices.Count}) ===");
        if (devices.Count == 0)
        {
            Console.WriteLine("No smartphones paired locally (Status: Not Paired).");
            return 0;
        }

        foreach (var d in devices)
        {
            Console.WriteLine($"- {d.Name} [{d.DeviceId}]");
            Console.WriteLine($"    Status       : {(d.IsEnabled ? "Enabled" : "Disabled")}");
            Console.WriteLine($"    Registered   : {d.RegisteredAtUtc:u}");
            Console.WriteLine($"    Last Verified: {(d.LastVerifiedAuthUtc.HasValue ? d.LastVerifiedAuthUtc.Value.ToString("u") : "Never")}");
            Console.WriteLine($"    Key Format   : {d.PublicKey.Algorithm} ({d.PublicKey.Format})");
            Console.WriteLine($"    SHA-256 FP   : {d.PublicKey.FingerprintSha256}");
            Console.WriteLine($"    Attestation  : {(d.PublicKey.AttestationVerified ? "Verified" : "Not Yet Verified")}");
        }

        return 0;
    }

    private static async Task<int> RunScanAsync(IServiceProvider provider, string[] args)
    {
        int seconds = 8;
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i] is "--seconds" or "-s" && int.TryParse(args[i + 1], out int parsed))
            {
                seconds = Math.Clamp(parsed, 3, 30);
            }
        }

        var scanner = provider.GetRequiredService<IBluetoothScanner>();
        var capability = await scanner.GetCapabilityStatusAsync();
        Console.WriteLine($"Bluetooth Capability: {capability.StatusSummary}");
        if (!capability.CanScanBle)
        {
            Console.WriteLine("Bluetooth unavailable — Internet connection supported.");
            return 0;
        }

        Console.WriteLine($"Scanning real Windows BLE advertisements for {seconds} seconds...");
        scanner.ClearDiscoveredDevices();

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };

        await scanner.StartScanAsync(TimeSpan.FromSeconds(seconds), cts.Token);

        try
        {
            await Task.Delay(TimeSpan.FromSeconds(seconds), cts.Token);
        }
        catch (OperationCanceledException)
        {
            // User interrupted cleanly
        }
        finally
        {
            await scanner.StopScanAsync();
        }

        var devices = scanner.GetDiscoveredDevices();
        Console.WriteLine();
        Console.WriteLine($"Discovered {devices.Count} BLE advertisement source(s):");
        foreach (var d in devices.Take(30))
        {
            Console.WriteLine($"  {d.DeviceIdentifier} | RSSI: {d.SignalStrengthDbm,4} dBm | Connectable: {(d.IsConnectable ? "Yes" : "No "),3} | {d.Name}");
        }

        return 0;
    }

    private static int RunGenerateChallenge(IServiceProvider provider, string[] args)
    {
        var sys = provider.GetRequiredService<ISystemInfoProvider>().GetSystemInfo();
        var challengeManager = provider.GetRequiredService<ChallengeManager>();

        string deviceId = "sample_target_smartphone";
        int timeoutSeconds = PhoneKeyProtocolConstants.DefaultChallengeLifetimeSeconds;

        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i] is "--device" or "-d")
            {
                deviceId = args[i + 1];
            }
            else if (args[i] is "--timeout" or "-t" && int.TryParse(args[i + 1], out int parsed))
            {
                timeoutSeconds = parsed;
            }
        }

        var challenge = challengeManager.CreateChallenge(
            sys.LaptopDeviceId,
            deviceId,
            AuthenticationPurpose.SessionVerification,
            TimeSpan.FromSeconds(timeoutSeconds));

        byte[] canonicalBytes = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);
        string payloadSha256 = Convert.ToHexString(SHA256.HashData(canonicalBytes));

        Console.WriteLine("=== Generated Single-Use Authentication Challenge ===");
        Console.WriteLine($"Protocol Version : v{challenge.ProtocolVersion}");
        Console.WriteLine($"Challenge ID     : {challenge.ChallengeId}");
        Console.WriteLine($"Laptop Device ID : {challenge.LaptopDeviceId}");
        Console.WriteLine($"Target Phone ID  : {challenge.SmartphoneDeviceId}");
        Console.WriteLine($"Purpose          : {ChallengePayloadCodec.EncodePurposeToken(challenge.Purpose)}");
        Console.WriteLine($"Nonce (32B B64)  : {challenge.NonceBase64}");
        Console.WriteLine($"Issued (UTC)     : {challenge.IssuedAtUtc:O}");
        Console.WriteLine($"Expires (UTC)    : {challenge.ExpiresAtUtc:O}");
        Console.WriteLine($"Canonical Bytes  : {canonicalBytes.Length} bytes");
        Console.WriteLine($"Payload SHA-256  : {payloadSha256}");
        return 0;
    }

    private static async Task<int> RunTestAuthAsync(IServiceProvider provider)
    {
        var sys = provider.GetRequiredService<ISystemInfoProvider>().GetSystemInfo();
        var history = provider.GetRequiredService<IActivityHistoryStore>();

        Console.WriteLine("=====================================================================");
        Console.WriteLine($"  {DevelopmentAuthSimulator.SimulationBanner}");
        Console.WriteLine("  Uses isolated ephemeral ECDSA P-256 keys (zero production impact).");
        Console.WriteLine("=====================================================================");
        Console.WriteLine();

        using var simulator = new DevelopmentAuthSimulator(history);
        Console.WriteLine($"Simulated Public Key SHA-256: {simulator.SimulatedPublicKeyFingerprint}");
        Console.WriteLine();

        var results = await simulator.RunFullSuiteAsync(sys.LaptopDeviceId);
        int passed = 0;

        foreach (var r in results)
        {
            string badge = r.PassedExpectation ? "[PASS]" : "[FAIL]";
            if (r.PassedExpectation) passed++;
            Console.WriteLine($"{badge} {r.ScenarioName,-38} -> {r.ActualStatus}");
        }

        Console.WriteLine();
        Console.WriteLine($"Simulation Summary: {passed}/{results.Count} security scenarios passed.");
        return passed == results.Count ? 0 : 1;
    }

    private static async Task<int> RunDiagnosticsAsync(IServiceProvider provider, string[] args)
    {
        int statusCode = await RunStatusAsync(provider);
        bool export = args.Any(a => a is "--export" or "-e");

        if (export)
        {
            var exporter = provider.GetRequiredService<DiagnosticsExporter>();
            string path = await exporter.ExportNonSensitiveDiagnosticsAsync();
            Console.WriteLine();
            Console.WriteLine($"Exported non-sensitive diagnostics report to: {path}");
        }
        else
        {
            Console.WriteLine();
            Console.WriteLine("Tip: Pass '--export' to save a non-sensitive JSON diagnostics snapshot.");
        }

        return statusCode;
    }

    private static string? GetArgValue(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }
        return null;
    }

    private static async Task<int> RunMigrateServiceAsync(IServiceProvider provider, string[] args)
    {
        string sourceDir = GetArgValue(args, "--source") ?? AppDataPaths.DefaultUserDataDirectory;
        string targetDir = GetArgValue(args, "--target") ?? AppDataPaths.DefaultServiceProgramDataDirectory;
        string? ownerSid = GetArgValue(args, "--owner-sid");
        string? ownerAccount = GetArgValue(args, "--owner-account");
        string? nodeExe = GetArgValue(args, "--node-exe");
        string? serverDir = GetArgValue(args, "--server-dir");
        string? databaseUrl = GetArgValue(args, "--database-url");
        string? localTlsDir = GetArgValue(args, "--local-tls-dir");
        string? publicTlsDir = GetArgValue(args, "--public-tls-dir");
        string? logDir = GetArgValue(args, "--log-dir");
        bool enableBackendSup = args.Any(a => string.Equals(a, "--enable-backend-supervision", StringComparison.OrdinalIgnoreCase));
        int port = 8443;
        if (int.TryParse(GetArgValue(args, "--port"), out int parsedPort) && parsedPort >= 1024 && parsedPort <= 65535)
        {
            port = parsedPort;
        }

        if (string.IsNullOrWhiteSpace(ownerSid))
        {
            Console.Error.WriteLine("Error: --owner-sid <S-1-...> is required.");
            return 2;
        }

        var backendCfg = new LocalBackendSupervisorConfig
        {
            Enabled = enableBackendSup,
            NodeExecutablePath = nodeExe ?? string.Empty,
            ServerDirectory = serverDir ?? string.Empty,
            DatabaseUrl = databaseUrl,
            LocalTlsDirectory = localTlsDir,
            PublicTlsInfoDirectory = publicTlsDir,
            LogDirectory = logDir,
            Port = port
        };
        backendCfg.Normalize();

        var coordinator = provider.GetRequiredService<ServiceMigrationCoordinator>();
        var result = await coordinator.MigrateUserDataToServiceDirectoryAsync(
            sourceUserDataDirectory: sourceDir,
            targetServiceDataDirectory: targetDir,
            targetStorageScope: StorageSecurityScope.ServiceMachineScoped,
            authorizedOwnerSid: ownerSid,
            authorizedOwnerAccount: ownerAccount,
            localBackendConfig: backendCfg);

        Console.WriteLine($"Migration Succeeded    : {result.Succeeded}");
        Console.WriteLine($"Message                : {result.Message}");
        Console.WriteLine($"Migrated Trusted Phones: {result.MigratedTrustedDeviceCount}");
        Console.WriteLine($"Explicit Pairing Needed: {result.RequiresExplicitServiceIdentityPairing}");
        if (result.Manifest is not null)
        {
            Console.WriteLine($"Preserved User Device  : {result.Manifest.PreservedUserDeviceId ?? "None"}");
            Console.WriteLine($"Rollback Supported     : {result.Manifest.RollbackSupported}");
        }
        return result.Succeeded ? 0 : 1;
    }

    private static async Task<int> RunVerifyRollbackAsync(IServiceProvider provider, string[] args)
    {
        string sourceDir = GetArgValue(args, "--source") ?? AppDataPaths.DefaultUserDataDirectory;
        var coordinator = provider.GetRequiredService<ServiceMigrationCoordinator>();
        var report = await coordinator.VerifyRollbackReadinessAsync(sourceDir);

        Console.WriteLine("=== PhoneKey Rollback Readiness Check ===");
        Console.WriteLine($"Source Directory       : {report.SourceUserDataDirectory}");
        Console.WriteLine($"Ready For Rollback     : {report.ReadyForRollback}");
        Console.WriteLine($"Settings Intact        : {report.SettingsPresent}");
        Console.WriteLine($"Trusted Store HMAC OK  : {report.TrustedStoreIntegrityVerified}");
        Console.WriteLine($"Pinned Smartphones     : {report.PreservedTrustedDeviceCount}");
        Console.WriteLine($"Preserved User Device  : {report.PreservedUserDeviceId ?? "None"}");
        Console.WriteLine($"User CNG Key Accessible: {report.PreservedUserPrivateKeyAccessible}");
        Console.WriteLine($"Summary                : {report.Summary}");
        return report.ReadyForRollback ? 0 : 1;
    }

    private static async Task<int> RunServiceStatusAsync(IServiceProvider provider)
    {
        var ipcClient = provider.GetRequiredService<ISecureIpcClient>();
        var st = await ipcClient.TryGetServiceStatusAsync(timeoutMs: 2000);
        if (st is null)
        {
            Console.WriteLine("PhoneKey Background Service IPC: UNREACHABLE");
            Console.WriteLine("Error: NO_PIPE - Background service not listening on \\\\.\\pipe\\PhoneKey.AuthService.v1.");
            return 1;
        }
        Console.WriteLine("=== PhoneKey Background Service IPC Status ===");
        Console.WriteLine($"Hosting Mode           : {st.HostingMode} (Session {st.ServiceSessionId})");
        Console.WriteLine($"Storage Scope          : {st.StorageScope}");
        Console.WriteLine($"Owner SID Configured   : {st.AuthorizedOwnerSidConfigured}");
        Console.WriteLine($"Relay Owner            : {st.IsConnectionOwner}");
        Console.WriteLine($"WebSocket Authenticated: {st.IsWebSocketAuthenticated}");
        Console.WriteLine($"Windows Session State  : {st.WindowsSessionState}");
        Console.WriteLine($"Windows Device ID      : {st.WindowsDeviceId ?? "Uninitialized"}");
        if (!string.IsNullOrWhiteSpace(st.WindowsKeyStorageProvider))
        {
            Console.WriteLine($"Key Protection         : {st.WindowsKeyStorageProvider}");
        }
        if (!string.IsNullOrWhiteSpace(st.WindowsPublicKeyFingerprint))
        {
            Console.WriteLine($"Key Fingerprint        : {st.WindowsPublicKeyFingerprint}");
        }
        Console.WriteLine($"Paired / Online Phones : {st.PairedSmartphoneCount} / {st.OnlinePairedSmartphoneCount} (Primary={st.PrimarySmartphoneDeviceId ?? "None"})");
        Console.WriteLine($"Backend Supervision    : {st.LocalBackendSupervisionState} (PID={st.LocalBackendManagedPid?.ToString() ?? "none"}, Restarts={st.LocalBackendRestartCount})");
        if (!string.IsNullOrWhiteSpace(st.LocalBackendStatusMessage))
        {
            Console.WriteLine($"Backend Detail         : {st.LocalBackendStatusMessage}");
        }
        Console.WriteLine($"WindowsUnlockImplemented: {st.WindowsUnlockImplemented}");
        Console.WriteLine($"WindowsUnlockAuthority  : {st.WindowsUnlockAuthority}");
        return 0;
    }

    private static int RunVerifyAcl(string[] args)
    {
        string? targetPath = GetArgValue(args, "--path");
        string mode = (GetArgValue(args, "--mode") ?? "readonly").Trim().ToLowerInvariant();
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            Console.Error.WriteLine("Error: --path <file-or-dir> is required.");
            return 2;
        }

        if (!OperatingSystem.IsWindows())
        {
            Console.Error.WriteLine("ACL verification is supported on Windows only.");
            return 1;
        }

        bool ok = mode == "strict"
            ? PhoneKey.Infrastructure.System.ServiceDirectorySecurity.VerifyHardenedServiceDirectoryAcl(targetPath, out string summary)
            : PhoneKey.Infrastructure.System.ServiceDirectorySecurity.VerifyNoUnauthorizedWriteAccess(targetPath, out summary);

        Console.WriteLine($"Path   : {targetPath}");
        Console.WriteLine($"Mode   : {mode}");
        Console.WriteLine($"Result : {(ok ? "PASS" : "FAIL")} - {summary}");
        return ok ? 0 : 1;
    }

    private static bool IsHelpArg(string arg) =>
        arg is "-h" or "--help" or "help" or "/?";

    private static int PrintUnknownCommand(string command)
    {
        Console.Error.WriteLine($"Unknown command: '{command}'.");
        PrintUsage();
        return 2;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("PhoneKey Diagnostic CLI — Your Phone. Your Key. (Nuranova Solutions)");
        Console.WriteLine();
        Console.WriteLine("Usage: PhoneKey.Cli <command> [options]");
        Console.WriteLine();
        Console.WriteLine("Commands:");
        Console.WriteLine("  status                          Display system, internet backend, optional Bluetooth, and security status");
        Console.WriteLine("  version                         Display application, runtime, and protocol version");
        Console.WriteLine("  server-health                   Probe configured PhoneKey backend /api/v1/health endpoint");
        Console.WriteLine("  register                        Register this Windows device with ECDSA P-256 Proof-of-Possession");
        Console.WriteLine("  connect [--seconds N]           Establish live authenticated WebSocket session and verify health count");
        Console.WriteLine("  devices                         List locally pinned trusted smartphones (public keys only)");
        Console.WriteLine("  scan [--seconds N]              Run optional live Windows BLE advertisement scan (default: 8s)");
        Console.WriteLine("  generate-challenge [--device D] Generate a cryptographic single-use challenge and canonical digest");
        Console.WriteLine("  test-auth                       Run the 12-scenario DEVELOPMENT SIMULATION authentication suite");
        Console.WriteLine("  diagnostics [--export]          Print diagnostics and optionally export a non-sensitive JSON snapshot");
        Console.WriteLine("  migrate-service [options]       Non-destructively migrate user settings & HMAC pins to Session 0 ProgramData");
        Console.WriteLine("  verify-rollback [--source DIR]  Verify %LOCALAPPDATA% identity, CNG key, and HMAC store remain intact");
        Console.WriteLine("  service-status                  Query live PhoneKey.Service status over ACL-hardened Named Pipe IPC");
        Console.WriteLine("  verify-acl --path P [--mode M]  Verify NTFS DACL hardening (readonly tamper-protection or strict ProgramData)");
    }
}
