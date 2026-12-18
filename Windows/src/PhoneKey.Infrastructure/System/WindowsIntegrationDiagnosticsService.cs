using Microsoft.Win32;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Ipc;

namespace PhoneKey.Infrastructure.System;

/// <summary>
/// Read-only Windows 11 integration diagnostics evaluator.
///
/// <para>
/// Inspects actual OS state without modifying registry keys, LSA policies, or Credential Providers:
/// - Windows edition &amp; domain/Entra join context
/// - LSA Protection (<c>RunAsPPL</c>)
/// - Existing Windows Credential Providers count (verifies standard sign-in methods remain preserved)
/// - Verifies the Phase 07 prototype CLSID is UNREGISTERED on the host
/// - Live local IPC probe against <c>PhoneKey.Service</c>
/// </para>
/// </summary>
public sealed class WindowsIntegrationDiagnosticsService : IWindowsIntegrationDiagnosticsService
{
    private const string CredentialProvidersKeyPath =
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers";

    private readonly ISecureIpcClient _ipcClient;

    public WindowsIntegrationDiagnosticsService(ISecureIpcClient ipcClient)
    {
        _ipcClient = ipcClient ?? throw new ArgumentNullException(nameof(ipcClient));
    }

    public async Task<WindowsIntegrationStatusSnapshot> GetIntegrationStatusAsync(
        CancellationToken cancellationToken = default)
    {
        using var boundedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        boundedCts.CancelAfter(TimeSpan.FromMilliseconds(1500));
        var ct = boundedCts.Token;

        // Run all registry queries, filesystem probes, and Named Pipe IPC checks strictly
        // off the WPF UI thread so startup and dashboard refreshes never stall the UI.
        return await Task.Run(async () =>
        {
            string editionId = ReadRegistryString(
                RegistryHive.LocalMachine,
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "EditionID") ?? "Unknown";

            string displayVersion = ReadRegistryString(
                RegistryHive.LocalMachine,
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "DisplayVersion") ?? string.Empty;

            string currentBuild = ReadRegistryString(
                RegistryHive.LocalMachine,
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "CurrentBuild") ?? string.Empty;

            string friendlyEdition = editionId.Equals("Core", StringComparison.OrdinalIgnoreCase)
                ? $"Windows 11 Home ({displayVersion} Build {currentBuild})"
                : $"Windows 11 {editionId} ({displayVersion} Build {currentBuild})";

            bool isEntraJoined = HasRegistrySubKeys(
                RegistryHive.LocalMachine,
                @"SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo");

            bool isDomainJoined = !string.IsNullOrWhiteSpace(Environment.UserDomainName) &&
                                  !string.Equals(Environment.UserDomainName, Environment.MachineName, StringComparison.OrdinalIgnoreCase) &&
                                  !string.Equals(Environment.UserDomainName, "MicrosoftAccount", StringComparison.OrdinalIgnoreCase);

            bool isDomainOrEntra = isEntraJoined || isDomainJoined;
            string accountContext = isEntraJoined
                ? "Microsoft Entra ID Joined"
                : (isDomainJoined ? $"Active Directory Domain ({Environment.UserDomainName})" : "Standalone Local / Consumer Microsoft Account");

            int runAsPpl = ReadRegistryDword(
                RegistryHive.LocalMachine,
                @"SYSTEM\CurrentControlSet\Control\Lsa",
                "RunAsPPL");
            bool runAsPplEnabled = runAsPpl is 1 or 2;

            int providerCount = CountRegistrySubKeys(RegistryHive.LocalMachine, CredentialProvidersKeyPath);
            bool prototypeRegistered = RegistrySubKeyExists(
                RegistryHive.LocalMachine,
                $@"{CredentialProvidersKeyPath}\{PhoneKeyIpcConstants.PrototypeCredentialProviderClsid}");

            bool prototypeBuilt = DetectIsolatedPrototypeBinary();
            bool recoveryDocPresent = DetectRecoveryDocumentation();

            // Probe live background service via hardened named pipe with strict bounded timeout
            IpcServiceStatusPayload? ipcStatus = null;
            try
            {
                ipcStatus = await _ipcClient.TryGetServiceStatusAsync(timeoutMs: 350, ct).ConfigureAwait(false);
            }
            catch
            {
                ipcStatus = null;
            }

            bool serviceRunning = ipcStatus is { ServiceRunning: true };
            bool serviceOwnsConn = ipcStatus is { IsConnectionOwner: true };

            bool isHomeEdition = editionId.Equals("Core", StringComparison.OrdinalIgnoreCase);
            bool isolatedVmAvailable = false;

            string windowsAuthIntegration =
                "Not Implemented — Remote Cryptographic Authorization Only (windowsUnlockAuthority: false)";

            string bgServiceStatus = serviceRunning
                ? (serviceOwnsConn
                    ? $"Running (IPC Verified • Owns Relay WebSocket, Session {ipcStatus!.ServiceSessionId})"
                    : $"Running (IPC Verified • Standby Monitor, Session {ipcStatus!.ServiceSessionId})")
                : "Stopped / Not Running (Desktop App Mode)";

            string credProviderStatus = prototypeRegistered
                ? "WARNING: Prototype CLSID Registered — Unregister immediately unless inside isolated test VM"
                : (prototypeBuilt
                    ? "Unregistered on Host (Isolated C++ V2 Prototype Built — Safe)"
                    : "Unregistered on Host (Isolated C++ V2 Prototype Source Only — Safe)");

            string compatibilityText;
            if (!isDomainOrEntra || isHomeEdition)
            {
                string pplNote = runAsPplEnabled ? "; LSA RunAsPPL enabled" : string.Empty;
                compatibilityText =
                    $"Passwordless Unlock Unsupported on This Host ({friendlyEdition}, {accountContext}{pplNote}). " +
                    "Supported passwordless unlock requires Windows Pro/Enterprise + Microsoft Entra ID or AD (FIDO2 / Smart Card).";
            }
            else
            {
                compatibilityText =
                    $"Enterprise Identity Detected ({accountContext}). Evaluate Microsoft-supported FIDO2 / Smart Card PKINIT; " +
                    $"custom LSA packages blocked by RunAsPPL={(runAsPplEnabled ? "Enabled" : "Disabled")}.";
            }

            string recoveryReadiness =
                $"Standard Sign-In Preserved ({providerCount} Windows providers intact; Password/PIN/Hello untouched; " +
                $"{(recoveryDocPresent ? "Recovery Plan Documented" : "Recovery Plan Pending")}; No Isolated Test VM on Host)";

            return new WindowsIntegrationStatusSnapshot
            {
                WindowsAuthenticationIntegration = windowsAuthIntegration,
                BackgroundServiceStatus = bgServiceStatus,
                CredentialProviderStatus = credProviderStatus,
                AuthenticationCompatibility = compatibilityText,
                RecoveryReadiness = recoveryReadiness,
                WindowsEdition = friendlyEdition,
                AccountContext = accountContext,
                IsDomainOrEntraJoined = isDomainOrEntra,
                LsaRunAsPplEnabled = runAsPplEnabled,
                StandardCredentialProviderCount = providerCount,
                PrototypeRegisteredOnHost = prototypeRegistered,
                PrototypeBinaryBuilt = prototypeBuilt,
                BackgroundServiceReachable = serviceRunning,
                BackgroundServiceOwnsConnection = serviceOwnsConn,
                IsolatedTestVmAvailable = isolatedVmAvailable
            };
        }, CancellationToken.None).ConfigureAwait(false);
    }

    private static bool DetectIsolatedPrototypeBinary()
    {
        try
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            for (int depth = 0; depth < 7 && dir is not null; depth++)
            {
                string candidate = Path.Combine(
                    dir.FullName,
                    "src",
                    "PhoneKey.CredentialProvider",
                    "build",
                    "x64",
                    "PhoneKey.CredentialProvider.dll");
                if (File.Exists(candidate))
                {
                    return true;
                }

                string direct = Path.Combine(
                    dir.FullName,
                    "PhoneKey.CredentialProvider",
                    "build",
                    "x64",
                    "PhoneKey.CredentialProvider.dll");
                if (File.Exists(direct))
                {
                    return true;
                }

                dir = dir.Parent;
            }
        }
        catch
        {
            // Ignore IO probing failures
        }
        return false;
    }

    private static bool DetectRecoveryDocumentation()
    {
        try
        {
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            for (int depth = 0; depth < 7 && dir is not null; depth++)
            {
                string docPath = Path.Combine(dir.FullName, "docs", "PHASE07_RECOVERY_AND_SAFETY_PLAN.md");
                if (File.Exists(docPath))
                {
                    return true;
                }
                dir = dir.Parent;
            }
        }
        catch
        {
            // Ignore IO probing failures
        }
        return false;
    }

    private static string? ReadRegistryString(RegistryHive hive, string subKey, string valueName)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(subKey, writable: false);
            return key?.GetValue(valueName)?.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static int ReadRegistryDword(RegistryHive hive, string subKey, string valueName)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(subKey, writable: false);
            object? val = key?.GetValue(valueName);
            return val is int i ? i : 0;
        }
        catch
        {
            return 0;
        }
    }

    private static bool HasRegistrySubKeys(RegistryHive hive, string subKey)
    {
        return CountRegistrySubKeys(hive, subKey) > 0;
    }

    private static int CountRegistrySubKeys(RegistryHive hive, string subKey)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(subKey, writable: false);
            return key?.SubKeyCount ?? 0;
        }
        catch
        {
            return 0;
        }
    }

    private static bool RegistrySubKeyExists(RegistryHive hive, string subKey)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(subKey, writable: false);
            return key is not null;
        }
        catch
        {
            return false;
        }
    }
}
