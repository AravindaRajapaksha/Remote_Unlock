using System.Text.Json;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Internet;

namespace PhoneKey.Infrastructure.Storage;

/// <summary>
/// Performs non-destructive, cryptographically verified, and fully reversible migration of
/// PhoneKey settings, activity history, and trusted smartphone public-key pins from per-user
/// <c>%LOCALAPPDATA%\NuranovaSolutions\PhoneKey</c> to an ACL-hardened Session 0 service
/// directory (<c>C:\ProgramData\NuranovaSolutions\PhoneKey</c>).
///
/// <para>
/// Non-negotiable safety guarantees:
/// - NEVER modifies, deletes, or overwrites any file inside the source user directory.
/// - Verifies source <c>trusted-devices.json</c> HMAC integrity before migrating (fails closed on tamper).
/// - NEVER silently exports, replaces, or invalidates non-exportable CurrentUser CNG private keys.
///   Instead, records the preserved user device identity in <c>migration-manifest.json</c> and
///   explicitly flags <see cref="ServiceMigrationManifest.RequiresExplicitServiceIdentityPairing"/>
///   when moving to a separate Windows Virtual Service Account principal.
/// - Re-verifies target HMAC integrity immediately after writing.
/// </para>
/// </summary>
public sealed class ServiceMigrationCoordinator
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public async Task<ServiceMigrationResult> MigrateUserDataToServiceDirectoryAsync(
        string sourceUserDataDirectory,
        string targetServiceDataDirectory,
        StorageSecurityScope targetStorageScope,
        string authorizedOwnerSid,
        string? authorizedOwnerAccount = null,
        LocalBackendSupervisorConfig? localBackendConfig = null,
        IReadOnlyList<string>? allowedIpcExecutables = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(sourceUserDataDirectory) || !Directory.Exists(sourceUserDataDirectory))
        {
            return new ServiceMigrationResult
            {
                Succeeded = false,
                Message = $"Source user data directory does not exist: '{sourceUserDataDirectory}'."
            };
        }

        if (string.IsNullOrWhiteSpace(targetServiceDataDirectory))
        {
            return new ServiceMigrationResult
            {
                Succeeded = false,
                Message = "Target service data directory path is required."
            };
        }

        if (string.Equals(
                Path.GetFullPath(sourceUserDataDirectory).TrimEnd('\\'),
                Path.GetFullPath(targetServiceDataDirectory).TrimEnd('\\'),
                StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceMigrationResult
            {
                Succeeded = false,
                Message = "Target service data directory must be distinct from the source user directory to guarantee zero-loss rollback."
            };
        }

        if (string.IsNullOrWhiteSpace(authorizedOwnerSid) ||
            !authorizedOwnerSid.Trim().StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
        {
            return new ServiceMigrationResult
            {
                Succeeded = false,
                Message = "A valid Windows AuthorizedOwnerSid (S-1-...) is required for Session 0 IPC authorization."
            };
        }

        var sourcePaths = new AppDataPaths(sourceUserDataDirectory, StorageSecurityScope.CurrentUser);
        var sourceSettingsStore = new JsonSettingsStore(sourcePaths);
        var sourceTrustedStore = new IntegrityProtectedTrustedDeviceStore(sourcePaths);
        var sourceIdentityStore = new WindowsDeviceIdentityStore(sourcePaths);

        // 1. Fail closed if source trusted-device HMAC store has been tampered with
        if (File.Exists(sourcePaths.TrustedDevicesFilePath))
        {
            bool sourceIntegrityOk = await sourceTrustedStore.VerifyStoreIntegrityAsync(cancellationToken);
            if (!sourceIntegrityOk)
            {
                return new ServiceMigrationResult
                {
                    Succeeded = false,
                    Message = "Source trusted-devices.json failed HMAC integrity verification. Aborting migration fail-closed without modifying files."
                };
            }
        }

        var sourceSettings = await sourceSettingsStore.LoadAsync(cancellationToken);
        var sourceDevices = await sourceTrustedStore.GetAllAsync(cancellationToken);
        var sourceIdentity = await sourceIdentityStore.LoadExistingIdentityAsync(cancellationToken);

        // 2. Prepare target directory and write service-config.json first
        Directory.CreateDirectory(targetServiceDataDirectory);
        var backendCfg = localBackendConfig ?? new LocalBackendSupervisorConfig { Enabled = false };
        backendCfg.Normalize();

        var serviceConfig = new PhoneKeyServiceConfig
        {
            SchemaVersion = PhoneKeyServiceConfig.CurrentSchemaVersion,
            HostingMode = "WindowsService",
            StorageScope = targetStorageScope,
            AuthorizedOwnerSid = authorizedOwnerSid.Trim(),
            AuthorizedOwnerAccount = authorizedOwnerAccount?.Trim(),
            AllowedIpcExecutables = allowedIpcExecutables is not null && allowedIpcExecutables.Count > 0
                ? allowedIpcExecutables.ToList()
                : new List<string> { "PhoneKey.exe", "PhoneKey.Cli.exe", "LogonUI.exe" },
            LocalBackendSupervision = backendCfg
        };

        var targetPaths = new AppDataPaths(targetServiceDataDirectory, targetStorageScope);
        AppDataPaths.SaveServiceConfig(targetPaths.ServiceConfigFilePath, serviceConfig);

        // 3. Preserve settings (including schema v3 explicit remote-auth consent, pinned local cert, selected device).
        //    When supervising the Local Wi-Fi backend inside Session 0 on this host, target loopback HTTPS
        //    (https://127.0.0.1:<Port>) with the same pinned SPKI SHA-256 so the Windows Service connects
        //    reliably before Wi-Fi association on boot and across DHCP LAN IP changes (sourceSettings untouched).
        var targetSettings = JsonSerializer.Deserialize<AppSettings>(
            JsonSerializer.Serialize(sourceSettings, JsonOptions), JsonOptions) ?? sourceSettings;
        if (backendCfg.Enabled && targetSettings.ConnectionProfile == NetworkConnectionProfile.LocalWifi)
        {
            targetSettings.ServerBaseUrl = $"https://127.0.0.1:{backendCfg.Port}";
            targetSettings.AllowInsecureLoopbackHttp = false;
            targetSettings.Normalize();
        }
        var targetSettingsStore = new JsonSettingsStore(targetPaths);
        await targetSettingsStore.SaveAsync(targetSettings, cancellationToken);

        // 4. Re-seal every verified trusted smartphone public key under the target service HMAC key
        var targetTrustedStore = new IntegrityProtectedTrustedDeviceStore(targetPaths);
        foreach (var device in sourceDevices)
        {
            await targetTrustedStore.SaveOrUpdateAsync(device, cancellationToken);
        }

        bool targetIntegrityOk = await targetTrustedStore.VerifyStoreIntegrityAsync(cancellationToken);
        if (!targetIntegrityOk)
        {
            return new ServiceMigrationResult
            {
                Succeeded = false,
                Message = "Target trusted-devices.json failed post-migration HMAC verification."
            };
        }

        // 5. Copy non-sensitive activity history snapshot for continuity (source remains untouched)
        if (File.Exists(sourcePaths.ActivityHistoryFilePath))
        {
            File.Copy(sourcePaths.ActivityHistoryFilePath, targetPaths.ActivityHistoryFilePath, overwrite: true);
        }

        // 6. Do NOT silently copy or overwrite a non-exportable CurrentUser CNG identity into a
        //    different Windows principal (NT SERVICE\PhoneKeyBackgroundService). Record truthful
        //    migration metadata so the operator explicitly pairs the Session 0 identity while keeping
        //    the original user identity untouched for zero-loss rollback.
        bool requiresExplicitPairing = targetStorageScope == StorageSecurityScope.ServiceMachineScoped;

        var manifest = new ServiceMigrationManifest
        {
            SchemaVersion = 1,
            MigratedAtUtc = DateTimeOffset.UtcNow,
            SourceUserDataDirectory = sourcePaths.RootDirectory,
            TargetServiceDataDirectory = targetPaths.RootDirectory,
            TargetStorageScope = targetStorageScope,
            PreservedUserDeviceId = sourceIdentity?.DeviceId,
            PreservedUserPublicKeyFingerprint = sourceIdentity?.PublicKeyFingerprint,
            PreservedTrustedDeviceIds = sourceDevices.Select(d => d.DeviceId).ToList(),
            PreservedRemoteAuthConsentRecorded = sourceSettings.RemoteAuthorizationConsentRecorded,
            RequiresExplicitServiceIdentityPairing = requiresExplicitPairing,
            RollbackSupported = true,
            Notes = requiresExplicitPairing
                ? "Non-exportable CurrentUser CNG identity in %LOCALAPPDATA% was preserved untouched for instant rollback. " +
                  "Session 0 NT SERVICE\\PhoneKeyBackgroundService uses a dedicated Machine-scoped CNG key (service-SID ACL) " +
                  "and requires explicit user approval to pair without replacing existing Console Mode pairings."
                : "Migrated configuration and trusted smartphone pins cleanly."
        };

        string manifestJson = JsonSerializer.Serialize(manifest, JsonOptions);
        string manifestTmp = targetPaths.MigrationManifestFilePath + ".tmp";
        await File.WriteAllTextAsync(manifestTmp, manifestJson, cancellationToken);
        File.Move(manifestTmp, targetPaths.MigrationManifestFilePath, overwrite: true);

        return new ServiceMigrationResult
        {
            Succeeded = true,
            Message = $"Non-destructive migration succeeded: preserved {sourceDevices.Count} trusted smartphone pin(s) and schema v{sourceSettings.SettingsSchemaVersion} settings.",
            Manifest = manifest,
            MigratedTrustedDeviceCount = sourceDevices.Count,
            RequiresExplicitServiceIdentityPairing = requiresExplicitPairing
        };
    }

    /// <summary>
    /// Verifies that the original user data directory (<c>%LOCALAPPDATA%\NuranovaSolutions\PhoneKey</c>)
    /// remains 100% intact for zero-loss rollback to Phase 08B Console Mode.
    /// </summary>
    public async Task<RollbackReadinessReport> VerifyRollbackReadinessAsync(
        string sourceUserDataDirectory,
        CancellationToken cancellationToken = default)
    {
        var paths = new AppDataPaths(sourceUserDataDirectory, StorageSecurityScope.CurrentUser);
        bool settingsPresent = File.Exists(paths.SettingsFilePath);

        var trustedStore = new IntegrityProtectedTrustedDeviceStore(paths);
        bool hmacOk = await trustedStore.VerifyStoreIntegrityAsync(cancellationToken);
        int trustedCount = 0;
        if (hmacOk)
        {
            trustedCount = (await trustedStore.GetAllAsync(cancellationToken)).Count;
        }

        var identityStore = new WindowsDeviceIdentityStore(paths);
        var identity = await identityStore.LoadExistingIdentityAsync(cancellationToken);
        bool keyAccessible = identity is not null;

        bool ready = settingsPresent && hmacOk && keyAccessible;
        string summary = ready
            ? $"Rollback ready: user identity '{identity!.DeviceId}' CNG key accessible, HMAC verified ({trustedCount} pinned device(s)), settings intact."
            : $"Rollback incomplete: SettingsPresent={settingsPresent}, TrustedStoreHmacOk={hmacOk}, UserKeyAccessible={keyAccessible}.";

        return new RollbackReadinessReport
        {
            ReadyForRollback = ready,
            SourceUserDataDirectory = paths.RootDirectory,
            SettingsPresent = settingsPresent,
            TrustedStoreIntegrityVerified = hmacOk,
            PreservedTrustedDeviceCount = trustedCount,
            PreservedUserDeviceId = identity?.DeviceId,
            PreservedUserPrivateKeyAccessible = keyAccessible,
            Summary = summary
        };
    }
}
