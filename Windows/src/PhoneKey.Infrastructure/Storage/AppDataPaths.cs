using System.Text.Json;
using PhoneKey.Core.Models;

namespace PhoneKey.Infrastructure.Storage;

/// <summary>
/// Resolves local PhoneKey data paths — either per-user Console/Desktop storage under
/// <c>%LOCALAPPDATA%\NuranovaSolutions\PhoneKey</c> or ACL-hardened Session 0 Service storage
/// under <c>%ProgramData%\NuranovaSolutions\PhoneKey</c> (never hardcodes drive letters).
/// Supports custom root and security-scope injection for deterministic automated testing.
/// </summary>
public sealed class AppDataPaths
{
    private static readonly JsonSerializerOptions ConfigJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        WriteIndented = true
    };

    public static string DefaultUserDataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NuranovaSolutions",
        "PhoneKey");

    public static string DefaultServiceProgramDataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "NuranovaSolutions",
        "PhoneKey");

    public static string DefaultPublicTlsInfoDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "NuranovaSolutions",
        "PhoneKeyPublic");

    public static string DefaultServiceInstallRoot => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        "NuranovaSolutions",
        "PhoneKey");

    public string RootDirectory { get; }
    public StorageSecurityScope StorageScope { get; }
    public string? GlobalCoordinationScope { get; }
    public string TrustedDevicesFilePath { get; }
    public string StoreIntegrityKeyFilePath { get; }
    public string SettingsFilePath { get; }
    public string ActivityHistoryFilePath { get; }
    public string LaptopIdentityFilePath { get; }
    public string WindowsIdentityMetadataFilePath { get; }
    public string WindowsIdentityKeyFallbackPath { get; }
    public string InternetSessionFilePath { get; }
    public string ServiceConfigFilePath { get; }
    public string MigrationManifestFilePath { get; }
    public string LogsDirectory { get; }

    public AppDataPaths(
        string? customRootDirectory = null,
        StorageSecurityScope? storageScope = null,
        string? globalCoordinationScope = null)
    {
        string? envOverride = Environment.GetEnvironmentVariable("PHONEKEY_DATA_DIR");
        RootDirectory = !string.IsNullOrWhiteSpace(customRootDirectory)
            ? customRootDirectory.Trim()
            : (!string.IsNullOrWhiteSpace(envOverride)
                ? envOverride.Trim()
                : DefaultUserDataDirectory);

        ServiceConfigFilePath = Path.Combine(RootDirectory, "service-config.json");
        MigrationManifestFilePath = Path.Combine(RootDirectory, "migration-manifest.json");
        TrustedDevicesFilePath = Path.Combine(RootDirectory, "trusted-devices.json");
        StoreIntegrityKeyFilePath = Path.Combine(RootDirectory, "store-integrity.key.dpapi");
        SettingsFilePath = Path.Combine(RootDirectory, "settings.json");
        ActivityHistoryFilePath = Path.Combine(RootDirectory, "activity-history.json");
        LaptopIdentityFilePath = Path.Combine(RootDirectory, "laptop-id.txt");
        WindowsIdentityMetadataFilePath = Path.Combine(RootDirectory, "windows-identity.json");
        WindowsIdentityKeyFallbackPath = Path.Combine(RootDirectory, "windows-identity.key.dpapi");
        InternetSessionFilePath = Path.Combine(RootDirectory, "internet-session.dpapi");
        LogsDirectory = Path.Combine(RootDirectory, "logs");

        Directory.CreateDirectory(RootDirectory);
        Directory.CreateDirectory(LogsDirectory);

        StorageScope = storageScope ?? InferStorageScope(ServiceConfigFilePath);
        GlobalCoordinationScope = string.IsNullOrWhiteSpace(globalCoordinationScope)
            ? null
            : globalCoordinationScope.Trim();
    }

    public PhoneKeyServiceConfig? TryLoadServiceConfig()
        => TryLoadServiceConfig(ServiceConfigFilePath);

    public static PhoneKeyServiceConfig? TryLoadServiceConfig(string serviceConfigFilePath)
    {
        if (string.IsNullOrWhiteSpace(serviceConfigFilePath) || !File.Exists(serviceConfigFilePath))
        {
            return null;
        }

        try
        {
            string raw = File.ReadAllText(serviceConfigFilePath);
            var cfg = JsonSerializer.Deserialize<PhoneKeyServiceConfig>(raw, ConfigJsonOptions);
            cfg?.LocalBackendSupervision?.Normalize();
            return cfg;
        }
        catch
        {
            return null;
        }
    }

    public static void SaveServiceConfig(string serviceConfigFilePath, PhoneKeyServiceConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        config.LocalBackendSupervision?.Normalize();
        Directory.CreateDirectory(Path.GetDirectoryName(serviceConfigFilePath)!);
        string json = JsonSerializer.Serialize(config, ConfigJsonOptions);
        string tmp = serviceConfigFilePath + ".tmp";
        File.WriteAllText(tmp, json);
        File.Move(tmp, serviceConfigFilePath, overwrite: true);
    }

    private static StorageSecurityScope InferStorageScope(string serviceConfigFilePath)
    {
        var cfg = TryLoadServiceConfig(serviceConfigFilePath);
        return cfg?.StorageScope ?? StorageSecurityScope.CurrentUser;
    }
}
