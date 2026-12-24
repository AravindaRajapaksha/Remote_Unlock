namespace PhoneKey.Infrastructure.Storage;

/// <summary>
/// Resolves local per-user application data paths under <c>%LOCALAPPDATA%\NuranovaSolutions\PhoneKey</c>
/// (never hardcodes drive-letter paths). Supports custom root injection for automated tests.
/// </summary>
public sealed class AppDataPaths
{
    public string RootDirectory { get; }
    public string TrustedDevicesFilePath { get; }
    public string StoreIntegrityKeyFilePath { get; }
    public string SettingsFilePath { get; }
    public string ActivityHistoryFilePath { get; }
    public string LaptopIdentityFilePath { get; }
    public string WindowsIdentityMetadataFilePath { get; }
    public string WindowsIdentityKeyFallbackPath { get; }
    public string InternetSessionFilePath { get; }
    public string LogsDirectory { get; }

    public AppDataPaths(string? customRootDirectory = null)
    {
        string? envOverride = Environment.GetEnvironmentVariable("PHONEKEY_DATA_DIR");
        RootDirectory = !string.IsNullOrWhiteSpace(customRootDirectory)
            ? customRootDirectory.Trim()
            : (!string.IsNullOrWhiteSpace(envOverride)
                ? envOverride.Trim()
                : Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "NuranovaSolutions",
                    "PhoneKey"));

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
    }
}
