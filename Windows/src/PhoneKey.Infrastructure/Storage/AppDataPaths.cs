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
    public string LogsDirectory { get; }

    public AppDataPaths(string? customRootDirectory = null)
    {
        RootDirectory = string.IsNullOrWhiteSpace(customRootDirectory)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "NuranovaSolutions",
                "PhoneKey")
            : customRootDirectory;

        TrustedDevicesFilePath = Path.Combine(RootDirectory, "trusted-devices.json");
        StoreIntegrityKeyFilePath = Path.Combine(RootDirectory, "store-integrity.key.dpapi");
        SettingsFilePath = Path.Combine(RootDirectory, "settings.json");
        ActivityHistoryFilePath = Path.Combine(RootDirectory, "activity-history.json");
        LaptopIdentityFilePath = Path.Combine(RootDirectory, "laptop-id.txt");
        LogsDirectory = Path.Combine(RootDirectory, "logs");

        Directory.CreateDirectory(RootDirectory);
        Directory.CreateDirectory(LogsDirectory);
    }
}
