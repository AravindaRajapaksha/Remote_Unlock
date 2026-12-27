using System.Text;
using System.Text.Json;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Infrastructure.Storage;

/// <summary>
/// Persists non-sensitive user preferences to local application data and enforces safe bounds.
/// </summary>
public sealed class JsonSettingsStore : ISettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly AppDataPaths _paths;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public JsonSettingsStore(AppDataPaths paths)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
    }

    public async Task<AppSettings> LoadAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!File.Exists(_paths.SettingsFilePath))
            {
                var defaults = new AppSettings();
                defaults.Normalize();
                return defaults;
            }

            string json = await File.ReadAllTextAsync(_paths.SettingsFilePath, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
            bool hasSchemaVersion = json.Contains("\"settingsSchemaVersion\"", StringComparison.OrdinalIgnoreCase);
            bool hasConsentFlag = json.Contains("\"remoteAuthorizationConsentRecorded\"", StringComparison.OrdinalIgnoreCase);
            var settings = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions) ?? new AppSettings();

            // Fail-closed consent invariant:
            // - Never silently enable RemoteAuthorizationEnabled during schema upgrades.
            // - Legacy v1/v2 settings files that lack an explicit remoteAuthorizationConsentRecorded flag
            //   MUST NOT silently grant incoming phone-initiated authorization.
            // - Preserve explicit user choices saved in schema v3+ (where consent is explicitly recorded).
            if (!hasSchemaVersion || settings.SettingsSchemaVersion < AppSettings.CurrentSettingsSchemaVersion || !hasConsentFlag)
            {
                if (!hasConsentFlag)
                {
                    settings.RemoteAuthorizationConsentRecorded = false;
                    settings.RemoteAuthorizationConsentAtUtc = null;
                }
                settings.SettingsSchemaVersion = AppSettings.CurrentSettingsSchemaVersion;
            }
            settings.Normalize();
            return settings;
        }
        catch
        {
            var fallback = new AppSettings();
            fallback.Normalize();
            return fallback;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveAsync(AppSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        settings.Normalize();

        await _gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            string json = JsonSerializer.Serialize(settings, JsonOptions);
            string tempPath = _paths.SettingsFilePath + ".tmp";
            await File.WriteAllTextAsync(tempPath, json, Encoding.UTF8, cancellationToken).ConfigureAwait(false);
            File.Move(tempPath, _paths.SettingsFilePath, overwrite: true);
        }
        finally
        {
            _gate.Release();
        }
    }
}
