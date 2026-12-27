namespace PhoneKey.Core.Models;

/// <summary>
/// Non-sensitive audit record displayed in the Activity History page.
/// Never stores private keys, biometric data, Windows passwords, PINs, or raw secret material.
/// </summary>
public sealed record ActivityLogEntry
{
    public required string EntryId { get; init; }
    public required DateTimeOffset TimestampUtc { get; init; }
    public required ActivityCategory Category { get; init; }
    public required ActivityOutcome Outcome { get; init; }
    public string? DeviceName { get; init; }
    public required string EventName { get; init; }
    public required string Description { get; init; }
}

/// <summary>
/// Persistent non-sensitive user preferences for the PhoneKey Windows application.
/// </summary>
public sealed class AppSettings
{
    public const int CurrentSettingsSchemaVersion = 3;

    // General
    public int SettingsSchemaVersion { get; set; } = CurrentSettingsSchemaVersion;
    public bool LaunchOnWindowsSignIn { get; set; } = false;
    public bool MinimizeToSystemTray { get; set; } = true;
    public bool EnableNotifications { get; set; } = true;
    public string ThemePreference { get; set; } = "CyberDark";

    // Internet Backend Connection (Phase 04/08/08A — primary transport, Bluetooth not required)
    public ConnectionMode ConnectionMode { get; set; } = ConnectionMode.Internet;
    public NetworkConnectionProfile ConnectionProfile { get; set; } = NetworkConnectionProfile.UsbDevelopment;
    public string ServerBaseUrl { get; set; } = "http://127.0.0.1:8443";
    public bool AllowInsecureLoopbackHttp { get; set; } = true;
    public PinnedLocalServerTrust? PinnedLocalServer { get; set; }
    public string OwnerKey { get; set; } = string.Empty;
    public string OwnerDisplayName { get; set; } = string.Empty;
    public int InternetConnectionTimeoutSeconds { get; set; } = 15;
    public bool InternetAutoReconnectEnabled { get; set; } = true;
    public bool AutoConnectOnStartup { get; set; } = false;
    // Disabled by default for security: incoming phone-initiated requests require explicit recorded user consent.
    public bool RemoteAuthorizationEnabled { get; set; } = false;
    public bool RemoteAuthorizationConsentRecorded { get; set; } = false;
    public DateTimeOffset? RemoteAuthorizationConsentAtUtc { get; set; }
    public bool PreferBackgroundServiceConnection { get; set; } = false;

    /// <summary>
    /// Returns true ONLY when the user has explicitly enabled incoming smartphone-initiated
    /// remote authorization AND that explicit consent choice has been recorded.
    /// Prevents new installs or unconsented migrated settings from silently granting access.
    /// </summary>
    [System.Text.Json.Serialization.JsonIgnore]
    public bool IsRemoteAuthorizationAuthorized => RemoteAuthorizationEnabled && RemoteAuthorizationConsentRecorded;

    // Bluetooth (optional secondary transport)
    public int ScanDurationSeconds { get; set; } = 15;
    public bool AutomaticDiscoveryEnabled { get; set; } = false;
    public int ConnectionTimeoutSeconds { get; set; } = 15;
    public bool AutoReconnectEnabled { get; set; } = false;
    public int ProximityRssiThresholdDbm { get; set; } = -68;
    public int ProximitySampleWindow { get; set; } = 5;
    public int ReconnectCooldownSeconds { get; set; } = 20;

    // Authentication (clamped to safe bounds)
    public int ChallengeTimeoutSeconds { get; set; } = 60;
    public int AuthRequestCooldownSeconds { get; set; } = 10;
    public string? SelectedRegisteredDeviceId { get; set; }

    // Future Windows integration settings (strictly disabled until implemented & audited)
    public bool EnableProximityUnlock { get; set; } = false;
    public bool EnableWindowsSignInIntegration { get; set; } = false;
    public bool EnableAutoLockOnDeparture { get; set; } = false;

    // Developer settings (disabled by default in production builds)
    public bool EnableDevelopmentSimulator { get; set; } = false;

    // Bounded history retention
    public int MaxActivityHistoryEntries { get; set; } = 500;

    /// <summary>
    /// Enforces safe security boundaries across all configurable values.
    /// </summary>
    public void Normalize()
    {
        ServerBaseUrl = string.IsNullOrWhiteSpace(ServerBaseUrl)
            ? string.Empty
            : ServerBaseUrl.Trim().TrimEnd('/');
        InternetConnectionTimeoutSeconds = Math.Clamp(InternetConnectionTimeoutSeconds, 5, 60);
        OwnerKey = SanitizeSafeIdentifier(OwnerKey, BuildDefaultOwnerKey());
        OwnerDisplayName = string.IsNullOrWhiteSpace(OwnerDisplayName)
            ? Environment.UserName
            : OwnerDisplayName.Trim();

        ScanDurationSeconds = Math.Clamp(ScanDurationSeconds, 5, 60);
        ConnectionTimeoutSeconds = Math.Clamp(ConnectionTimeoutSeconds, 5, 60);
        ChallengeTimeoutSeconds = Math.Clamp(ChallengeTimeoutSeconds, 15, 120);
        AuthRequestCooldownSeconds = Math.Clamp(AuthRequestCooldownSeconds, 2, 120);
        ProximityRssiThresholdDbm = Math.Clamp(ProximityRssiThresholdDbm, -95, -35);
        ProximitySampleWindow = Math.Clamp(ProximitySampleWindow, 3, 15);
        ReconnectCooldownSeconds = Math.Clamp(ReconnectCooldownSeconds, 5, 300);
        MaxActivityHistoryEntries = Math.Clamp(MaxActivityHistoryEntries, 50, 2000);

        // Enforce strict transport policy per explicit connection profile
        if (ConnectionProfile == NetworkConnectionProfile.LocalWifi ||
            ConnectionProfile == NetworkConnectionProfile.PublicInternet)
        {
            AllowInsecureLoopbackHttp = false;
        }

        // Future Windows unlock integration MUST remain disabled in this phase.
        EnableProximityUnlock = false;
        EnableWindowsSignInIntegration = false;
        EnableAutoLockOnDeparture = false;
    }

    public static string BuildDefaultOwnerKey()
    {
        string rawUser = string.IsNullOrWhiteSpace(Environment.UserName) ? "local" : Environment.UserName.ToLowerInvariant();
        return SanitizeSafeIdentifier($"owner_{rawUser}", "owner_local");
    }

    private static string SanitizeSafeIdentifier(string? value, string fallback)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return fallback;
        }

        var chars = value.Trim()
            .Where(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or ':' or '-')
            .Take(64)
            .ToArray();

        return chars.Length >= 3 ? new string(chars) : fallback;
    }
}

/// <summary>
/// Result of verifying a cryptographic authentication response.
/// </summary>
public sealed record VerificationOutcome
{
    public const string VerifiedUnlockPendingMessage =
        "AUTHORIZATION VERIFIED — WINDOWS UNLOCK NOT IMPLEMENTED";

    public const string LockedVerifiedMessage =
        "PhoneKey authorization verified — Windows remains locked.";

    public const string UnlockedVerifiedMessage =
        "PhoneKey authorization verified — Windows unlock integration is not implemented.";

    public const string SimulatedVerifiedMessage =
        "DEVELOPMENT SIMULATION — AUTHORIZATION VERIFIED (NOT REAL PHONE AUTHENTICATION — WINDOWS UNLOCK NOT IMPLEMENTED)";

    public required VerificationStatus Status { get; init; }
    public bool IsAuthorized => Status == VerificationStatus.Verified;
    public required string Message { get; init; }
    public string? ChallengeId { get; init; }
    public string? SmartphoneDeviceId { get; init; }
    public DateTimeOffset EvaluatedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public bool IsSimulationOnly { get; init; }
}

/// <summary>
/// Detailed result of a single development simulator test scenario.
/// </summary>
public sealed record SimulationScenarioResult
{
    public required string ScenarioName { get; init; }
    public required string ExpectedBehavior { get; init; }
    public required VerificationStatus ActualStatus { get; init; }
    public required bool PassedExpectation { get; init; }
    public required string Summary { get; init; }
    public DateTimeOffset ExecutedAtUtc { get; init; } = DateTimeOffset.UtcNow;
}
