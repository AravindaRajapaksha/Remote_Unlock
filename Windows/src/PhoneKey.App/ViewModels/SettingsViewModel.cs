using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Logging;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.App.ViewModels;

public sealed class SettingsViewModel : ViewModelBase
{
    private readonly ISettingsStore _settingsStore;
    private readonly IStartupManager _startupManager;
    private readonly ITrustedDeviceStore _deviceStore;
    private readonly ProximityEvaluator _proximityEvaluator;
    private readonly AuthenticationEngine _authEngine;
    private readonly DiagnosticsExporter _diagnosticsExporter;
    private readonly AppDataPaths _paths;
    private readonly Action _onSettingsSaved;
    private readonly Action<string> _navigate;
    private readonly IInternetConnectionManager? _internetManager;
    private readonly IWindowsDeviceIdentityStore? _identityStore;
    private readonly IDesktopServiceBridge? _serviceBridge;
    private readonly Func<string, string, bool> _confirmAction;

    // Internet server settings
    private string _serverBaseUrl = PhoneKeyProtocolConstants.DefaultDevelopmentServerUrl;
    private ConnectionMode _connectionMode = ConnectionMode.Internet;
    private NetworkConnectionProfile _connectionProfile = NetworkConnectionProfile.UsbDevelopment;
    private string _pinnedLocalServerSummary = "None enrolled (USB Development / Public Internet mode)";
    private bool _hasPinnedLocalServer;
    private string _ownerKey = AppSettings.BuildDefaultOwnerKey();
    private string _ownerDisplayName = Environment.UserName;
    private string _pendingEnrollmentToken = string.Empty;
    private int _internetConnectionTimeoutSeconds = 15;
    private bool _allowInsecureLoopbackHttp = true;
    private bool _internetAutoReconnectEnabled = true;
    private bool _autoConnectOnStartup;
    private bool _remoteAuthorizationEnabled;
    private bool _remoteAuthorizationConsentRecorded;
    private DateTimeOffset? _remoteAuthorizationConsentAtUtc;
    private bool _preferBackgroundServiceConnection;
    private string _serverUrlPolicyHint = "Loopback HTTP permitted for local dev; HTTPS/WSS required for remote hosts.";

    // General
    private bool _launchOnWindowsSignIn;
    private bool _minimizeToSystemTray = true;
    private bool _enableNotifications = true;
    private string _themePreference = "CyberDark";

    // Optional Bluetooth
    private int _scanDurationSeconds = 15;
    private bool _automaticDiscoveryEnabled;
    private int _connectionTimeoutSeconds = 15;
    private bool _autoReconnectEnabled;
    private int _proximityRssiThresholdDbm = -68;

    // Authentication
    private int _challengeTimeoutSeconds = 60;
    private int _authRequestCooldownSeconds = 10;
    private string? _selectedRegisteredDeviceId;

    // Developer
    private bool _enableDevelopmentSimulator;
    private string _statusMessage = string.Empty;

    public SettingsViewModel(
        ISettingsStore settingsStore,
        IStartupManager startupManager,
        ITrustedDeviceStore deviceStore,
        ProximityEvaluator proximityEvaluator,
        AuthenticationEngine authEngine,
        DiagnosticsExporter diagnosticsExporter,
        AppDataPaths paths,
        Action onSettingsSaved,
        Action<string> navigate,
        IInternetConnectionManager? internetManager = null,
        IWindowsDeviceIdentityStore? identityStore = null,
        Func<string, string, bool>? confirmAction = null,
        IDesktopServiceBridge? serviceBridge = null)
    {
        _settingsStore = settingsStore;
        _startupManager = startupManager;
        _deviceStore = deviceStore;
        _proximityEvaluator = proximityEvaluator;
        _authEngine = authEngine;
        _diagnosticsExporter = diagnosticsExporter;
        _paths = paths;
        _onSettingsSaved = onSettingsSaved;
        _navigate = navigate;
        _internetManager = internetManager;
        _identityStore = identityStore;
        _serviceBridge = serviceBridge;
        _confirmAction = confirmAction ?? ((title, msg) =>
            MessageBox.Show(msg, title, MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes);

        RegisteredDevices = new ObservableCollection<RegisteredDevice>();
        ThemeOptions = new[] { "CyberDark" };
        ConnectionModeOptions = new[] { ConnectionMode.Internet, ConnectionMode.Auto, ConnectionMode.Bluetooth };
        ConnectionProfileOptions = new[]
        {
            NetworkConnectionProfile.UsbDevelopment,
            NetworkConnectionProfile.LocalWifi,
            NetworkConnectionProfile.PublicInternet
        };

        SaveCommand = new AsyncRelayCommand(SaveAsync);
        ClearPinnedLocalCertCommand = new AsyncRelayCommand(ClearPinnedLocalCertAsync, () => HasPinnedLocalServer);
        OpenLogsFolderCommand = new RelayCommand(OpenLogsFolder);
        ExportDiagnosticsCommand = new AsyncRelayCommand(ExportDiagnosticsAsync);
        OpenAuthTestsCommand = new RelayCommand(() => _navigate("Authentication"));
    }

    public ObservableCollection<RegisteredDevice> RegisteredDevices { get; }
    public IReadOnlyList<string> ThemeOptions { get; }
    public IReadOnlyList<ConnectionMode> ConnectionModeOptions { get; }
    public IReadOnlyList<NetworkConnectionProfile> ConnectionProfileOptions { get; }

    public string ServerBaseUrl
    {
        get => _serverBaseUrl;
        set
        {
            if (SetProperty(ref _serverBaseUrl, value))
            {
                UpdateUrlPolicyHint();
            }
        }
    }

    public ConnectionMode ConnectionMode { get => _connectionMode; set => SetProperty(ref _connectionMode, value); }

    public NetworkConnectionProfile ConnectionProfile
    {
        get => _connectionProfile;
        set
        {
            if (SetProperty(ref _connectionProfile, value))
            {
                if (value == NetworkConnectionProfile.LocalWifi || value == NetworkConnectionProfile.PublicInternet)
                {
                    AllowInsecureLoopbackHttp = false;
                }
                UpdateUrlPolicyHint();
            }
        }
    }

    public string PinnedLocalServerSummary { get => _pinnedLocalServerSummary; private set => SetProperty(ref _pinnedLocalServerSummary, value); }
    public bool HasPinnedLocalServer
    {
        get => _hasPinnedLocalServer;
        private set
        {
            if (SetProperty(ref _hasPinnedLocalServer, value))
            {
                ClearPinnedLocalCertCommand.RaiseCanExecuteChanged();
            }
        }
    }
    public string OwnerKey { get => _ownerKey; set => SetProperty(ref _ownerKey, value); }
    public string OwnerDisplayName { get => _ownerDisplayName; set => SetProperty(ref _ownerDisplayName, value); }

    /// <summary>
    /// Memory-only registration enrollment secret or single-use owner token (X-PhoneKey-Enrollment-Token).
    /// NEVER persisted to plaintext settings.json; cleared after successful registration.
    /// </summary>
    public string PendingEnrollmentToken { get => _pendingEnrollmentToken; set => SetProperty(ref _pendingEnrollmentToken, value); }
    public int InternetConnectionTimeoutSeconds { get => _internetConnectionTimeoutSeconds; set => SetProperty(ref _internetConnectionTimeoutSeconds, value); }

    public bool AllowInsecureLoopbackHttp
    {
        get => _allowInsecureLoopbackHttp;
        set
        {
            if (SetProperty(ref _allowInsecureLoopbackHttp, value))
            {
                UpdateUrlPolicyHint();
            }
        }
    }

    public bool InternetAutoReconnectEnabled { get => _internetAutoReconnectEnabled; set => SetProperty(ref _internetAutoReconnectEnabled, value); }
    public bool AutoConnectOnStartup { get => _autoConnectOnStartup; set => SetProperty(ref _autoConnectOnStartup, value); }
    public bool RemoteAuthorizationEnabled
    {
        get => _remoteAuthorizationEnabled;
        set
        {
            if (SetProperty(ref _remoteAuthorizationEnabled, value))
            {
                OnPropertyChanged(nameof(RemoteAuthorizationConsentStatus));
            }
        }
    }
    public string RemoteAuthorizationConsentStatus =>
        RemoteAuthorizationEnabled && _remoteAuthorizationConsentRecorded
            ? $"Explicit user consent recorded{(_remoteAuthorizationConsentAtUtc.HasValue ? $" ({_remoteAuthorizationConsentAtUtc.Value.ToLocalTime():yyyy-MM-dd HH:mm})" : string.Empty)}. Paired smartphones may initiate requests (Windows remains locked; windowsUnlockAuthority=false)."
            : (RemoteAuthorizationEnabled && !_remoteAuthorizationConsentRecorded
                ? "Consent required: migrated setting has no recorded user consent and is BLOCKED (fail-closed) until you click Save Settings and explicitly confirm consent."
                : "Disabled by default for security. Enabling requires explicit user confirmation; Windows independently verifies ECDSA P-256 signatures and does NOT unlock Windows.");
    public bool PreferBackgroundServiceConnection { get => _preferBackgroundServiceConnection; set => SetProperty(ref _preferBackgroundServiceConnection, value); }
    public string ServerUrlPolicyHint { get => _serverUrlPolicyHint; private set => SetProperty(ref _serverUrlPolicyHint, value); }

    public bool LaunchOnWindowsSignIn { get => _launchOnWindowsSignIn; set => SetProperty(ref _launchOnWindowsSignIn, value); }
    public bool MinimizeToSystemTray { get => _minimizeToSystemTray; set => SetProperty(ref _minimizeToSystemTray, value); }
    public bool EnableNotifications { get => _enableNotifications; set => SetProperty(ref _enableNotifications, value); }
    public string ThemePreference { get => _themePreference; set => SetProperty(ref _themePreference, value); }

    public int ScanDurationSeconds { get => _scanDurationSeconds; set => SetProperty(ref _scanDurationSeconds, value); }
    public bool AutomaticDiscoveryEnabled { get => _automaticDiscoveryEnabled; set => SetProperty(ref _automaticDiscoveryEnabled, value); }
    public int ConnectionTimeoutSeconds { get => _connectionTimeoutSeconds; set => SetProperty(ref _connectionTimeoutSeconds, value); }
    public bool AutoReconnectEnabled { get => _autoReconnectEnabled; set => SetProperty(ref _autoReconnectEnabled, value); }
    public int ProximityRssiThresholdDbm { get => _proximityRssiThresholdDbm; set => SetProperty(ref _proximityRssiThresholdDbm, value); }

    public int ChallengeTimeoutSeconds { get => _challengeTimeoutSeconds; set => SetProperty(ref _challengeTimeoutSeconds, value); }
    public int AuthRequestCooldownSeconds { get => _authRequestCooldownSeconds; set => SetProperty(ref _authRequestCooldownSeconds, value); }
    public string? SelectedRegisteredDeviceId { get => _selectedRegisteredDeviceId; set => SetProperty(ref _selectedRegisteredDeviceId, value); }

    // Future Windows integration switches are strictly disabled & locked
    public bool EnableProximityUnlock => false;
    public bool EnableWindowsSignInIntegration => false;
    public bool EnableAutoLockOnDeparture => false;

    public bool EnableDevelopmentSimulator { get => _enableDevelopmentSimulator; set => SetProperty(ref _enableDevelopmentSimulator, value); }
    public string StatusMessage { get => _statusMessage; private set => SetProperty(ref _statusMessage, value); }
    public string LogsDirectoryPath => _paths.LogsDirectory;

    public AsyncRelayCommand SaveCommand { get; }
    public AsyncRelayCommand ClearPinnedLocalCertCommand { get; }
    public RelayCommand OpenLogsFolderCommand { get; }
    public AsyncRelayCommand ExportDiagnosticsCommand { get; }
    public RelayCommand OpenAuthTestsCommand { get; }

    public async Task LoadAsync()
    {
        bool isServiceMode = _serviceBridge?.CurrentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;
        var s = (isServiceMode ? await _serviceBridge!.GetSettingsAsync() : null)
            ?? await _settingsStore.LoadAsync();
        ServerBaseUrl = s.ServerBaseUrl;
        ConnectionMode = s.ConnectionMode;
        ConnectionProfile = s.ConnectionProfile;
        UpdatePinnedLocalServerSummary(s.PinnedLocalServer);
        OwnerKey = s.OwnerKey;
        OwnerDisplayName = s.OwnerDisplayName;
        InternetConnectionTimeoutSeconds = s.InternetConnectionTimeoutSeconds;
        AllowInsecureLoopbackHttp = s.AllowInsecureLoopbackHttp;
        InternetAutoReconnectEnabled = s.InternetAutoReconnectEnabled;
        AutoConnectOnStartup = s.AutoConnectOnStartup;
        _remoteAuthorizationConsentRecorded = s.RemoteAuthorizationConsentRecorded;
        _remoteAuthorizationConsentAtUtc = s.RemoteAuthorizationConsentAtUtc;
        RemoteAuthorizationEnabled = s.RemoteAuthorizationEnabled;
        OnPropertyChanged(nameof(RemoteAuthorizationConsentStatus));
        PreferBackgroundServiceConnection = s.PreferBackgroundServiceConnection;
        UpdateUrlPolicyHint();

        LaunchOnWindowsSignIn = _startupManager.IsLaunchOnSignInEnabled();
        MinimizeToSystemTray = s.MinimizeToSystemTray;
        EnableNotifications = s.EnableNotifications;
        ThemePreference = s.ThemePreference;

        ScanDurationSeconds = s.ScanDurationSeconds;
        AutomaticDiscoveryEnabled = s.AutomaticDiscoveryEnabled;
        ConnectionTimeoutSeconds = s.ConnectionTimeoutSeconds;
        AutoReconnectEnabled = s.AutoReconnectEnabled;
        ProximityRssiThresholdDbm = s.ProximityRssiThresholdDbm;

        ChallengeTimeoutSeconds = s.ChallengeTimeoutSeconds;
        AuthRequestCooldownSeconds = s.AuthRequestCooldownSeconds;
        EnableDevelopmentSimulator = s.EnableDevelopmentSimulator;

        RegisteredDevices.Clear();
        try
        {
            if (isServiceMode)
            {
                var ipcDevices = await _serviceBridge!.GetDevicesSnapshotAsync();
                if (ipcDevices is { StoreIntegrityOk: true })
                {
                    foreach (var d in ipcDevices.PinnedDevices)
                    {
                        RegisteredDevices.Add(d);
                    }
                }
            }
            else if (await _deviceStore.VerifyStoreIntegrityAsync())
            {
                foreach (var d in await _deviceStore.GetAllAsync())
                {
                    RegisteredDevices.Add(d);
                }
            }
        }
        catch
        {
            // Handled cleanly in Dashboard/Devices integrity banner.
        }

        // Assign SelectedRegisteredDeviceId AFTER populating RegisteredDevices so WPF ComboBox
        // SelectedValue binding does not clear the persisted primary device ID during Clear().
        SelectedRegisteredDeviceId = s.SelectedRegisteredDeviceId;
    }

    private async Task SaveAsync()
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(ServerBaseUrl) &&
                !ServerUrlPolicy.TryValidateAndResolve(
                    ServerBaseUrl,
                    AllowInsecureLoopbackHttp,
                    out _,
                    out string urlErr,
                    connectionProfile: ConnectionProfile))
            {
                StatusMessage = $"Server URL policy error: {urlErr}";
                return;
            }

            // Require explicit confirmation before migrating to a different trusted PhoneKey server
            bool isServiceMode = _serviceBridge?.CurrentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;
            var previousSettings = (isServiceMode ? await _serviceBridge!.GetSettingsAsync() : null)
                ?? await _settingsStore.LoadAsync();
            var existingIdentity = _identityStore is not null
                ? await _identityStore.LoadExistingIdentityAsync()
                : null;
            string normalizedTargetUrl = (ServerBaseUrl ?? string.Empty).Trim().TrimEnd('/');
            string previousRegisteredUrl = (isServiceMode
                    ? previousSettings.ServerBaseUrl
                    : (existingIdentity?.RegisteredServerUrl ?? previousSettings.ServerBaseUrl))?.Trim().TrimEnd('/') ?? string.Empty;
            bool serverChanged = !string.IsNullOrWhiteSpace(previousRegisteredUrl) &&
                                 !string.IsNullOrWhiteSpace(normalizedTargetUrl) &&
                                 !string.Equals(previousRegisteredUrl, normalizedTargetUrl, StringComparison.OrdinalIgnoreCase);

            if (serverChanged)
            {
                bool confirmed = _confirmAction(
                    "Confirm PhoneKey Server Migration",
                    $"Change trusted PhoneKey relay server?\n\n" +
                    $"Current Server: {previousRegisteredUrl}\n" +
                    $"New Server:     {normalizedTargetUrl}\n\n" +
                    $"• Your existing Windows CNG cryptographic identity key and locally pinned smartphones will be PRESERVED (not deleted).\n" +
                    $"• Development session tokens for the previous server will be cleared immediately (never transferred).\n" +
                    $"• You will need to register and pair your smartphone on the new server.\n\n" +
                    $"Continue with server change?");

                if (!confirmed)
                {
                    StatusMessage = "Server address change cancelled. Existing trusted server preserved.";
                    return;
                }
            }

            bool nextRemoteAuthEnabled = RemoteAuthorizationEnabled;
            bool nextRemoteAuthConsentRecorded = previousSettings.RemoteAuthorizationConsentRecorded;
            DateTimeOffset? nextRemoteAuthConsentAtUtc = previousSettings.RemoteAuthorizationConsentAtUtc;

            // Require explicit confirmation whenever enabling incoming phone-initiated remote authorization
            // (including confirming a migrated preference that lacks recorded user consent).
            if (RemoteAuthorizationEnabled && !previousSettings.IsRemoteAuthorizationAuthorized)
            {
                bool consentConfirmed = _confirmAction(
                    "Confirm Remote Authorization Consent",
                    "Allow locally pinned paired smartphones to initiate remote fingerprint authentication requests against this Windows PC?\n\n" +
                    "• Each request still requires a fresh single-use challenge and real Android Keystore ECDSA P-256 biometric signing.\n" +
                    "• Windows unlock integration remains NOT implemented (windowsUnlockAuthority=false; Windows remains locked).\n" +
                    "• You can disable this preference at any time in Settings.\n\n" +
                    "Do you explicitly grant consent to enable incoming remote authorization?");

                if (!consentConfirmed)
                {
                    StatusMessage = "Remote authorization consent was not granted. Existing settings preserved (fail-closed).";
                    return;
                }

                nextRemoteAuthEnabled = true;
                nextRemoteAuthConsentRecorded = true;
                nextRemoteAuthConsentAtUtc = DateTimeOffset.UtcNow;
            }
            else if (!RemoteAuthorizationEnabled &&
                     (previousSettings.RemoteAuthorizationEnabled || !previousSettings.RemoteAuthorizationConsentRecorded))
            {
                // Record explicit opt-out so future loads honor the user's choice cleanly.
                nextRemoteAuthEnabled = false;
                nextRemoteAuthConsentRecorded = true;
                nextRemoteAuthConsentAtUtc = DateTimeOffset.UtcNow;
            }

            var settings = new AppSettings
            {
                SettingsSchemaVersion = AppSettings.CurrentSettingsSchemaVersion,
                ServerBaseUrl = normalizedTargetUrl,
                ConnectionMode = ConnectionMode,
                ConnectionProfile = ConnectionProfile,
                PinnedLocalServer = previousSettings.PinnedLocalServer,
                OwnerKey = OwnerKey,
                OwnerDisplayName = OwnerDisplayName,
                InternetConnectionTimeoutSeconds = InternetConnectionTimeoutSeconds,
                AllowInsecureLoopbackHttp = AllowInsecureLoopbackHttp,
                InternetAutoReconnectEnabled = InternetAutoReconnectEnabled,
                AutoConnectOnStartup = AutoConnectOnStartup,
                RemoteAuthorizationEnabled = nextRemoteAuthEnabled,
                RemoteAuthorizationConsentRecorded = nextRemoteAuthConsentRecorded,
                RemoteAuthorizationConsentAtUtc = nextRemoteAuthConsentAtUtc,
                PreferBackgroundServiceConnection = PreferBackgroundServiceConnection,
                LaunchOnWindowsSignIn = LaunchOnWindowsSignIn,
                MinimizeToSystemTray = MinimizeToSystemTray,
                EnableNotifications = EnableNotifications,
                ThemePreference = ThemePreference,
                ScanDurationSeconds = ScanDurationSeconds,
                AutomaticDiscoveryEnabled = AutomaticDiscoveryEnabled,
                ConnectionTimeoutSeconds = ConnectionTimeoutSeconds,
                AutoReconnectEnabled = AutoReconnectEnabled,
                ProximityRssiThresholdDbm = ProximityRssiThresholdDbm,
                ChallengeTimeoutSeconds = ChallengeTimeoutSeconds,
                AuthRequestCooldownSeconds = AuthRequestCooldownSeconds,
                SelectedRegisteredDeviceId = string.IsNullOrWhiteSpace(SelectedRegisteredDeviceId)
                    ? previousSettings.SelectedRegisteredDeviceId
                    : SelectedRegisteredDeviceId,
                EnableDevelopmentSimulator = EnableDevelopmentSimulator
            };
            settings.Normalize();

            _startupManager.SetLaunchOnSignIn(settings.LaunchOnWindowsSignIn);

            string? tokenToSubmit = string.IsNullOrWhiteSpace(PendingEnrollmentToken) ? null : PendingEnrollmentToken;
            if (isServiceMode)
            {
                settings = await _serviceBridge!.UpdateSettingsAsync(
                    settings,
                    clearPinnedLocalServer: false,
                    pendingEnrollmentToken: tokenToSubmit);
                PendingEnrollmentToken = string.Empty;

                // Mirror desktop UI presentation preferences locally so tray/startup UX stays synced
                try
                {
                    var localUiSettings = await _settingsStore.LoadAsync();
                    localUiSettings.MinimizeToSystemTray = settings.MinimizeToSystemTray;
                    localUiSettings.EnableNotifications = settings.EnableNotifications;
                    localUiSettings.LaunchOnWindowsSignIn = settings.LaunchOnWindowsSignIn;
                    localUiSettings.ThemePreference = settings.ThemePreference;
                    localUiSettings.EnableDevelopmentSimulator = settings.EnableDevelopmentSimulator;
                    await _settingsStore.SaveAsync(localUiSettings);
                }
                catch
                {
                    // Best-effort local UI preference mirror
                }
            }
            else
            {
                await _settingsStore.SaveAsync(settings);

                if (!string.IsNullOrWhiteSpace(tokenToSubmit))
                {
                    _internetManager?.SetPendingEnrollmentToken(tokenToSubmit);
                    PendingEnrollmentToken = string.Empty;
                }

                if (serverChanged && _internetManager is not null)
                {
                    await _internetManager.PrepareServerMigrationAsync(settings.ServerBaseUrl ?? string.Empty, settings.OwnerKey);
                }
            }
            _proximityEvaluator.UpdateConfiguration(
                settings.ProximityRssiThresholdDbm,
                settings.ProximitySampleWindow,
                TimeSpan.FromSeconds(settings.ReconnectCooldownSeconds));
            _authEngine.UpdateRequestCooldown(TimeSpan.FromSeconds(settings.AuthRequestCooldownSeconds));

            ServerBaseUrl = settings.ServerBaseUrl ?? string.Empty;
            OwnerKey = settings.OwnerKey;
            OwnerDisplayName = settings.OwnerDisplayName;
            InternetConnectionTimeoutSeconds = settings.InternetConnectionTimeoutSeconds;
            ScanDurationSeconds = settings.ScanDurationSeconds;
            ConnectionTimeoutSeconds = settings.ConnectionTimeoutSeconds;
            ChallengeTimeoutSeconds = settings.ChallengeTimeoutSeconds;
            AuthRequestCooldownSeconds = settings.AuthRequestCooldownSeconds;
            ProximityRssiThresholdDbm = settings.ProximityRssiThresholdDbm;
            _remoteAuthorizationConsentRecorded = settings.RemoteAuthorizationConsentRecorded;
            _remoteAuthorizationConsentAtUtc = settings.RemoteAuthorizationConsentAtUtc;
            RemoteAuthorizationEnabled = settings.RemoteAuthorizationEnabled;
            OnPropertyChanged(nameof(RemoteAuthorizationConsentStatus));
            UpdateUrlPolicyHint();

            StatusMessage = $"Settings saved at {DateTime.Now:HH:mm:ss}. Safe transport & cryptographic bounds enforced.";
            _onSettingsSaved();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Unable to save settings: {ex.Message}";
        }
    }

    private async Task ClearPinnedLocalCertAsync()
    {
        bool confirmed = _confirmAction(
            "Clear Pinned Local Wi-Fi Server Certificate",
            "Remove the pinned Local Wi-Fi server certificate trust record?\n\n" +
            "You will need to explicitly re-enroll a local server certificate before connecting in Local Wi-Fi Mode.");
        if (!confirmed)
        {
            return;
        }

        bool isServiceMode = _serviceBridge?.CurrentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;
        if (isServiceMode)
        {
            var currentSvc = await _serviceBridge!.GetSettingsAsync() ?? await _settingsStore.LoadAsync();
            await _serviceBridge.UpdateSettingsAsync(currentSvc, clearPinnedLocalServer: true);
        }
        else
        {
            var settings = await _settingsStore.LoadAsync();
            settings.PinnedLocalServer = null;
            await _settingsStore.SaveAsync(settings);
        }
        UpdatePinnedLocalServerSummary(null);
        StatusMessage = "Pinned Local Wi-Fi server certificate cleared. Re-enroll on the Connections page to trust a local server again.";
        _onSettingsSaved();
    }

    private void UpdatePinnedLocalServerSummary(PinnedLocalServerTrust? pin)
    {
        if (pin is null)
        {
            HasPinnedLocalServer = false;
            PinnedLocalServerSummary = "No local Wi-Fi server certificate pinned. Enroll via Connections -> Local Wi-Fi Mode.";
            return;
        }

        HasPinnedLocalServer = true;
        string exp = pin.CertNotAfterUtc.HasValue
            ? $" · Expires {pin.CertNotAfterUtc.Value.ToLocalTime():yyyy-MM-dd}"
            : string.Empty;
        PinnedLocalServerSummary = $"{pin.DisplayName} ({pin.ServerId}) · {pin.LastKnownBaseUrl}{exp} · SPKI: {pin.SpkiPinSha256}";
    }

    private void UpdateUrlPolicyHint()
    {
        if (ServerUrlPolicy.TryValidateAndResolve(
                ServerBaseUrl,
                AllowInsecureLoopbackHttp,
                out var ep,
                out string err,
                connectionProfile: ConnectionProfile) && ep is not null)
        {
            ServerUrlPolicyHint = ConnectionProfile switch
            {
                NetworkConnectionProfile.LocalWifi =>
                    $"Local Wi-Fi Pinned TLS: REST={ep.NormalizedBaseUrl}/api/v1 | WebSocket={ep.WebSocketUri} (Private LAN HTTPS/WSS only)",
                NetworkConnectionProfile.PublicInternet =>
                    $"Public Internet Strict TLS: REST={ep.NormalizedBaseUrl}/api/v1 | WebSocket={ep.WebSocketUri} (Standard OS CA validation only)",
                _ => ep.IsEncryptedTls
                    ? $"TLS Enforced: REST={ep.NormalizedBaseUrl}/api/v1 | WebSocket={ep.WebSocketUri}"
                    : $"USB Development Mode (Loopback): REST={ep.NormalizedBaseUrl}/api/v1 | WebSocket={ep.WebSocketUri} (ADB reverse)"
            };
        }
        else
        {
            ServerUrlPolicyHint = $"Policy Blocked: {err}";
        }
    }

    private void OpenLogsFolder()
    {
        try
        {
            Directory.CreateDirectory(_paths.LogsDirectory);
            Process.Start(new ProcessStartInfo
            {
                FileName = _paths.LogsDirectory,
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            StatusMessage = $"Unable to open logs folder: {ex.Message}";
        }
    }

    private async Task ExportDiagnosticsAsync()
    {
        try
        {
            string filePath = await _diagnosticsExporter.ExportNonSensitiveDiagnosticsAsync();
            StatusMessage = $"Exported non-sensitive diagnostics to: {filePath}";
        }
        catch (Exception ex)
        {
            StatusMessage = $"Diagnostics export failed: {ex.Message}";
        }
    }
}
