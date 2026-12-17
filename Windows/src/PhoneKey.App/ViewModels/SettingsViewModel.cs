using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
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

    // Internet server settings
    private string _serverBaseUrl = PhoneKeyProtocolConstants.DefaultDevelopmentServerUrl;
    private ConnectionMode _connectionMode = ConnectionMode.Internet;
    private string _ownerKey = AppSettings.BuildDefaultOwnerKey();
    private string _ownerDisplayName = Environment.UserName;
    private int _internetConnectionTimeoutSeconds = 15;
    private bool _allowInsecureLoopbackHttp = true;
    private bool _internetAutoReconnectEnabled = true;
    private bool _autoConnectOnStartup;
    private bool _remoteAuthorizationEnabled;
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
        Action<string> navigate)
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

        RegisteredDevices = new ObservableCollection<RegisteredDevice>();
        ThemeOptions = new[] { "CyberDark" };
        ConnectionModeOptions = new[] { ConnectionMode.Internet, ConnectionMode.Auto, ConnectionMode.Bluetooth };

        SaveCommand = new AsyncRelayCommand(SaveAsync);
        OpenLogsFolderCommand = new RelayCommand(OpenLogsFolder);
        ExportDiagnosticsCommand = new AsyncRelayCommand(ExportDiagnosticsAsync);
        OpenAuthTestsCommand = new RelayCommand(() => _navigate("Authentication"));
    }

    public ObservableCollection<RegisteredDevice> RegisteredDevices { get; }
    public IReadOnlyList<string> ThemeOptions { get; }
    public IReadOnlyList<ConnectionMode> ConnectionModeOptions { get; }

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
    public string OwnerKey { get => _ownerKey; set => SetProperty(ref _ownerKey, value); }
    public string OwnerDisplayName { get => _ownerDisplayName; set => SetProperty(ref _ownerDisplayName, value); }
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
    public bool RemoteAuthorizationEnabled { get => _remoteAuthorizationEnabled; set => SetProperty(ref _remoteAuthorizationEnabled, value); }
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
    public RelayCommand OpenLogsFolderCommand { get; }
    public AsyncRelayCommand ExportDiagnosticsCommand { get; }
    public RelayCommand OpenAuthTestsCommand { get; }

    public async Task LoadAsync()
    {
        var s = await _settingsStore.LoadAsync();
        ServerBaseUrl = s.ServerBaseUrl;
        ConnectionMode = s.ConnectionMode;
        OwnerKey = s.OwnerKey;
        OwnerDisplayName = s.OwnerDisplayName;
        InternetConnectionTimeoutSeconds = s.InternetConnectionTimeoutSeconds;
        AllowInsecureLoopbackHttp = s.AllowInsecureLoopbackHttp;
        InternetAutoReconnectEnabled = s.InternetAutoReconnectEnabled;
        AutoConnectOnStartup = s.AutoConnectOnStartup;
        RemoteAuthorizationEnabled = s.RemoteAuthorizationEnabled;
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
        SelectedRegisteredDeviceId = s.SelectedRegisteredDeviceId;

        EnableDevelopmentSimulator = s.EnableDevelopmentSimulator;

        RegisteredDevices.Clear();
        try
        {
            if (await _deviceStore.VerifyStoreIntegrityAsync())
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
    }

    private async Task SaveAsync()
    {
        try
        {
            if (!string.IsNullOrWhiteSpace(ServerBaseUrl) &&
                !ServerUrlPolicy.TryValidateAndResolve(ServerBaseUrl, AllowInsecureLoopbackHttp, out _, out string urlErr))
            {
                StatusMessage = $"Server URL policy error: {urlErr}";
                return;
            }

            var settings = new AppSettings
            {
                ServerBaseUrl = ServerBaseUrl,
                ConnectionMode = ConnectionMode,
                OwnerKey = OwnerKey,
                OwnerDisplayName = OwnerDisplayName,
                InternetConnectionTimeoutSeconds = InternetConnectionTimeoutSeconds,
                AllowInsecureLoopbackHttp = AllowInsecureLoopbackHttp,
                InternetAutoReconnectEnabled = InternetAutoReconnectEnabled,
                AutoConnectOnStartup = AutoConnectOnStartup,
                RemoteAuthorizationEnabled = RemoteAuthorizationEnabled,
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
                SelectedRegisteredDeviceId = SelectedRegisteredDeviceId,
                EnableDevelopmentSimulator = EnableDevelopmentSimulator
            };
            settings.Normalize();

            _startupManager.SetLaunchOnSignIn(settings.LaunchOnWindowsSignIn);

            await _settingsStore.SaveAsync(settings);
            _proximityEvaluator.UpdateConfiguration(
                settings.ProximityRssiThresholdDbm,
                settings.ProximitySampleWindow,
                TimeSpan.FromSeconds(settings.ReconnectCooldownSeconds));
            _authEngine.UpdateRequestCooldown(TimeSpan.FromSeconds(settings.AuthRequestCooldownSeconds));

            ServerBaseUrl = settings.ServerBaseUrl;
            OwnerKey = settings.OwnerKey;
            OwnerDisplayName = settings.OwnerDisplayName;
            InternetConnectionTimeoutSeconds = settings.InternetConnectionTimeoutSeconds;
            ScanDurationSeconds = settings.ScanDurationSeconds;
            ConnectionTimeoutSeconds = settings.ConnectionTimeoutSeconds;
            ChallengeTimeoutSeconds = settings.ChallengeTimeoutSeconds;
            AuthRequestCooldownSeconds = settings.AuthRequestCooldownSeconds;
            ProximityRssiThresholdDbm = settings.ProximityRssiThresholdDbm;
            UpdateUrlPolicyHint();

            StatusMessage = $"Settings saved at {DateTime.Now:HH:mm:ss}. Safe transport & cryptographic bounds enforced.";
            _onSettingsSaved();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Unable to save settings: {ex.Message}";
        }
    }

    private void UpdateUrlPolicyHint()
    {
        if (ServerUrlPolicy.TryValidateAndResolve(ServerBaseUrl, AllowInsecureLoopbackHttp, out var ep, out string err) && ep is not null)
        {
            ServerUrlPolicyHint = ep.IsEncryptedTls
                ? $"TLS Enforced: REST={ep.NormalizedBaseUrl}/api/v1 | WebSocket={ep.WebSocketUri}"
                : $"Local Loopback Development Mode: REST={ep.NormalizedBaseUrl}/api/v1 | WebSocket={ep.WebSocketUri} (Production requires HTTPS/WSS)";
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
