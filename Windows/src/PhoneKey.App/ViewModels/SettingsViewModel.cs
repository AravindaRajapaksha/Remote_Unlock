using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Logging;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.App.ViewModels;

public sealed class SettingsViewModel : ViewModelBase
{
    private readonly ISettingsStore _settingsStore;
    private readonly IStartupManager _startupManager;
    private readonly ITrustedDeviceStore _deviceStore;
    private readonly ProximityEvaluator _proximityEvaluator;
    private readonly DiagnosticsExporter _diagnosticsExporter;
    private readonly AppDataPaths _paths;
    private readonly Action _onSettingsSaved;
    private readonly Action<string> _navigate;

    private bool _launchOnWindowsSignIn;
    private bool _minimizeToSystemTray = true;
    private bool _enableNotifications = true;
    private string _themePreference = "CyberDark";

    private int _scanDurationSeconds = 15;
    private bool _automaticDiscoveryEnabled;
    private int _connectionTimeoutSeconds = 15;
    private bool _autoReconnectEnabled;
    private int _proximityRssiThresholdDbm = -68;

    private int _challengeTimeoutSeconds = 60;
    private int _authRequestCooldownSeconds = 10;
    private string? _selectedRegisteredDeviceId;

    private bool _enableDevelopmentSimulator;
    private string _statusMessage = string.Empty;

    public SettingsViewModel(
        ISettingsStore settingsStore,
        IStartupManager startupManager,
        ITrustedDeviceStore deviceStore,
        ProximityEvaluator proximityEvaluator,
        DiagnosticsExporter diagnosticsExporter,
        AppDataPaths paths,
        Action onSettingsSaved,
        Action<string> navigate)
    {
        _settingsStore = settingsStore;
        _startupManager = startupManager;
        _deviceStore = deviceStore;
        _proximityEvaluator = proximityEvaluator;
        _diagnosticsExporter = diagnosticsExporter;
        _paths = paths;
        _onSettingsSaved = onSettingsSaved;
        _navigate = navigate;

        RegisteredDevices = new ObservableCollection<RegisteredDevice>();
        ThemeOptions = new[] { "CyberDark" };

        SaveCommand = new AsyncRelayCommand(SaveAsync);
        OpenLogsFolderCommand = new RelayCommand(OpenLogsFolder);
        ExportDiagnosticsCommand = new AsyncRelayCommand(ExportDiagnosticsAsync);
        OpenAuthTestsCommand = new RelayCommand(() => _navigate("Authentication"));
    }

    public ObservableCollection<RegisteredDevice> RegisteredDevices { get; }
    public IReadOnlyList<string> ThemeOptions { get; }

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
            var settings = new AppSettings
            {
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

            // Apply explicit user-chosen sign-in startup registration only on Save
            _startupManager.SetLaunchOnSignIn(settings.LaunchOnWindowsSignIn);

            await _settingsStore.SaveAsync(settings);
            _proximityEvaluator.UpdateConfiguration(
                settings.ProximityRssiThresholdDbm,
                settings.ProximitySampleWindow,
                TimeSpan.FromSeconds(settings.ReconnectCooldownSeconds));

            // Reflect normalized/clamped values back to UI
            ScanDurationSeconds = settings.ScanDurationSeconds;
            ConnectionTimeoutSeconds = settings.ConnectionTimeoutSeconds;
            ChallengeTimeoutSeconds = settings.ChallengeTimeoutSeconds;
            AuthRequestCooldownSeconds = settings.AuthRequestCooldownSeconds;
            ProximityRssiThresholdDbm = settings.ProximityRssiThresholdDbm;

            StatusMessage = $"Settings saved at {DateTime.Now:HH:mm:ss}. Safe bounds enforced.";
            _onSettingsSaved();
        }
        catch (Exception ex)
        {
            StatusMessage = $"Unable to save settings: {ex.Message}";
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
