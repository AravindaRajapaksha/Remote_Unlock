using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Logging;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.App.ViewModels;

public sealed class MainViewModel : ViewModelBase, IDisposable
{
    private readonly ISettingsStore _settingsStore;
    private readonly IActivityHistoryStore _activityHistory;
    private readonly IDeviceDiscoveryService _discoveryService;
    private readonly ISystemInfoProvider _systemInfo;
    private readonly IInternetConnectionManager _internetManager;
    private readonly IDesktopServiceBridge _serviceBridge;
    private readonly AuthenticationEngine _concreteAuthEngine;
    private readonly StartupDiagnosticLogger? _startupLog;

    private string _activePageKey = "Dashboard";
    private ViewModelBase _currentPageViewModel;
    private string _trayConnectionSummary = "Disconnected • Windows Unlock Not Implemented";
    private volatile bool _minimizeToSystemTrayCached = true;

    public MainViewModel(
        ISystemInfoProvider systemInfo,
        IBluetoothScanner bluetoothScanner,
        IDeviceDiscoveryService discoveryService,
        ITrustedDeviceStore deviceStore,
        DeviceRegistrationService registrationService,
        IAuthenticationEngine authEngine,
        AuthenticationEngine concreteAuthEngine,
        IPhoneKeyTransport transport,
        IInternetConnectionManager internetManager,
        IInternetPairingService internetPairingService,
        IWindowsDeviceIdentityStore identityStore,
        ISettingsStore settingsStore,
        IActivityHistoryStore activityHistory,
        IStartupManager startupManager,
        ProximityEvaluator proximityEvaluator,
        DiagnosticsExporter diagnosticsExporter,
        AppDataPaths paths,
        IWindowsIntegrationDiagnosticsService integrationDiagnostics,
        IDesktopServiceBridge serviceBridge,
        ILocalWifiServerMonitor? localWifiMonitor = null,
        StartupDiagnosticLogger? startupLog = null,
        ILogger<AuthenticationViewModel>? authLogger = null)
    {
        _systemInfo = systemInfo;
        _settingsStore = settingsStore;
        _activityHistory = activityHistory;
        _discoveryService = discoveryService;
        _internetManager = internetManager;
        _serviceBridge = serviceBridge;
        _concreteAuthEngine = concreteAuthEngine;
        _startupLog = startupLog;

        ApplicationVersion = $"v{systemInfo.GetSystemInfo().ApplicationVersion}";

        Connections = new ConnectionsViewModel(
            internetManager,
            serviceBridge,
            identityStore,
            discoveryService,
            bluetoothScanner,
            settingsStore,
            () => UpdateTraySummary(),
            localWifiMonitor);

        Dashboard = new DashboardViewModel(
            systemInfo,
            bluetoothScanner,
            deviceStore,
            authEngine,
            transport,
            settingsStore,
            internetManager,
            serviceBridge,
            identityStore,
            integrationDiagnostics,
            NavigateTo);

        Devices = new DevicesViewModel(
            registrationService,
            deviceStore,
            internetManager,
            serviceBridge,
            internetPairingService,
            () => _ = RefreshAllAsync());

        Authentication = new AuthenticationViewModel(
            authEngine,
            deviceStore,
            settingsStore,
            systemInfo,
            transport,
            internetManager,
            serviceBridge,
            activityHistory,
            authLogger);

        ActivityHistory = new ActivityHistoryViewModel(activityHistory, serviceBridge);

        Settings = new SettingsViewModel(
            settingsStore,
            startupManager,
            deviceStore,
            proximityEvaluator,
            concreteAuthEngine,
            diagnosticsExporter,
            paths,
            () => _ = RefreshAllAsync(),
            NavigateTo,
            internetManager,
            identityStore,
            serviceBridge: serviceBridge);

        About = new AboutViewModel(systemInfo);

        _currentPageViewModel = Dashboard;

        NavigateCommand = new RelayCommand(p =>
        {
            if (p is string key) NavigateTo(key);
        });

        _discoveryService.ProximityUpdated += (_, snap) => Dashboard.UpdateProximity(snap);
        _internetManager.SnapshotChanged += (_, _) => UpdateTraySummary();
        _serviceBridge.StateChanged += (_, _) => UpdateTraySummary();
        _internetManager.PairingNotificationReceived += (_, evt) =>
        {
            if (string.Equals(evt.Event, "PAIRING_CONFIRMED", StringComparison.Ordinal))
            {
                _ = RefreshAllAsync();
            }
        };
    }

    public string ApplicationVersion { get; }
    public bool MinimizeToSystemTrayCached => _minimizeToSystemTrayCached;

    public DashboardViewModel Dashboard { get; }
    public DevicesViewModel Devices { get; }
    public ConnectionsViewModel Connections { get; }
    public AuthenticationViewModel Authentication { get; }
    public ActivityHistoryViewModel ActivityHistory { get; }
    public SettingsViewModel Settings { get; }
    public AboutViewModel About { get; }

    public RelayCommand NavigateCommand { get; }

    public string ActivePageKey
    {
        get => _activePageKey;
        private set
        {
            if (SetProperty(ref _activePageKey, value))
            {
                OnPropertyChanged(nameof(IsDashboardActive));
                OnPropertyChanged(nameof(IsDevicesActive));
                OnPropertyChanged(nameof(IsConnectionsActive));
                OnPropertyChanged(nameof(IsAuthenticationActive));
                OnPropertyChanged(nameof(IsActivityHistoryActive));
                OnPropertyChanged(nameof(IsSettingsActive));
                OnPropertyChanged(nameof(IsAboutActive));
            }
        }
    }

    public bool IsDashboardActive => ActivePageKey == "Dashboard";
    public bool IsDevicesActive => ActivePageKey == "Devices";
    public bool IsConnectionsActive => ActivePageKey == "Connections";
    public bool IsAuthenticationActive => ActivePageKey == "Authentication";
    public bool IsActivityHistoryActive => ActivePageKey == "ActivityHistory";
    public bool IsSettingsActive => ActivePageKey == "Settings";
    public bool IsAboutActive => ActivePageKey == "About";

    public ViewModelBase CurrentPageViewModel
    {
        get => _currentPageViewModel;
        private set => SetProperty(ref _currentPageViewModel, value);
    }

    public string TrayConnectionSummary
    {
        get => _trayConnectionSummary;
        private set => SetProperty(ref _trayConnectionSummary, value);
    }

    public async Task InitializeAsync()
    {
        _startupLog?.LogStage("MainViewModelInitializeBegin");
        var sys = _systemInfo.GetSystemInfo();
        AppSettings settings;
        try
        {
            settings = await _settingsStore.LoadAsync();
            _minimizeToSystemTrayCached = settings.MinimizeToSystemTray;
            _concreteAuthEngine.UpdateRequestCooldown(TimeSpan.FromSeconds(settings.AuthRequestCooldownSeconds));
            _startupLog?.LogStage(
                "SettingsLoaded",
                $"Mode={settings.ConnectionMode} | AutoConnect={settings.AutoConnectOnStartup} | PreferService={settings.PreferBackgroundServiceConnection}");
        }
        catch (Exception ex)
        {
            _startupLog?.LogError("SettingsLoadError", ex);
            settings = new AppSettings();
            settings.Normalize();
        }

        try
        {
            await _activityHistory.RecordAsync(
                ActivityCategory.System,
                ActivityOutcome.Info,
                "Application Started",
                $"PhoneKey Desktop v{sys.ApplicationVersion} launched on {sys.ComputerName} ({sys.WindowsVersion}) in {settings.ConnectionMode} mode.");
        }
        catch (Exception ex)
        {
            _startupLog?.LogError("ActivityRecordError", ex);
        }

        try
        {
            await _serviceBridge.RefreshAsync();
            _serviceBridge.StartMonitoring();
            _startupLog?.LogStage(
                "ServiceBridgeSynced",
                $"Mode={_serviceBridge.CurrentState.OperatingMode} | ServiceReachable={_serviceBridge.CurrentState.IsBackgroundServiceReachable} | ServiceOwner={_serviceBridge.CurrentState.IsBackgroundServiceOwner}");
        }
        catch (Exception ex)
        {
            _startupLog?.LogError("ServiceBridgeInitError", ex);
        }

        await RefreshAllAsync();

        if (settings.AutoConnectOnStartup &&
            !settings.PreferBackgroundServiceConnection &&
            _serviceBridge.CurrentState.OperatingMode == PhoneKeyOperatingMode.DesktopMode &&
            !_serviceBridge.CurrentState.IsBackgroundServiceReachable)
        {
            _startupLog?.LogStage("AutoConnectBackgroundInitiated");
            _ = Task.Run(async () =>
            {
                try
                {
                    await _internetManager.ConnectAsync().ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _startupLog?.LogError("AutoConnectBackgroundError", ex);
                }
            });
        }

        _startupLog?.LogStage("MainViewModelInitializeEnd");
    }

    public async Task RefreshAllAsync()
    {
        try
        {
            var settings = await _settingsStore.LoadAsync();
            _minimizeToSystemTrayCached = settings.MinimizeToSystemTray;
            _concreteAuthEngine.UpdateRequestCooldown(TimeSpan.FromSeconds(settings.AuthRequestCooldownSeconds));
        }
        catch (Exception ex)
        {
            _startupLog?.LogError("RefreshSettingsError", ex);
        }

        await RunSafeRefreshStepAsync("ServiceBridge", () => _serviceBridge.RefreshAsync());
        await RunSafeRefreshStepAsync("Dashboard", () => Dashboard.RefreshAsync());
        await RunSafeRefreshStepAsync("Devices", () => Devices.LoadDevicesAsync());
        await RunSafeRefreshStepAsync("Connections", () => Connections.RefreshAllAsync());
        await RunSafeRefreshStepAsync("Authentication", () => Authentication.RefreshAsync());
        await RunSafeRefreshStepAsync("ActivityHistory", () => ActivityHistory.LoadAsync());
        await RunSafeRefreshStepAsync("Settings", () => Settings.LoadAsync());

        UpdateTraySummary();
    }

    private async Task RunSafeRefreshStepAsync(string stepName, Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            _startupLog?.LogError($"RefreshStepFailed:{stepName}", ex);
        }
    }

    public async Task ShutdownAsync()
    {
        try
        {
            await _internetManager.DisconnectAsync();
        }
        catch
        {
            // Best-effort graceful disconnect on app exit
        }
    }

    public void NavigateTo(string pageKey)
    {
        if (string.Equals(pageKey, "Bluetooth", StringComparison.OrdinalIgnoreCase))
        {
            pageKey = "Connections";
        }

        ActivePageKey = pageKey;
        CurrentPageViewModel = pageKey switch
        {
            "Devices" => Devices,
            "Connections" => Connections,
            "Authentication" => Authentication,
            "ActivityHistory" => ActivityHistory,
            "Settings" => Settings,
            "About" => About,
            _ => Dashboard
        };

        _ = pageKey switch
        {
            "Dashboard" => Dashboard.RefreshAsync(),
            "Devices" => Devices.LoadDevicesAsync(),
            "Connections" => Connections.RefreshAllAsync(),
            "Authentication" => Authentication.RefreshAsync(),
            "ActivityHistory" => ActivityHistory.LoadAsync(),
            "Settings" => Settings.LoadAsync(),
            _ => Task.CompletedTask
        };
    }

    private void UpdateTraySummary()
    {
        var effective = _serviceBridge.CurrentState;
        var snap = effective.ConnectionSnapshot;
        if (effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
        {
            TrayConnectionSummary = snap.IsWebSocketAuthenticated
                ? "Connected via Background Service (IPC)"
                : $"Background Service Mode • {ConnectionsViewModel.FormatInternetState(snap.State)}";
            return;
        }

        TrayConnectionSummary = $"{ConnectionsViewModel.FormatInternetState(snap.State)} • Desktop Mode";
    }

    public void Dispose()
    {
        _serviceBridge.StopMonitoring();
        Devices.Dispose();
        Authentication.Dispose();
    }
}
