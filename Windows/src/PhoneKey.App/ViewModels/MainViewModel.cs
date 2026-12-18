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
        ILogger<AuthenticationViewModel>? authLogger = null)
    {
        _systemInfo = systemInfo;
        _settingsStore = settingsStore;
        _activityHistory = activityHistory;
        _discoveryService = discoveryService;
        _internetManager = internetManager;

        ApplicationVersion = $"v{systemInfo.GetSystemInfo().ApplicationVersion}";

        Connections = new ConnectionsViewModel(
            internetManager,
            identityStore,
            discoveryService,
            bluetoothScanner,
            settingsStore,
            () => UpdateTraySummary());

        Dashboard = new DashboardViewModel(
            systemInfo,
            bluetoothScanner,
            deviceStore,
            authEngine,
            transport,
            settingsStore,
            internetManager,
            identityStore,
            NavigateTo);

        Devices = new DevicesViewModel(
            registrationService,
            deviceStore,
            internetManager,
            internetPairingService,
            () => _ = RefreshAllAsync());

        Authentication = new AuthenticationViewModel(
            authEngine,
            deviceStore,
            settingsStore,
            systemInfo,
            transport,
            internetManager,
            activityHistory,
            authLogger);

        ActivityHistory = new ActivityHistoryViewModel(activityHistory);

        Settings = new SettingsViewModel(
            settingsStore,
            startupManager,
            deviceStore,
            proximityEvaluator,
            concreteAuthEngine,
            diagnosticsExporter,
            paths,
            () => _ = RefreshAllAsync(),
            NavigateTo);

        About = new AboutViewModel(systemInfo);

        _currentPageViewModel = Dashboard;

        NavigateCommand = new RelayCommand(p =>
        {
            if (p is string key) NavigateTo(key);
        });

        _discoveryService.ProximityUpdated += (_, snap) => Dashboard.UpdateProximity(snap);
        _internetManager.SnapshotChanged += (_, _) => UpdateTraySummary();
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
        var sys = _systemInfo.GetSystemInfo();
        var settings = await _settingsStore.LoadAsync();
        _minimizeToSystemTrayCached = settings.MinimizeToSystemTray;

        await _activityHistory.RecordAsync(
            ActivityCategory.System,
            ActivityOutcome.Info,
            "Application Started",
            $"PhoneKey Desktop v{sys.ApplicationVersion} launched on {sys.ComputerName} ({sys.WindowsVersion}) in {settings.ConnectionMode} mode.");

        await RefreshAllAsync();

        if (settings.AutoConnectOnStartup && !settings.PreferBackgroundServiceConnection)
        {
            _ = _internetManager.ConnectAsync();
        }
    }

    public async Task RefreshAllAsync()
    {
        var settings = await _settingsStore.LoadAsync();
        _minimizeToSystemTrayCached = settings.MinimizeToSystemTray;

        await Dashboard.RefreshAsync();
        await Devices.LoadDevicesAsync();
        await Connections.RefreshAllAsync();
        await Authentication.RefreshAsync();
        await ActivityHistory.LoadAsync();
        await Settings.LoadAsync();

        UpdateTraySummary();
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
        var snap = _internetManager.CurrentSnapshot;
        TrayConnectionSummary = $"{ConnectionsViewModel.FormatInternetState(snap.State)} • {snap.ConnectionMode}";
    }

    public void Dispose()
    {
        Devices.Dispose();
        Authentication.Dispose();
    }
}
