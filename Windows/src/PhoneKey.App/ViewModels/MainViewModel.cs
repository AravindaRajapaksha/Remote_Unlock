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

    private string _activePageKey = "Dashboard";
    private ViewModelBase _currentPageViewModel;
    private string _trayConnectionSummary = "Disconnected • Windows Unlock Not Implemented";

    public MainViewModel(
        ISystemInfoProvider systemInfo,
        IBluetoothScanner bluetoothScanner,
        IDeviceDiscoveryService discoveryService,
        ITrustedDeviceStore deviceStore,
        DeviceRegistrationService registrationService,
        IPairingService pairingService,
        IAuthenticationEngine authEngine,
        IPhoneKeyTransport transport,
        ISettingsStore settingsStore,
        IActivityHistoryStore activityHistory,
        IStartupManager startupManager,
        ProximityEvaluator proximityEvaluator,
        DiagnosticsExporter diagnosticsExporter,
        AppDataPaths paths)
    {
        _systemInfo = systemInfo;
        _settingsStore = settingsStore;
        _activityHistory = activityHistory;
        _discoveryService = discoveryService;

        ApplicationVersion = $"v{systemInfo.GetSystemInfo().ApplicationVersion}";

        Bluetooth = new BluetoothViewModel(discoveryService, bluetoothScanner, settingsStore);
        Dashboard = new DashboardViewModel(
            systemInfo,
            bluetoothScanner,
            deviceStore,
            authEngine,
            transport,
            settingsStore,
            NavigateTo,
            () => Bluetooth.StartScanAsync());

        Devices = new DevicesViewModel(
            registrationService,
            pairingService,
            deviceStore,
            () => _ = RefreshAllAsync());

        Authentication = new AuthenticationViewModel(
            authEngine,
            deviceStore,
            settingsStore,
            systemInfo,
            transport,
            activityHistory);

        ActivityHistory = new ActivityHistoryViewModel(activityHistory);

        Settings = new SettingsViewModel(
            settingsStore,
            startupManager,
            deviceStore,
            proximityEvaluator,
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
    }

    public string ApplicationVersion { get; }

    public DashboardViewModel Dashboard { get; }
    public DevicesViewModel Devices { get; }
    public BluetoothViewModel Bluetooth { get; }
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
                OnPropertyChanged(nameof(IsBluetoothActive));
                OnPropertyChanged(nameof(IsAuthenticationActive));
                OnPropertyChanged(nameof(IsActivityHistoryActive));
                OnPropertyChanged(nameof(IsSettingsActive));
                OnPropertyChanged(nameof(IsAboutActive));
            }
        }
    }

    public bool IsDashboardActive => ActivePageKey == "Dashboard";
    public bool IsDevicesActive => ActivePageKey == "Devices";
    public bool IsBluetoothActive => ActivePageKey == "Bluetooth";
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
        await _activityHistory.RecordAsync(
            ActivityCategory.System,
            ActivityOutcome.Info,
            "Application Started",
            $"PhoneKey Desktop v{sys.ApplicationVersion} launched on {sys.ComputerName} ({sys.WindowsVersion}).");

        await RefreshAllAsync();
    }

    public async Task RefreshAllAsync()
    {
        await Dashboard.RefreshAsync();
        await Devices.LoadDevicesAsync();
        await Bluetooth.RefreshCapabilitiesAndListAsync();
        await Authentication.RefreshAsync();
        await ActivityHistory.LoadAsync();
        await Settings.LoadAsync();

        TrayConnectionSummary = $"{Dashboard.ConnectionStatus} • {Dashboard.BluetoothAvailability}";
    }

    public async Task<bool> ShouldMinimizeToTrayAsync()
    {
        var settings = await _settingsStore.LoadAsync();
        return settings.MinimizeToSystemTray;
    }

    public void NavigateTo(string pageKey)
    {
        ActivePageKey = pageKey;
        CurrentPageViewModel = pageKey switch
        {
            "Devices" => Devices,
            "Bluetooth" => Bluetooth,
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
            "Bluetooth" => Bluetooth.RefreshCapabilitiesAndListAsync(),
            "Authentication" => Authentication.RefreshAsync(),
            "ActivityHistory" => ActivityHistory.LoadAsync(),
            "Settings" => Settings.LoadAsync(),
            _ => Task.CompletedTask
        };
    }

    public void Dispose()
    {
        Authentication.Dispose();
    }
}
