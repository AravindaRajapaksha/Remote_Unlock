using System.Collections.ObjectModel;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.App.ViewModels;

/// <summary>
/// Unified Connections page managing the primary PhoneKey Internet backend transport (HTTPS/WSS)
/// alongside optional Bluetooth Low Energy hardware discovery. Absence of Bluetooth hardware is
/// never treated as a critical error when Internet mode is active.
/// </summary>
public sealed class ConnectionsViewModel : ViewModelBase
{
    private readonly IInternetConnectionManager _internetManager;
    private readonly IWindowsDeviceIdentityStore _identityStore;
    private readonly IDeviceDiscoveryService _discoveryService;
    private readonly IBluetoothScanner _scanner;
    private readonly ISettingsStore _settingsStore;
    private readonly Action _onConnectionStateChanged;

    // Internet connection fields
    private string _serverBaseUrl = PhoneKeyProtocolConstants.DefaultDevelopmentServerUrl;
    private string _serverAvailabilityText = "Not Tested";
    private string _databaseHealthText = "Unknown";
    private string _deviceRegistrationStatusText = "Not Registered";
    private string _windowsDeviceIdText = "Not Initialized";
    private string _windowsKeyFingerprintText = "--";
    private string _windowsKeyStorageText = "Windows CNG / DPAPI (on initialization)";
    private string _webSocketStatusText = "Disconnected";
    private string _protocolVersionText = $"v{PhoneKeyProtocolConstants.CurrentProtocolVersion} (Expected)";
    private string _lastSuccessfulConnectionText = "Never";
    private string _sessionExpiryText = "No active session";
    private string _connectionModeText = "Internet (Primary)";
    private string _internetStatusBanner = "Ready to connect to the PhoneKey backend server.";
    private string _connectionErrorText = string.Empty;
    private bool _isInternetConnected;
    private bool _isBusy;

    // Optional Bluetooth fields
    private bool _hasBluetoothHardware;
    private bool _isBluetoothEnabled;
    private bool _isBleSupported;
    private bool _isScanning;
    private string _adapterAddress = "Unavailable";
    private string _bluetoothBannerMessage = "Checking optional Bluetooth hardware...";
    private string _bluetoothCapabilitySummary = string.Empty;
    private string _bluetoothDiagnosticNote = string.Empty;
    private DiscoveredBluetoothDevice? _selectedBluetoothDevice;
    private string _selectedBluetoothDetails = "Select a discovered BLE device to inspect advertisement metadata.";

    public ConnectionsViewModel(
        IInternetConnectionManager internetManager,
        IWindowsDeviceIdentityStore identityStore,
        IDeviceDiscoveryService discoveryService,
        IBluetoothScanner scanner,
        ISettingsStore settingsStore,
        Action onConnectionStateChanged)
    {
        _internetManager = internetManager;
        _identityStore = identityStore;
        _discoveryService = discoveryService;
        _scanner = scanner;
        _settingsStore = settingsStore;
        _onConnectionStateChanged = onConnectionStateChanged;

        DiscoveredDevices = new ObservableCollection<DiscoveredBluetoothDevice>();

        TestServerCommand = new AsyncRelayCommand(TestServerConnectionAsync, () => !IsBusy);
        ConnectCommand = new AsyncRelayCommand(ConnectInternetAsync, () => !IsBusy && !IsInternetConnected);
        DisconnectCommand = new AsyncRelayCommand(DisconnectInternetAsync, () => !IsBusy && IsInternetConnected);
        RegisterDeviceCommand = new AsyncRelayCommand(RegisterWindowsDeviceAsync, () => !IsBusy);
        RotateSessionCommand = new AsyncRelayCommand(RotateSessionAsync, () => !IsBusy && IsInternetConnected);

        StartScanCommand = new AsyncRelayCommand(StartScanAsync, () => !IsScanning && HasBluetoothHardware && IsBleSupported && IsBluetoothEnabled);
        StopScanCommand = new AsyncRelayCommand(StopScanAsync, () => IsScanning);
        RefreshBluetoothCommand = new AsyncRelayCommand(RefreshAllAsync);

        _internetManager.SnapshotChanged += (_, snap) => Dispatch(() =>
        {
            ApplyInternetSnapshot(snap);
            _onConnectionStateChanged();
        });

        _discoveryService.DeviceUpdated += (_, dev) => Dispatch(() => UpsertBluetoothDevice(dev));
        _scanner.CapabilityChanged += (_, cap) => Dispatch(() => ApplyBluetoothCapability(cap));
        _scanner.ScanStopped += (_, msg) => Dispatch(() =>
        {
            IsScanning = false;
            BluetoothBannerMessage = $"{msg} Found {DiscoveredDevices.Count} BLE device(s).";
        });
    }

    public ObservableCollection<DiscoveredBluetoothDevice> DiscoveredDevices { get; }

    // Internet Properties
    public string ServerBaseUrl { get => _serverBaseUrl; set => SetProperty(ref _serverBaseUrl, value); }
    public string ServerAvailabilityText { get => _serverAvailabilityText; private set => SetProperty(ref _serverAvailabilityText, value); }
    public string DatabaseHealthText { get => _databaseHealthText; private set => SetProperty(ref _databaseHealthText, value); }
    public string DeviceRegistrationStatusText { get => _deviceRegistrationStatusText; private set => SetProperty(ref _deviceRegistrationStatusText, value); }
    public string WindowsDeviceIdText { get => _windowsDeviceIdText; private set => SetProperty(ref _windowsDeviceIdText, value); }
    public string WindowsKeyFingerprintText { get => _windowsKeyFingerprintText; private set => SetProperty(ref _windowsKeyFingerprintText, value); }
    public string WindowsKeyStorageText { get => _windowsKeyStorageText; private set => SetProperty(ref _windowsKeyStorageText, value); }
    public string WebSocketStatusText { get => _webSocketStatusText; private set => SetProperty(ref _webSocketStatusText, value); }
    public string ProtocolVersionText { get => _protocolVersionText; private set => SetProperty(ref _protocolVersionText, value); }
    public string LastSuccessfulConnectionText { get => _lastSuccessfulConnectionText; private set => SetProperty(ref _lastSuccessfulConnectionText, value); }
    public string SessionExpiryText { get => _sessionExpiryText; private set => SetProperty(ref _sessionExpiryText, value); }
    public string ConnectionModeText { get => _connectionModeText; private set => SetProperty(ref _connectionModeText, value); }
    public string InternetStatusBanner { get => _internetStatusBanner; private set => SetProperty(ref _internetStatusBanner, value); }
    public string ConnectionErrorText { get => _connectionErrorText; private set => SetProperty(ref _connectionErrorText, value); }
    public bool HasConnectionError => !string.IsNullOrWhiteSpace(ConnectionErrorText);

    public bool IsInternetConnected
    {
        get => _isInternetConnected;
        private set
        {
            if (SetProperty(ref _isInternetConnected, value))
            {
                RaiseInternetCommandStates();
            }
        }
    }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (SetProperty(ref _isBusy, value))
            {
                RaiseInternetCommandStates();
            }
        }
    }

    // Optional Bluetooth Properties
    public bool HasBluetoothHardware { get => _hasBluetoothHardware; private set => SetProperty(ref _hasBluetoothHardware, value); }
    public bool IsBluetoothEnabled { get => _isBluetoothEnabled; private set => SetProperty(ref _isBluetoothEnabled, value); }
    public bool IsBleSupported { get => _isBleSupported; private set => SetProperty(ref _isBleSupported, value); }
    public bool IsBluetoothUnavailable => !HasBluetoothHardware || !IsBleSupported || !IsBluetoothEnabled;

    public bool IsScanning
    {
        get => _isScanning;
        private set
        {
            if (SetProperty(ref _isScanning, value))
            {
                StartScanCommand.RaiseCanExecuteChanged();
                StopScanCommand.RaiseCanExecuteChanged();
                OnPropertyChanged(nameof(ScanningStateLabel));
            }
        }
    }

    public string HardwareLabel => HasBluetoothHardware ? "Detected" : "Not Present";
    public string RadioStateLabel => HasBluetoothHardware ? (IsBluetoothEnabled ? "Enabled (On)" : "Disabled / Off") : "N/A";
    public string BleSupportLabel => IsBleSupported ? "Supported (Optional)" : "Unavailable";
    public string ScanningStateLabel => IsScanning ? "Scanning Active" : (IsBluetoothUnavailable ? "Standby (Internet Mode)" : "Idle");
    public string AdapterAddress { get => _adapterAddress; private set => SetProperty(ref _adapterAddress, value); }
    public string BluetoothBannerMessage { get => _bluetoothBannerMessage; private set => SetProperty(ref _bluetoothBannerMessage, value); }
    public string BluetoothCapabilitySummary { get => _bluetoothCapabilitySummary; private set => SetProperty(ref _bluetoothCapabilitySummary, value); }
    public string BluetoothDiagnosticNote { get => _bluetoothDiagnosticNote; private set => SetProperty(ref _bluetoothDiagnosticNote, value); }

    public DiscoveredBluetoothDevice? SelectedBluetoothDevice
    {
        get => _selectedBluetoothDevice;
        set
        {
            if (SetProperty(ref _selectedBluetoothDevice, value))
            {
                UpdateSelectedBluetoothDetails();
            }
        }
    }

    public string SelectedBluetoothDetails { get => _selectedBluetoothDetails; private set => SetProperty(ref _selectedBluetoothDetails, value); }

    // Commands
    public AsyncRelayCommand TestServerCommand { get; }
    public AsyncRelayCommand ConnectCommand { get; }
    public AsyncRelayCommand DisconnectCommand { get; }
    public AsyncRelayCommand RegisterDeviceCommand { get; }
    public AsyncRelayCommand RotateSessionCommand { get; }

    public AsyncRelayCommand StartScanCommand { get; }
    public AsyncRelayCommand StopScanCommand { get; }
    public AsyncRelayCommand RefreshBluetoothCommand { get; }

    public async Task RefreshAllAsync()
    {
        var settings = await _settingsStore.LoadAsync();
        ServerBaseUrl = settings.ServerBaseUrl;
        ConnectionModeText = FormatConnectionMode(settings.ConnectionMode);

        var identity = await _identityStore.LoadExistingIdentityAsync();
        ApplyIdentityInfo(identity);
        ApplyInternetSnapshot(_internetManager.CurrentSnapshot);

        var cap = await _discoveryService.RefreshCapabilitiesAsync();
        ApplyBluetoothCapability(cap);

        var snapshot = _discoveryService.GetDiscoveredDevices();
        DiscoveredDevices.Clear();
        foreach (var d in snapshot)
        {
            DiscoveredDevices.Add(d);
        }
    }

    public async Task TestServerConnectionAsync()
    {
        IsBusy = true;
        try
        {
            await PersistServerUrlIfChangedAsync();
            await _internetManager.TestServerConnectionAsync();
            ApplyInternetSnapshot(_internetManager.CurrentSnapshot);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task ConnectInternetAsync()
    {
        IsBusy = true;
        try
        {
            await PersistServerUrlIfChangedAsync();
            var snap = await _internetManager.ConnectAsync();
            ApplyInternetSnapshot(snap);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task DisconnectInternetAsync()
    {
        IsBusy = true;
        try
        {
            await _internetManager.DisconnectAsync();
            ApplyInternetSnapshot(_internetManager.CurrentSnapshot);
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RegisterWindowsDeviceAsync()
    {
        IsBusy = true;
        try
        {
            await PersistServerUrlIfChangedAsync();
            var identity = await _internetManager.EnsureRegisteredAsync();
            ApplyIdentityInfo(identity);
            ApplyInternetSnapshot(_internetManager.CurrentSnapshot);
            InternetStatusBanner = $"Windows device '{identity.DeviceId}' registered and verified via ECDSA P-256 PoP.";
            ConnectionErrorText = string.Empty;
            OnPropertyChanged(nameof(HasConnectionError));
        }
        catch (Exception ex)
        {
            ConnectionErrorText = ex.Message;
            OnPropertyChanged(nameof(HasConnectionError));
            InternetStatusBanner = $"Registration failed: {ex.Message}";
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task RotateSessionAsync()
    {
        IsBusy = true;
        try
        {
            bool rotated = await _internetManager.RotateSessionAsync();
            InternetStatusBanner = rotated
                ? "Short-lived backend session token rotated securely."
                : "Session rotation unavailable; reconnect to establish a fresh PoP session.";
            ApplyInternetSnapshot(_internetManager.CurrentSnapshot);
        }
        catch (Exception ex)
        {
            ConnectionErrorText = ex.Message;
            OnPropertyChanged(nameof(HasConnectionError));
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task StartScanAsync()
    {
        try
        {
            var settings = await _settingsStore.LoadAsync();
            _scanner.ClearDiscoveredDevices();
            DiscoveredDevices.Clear();
            SelectedBluetoothDevice = null;

            IsScanning = true;
            BluetoothBannerMessage = $"Scanning live BLE advertisements for {settings.ScanDurationSeconds} seconds...";
            await _discoveryService.StartDiscoveryAsync(TimeSpan.FromSeconds(settings.ScanDurationSeconds));
        }
        catch (Exception ex)
        {
            IsScanning = false;
            BluetoothBannerMessage = $"Bluetooth unavailable — Internet connection supported. ({ex.Message})";
        }
    }

    public async Task StopScanAsync()
    {
        try
        {
            await _discoveryService.StopDiscoveryAsync();
            IsScanning = false;
            BluetoothBannerMessage = $"Scan stopped. Discovered {DiscoveredDevices.Count} BLE device(s).";
        }
        catch (Exception ex)
        {
            BluetoothBannerMessage = $"Error stopping scan: {ex.Message}";
        }
    }

    private async Task PersistServerUrlIfChangedAsync()
    {
        var settings = await _settingsStore.LoadAsync();
        string cleaned = ServerBaseUrl?.Trim().TrimEnd('/') ?? string.Empty;
        if (!string.Equals(settings.ServerBaseUrl, cleaned, StringComparison.Ordinal))
        {
            settings.ServerBaseUrl = cleaned;
            settings.Normalize();
            await _settingsStore.SaveAsync(settings);
        }
    }

    private void ApplyInternetSnapshot(InternetConnectionSnapshot snap)
    {
        if (!string.IsNullOrWhiteSpace(snap.ServerBaseUrl))
        {
            ServerBaseUrl = snap.ServerBaseUrl;
        }

        ConnectionModeText = FormatConnectionMode(snap.ConnectionMode);
        IsInternetConnected = snap.IsWebSocketAuthenticated || snap.IsWebSocketConnected;

        ServerAvailabilityText = snap.IsServerReachable
            ? (snap.LastHealth?.IsHealthy == true ? "Online (Healthy)" : "Reachable (Degraded)")
            : (snap.State == InternetConnectionState.NotConfigured ? "Not Configured" : "Offline / Unreachable");

        DatabaseHealthText = snap.LastHealth is not null
            ? $"{snap.LastHealth.Database} ({snap.LastHealth.DatabaseProvider}) • Active WS: {snap.LastHealth.ActiveWebSocketConnections}"
            : "Not Checked";

        ProtocolVersionText = snap.LastHealth is not null
            ? $"v{snap.LastHealth.ProtocolVersion} ({(snap.LastHealth.IsProtocolCompatible ? "Compatible" : "INCOMPATIBLE")})"
            : $"v{PhoneKeyProtocolConstants.CurrentProtocolVersion} (Expected)";

        WebSocketStatusText = FormatInternetState(snap.State);
        LastSuccessfulConnectionText = snap.LastSuccessfulConnectionUtc.HasValue
            ? snap.LastSuccessfulConnectionUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
            : "Never";
        SessionExpiryText = snap.SessionExpiresAtUtc.HasValue
            ? $"Authenticated until {snap.SessionExpiresAtUtc.Value.ToLocalTime():HH:mm:ss}"
            : "No active session";

        InternetStatusBanner = snap.StatusMessage;
        ConnectionErrorText = snap.LastError ?? string.Empty;
        OnPropertyChanged(nameof(HasConnectionError));

        if (snap.WindowsIdentity is not null)
        {
            ApplyIdentityInfo(snap.WindowsIdentity);
        }
    }

    private void ApplyIdentityInfo(WindowsDeviceIdentityInfo? identity)
    {
        if (identity is null)
        {
            DeviceRegistrationStatusText = "Not Registered";
            WindowsDeviceIdText = "Not Initialized (generated on first connect/register)";
            WindowsKeyFingerprintText = "--";
            WindowsKeyStorageText = "Windows CNG (Microsoft Software KSP)";
            return;
        }

        WindowsDeviceIdText = identity.DeviceId;
        WindowsKeyFingerprintText = identity.PublicKeyFingerprint;
        WindowsKeyStorageText = identity.KeyStorageProvider;
        DeviceRegistrationStatusText = identity.IsRevoked
            ? "Revoked on Server"
            : (identity.IsRegisteredOnServer
                ? $"Registered ({identity.RegisteredServerUrl})"
                : "Identity Ready — Not Yet Registered");
    }

    private void ApplyBluetoothCapability(BluetoothCapabilityStatus cap)
    {
        HasBluetoothHardware = cap.HasBluetoothHardware;
        IsBluetoothEnabled = cap.IsBluetoothEnabled;
        IsBleSupported = cap.IsLowEnergySupported;
        IsScanning = cap.IsScanning;
        AdapterAddress = cap.AdapterAddress ?? "Unavailable";
        BluetoothCapabilitySummary = cap.StatusSummary;
        BluetoothDiagnosticNote = cap.DiagnosticError ?? string.Empty;

        if (!cap.HasBluetoothHardware || !cap.IsLowEnergySupported || !cap.IsBluetoothEnabled)
        {
            BluetoothBannerMessage = "Bluetooth unavailable — Internet connection supported.";
        }
        else if (!cap.IsScanning)
        {
            BluetoothBannerMessage = "Optional Bluetooth Low Energy hardware detected and ready for scanning.";
        }

        OnPropertyChanged(nameof(HardwareLabel));
        OnPropertyChanged(nameof(RadioStateLabel));
        OnPropertyChanged(nameof(BleSupportLabel));
        OnPropertyChanged(nameof(ScanningStateLabel));
        OnPropertyChanged(nameof(IsBluetoothUnavailable));
        StartScanCommand.RaiseCanExecuteChanged();
        StopScanCommand.RaiseCanExecuteChanged();
    }

    private void UpsertBluetoothDevice(DiscoveredBluetoothDevice device)
    {
        for (int i = 0; i < DiscoveredDevices.Count; i++)
        {
            if (DiscoveredDevices[i].BluetoothAddressRaw == device.BluetoothAddressRaw)
            {
                bool wasSelected = SelectedBluetoothDevice?.BluetoothAddressRaw == device.BluetoothAddressRaw;
                DiscoveredDevices[i] = device;
                if (wasSelected) SelectedBluetoothDevice = device;
                return;
            }
        }

        DiscoveredDevices.Add(device);
        BluetoothBannerMessage = $"Scanning active — discovered {DiscoveredDevices.Count} BLE device(s).";
    }

    private void UpdateSelectedBluetoothDetails()
    {
        if (SelectedBluetoothDevice is null)
        {
            SelectedBluetoothDetails = "Select a discovered BLE device to inspect advertisement metadata.";
            return;
        }

        string uuids = SelectedBluetoothDevice.AdvertisedServiceUuids.Count == 0
            ? "None advertised"
            : string.Join(", ", SelectedBluetoothDevice.AdvertisedServiceUuids);

        SelectedBluetoothDetails =
            $"Device Name       : {SelectedBluetoothDevice.Name}\n" +
            $"BLE Identifier    : {SelectedBluetoothDevice.DeviceIdentifier}\n" +
            $"Signal Strength   : {SelectedBluetoothDevice.SignalStrengthDbm} dBm (approximate signal only)\n" +
            $"Connectable       : {(SelectedBluetoothDevice.IsConnectable ? "Yes" : "No")}\n" +
            $"Last Seen         : {SelectedBluetoothDevice.LastSeenUtc.ToLocalTime():HH:mm:ss}\n" +
            $"Advertised UUIDs  : {uuids}";
    }

    private void RaiseInternetCommandStates()
    {
        TestServerCommand.RaiseCanExecuteChanged();
        ConnectCommand.RaiseCanExecuteChanged();
        DisconnectCommand.RaiseCanExecuteChanged();
        RegisterDeviceCommand.RaiseCanExecuteChanged();
        RotateSessionCommand.RaiseCanExecuteChanged();
    }

    public static string FormatInternetState(InternetConnectionState state) => state switch
    {
        InternetConnectionState.NotConfigured => "Not Configured",
        InternetConnectionState.Disconnected => "Disconnected",
        InternetConnectionState.Connecting => "Connecting",
        InternetConnectionState.ServerUnavailable => "Server Unavailable",
        InternetConnectionState.ServerConnected => "Server Connected (WS Offline)",
        InternetConnectionState.RegistrationRequired => "Registration Required",
        InternetConnectionState.Registering => "Registering Device...",
        InternetConnectionState.AuthenticationRequired => "Authentication Required",
        InternetConnectionState.Authenticating => "Authenticating...",
        InternetConnectionState.ConnectedAndAuthenticated => "Connected and Authenticated",
        InternetConnectionState.Reconnecting => "Reconnecting...",
        InternetConnectionState.SessionExpired => "Session Expired",
        InternetConnectionState.DeviceRevoked => "Device Revoked",
        InternetConnectionState.ConnectionError => "Connection Error",
        _ => state.ToString()
    };

    public static string FormatConnectionMode(ConnectionMode mode) => mode switch
    {
        ConnectionMode.Internet => "Internet (Primary — No Bluetooth Required)",
        ConnectionMode.Bluetooth => "Bluetooth (Optional Local Transport)",
        ConnectionMode.Auto => "Auto (Internet Primary, Optional BLE)",
        _ => mode.ToString()
    };

    private static void Dispatch(Action action)
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess()) action();
        else dispatcher.Invoke(action);
    }
}
