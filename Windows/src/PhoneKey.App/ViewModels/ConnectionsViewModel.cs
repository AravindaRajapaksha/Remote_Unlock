using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Media.Imaging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using QRCoder;

namespace PhoneKey.App.ViewModels;

/// <summary>
/// Unified Connections page managing PhoneKey's three explicit network deployment modes
/// (USB Development Mode, Self-Hosted Local Wi-Fi Mode, Public Internet Mode) alongside
/// optional Bluetooth Low Energy hardware discovery.
/// </summary>
public sealed class ConnectionsViewModel : ViewModelBase
{
    private readonly IInternetConnectionManager _internetManager;
    private readonly IDesktopServiceBridge _serviceBridge;
    private readonly IWindowsDeviceIdentityStore _identityStore;
    private readonly IDeviceDiscoveryService _discoveryService;
    private readonly IBluetoothScanner _scanner;
    private readonly ISettingsStore _settingsStore;
    private readonly ILocalWifiServerMonitor? _localWifiMonitor;
    private readonly Func<string, string, bool> _confirmAction;
    private readonly Action _onConnectionStateChanged;

    // Internet connection fields
    private string _serverBaseUrl = PhoneKeyProtocolConstants.DefaultDevelopmentServerUrl;
    private NetworkConnectionProfile _activeConnectionProfile = NetworkConnectionProfile.UsbDevelopment;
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
    private bool _isManagedByBackgroundService;
    private bool _isBusy;

    // Phase 08A: Self-Hosted Local Wi-Fi Mode fields
    private LocalWifiServerStatus? _lastLocalWifiStatus;
    private string _localWifiServerStatusText = "Checking local Wi-Fi backend...";
    private string _localWifiIpText = "Not Detected";
    private string _localWifiPortText = "8443";
    private string _localWifiAdapterText = "Detecting...";
    private string _localWifiCertTrustText = "Not Enrolled";
    private string _localWifiConnectedSmartphonesText = "0 online / 0 paired";
    private string _localWifiCertFingerprintText = "--";
    private string _localWifiSpkiPinText = "--";
    private string _localWifiUrlText = "--";
    private BitmapImage? _localWifiQrCodeImage;
    private bool _hasLocalWifiQrCode;
    private bool _canEnrollLocalWifi;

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
        IDesktopServiceBridge serviceBridge,
        IWindowsDeviceIdentityStore identityStore,
        IDeviceDiscoveryService discoveryService,
        IBluetoothScanner scanner,
        ISettingsStore settingsStore,
        Action onConnectionStateChanged,
        ILocalWifiServerMonitor? localWifiMonitor = null,
        Func<string, string, bool>? confirmAction = null)
    {
        _internetManager = internetManager;
        _serviceBridge = serviceBridge;
        _identityStore = identityStore;
        _discoveryService = discoveryService;
        _scanner = scanner;
        _settingsStore = settingsStore;
        _onConnectionStateChanged = onConnectionStateChanged;
        _localWifiMonitor = localWifiMonitor;
        _confirmAction = confirmAction ?? ((title, msg) =>
            MessageBox.Show(msg, title, MessageBoxButton.YesNo, MessageBoxImage.Question) == MessageBoxResult.Yes);

        DiscoveredDevices = new ObservableCollection<DiscoveredBluetoothDevice>();

        TestServerCommand = new AsyncRelayCommand(TestServerConnectionAsync, () => !IsBusy);
        ConnectCommand = new AsyncRelayCommand(ConnectInternetAsync, () => !IsBusy && !IsInternetConnected && !IsManagedByBackgroundService);
        DisconnectCommand = new AsyncRelayCommand(DisconnectInternetAsync, () => !IsBusy && IsInternetConnected && !IsManagedByBackgroundService);
        RegisterDeviceCommand = new AsyncRelayCommand(RegisterWindowsDeviceAsync, () => !IsBusy && !IsManagedByBackgroundService);
        RotateSessionCommand = new AsyncRelayCommand(RotateSessionAsync, () => !IsBusy && IsInternetConnected && !IsManagedByBackgroundService);
        RefreshLocalWifiCommand = new AsyncRelayCommand(RefreshLocalWifiStatusAsync, () => !IsBusy);
        EnrollAndSwitchLocalWifiCommand = new AsyncRelayCommand(EnrollAndSwitchToLocalWifiAsync, () => !IsBusy && CanEnrollLocalWifi);
        SwitchToUsbLoopbackCommand = new AsyncRelayCommand(SwitchToUsbDevelopmentAsync, () => !IsBusy && ActiveConnectionProfile != NetworkConnectionProfile.UsbDevelopment);

        StartScanCommand = new AsyncRelayCommand(StartScanAsync, () => !IsScanning && HasBluetoothHardware && IsBleSupported && IsBluetoothEnabled);
        StopScanCommand = new AsyncRelayCommand(StopScanAsync, () => IsScanning);
        RefreshBluetoothCommand = new AsyncRelayCommand(RefreshAllAsync);

        _serviceBridge.StateChanged += (_, state) => Dispatch(() =>
        {
            ApplyEffectiveState(state);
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
    public NetworkConnectionProfile ActiveConnectionProfile
    {
        get => _activeConnectionProfile;
        private set
        {
            if (SetProperty(ref _activeConnectionProfile, value))
            {
                OnPropertyChanged(nameof(ActiveConnectionProfileLabel));
                SwitchToUsbLoopbackCommand.RaiseCanExecuteChanged();
            }
        }
    }
    public string ActiveConnectionProfileLabel => FormatConnectionProfile(ActiveConnectionProfile);
    public string ServerAvailabilityText { get => _serverAvailabilityText; private set => SetProperty(ref _serverAvailabilityText, value); }

    // Self-Hosted Local Wi-Fi Mode Properties
    public string LocalWifiServerStatusText { get => _localWifiServerStatusText; private set => SetProperty(ref _localWifiServerStatusText, value); }
    public string LocalWifiIpText { get => _localWifiIpText; private set => SetProperty(ref _localWifiIpText, value); }
    public string LocalWifiPortText { get => _localWifiPortText; private set => SetProperty(ref _localWifiPortText, value); }
    public string LocalWifiAdapterText { get => _localWifiAdapterText; private set => SetProperty(ref _localWifiAdapterText, value); }
    public string LocalWifiCertTrustText { get => _localWifiCertTrustText; private set => SetProperty(ref _localWifiCertTrustText, value); }
    public string LocalWifiConnectedSmartphonesText { get => _localWifiConnectedSmartphonesText; private set => SetProperty(ref _localWifiConnectedSmartphonesText, value); }
    public string LocalWifiCertFingerprintText { get => _localWifiCertFingerprintText; private set => SetProperty(ref _localWifiCertFingerprintText, value); }
    public string LocalWifiSpkiPinText { get => _localWifiSpkiPinText; private set => SetProperty(ref _localWifiSpkiPinText, value); }
    public string LocalWifiUrlText { get => _localWifiUrlText; private set => SetProperty(ref _localWifiUrlText, value); }
    public BitmapImage? LocalWifiQrCodeImage { get => _localWifiQrCodeImage; private set => SetProperty(ref _localWifiQrCodeImage, value); }
    public bool HasLocalWifiQrCode { get => _hasLocalWifiQrCode; private set => SetProperty(ref _hasLocalWifiQrCode, value); }
    public bool CanEnrollLocalWifi
    {
        get => _canEnrollLocalWifi;
        private set
        {
            if (SetProperty(ref _canEnrollLocalWifi, value))
            {
                EnrollAndSwitchLocalWifiCommand.RaiseCanExecuteChanged();
            }
        }
    }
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

    public bool IsManagedByBackgroundService
    {
        get => _isManagedByBackgroundService;
        private set
        {
            if (SetProperty(ref _isManagedByBackgroundService, value))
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
    public AsyncRelayCommand RefreshLocalWifiCommand { get; }
    public AsyncRelayCommand EnrollAndSwitchLocalWifiCommand { get; }
    public AsyncRelayCommand SwitchToUsbLoopbackCommand { get; }

    public AsyncRelayCommand StartScanCommand { get; }
    public AsyncRelayCommand StopScanCommand { get; }
    public AsyncRelayCommand RefreshBluetoothCommand { get; }

    public async Task RefreshAllAsync()
    {
        var settings = await _settingsStore.LoadAsync();
        ServerBaseUrl = settings.ServerBaseUrl;
        ActiveConnectionProfile = settings.ConnectionProfile;

        var identity = await _identityStore.LoadExistingIdentityAsync();
        ApplyIdentityInfo(identity);
        var effective = await _serviceBridge.RefreshAsync();
        ApplyEffectiveState(effective);
        await RefreshLocalWifiStatusAsync();

        var cap = await _discoveryService.RefreshCapabilitiesAsync();
        ApplyBluetoothCapability(cap);

        var snapshot = _discoveryService.GetDiscoveredDevices();
        DiscoveredDevices.Clear();
        foreach (var d in snapshot)
        {
            DiscoveredDevices.Add(d);
        }
    }

    public async Task RefreshLocalWifiStatusAsync()
    {
        var settings = await _settingsStore.LoadAsync();
        ActiveConnectionProfile = settings.ConnectionProfile;

        if (_localWifiMonitor is null)
        {
            LocalWifiServerStatusText = "Local Wi-Fi monitor unavailable.";
            CanEnrollLocalWifi = false;
            return;
        }

        var status = await _localWifiMonitor.InspectAsync(settings.OwnerKey);
        _lastLocalWifiStatus = status;

        LocalWifiServerStatusText = status.StatusSummary;
        LocalWifiIpText = string.IsNullOrWhiteSpace(status.LanIp) ? "No Private LAN IP Detected" : status.LanIp;
        LocalWifiPortText = status.Port.ToString();
        LocalWifiAdapterText = status.AdapterName;
        LocalWifiUrlText = string.IsNullOrWhiteSpace(status.HttpsBaseUrl) ? "--" : status.HttpsBaseUrl;
        LocalWifiCertFingerprintText = string.IsNullOrWhiteSpace(status.CertFingerprintSha256) ? "--" : status.CertFingerprintSha256;
        LocalWifiSpkiPinText = string.IsNullOrWhiteSpace(status.SpkiPinSha256) ? "--" : status.SpkiPinSha256;

        bool hasCertMaterial = !string.IsNullOrWhiteSpace(status.ServerId) &&
                               !string.IsNullOrWhiteSpace(status.SpkiPinSha256) &&
                               !string.IsNullOrWhiteSpace(status.HttpsBaseUrl);
        CanEnrollLocalWifi = hasCertMaterial;

        if (settings.PinnedLocalServer is null)
        {
            LocalWifiCertTrustText = hasCertMaterial
                ? "Not Enrolled Yet — Click 'Enroll & Switch to Local Wi-Fi' to pin this PC's certificate"
                : "Not Enrolled (Local TLS cert not generated yet)";
        }
        else if (hasCertMaterial &&
                 string.Equals(settings.PinnedLocalServer.SpkiPinSha256, status.SpkiPinSha256, StringComparison.OrdinalIgnoreCase))
        {
            string expiryLabel = settings.PinnedLocalServer.CertNotAfterUtc.HasValue
                ? $" (expires {settings.PinnedLocalServer.CertNotAfterUtc.Value.ToLocalTime():yyyy-MM-dd})"
                : string.Empty;
            LocalWifiCertTrustText = $"Pinned & Trusted ({settings.PinnedLocalServer.ServerId}){expiryLabel}";
        }
        else if (hasCertMaterial)
        {
            LocalWifiCertTrustText = "WARNING: Local server certificate SPKI differs from pinned trust — explicit re-enrollment required";
        }
        else
        {
            LocalWifiCertTrustText = $"Pinned ({settings.PinnedLocalServer.ServerId} · {settings.PinnedLocalServer.LastKnownBaseUrl})";
        }

        if (!string.IsNullOrWhiteSpace(status.QrPayloadJson))
        {
            LocalWifiQrCodeImage = RenderQrCodeBitmap(status.QrPayloadJson);
            HasLocalWifiQrCode = LocalWifiQrCodeImage is not null;
        }
        else
        {
            LocalWifiQrCodeImage = null;
            HasLocalWifiQrCode = false;
        }
    }

    public async Task EnrollAndSwitchToLocalWifiAsync()
    {
        if (_lastLocalWifiStatus is null ||
            string.IsNullOrWhiteSpace(_lastLocalWifiStatus.ServerId) ||
            string.IsNullOrWhiteSpace(_lastLocalWifiStatus.SpkiPinSha256) ||
            string.IsNullOrWhiteSpace(_lastLocalWifiStatus.HttpsBaseUrl))
        {
            InternetStatusBanner = "Local Wi-Fi TLS metadata not found. Start the local server with scripts/start-phonekey-wifi.ps1 first.";
            return;
        }

        var settings = await _settingsStore.LoadAsync();
        bool replacingExistingPin = settings.PinnedLocalServer is not null &&
            !string.Equals(settings.PinnedLocalServer.SpkiPinSha256, _lastLocalWifiStatus.SpkiPinSha256, StringComparison.OrdinalIgnoreCase);

        string warningLine = replacingExistingPin
            ? $"WARNING: This will REPLACE an existing pinned local server certificate ({settings.PinnedLocalServer!.ServerId})!\n\n"
            : string.Empty;

        bool confirmed = _confirmAction(
            replacingExistingPin ? "Confirm Replacement of Pinned Local Server Certificate" : "Confirm Local Wi-Fi Mode & Certificate Enrollment",
            $"{warningLine}" +
            $"Enroll and pin this PC's self-hosted Local Wi-Fi HTTPS/WSS server certificate?\n\n" +
            $"Server ID:      {_lastLocalWifiStatus.ServerId}\n" +
            $"Local Address:  {_lastLocalWifiStatus.HttpsBaseUrl}\n" +
            $"Adapter:        {_lastLocalWifiStatus.AdapterName}\n" +
            $"Cert SHA-256:   {_lastLocalWifiStatus.CertFingerprintSha256}\n" +
            $"SPKI Pin:       {_lastLocalWifiStatus.SpkiPinSha256}\n\n" +
            $"• Your existing Windows CNG identity key and paired smartphones will be PRESERVED.\n" +
            $"• Unencrypted HTTP will be disabled; only pinned HTTPS/WSS on your private LAN will be trusted.\n\n" +
            $"Continue?");

        if (!confirmed)
        {
            InternetStatusBanner = "Local Wi-Fi certificate enrollment cancelled. Existing trusted settings preserved.";
            return;
        }

        IsBusy = true;
        try
        {
            settings.ConnectionProfile = NetworkConnectionProfile.LocalWifi;
            settings.ServerBaseUrl = _lastLocalWifiStatus.HttpsBaseUrl;
            settings.AllowInsecureLoopbackHttp = false;
            settings.PinnedLocalServer = new PinnedLocalServerTrust
            {
                ServerId = _lastLocalWifiStatus.ServerId,
                DisplayName = _lastLocalWifiStatus.ComputerName,
                CertFingerprintSha256 = _lastLocalWifiStatus.CertFingerprintSha256,
                SpkiPinSha256 = _lastLocalWifiStatus.SpkiPinSha256,
                LastKnownBaseUrl = _lastLocalWifiStatus.HttpsBaseUrl,
                EnrolledAtUtc = DateTimeOffset.UtcNow,
                CertNotAfterUtc = _lastLocalWifiStatus.CertNotAfterUtc
            };
            settings.Normalize();
            await _settingsStore.SaveAsync(settings);

            if (replacingExistingPin)
            {
                // Preserve existing Windows CNG keypair & DeviceId while clearing stale binding to the replaced server identity.
                await _identityStore.ResetRegistrationStateAsync();
            }

            if (!IsManagedByBackgroundService)
            {
                await _internetManager.PrepareServerMigrationAsync(settings.ServerBaseUrl, settings.OwnerKey);
            }

            ServerBaseUrl = settings.ServerBaseUrl;
            ActiveConnectionProfile = settings.ConnectionProfile;
            await RefreshLocalWifiStatusAsync();
            InternetStatusBanner = IsManagedByBackgroundService
                ? $"Enrolled local certificate and switched to Local Wi-Fi Mode ({settings.ServerBaseUrl}). Restart PhoneKey.Service if it was still connected to USB loopback."
                : $"Enrolled local certificate and switched to Local Wi-Fi Mode ({settings.ServerBaseUrl}). Click Connect or scan the Local Wi-Fi QR code in PhoneKey Android.";
            ConnectionErrorText = string.Empty;
            OnPropertyChanged(nameof(HasConnectionError));
            _onConnectionStateChanged();
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task SwitchToUsbDevelopmentAsync()
    {
        bool confirmed = _confirmAction(
            "Switch Back to USB Development Mode",
            "Switch PhoneKey back to USB Development Mode (http://127.0.0.1:8443 via ADB reverse)?\n\n" +
            "Your Windows CNG identity key, paired smartphones, and pinned Local Wi-Fi certificate record will be preserved.");
        if (!confirmed)
        {
            return;
        }

        IsBusy = true;
        try
        {
            var settings = await _settingsStore.LoadAsync();
            settings.ConnectionProfile = NetworkConnectionProfile.UsbDevelopment;
            settings.ServerBaseUrl = PhoneKeyProtocolConstants.DefaultDevelopmentServerUrl;
            settings.AllowInsecureLoopbackHttp = true;
            settings.Normalize();
            await _settingsStore.SaveAsync(settings);

            if (!IsManagedByBackgroundService)
            {
                await _internetManager.PrepareServerMigrationAsync(settings.ServerBaseUrl, settings.OwnerKey);
            }

            ServerBaseUrl = settings.ServerBaseUrl;
            ActiveConnectionProfile = settings.ConnectionProfile;
            await RefreshLocalWifiStatusAsync();
            InternetStatusBanner = "Switched to USB Development Mode (http://127.0.0.1:8443). Existing device keys and pairings preserved.";
            _onConnectionStateChanged();
        }
        finally
        {
            IsBusy = false;
        }
    }

    public async Task TestServerConnectionAsync()
    {
        IsBusy = true;
        try
        {
            var effective = await _serviceBridge.RefreshAsync();
            if (effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
            {
                ApplyEffectiveState(effective);
                return;
            }

            await PersistServerUrlIfChangedAsync();
            await _internetManager.TestServerConnectionAsync();
            ApplyEffectiveState(await _serviceBridge.RefreshAsync());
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
            var preCheck = await _serviceBridge.RefreshAsync();
            if (preCheck.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
            {
                ApplyEffectiveState(preCheck);
                return;
            }

            await PersistServerUrlIfChangedAsync();
            await _internetManager.ConnectAsync();
            ApplyEffectiveState(await _serviceBridge.RefreshAsync());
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
            if (IsManagedByBackgroundService)
            {
                return;
            }

            await _internetManager.DisconnectAsync();
            ApplyEffectiveState(await _serviceBridge.RefreshAsync());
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

    private void ApplyEffectiveState(EffectiveRelayState effective)
    {
        bool serviceMode = effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;
        IsManagedByBackgroundService = serviceMode;
        ApplyInternetSnapshot(effective.ConnectionSnapshot, effective);
    }

    private void ApplyInternetSnapshot(InternetConnectionSnapshot snap, EffectiveRelayState? effective = null)
    {
        bool serviceMode = effective?.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;

        if (!string.IsNullOrWhiteSpace(snap.ServerBaseUrl))
        {
            ServerBaseUrl = snap.ServerBaseUrl;
        }

        ConnectionModeText = effective is not null
            ? effective.OperatingModeLabel
            : FormatConnectionMode(snap.ConnectionMode);
        IsInternetConnected = snap.IsWebSocketAuthenticated || snap.IsWebSocketConnected;

        ServerAvailabilityText = snap.IsServerReachable
            ? (snap.LastHealth?.IsHealthy == true
                ? (serviceMode ? "Online (via Background Service)" : "Online (Healthy)")
                : "Reachable (Degraded)")
            : (snap.State == InternetConnectionState.NotConfigured ? "Not Configured" : "Offline / Unreachable");

        DatabaseHealthText = snap.LastHealth is not null
            ? $"{snap.LastHealth.Database} ({snap.LastHealth.DatabaseProvider}) • Active WS: {snap.LastHealth.ActiveWebSocketConnections}"
            : "Not Checked";

        ProtocolVersionText = snap.LastHealth is not null
            ? $"v{snap.LastHealth.ProtocolVersion} ({(snap.LastHealth.IsProtocolCompatible ? "Compatible" : "INCOMPATIBLE")})"
            : $"v{PhoneKeyProtocolConstants.CurrentProtocolVersion} (Expected)";

        WebSocketStatusText = serviceMode
            ? (snap.IsWebSocketAuthenticated
                ? "Connected via Background Service"
                : $"Background Service — {FormatInternetState(snap.State)}")
            : FormatInternetState(snap.State);
        LastSuccessfulConnectionText = snap.LastSuccessfulConnectionUtc.HasValue
            ? snap.LastSuccessfulConnectionUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
            : "Never";
        SessionExpiryText = snap.SessionExpiresAtUtc.HasValue
            ? $"Authenticated until {snap.SessionExpiresAtUtc.Value.ToLocalTime():HH:mm:ss}{(serviceMode ? " (Service Managed)" : string.Empty)}"
            : (snap.IsSessionAuthenticated ? "Authenticated via Background Service" : "No active session");

        InternetStatusBanner = serviceMode && snap.IsWebSocketAuthenticated
            ? $"Connected via Background Service (Session {effective?.ServiceStatus?.ServiceSessionId ?? 0}). Relay WebSocket ownership is managed exclusively by PhoneKey.Service; Desktop acts as a secure IPC monitor and control interface."
            : snap.StatusMessage;
        ConnectionErrorText = snap.LastError ?? string.Empty;
        OnPropertyChanged(nameof(HasConnectionError));

        int onlinePhones = snap.OnlinePairedSmartphoneIds.Count;
        int pairedPhones = snap.PairedSmartphoneIds.Count;
        LocalWifiConnectedSmartphonesText = $"{onlinePhones} online / {pairedPhones} paired";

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
        RefreshLocalWifiCommand.RaiseCanExecuteChanged();
        EnrollAndSwitchLocalWifiCommand.RaiseCanExecuteChanged();
        SwitchToUsbLoopbackCommand.RaiseCanExecuteChanged();
    }

    public static string FormatConnectionProfile(NetworkConnectionProfile profile) => profile switch
    {
        NetworkConnectionProfile.UsbDevelopment => "USB Development Mode (Loopback + ADB Reverse)",
        NetworkConnectionProfile.LocalWifi => "Local Wi-Fi Mode (Self-Hosted LAN HTTPS/WSS · Pinned Cert)",
        NetworkConnectionProfile.PublicInternet => "Public Internet Mode (HTTPS/WSS · OS CA Validation)",
        _ => profile.ToString()
    };

    private static BitmapImage? RenderQrCodeBitmap(string payloadText)
    {
        try
        {
            using var generator = new QRCodeGenerator();
            using var qrData = generator.CreateQrCode(payloadText, QRCodeGenerator.ECCLevel.M);
            using var pngCode = new PngByteQRCode(qrData);
            byte[] pngBytes = pngCode.GetGraphic(6);

            using var ms = new MemoryStream(pngBytes);
            var bitmap = new BitmapImage();
            bitmap.BeginInit();
            bitmap.CacheOption = BitmapCacheOption.OnLoad;
            bitmap.StreamSource = ms;
            bitmap.EndInit();
            bitmap.Freeze();
            return bitmap;
        }
        catch
        {
            return null;
        }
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
