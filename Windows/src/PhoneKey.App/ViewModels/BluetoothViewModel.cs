using System.Collections.ObjectModel;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.App.ViewModels;

public sealed class BluetoothViewModel : ViewModelBase
{
    private readonly IDeviceDiscoveryService _discoveryService;
    private readonly IBluetoothScanner _scanner;
    private readonly ISettingsStore _settingsStore;

    private bool _hasHardware;
    private bool _isEnabled;
    private bool _isBleSupported;
    private bool _isScanning;
    private string _adapterAddress = "Unavailable";
    private string _capabilitySummary = "Checking Windows Bluetooth hardware...";
    private string _diagnosticNote = string.Empty;
    private string _scanBannerMessage = "Ready to scan real nearby Bluetooth Low Energy advertisements.";
    private DiscoveredBluetoothDevice? _selectedDevice;
    private string _selectedDeviceDetails = "Select a discovered BLE device to view advertisement metadata and GATT service status.";

    public BluetoothViewModel(
        IDeviceDiscoveryService discoveryService,
        IBluetoothScanner scanner,
        ISettingsStore settingsStore)
    {
        _discoveryService = discoveryService;
        _scanner = scanner;
        _settingsStore = settingsStore;

        DiscoveredDevices = new ObservableCollection<DiscoveredBluetoothDevice>();

        StartScanCommand = new AsyncRelayCommand(StartScanAsync, () => !IsScanning);
        StopScanCommand = new AsyncRelayCommand(StopScanAsync, () => IsScanning);
        RefreshCommand = new AsyncRelayCommand(RefreshCapabilitiesAndListAsync);

        _discoveryService.DeviceUpdated += (_, dev) => Dispatch(() => UpsertDevice(dev));
        _scanner.CapabilityChanged += (_, cap) => Dispatch(() => ApplyCapability(cap));
        _scanner.ScanStopped += (_, msg) => Dispatch(() =>
        {
            IsScanning = false;
            ScanBannerMessage = $"{msg} Found {DiscoveredDevices.Count} BLE device(s).";
        });
    }

    public ObservableCollection<DiscoveredBluetoothDevice> DiscoveredDevices { get; }

    public bool HasHardware { get => _hasHardware; private set => SetProperty(ref _hasHardware, value); }
    public bool IsEnabled { get => _isEnabled; private set => SetProperty(ref _isEnabled, value); }
    public bool IsBleSupported { get => _isBleSupported; private set => SetProperty(ref _isBleSupported, value); }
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

    public string HardwareLabel => HasHardware ? "Detected" : "Not Found";
    public string RadioStateLabel => IsEnabled ? "Enabled (On)" : "Disabled / Off";
    public string BleSupportLabel => IsBleSupported ? "Supported (Central)" : "Unsupported";
    public string ScanningStateLabel => IsScanning ? "Scanning Active" : "Idle";
    public string AdapterAddress { get => _adapterAddress; private set => SetProperty(ref _adapterAddress, value); }
    public string CapabilitySummary { get => _capabilitySummary; private set => SetProperty(ref _capabilitySummary, value); }
    public string DiagnosticNote { get => _diagnosticNote; private set => SetProperty(ref _diagnosticNote, value); }
    public string ScanBannerMessage { get => _scanBannerMessage; private set => SetProperty(ref _scanBannerMessage, value); }
    public string ProtocolContractNote =>
        $"Proposed Phase 02 Service UUID: {BleProtocolContract.ProposedServiceUuid} (Pending Android Phase 02 peripheral integration — Phase 01 Android does not expose GATT services yet).";

    public DiscoveredBluetoothDevice? SelectedDevice
    {
        get => _selectedDevice;
        set
        {
            if (SetProperty(ref _selectedDevice, value))
            {
                UpdateSelectedDetails();
            }
        }
    }

    public string SelectedDeviceDetails { get => _selectedDeviceDetails; private set => SetProperty(ref _selectedDeviceDetails, value); }

    public AsyncRelayCommand StartScanCommand { get; }
    public AsyncRelayCommand StopScanCommand { get; }
    public AsyncRelayCommand RefreshCommand { get; }

    public async Task RefreshCapabilitiesAndListAsync()
    {
        var cap = await _discoveryService.RefreshCapabilitiesAsync();
        ApplyCapability(cap);

        var snapshot = _discoveryService.GetDiscoveredDevices();
        DiscoveredDevices.Clear();
        foreach (var d in snapshot)
        {
            DiscoveredDevices.Add(d);
        }
    }

    public async Task StartScanAsync()
    {
        try
        {
            var settings = await _settingsStore.LoadAsync();
            _scanner.ClearDiscoveredDevices();
            DiscoveredDevices.Clear();
            SelectedDevice = null;

            IsScanning = true;
            ScanBannerMessage = $"Scanning live BLE advertisements for {settings.ScanDurationSeconds} seconds...";
            await _discoveryService.StartDiscoveryAsync(TimeSpan.FromSeconds(settings.ScanDurationSeconds));
        }
        catch (Exception ex)
        {
            IsScanning = false;
            ScanBannerMessage = $"Scan could not start: {ex.Message}";
        }
    }

    public async Task StopScanAsync()
    {
        try
        {
            await _discoveryService.StopDiscoveryAsync();
            IsScanning = false;
            ScanBannerMessage = $"Scan stopped. Discovered {DiscoveredDevices.Count} BLE device(s).";
        }
        catch (Exception ex)
        {
            ScanBannerMessage = $"Error stopping scan: {ex.Message}";
        }
    }

    private void ApplyCapability(BluetoothCapabilityStatus cap)
    {
        HasHardware = cap.HasBluetoothHardware;
        IsEnabled = cap.IsBluetoothEnabled;
        IsBleSupported = cap.IsLowEnergySupported;
        IsScanning = cap.IsScanning;
        AdapterAddress = cap.AdapterAddress ?? "Unavailable";
        CapabilitySummary = cap.StatusSummary;
        DiagnosticNote = cap.DiagnosticError ?? string.Empty;

        OnPropertyChanged(nameof(HardwareLabel));
        OnPropertyChanged(nameof(RadioStateLabel));
        OnPropertyChanged(nameof(BleSupportLabel));
    }

    private void UpsertDevice(DiscoveredBluetoothDevice device)
    {
        for (int i = 0; i < DiscoveredDevices.Count; i++)
        {
            if (DiscoveredDevices[i].BluetoothAddressRaw == device.BluetoothAddressRaw)
            {
                bool wasSelected = SelectedDevice?.BluetoothAddressRaw == device.BluetoothAddressRaw;
                DiscoveredDevices[i] = device;
                if (wasSelected)
                {
                    SelectedDevice = device;
                }
                return;
            }
        }

        DiscoveredDevices.Add(device);
        ScanBannerMessage = $"Scanning active — discovered {DiscoveredDevices.Count} BLE advertisement source(s).";
    }

    private void UpdateSelectedDetails()
    {
        if (SelectedDevice is null)
        {
            SelectedDeviceDetails = "Select a discovered BLE device to view advertisement metadata and GATT service status.";
            return;
        }

        string uuids = SelectedDevice.AdvertisedServiceUuids.Count == 0
            ? "None advertised in beacon packet"
            : string.Join(", ", SelectedDevice.AdvertisedServiceUuids);

        SelectedDeviceDetails =
            $"Device Name       : {SelectedDevice.Name}\n" +
            $"BLE Identifier    : {SelectedDevice.DeviceIdentifier}\n" +
            $"Signal Strength   : {SelectedDevice.SignalStrengthDbm} dBm (approximate radio signal only)\n" +
            $"Connectable       : {(SelectedDevice.IsConnectable ? "Yes" : "No")}\n" +
            $"PhoneKey GATT     : {(SelectedDevice.AdvertisesPhoneKeyService ? "Advertised" : "Not Advertised (Phase 02 Android pending)")}\n" +
            $"First Seen        : {SelectedDevice.FirstSeenUtc.ToLocalTime():HH:mm:ss}\n" +
            $"Last Seen         : {SelectedDevice.LastSeenUtc.ToLocalTime():HH:mm:ss}\n" +
            $"Advertised UUIDs  : {uuids}";
    }

    private static void Dispatch(Action action)
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess())
        {
            action();
        }
        else
        {
            dispatcher.Invoke(action);
        }
    }
}
