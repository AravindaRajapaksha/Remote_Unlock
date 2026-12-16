using System.Collections.ObjectModel;
using System.Windows;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.App.ViewModels;

public sealed class DevicesViewModel : ViewModelBase
{
    private readonly DeviceRegistrationService _registrationService;
    private readonly IPairingService _pairingService;
    private readonly ITrustedDeviceStore _store;
    private readonly Action _onDevicesChanged;

    private RegisteredDevice? _selectedDevice;
    private string _statusMessage = string.Empty;
    private bool _hasError;
    private bool _showManualRegistrationForm;
    private string _newDeviceId = string.Empty;
    private string _newDeviceName = string.Empty;
    private string _newDeviceBluetoothAddress = string.Empty;
    private string _newPublicKeySpkiBase64 = string.Empty;
    private string _renameInput = string.Empty;
    private string _inspectedKeySummary = "Select a registered device to inspect its validated X.509 ECDSA P-256 public key.";

    public DevicesViewModel(
        DeviceRegistrationService registrationService,
        IPairingService pairingService,
        ITrustedDeviceStore store,
        Action onDevicesChanged)
    {
        _registrationService = registrationService;
        _pairingService = pairingService;
        _store = store;
        _onDevicesChanged = onDevicesChanged;

        Devices = new ObservableCollection<RegisteredDevice>();
        PairingAvailabilityNotice = pairingService.AvailabilityNotice;

        RefreshCommand = new AsyncRelayCommand(LoadDevicesAsync);
        StartBlePairingCommand = new AsyncRelayCommand(StartBlePairingAsync);
        ToggleManualFormCommand = new RelayCommand(() => ShowManualRegistrationForm = !ShowManualRegistrationForm);
        RegisterPublicKeyCommand = new AsyncRelayCommand(RegisterManualPublicKeyAsync);
        RenameDeviceCommand = new AsyncRelayCommand(RenameSelectedDeviceAsync, () => SelectedDevice is not null);
        ToggleEnabledCommand = new AsyncRelayCommand(ToggleSelectedEnabledAsync, () => SelectedDevice is not null);
        RemoveDeviceCommand = new AsyncRelayCommand(RemoveSelectedDeviceAsync, () => SelectedDevice is not null);
    }

    public ObservableCollection<RegisteredDevice> Devices { get; }
    public string PairingAvailabilityNotice { get; }

    public RegisteredDevice? SelectedDevice
    {
        get => _selectedDevice;
        set
        {
            if (SetProperty(ref _selectedDevice, value))
            {
                RenameInput = value?.Name ?? string.Empty;
                UpdateInspectedKey();
                RenameDeviceCommand.RaiseCanExecuteChanged();
                ToggleEnabledCommand.RaiseCanExecuteChanged();
                RemoveDeviceCommand.RaiseCanExecuteChanged();
                OnPropertyChanged(nameof(HasSelectedDevice));
                OnPropertyChanged(nameof(ToggleEnabledLabel));
            }
        }
    }

    public bool HasSelectedDevice => SelectedDevice is not null;
    public bool HasNoDevices => Devices.Count == 0;
    public string ToggleEnabledLabel => SelectedDevice?.IsEnabled == true ? "Disable Device" : "Enable Device";

    public string StatusMessage { get => _statusMessage; private set => SetProperty(ref _statusMessage, value); }
    public bool HasError { get => _hasError; private set => SetProperty(ref _hasError, value); }
    public bool ShowManualRegistrationForm { get => _showManualRegistrationForm; set => SetProperty(ref _showManualRegistrationForm, value); }

    public string NewDeviceId { get => _newDeviceId; set => SetProperty(ref _newDeviceId, value); }
    public string NewDeviceName { get => _newDeviceName; set => SetProperty(ref _newDeviceName, value); }
    public string NewDeviceBluetoothAddress { get => _newDeviceBluetoothAddress; set => SetProperty(ref _newDeviceBluetoothAddress, value); }
    public string NewPublicKeySpkiBase64 { get => _newPublicKeySpkiBase64; set => SetProperty(ref _newPublicKeySpkiBase64, value); }
    public string RenameInput { get => _renameInput; set => SetProperty(ref _renameInput, value); }
    public string InspectedKeySummary { get => _inspectedKeySummary; private set => SetProperty(ref _inspectedKeySummary, value); }

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand StartBlePairingCommand { get; }
    public RelayCommand ToggleManualFormCommand { get; }
    public AsyncRelayCommand RegisterPublicKeyCommand { get; }
    public AsyncRelayCommand RenameDeviceCommand { get; }
    public AsyncRelayCommand ToggleEnabledCommand { get; }
    public AsyncRelayCommand RemoveDeviceCommand { get; }

    public async Task LoadDevicesAsync()
    {
        try
        {
            bool ok = await _store.VerifyStoreIntegrityAsync();
            if (!ok)
            {
                HasError = true;
                StatusMessage = "CRITICAL: Trusted device store HMAC integrity verification failed. Unauthorized modification detected.";
                Devices.Clear();
                OnPropertyChanged(nameof(HasNoDevices));
                return;
            }

            var list = await _registrationService.GetRegisteredDevicesAsync();
            string? selectedId = SelectedDevice?.DeviceId;

            Devices.Clear();
            foreach (var d in list)
            {
                Devices.Add(d);
            }

            SelectedDevice = Devices.FirstOrDefault(d => d.DeviceId == selectedId) ?? Devices.FirstOrDefault();
            OnPropertyChanged(nameof(HasNoDevices));
            HasError = false;
            if (string.IsNullOrWhiteSpace(StatusMessage))
            {
                StatusMessage = Devices.Count == 0
                    ? "No smartphones registered yet. Trusted-device HMAC store integrity verified."
                    : $"Loaded {Devices.Count} registered device(s) from integrity-protected store.";
            }
        }
        catch (Exception ex)
        {
            HasError = true;
            StatusMessage = $"Unable to load trusted devices: {ex.Message}";
        }
    }

    private async Task StartBlePairingAsync()
    {
        var result = await _pairingService.BeginPairingAsync("pending", "Pending Android Phase 02");
        HasError = !result.Succeeded;
        StatusMessage = result.Message;
    }

    private async Task RegisterManualPublicKeyAsync()
    {
        try
        {
            var registered = await _registrationService.RegisterWithApprovedPublicKeyAsync(
                NewDeviceId,
                NewDeviceName,
                NewPublicKeySpkiBase64,
                NewDeviceBluetoothAddress,
                attestationVerified: false);

            NewDeviceId = string.Empty;
            NewDeviceName = string.Empty;
            NewDeviceBluetoothAddress = string.Empty;
            NewPublicKeySpkiBase64 = string.Empty;
            ShowManualRegistrationForm = false;

            HasError = false;
            StatusMessage = $"Registered '{registered.Name}' with validated ECDSA P-256 public key (Attestation: Not Yet Verified).";
            await LoadDevicesAsync();
            SelectedDevice = Devices.FirstOrDefault(d => d.DeviceId == registered.DeviceId);
            _onDevicesChanged();
        }
        catch (Exception ex)
        {
            HasError = true;
            StatusMessage = $"Registration rejected: {ex.Message}";
        }
    }

    private async Task RenameSelectedDeviceAsync()
    {
        if (SelectedDevice is null) return;
        try
        {
            var updated = await _registrationService.RenameDeviceAsync(SelectedDevice.DeviceId, RenameInput);
            if (updated is not null)
            {
                HasError = false;
                StatusMessage = $"Renamed device to '{updated.Name}'.";
                await LoadDevicesAsync();
                _onDevicesChanged();
            }
        }
        catch (Exception ex)
        {
            HasError = true;
            StatusMessage = $"Rename failed: {ex.Message}";
        }
    }

    private async Task ToggleSelectedEnabledAsync()
    {
        if (SelectedDevice is null) return;
        try
        {
            bool nextEnabled = !SelectedDevice.IsEnabled;
            var updated = await _registrationService.SetDeviceEnabledAsync(SelectedDevice.DeviceId, nextEnabled);
            if (updated is not null)
            {
                HasError = false;
                StatusMessage = $"Device '{updated.Name}' is now {(updated.IsEnabled ? "enabled" : "disabled")}.";
                await LoadDevicesAsync();
                _onDevicesChanged();
            }
        }
        catch (Exception ex)
        {
            HasError = true;
            StatusMessage = $"Unable to update device status: {ex.Message}";
        }
    }

    private async Task RemoveSelectedDeviceAsync()
    {
        if (SelectedDevice is null) return;

        var confirm = System.Windows.MessageBox.Show(
            $"Permanently remove registered device '{SelectedDevice.Name}' and delete its stored public key?",
            "Remove Trusted Device",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            string name = SelectedDevice.Name;
            await _registrationService.RemoveDeviceAsync(SelectedDevice.DeviceId);
            HasError = false;
            StatusMessage = $"Removed trusted device '{name}'.";
            await LoadDevicesAsync();
            _onDevicesChanged();
        }
        catch (Exception ex)
        {
            HasError = true;
            StatusMessage = $"Removal failed: {ex.Message}";
        }
    }

    private void UpdateInspectedKey()
    {
        if (SelectedDevice is null)
        {
            InspectedKeySummary = "Select a registered device to inspect its validated X.509 ECDSA P-256 public key.";
            return;
        }

        var pk = SelectedDevice.PublicKey;
        InspectedKeySummary =
            $"Device ID     : {SelectedDevice.DeviceId}\n" +
            $"Algorithm     : {pk.Algorithm} ({pk.Format})\n" +
            $"SHA-256 FP    : {pk.FingerprintSha256}\n" +
            $"Imported UTC  : {pk.ImportedAtUtc:yyyy-MM-dd HH:mm:ss} UTC\n" +
            $"Key Attestation: {(pk.AttestationVerified ? "Hardware-Backed Verified" : "Not Yet Verified (Android Key Attestation pending Phase 02)")}\n" +
            $"BLE Address   : {SelectedDevice.BluetoothAddress ?? "Not assigned"}";
    }
}
