using System.Windows;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.App.ViewModels;

public sealed class DashboardViewModel : ViewModelBase
{
    private readonly ISystemInfoProvider _systemInfoProvider;
    private readonly IBluetoothScanner _bluetoothScanner;
    private readonly ITrustedDeviceStore _deviceStore;
    private readonly IAuthenticationEngine _authEngine;
    private readonly IPhoneKeyTransport _transport;
    private readonly ISettingsStore _settingsStore;
    private readonly Action<string> _navigate;
    private readonly Func<Task> _quickScanAction;

    // Laptop info
    private string _computerName = string.Empty;
    private string _windowsVersion = string.Empty;
    private string _systemArchitecture = string.Empty;
    private string _bluetoothAvailability = "Checking...";
    private string _applicationVersion = "1.0.0";
    private string _serviceStatusText = "Engine Ready (Local Desktop Mode)";

    // Smartphone connection
    private string _registeredPhoneName = "Not Registered";
    private string _deviceRegistrationStatus = "Not Registered";
    private string _connectionStatus = "Disconnected";
    private string _signalStrengthText = "Unavailable";
    private string _lastCommunicationText = "Never";
    private string _publicKeyStatusText = "No Public Key Registered";

    // Authentication status
    private string _authStateText = "Idle";
    private string _lastAuthRequestText = "None";
    private string _lastVerificationResultText = "No verification executed yet";
    private string _challengeExpirationText = "No active challenge";
    private string _authMethodText = "ECDSA P-256 + Android BiometricPrompt (Pending BLE)";
    private bool _canRequestFingerprint;
    private string _requestButtonHint = "Requires a registered smartphone and Phase 02 Android BLE GATT connection.";

    // Proximity detection
    private string _bluetoothScanningStatus = "Idle";
    private string _nearbyRegisteredStatus = "No registered device detected";
    private string _proximitySignalText = "Unavailable";
    private string _proximityAvailabilityText = "Standby (RSSI discovery only — not physical proximity proof)";

    // Windows integration
    private string _windowsIntegrationStatus = "Windows unlock integration is not implemented.";
    private string _credentialProviderStatus = "Not Installed (Deferred to reviewed later phase)";
    private string _developmentPhaseStatus = "Windows Foundation & Cryptographic Authentication Engine";

    public DashboardViewModel(
        ISystemInfoProvider systemInfoProvider,
        IBluetoothScanner bluetoothScanner,
        ITrustedDeviceStore deviceStore,
        IAuthenticationEngine authEngine,
        IPhoneKeyTransport transport,
        ISettingsStore settingsStore,
        Action<string> navigate,
        Func<Task> quickScanAction)
    {
        _systemInfoProvider = systemInfoProvider;
        _bluetoothScanner = bluetoothScanner;
        _deviceStore = deviceStore;
        _authEngine = authEngine;
        _transport = transport;
        _settingsStore = settingsStore;
        _navigate = navigate;
        _quickScanAction = quickScanAction;

        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
        QuickScanCommand = new AsyncRelayCommand(async () =>
        {
            _navigate("Bluetooth");
            await _quickScanAction();
        });
        ManageDevicesCommand = new RelayCommand(() => _navigate("Devices"));
        TestAuthEngineCommand = new RelayCommand(() => _navigate("Authentication"));
        ViewActivityCommand = new RelayCommand(() => _navigate("ActivityHistory"));
        OpenSettingsCommand = new RelayCommand(() => _navigate("Settings"));
        RequestFingerprintCommand = new RelayCommand(() => { }, () => CanRequestFingerprint);

        _authEngine.StateChanged += (_, state) => Dispatch(() => AuthStateText = FormatAuthState(state));
        _bluetoothScanner.CapabilityChanged += (_, cap) => Dispatch(() => ApplyBluetoothCapability(cap));
    }

    public string ComputerName { get => _computerName; private set => SetProperty(ref _computerName, value); }
    public string WindowsVersion { get => _windowsVersion; private set => SetProperty(ref _windowsVersion, value); }
    public string SystemArchitecture { get => _systemArchitecture; private set => SetProperty(ref _systemArchitecture, value); }
    public string BluetoothAvailability { get => _bluetoothAvailability; private set => SetProperty(ref _bluetoothAvailability, value); }
    public string ApplicationVersion { get => _applicationVersion; private set => SetProperty(ref _applicationVersion, value); }
    public string ServiceStatusText { get => _serviceStatusText; private set => SetProperty(ref _serviceStatusText, value); }

    public string RegisteredPhoneName { get => _registeredPhoneName; private set => SetProperty(ref _registeredPhoneName, value); }
    public string DeviceRegistrationStatus { get => _deviceRegistrationStatus; private set => SetProperty(ref _deviceRegistrationStatus, value); }
    public string ConnectionStatus { get => _connectionStatus; private set => SetProperty(ref _connectionStatus, value); }
    public string SignalStrengthText { get => _signalStrengthText; private set => SetProperty(ref _signalStrengthText, value); }
    public string LastCommunicationText { get => _lastCommunicationText; private set => SetProperty(ref _lastCommunicationText, value); }
    public string PublicKeyStatusText { get => _publicKeyStatusText; private set => SetProperty(ref _publicKeyStatusText, value); }

    public string AuthStateText { get => _authStateText; private set => SetProperty(ref _authStateText, value); }
    public string LastAuthRequestText { get => _lastAuthRequestText; private set => SetProperty(ref _lastAuthRequestText, value); }
    public string LastVerificationResultText { get => _lastVerificationResultText; private set => SetProperty(ref _lastVerificationResultText, value); }
    public string ChallengeExpirationText { get => _challengeExpirationText; private set => SetProperty(ref _challengeExpirationText, value); }
    public string AuthMethodText { get => _authMethodText; private set => SetProperty(ref _authMethodText, value); }
    public bool CanRequestFingerprint
    {
        get => _canRequestFingerprint;
        private set
        {
            if (SetProperty(ref _canRequestFingerprint, value))
            {
                RequestFingerprintCommand.RaiseCanExecuteChanged();
            }
        }
    }
    public string RequestButtonHint { get => _requestButtonHint; private set => SetProperty(ref _requestButtonHint, value); }

    public string BluetoothScanningStatus { get => _bluetoothScanningStatus; private set => SetProperty(ref _bluetoothScanningStatus, value); }
    public string NearbyRegisteredStatus { get => _nearbyRegisteredStatus; private set => SetProperty(ref _nearbyRegisteredStatus, value); }
    public string ProximitySignalText { get => _proximitySignalText; private set => SetProperty(ref _proximitySignalText, value); }
    public string ProximityAvailabilityText { get => _proximityAvailabilityText; private set => SetProperty(ref _proximityAvailabilityText, value); }

    public string WindowsIntegrationStatus { get => _windowsIntegrationStatus; private set => SetProperty(ref _windowsIntegrationStatus, value); }
    public string CredentialProviderStatus { get => _credentialProviderStatus; private set => SetProperty(ref _credentialProviderStatus, value); }
    public string DevelopmentPhaseStatus { get => _developmentPhaseStatus; private set => SetProperty(ref _developmentPhaseStatus, value); }

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand QuickScanCommand { get; }
    public RelayCommand ManageDevicesCommand { get; }
    public RelayCommand TestAuthEngineCommand { get; }
    public RelayCommand ViewActivityCommand { get; }
    public RelayCommand OpenSettingsCommand { get; }
    public RelayCommand RequestFingerprintCommand { get; }

    public async Task RefreshAsync()
    {
        var sys = _systemInfoProvider.GetSystemInfo();
        ComputerName = sys.ComputerName;
        WindowsVersion = sys.WindowsVersion;
        SystemArchitecture = sys.SystemArchitecture;
        ApplicationVersion = $"v{sys.ApplicationVersion}";

        var bt = await _bluetoothScanner.GetCapabilityStatusAsync();
        ApplyBluetoothCapability(bt);

        bool storeIntegrityOk = await _deviceStore.VerifyStoreIntegrityAsync();
        if (!storeIntegrityOk)
        {
            RegisteredPhoneName = "Store Integrity Failure";
            DeviceRegistrationStatus = "Integrity Check Failed (Fail-Closed)";
            PublicKeyStatusText = "Blocked — unauthorized file modification detected";
            ConnectionStatus = "Unavailable";
            CanRequestFingerprint = false;
            return;
        }

        var devices = await _deviceStore.GetAllAsync();
        var settings = await _settingsStore.LoadAsync();
        var primary = devices.FirstOrDefault(d => d.DeviceId == settings.SelectedRegisteredDeviceId)
                      ?? devices.FirstOrDefault();

        if (primary is null)
        {
            RegisteredPhoneName = "Not Registered";
            DeviceRegistrationStatus = "Not Registered";
            ConnectionStatus = "Disconnected";
            SignalStrengthText = "Unavailable";
            LastCommunicationText = "Never";
            PublicKeyStatusText = "No Public Key Registered";
        }
        else
        {
            RegisteredPhoneName = primary.Name;
            DeviceRegistrationStatus = primary.IsEnabled ? "Registered (Enabled)" : "Registered (Disabled)";
            ConnectionStatus = primary.ConnectionState.ToString();
            SignalStrengthText = primary.LastRssiDbm.HasValue ? $"{primary.LastRssiDbm.Value} dBm" : "Unavailable";
            LastCommunicationText = primary.LastVerifiedAuthUtc.HasValue
                ? primary.LastVerifiedAuthUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                : "Never";
            PublicKeyStatusText = $"ECDSA P-256 ({primary.PublicKey.FingerprintSha256[..17]}...)";
        }

        AuthStateText = FormatAuthState(_authEngine.CurrentState);
        if (_authEngine.CurrentChallenge is { } ch)
        {
            LastAuthRequestText = $"{ch.ChallengeId} ({ch.IssuedAtUtc.ToLocalTime():HH:mm:ss})";
            var rem = ch.GetRemainingLifetime(DateTimeOffset.UtcNow);
            ChallengeExpirationText = rem > TimeSpan.Zero
                ? $"Active — expires in {(int)Math.Ceiling(rem.TotalSeconds)}s"
                : "Expired";
        }

        if (_authEngine.LastOutcome is { } outcome)
        {
            LastVerificationResultText = $"{outcome.Status}: {outcome.Message}";
        }

        // Strict requirement: unavailable until real trusted device + compatible transport are connected.
        CanRequestFingerprint = primary is { IsEnabled: true, ConnectionState: DeviceConnectionState.Connected }
                                && _transport.IsProtocolSupportedByPeer;
        RequestButtonHint = _transport.TransportStatusMessage;
    }

    public void UpdateProximity(ProximitySnapshot snapshot)
    {
        Dispatch(() =>
        {
            NearbyRegisteredStatus = snapshot.IsNearbyCandidate
                ? $"Signal candidate: {snapshot.TargetDeviceName}"
                : snapshot.StatusMessage;
            ProximitySignalText = snapshot.AveragedRssiDbm.HasValue
                ? $"{snapshot.AveragedRssiDbm.Value:F1} dBm (avg of {snapshot.SampleCount})"
                : "Unavailable";
        });
    }

    private void ApplyBluetoothCapability(BluetoothCapabilityStatus bt)
    {
        BluetoothAvailability = bt.StatusSummary;
        BluetoothScanningStatus = bt.IsScanning ? "Scanning Active" : (bt.CanScanBle ? "Ready (Idle)" : "Unavailable");
        ProximityAvailabilityText = bt.CanScanBle
            ? "BLE Discovery Available (RSSI is approximate signal only, not proximity proof)"
            : "Unavailable (Bluetooth Low Energy not active)";
        ServiceStatusText = bt.CanScanBle
            ? "Core Engine Ready • BLE Central Ready"
            : "Core Engine Ready • Bluetooth Inactive";
    }

    private static string FormatAuthState(AuthenticationState state) => state switch
    {
        AuthenticationState.Idle => "Idle",
        AuthenticationState.DeviceUnavailable => "Device Unavailable",
        AuthenticationState.DeviceDetected => "Device Detected",
        AuthenticationState.Connecting => "Connecting",
        AuthenticationState.Connected => "Connected",
        AuthenticationState.AuthenticationRequested => "Authentication Requested",
        AuthenticationState.WaitingForPhoneApproval => "Waiting for Phone Approval",
        AuthenticationState.VerifyingSignature => "Verifying Signature",
        AuthenticationState.AuthorizationVerified => "Authorization Verified",
        AuthenticationState.AuthorizationRejected => "Authorization Rejected",
        AuthenticationState.AuthenticationCancelled => "Authentication Cancelled",
        AuthenticationState.AuthenticationExpired => "Authentication Expired",
        AuthenticationState.ConnectionLost => "Connection Lost",
        AuthenticationState.Error => "Error",
        _ => state.ToString()
    };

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
