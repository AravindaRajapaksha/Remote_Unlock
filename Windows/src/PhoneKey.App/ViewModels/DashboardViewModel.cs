using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.App.ViewModels;

/// <summary>
/// Internet-first PhoneKey Dashboard ViewModel.
/// Strictly distinguishes all 6 independent security states:
/// 1. Server Connected
/// 2. Device Registered
/// 3. Device Session Authenticated
/// 4. Smartphone Paired ("Not Paired" when none)
/// 5. Smartphone Online
/// 6. Authentication Verified
/// </summary>
public sealed class DashboardViewModel : ViewModelBase
{
    private readonly ISystemInfoProvider _systemInfoProvider;
    private readonly IBluetoothScanner _bluetoothScanner;
    private readonly ITrustedDeviceStore _deviceStore;
    private readonly IAuthenticationEngine _authEngine;
    private readonly IPhoneKeyTransport _transport;
    private readonly ISettingsStore _settingsStore;
    private readonly IInternetConnectionManager _internetManager;
    private readonly IWindowsDeviceIdentityStore _identityStore;
    private readonly Action<string> _navigate;

    // Header & computer info
    private string _computerName = string.Empty;
    private string _windowsVersion = string.Empty;
    private string _systemArchitecture = string.Empty;
    private string _bluetoothAvailability = "Checking...";
    private string _applicationVersion = "1.0.0";
    private string _serviceStatusText = "Engine Ready • Internet Mode";
    private string _connectionModeText = "Internet (Primary)";

    // Distinct Internet & Device States (NEVER conflated)
    private string _serverAddressText = string.Empty;
    private string _serverConnectedStatus = "Offline (Not Tested)";
    private string _windowsDeviceRegistrationStatus = "Not Registered";
    private string _deviceSessionAuthStatus = "Not Authenticated";
    private string _webSocketStatusText = "Disconnected";
    private string _smartphonePairedStatus = "Not Paired";
    private string _smartphoneOnlineStatus = "Not Paired";
    private string _registeredPhoneName = "Not Paired";
    private string _lastCommunicationText = "Never";
    private string _publicKeyStatusText = "No Smartphone Public Key Pinned";

    // Authentication status
    private string _authStateText = "Idle";
    private string _lastAuthRequestText = "None";
    private string _lastVerificationResultText = "Not Yet Verified";
    private string _challengeExpirationText = "No active challenge";
    private string _authMethodText = "ECDSA P-256 Challenge-Response over Authenticated Relay";
    private bool _canRequestFingerprint;
    private string _requestButtonHint = "Requires an online, enabled, locally pinned paired smartphone over an authenticated relay connection.";
    private string? _primaryPairedDeviceId;

    // Optional Bluetooth / Proximity status
    private string _bluetoothScanningStatus = "Standby";
    private string _nearbyRegisteredStatus = "Not Required in Internet Mode";
    private string _proximitySignalText = "Unavailable";
    private string _proximityAvailabilityText = "Bluetooth unavailable — Internet connection supported.";

    // Windows integration
    private string _windowsIntegrationStatus = "Windows unlock integration is not implemented.";
    private string _credentialProviderStatus = "Not Installed (Deferred to reviewed later phase)";
    private string _developmentPhaseStatus = "Phase 06 — Live Remote Fingerprint Authorization (Windows ↔ Relay ↔ Android)";

    public DashboardViewModel(
        ISystemInfoProvider systemInfoProvider,
        IBluetoothScanner bluetoothScanner,
        ITrustedDeviceStore deviceStore,
        IAuthenticationEngine authEngine,
        IPhoneKeyTransport transport,
        ISettingsStore settingsStore,
        IInternetConnectionManager internetManager,
        IWindowsDeviceIdentityStore identityStore,
        Action<string> navigate)
    {
        _systemInfoProvider = systemInfoProvider;
        _bluetoothScanner = bluetoothScanner;
        _deviceStore = deviceStore;
        _authEngine = authEngine;
        _transport = transport;
        _settingsStore = settingsStore;
        _internetManager = internetManager;
        _identityStore = identityStore;
        _navigate = navigate;

        RefreshCommand = new AsyncRelayCommand(RefreshAsync);
        OpenConnectionsCommand = new RelayCommand(() => _navigate("Connections"));
        ManageDevicesCommand = new RelayCommand(() => _navigate("Devices"));
        TestAuthEngineCommand = new RelayCommand(() => _navigate("Authentication"));
        ViewActivityCommand = new RelayCommand(() => _navigate("ActivityHistory"));
        OpenSettingsCommand = new RelayCommand(() => _navigate("Settings"));
        RequestFingerprintCommand = new AsyncRelayCommand(RequestLiveFingerprintFromDashboardAsync, () => CanRequestFingerprint);

        _authEngine.StateChanged += (_, state) => Dispatch(() => AuthStateText = FormatAuthState(state));
        _bluetoothScanner.CapabilityChanged += (_, cap) => Dispatch(() => ApplyBluetoothCapability(cap));
        _internetManager.SnapshotChanged += (_, snap) => Dispatch(() => { ApplyInternetSnapshot(snap); _ = RefreshAsync(); });
        _internetManager.PairedDeviceStatusChanged += (_, _) => Dispatch(() => _ = RefreshAsync());
        _internetManager.RemoteAuthWorkflowChanged += (_, wf) => Dispatch(() =>
        {
            AuthStateText = wf.StatusTitle;
            if (wf.LastOutcome is { } o)
            {
                LastVerificationResultText = $"{o.Status}: {o.Message}";
            }
            _ = RefreshAsync();
        });
    }

    public string ComputerName { get => _computerName; private set => SetProperty(ref _computerName, value); }
    public string WindowsVersion { get => _windowsVersion; private set => SetProperty(ref _windowsVersion, value); }
    public string SystemArchitecture { get => _systemArchitecture; private set => SetProperty(ref _systemArchitecture, value); }
    public string BluetoothAvailability { get => _bluetoothAvailability; private set => SetProperty(ref _bluetoothAvailability, value); }
    public string ApplicationVersion { get => _applicationVersion; private set => SetProperty(ref _applicationVersion, value); }
    public string ServiceStatusText { get => _serviceStatusText; private set => SetProperty(ref _serviceStatusText, value); }
    public string ConnectionModeText { get => _connectionModeText; private set => SetProperty(ref _connectionModeText, value); }

    public string ServerAddressText { get => _serverAddressText; private set => SetProperty(ref _serverAddressText, value); }
    public string ServerConnectedStatus { get => _serverConnectedStatus; private set => SetProperty(ref _serverConnectedStatus, value); }
    public string WindowsDeviceRegistrationStatus { get => _windowsDeviceRegistrationStatus; private set => SetProperty(ref _windowsDeviceRegistrationStatus, value); }
    public string DeviceSessionAuthStatus { get => _deviceSessionAuthStatus; private set => SetProperty(ref _deviceSessionAuthStatus, value); }
    public string WebSocketStatusText { get => _webSocketStatusText; private set => SetProperty(ref _webSocketStatusText, value); }
    public string SmartphonePairedStatus { get => _smartphonePairedStatus; private set => SetProperty(ref _smartphonePairedStatus, value); }
    public string SmartphoneOnlineStatus { get => _smartphoneOnlineStatus; private set => SetProperty(ref _smartphoneOnlineStatus, value); }
    public string RegisteredPhoneName { get => _registeredPhoneName; private set => SetProperty(ref _registeredPhoneName, value); }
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
    public RelayCommand OpenConnectionsCommand { get; }
    public RelayCommand ManageDevicesCommand { get; }
    public RelayCommand TestAuthEngineCommand { get; }
    public RelayCommand ViewActivityCommand { get; }
    public RelayCommand OpenSettingsCommand { get; }
    public AsyncRelayCommand RequestFingerprintCommand { get; }

    public async Task RefreshAsync()
    {
        var sys = _systemInfoProvider.GetSystemInfo();
        ComputerName = sys.ComputerName;
        WindowsVersion = sys.WindowsVersion;
        SystemArchitecture = sys.SystemArchitecture;
        ApplicationVersion = $"v{sys.ApplicationVersion}";

        var settings = await _settingsStore.LoadAsync();
        ConnectionModeText = ConnectionsViewModel.FormatConnectionMode(settings.ConnectionMode);
        ServerAddressText = string.IsNullOrWhiteSpace(settings.ServerBaseUrl) ? "Not Configured" : settings.ServerBaseUrl;

        var identity = await _identityStore.LoadExistingIdentityAsync();
        ApplyInternetSnapshot(_internetManager.CurrentSnapshot, identity);

        var bt = await _bluetoothScanner.GetCapabilityStatusAsync();
        ApplyBluetoothCapability(bt);

        bool storeIntegrityOk = await _deviceStore.VerifyStoreIntegrityAsync();
        if (!storeIntegrityOk)
        {
            RegisteredPhoneName = "Store Integrity Failure";
            SmartphonePairedStatus = "Integrity Check Failed (Fail-Closed)";
            SmartphoneOnlineStatus = "Blocked";
            PublicKeyStatusText = "Blocked — unauthorized file modification detected";
            CanRequestFingerprint = false;
            return;
        }

        var devices = await _deviceStore.GetAllAsync();
        var snap = _internetManager.CurrentSnapshot;
        var primary = AuthenticationPrerequisiteEvaluator.SelectBestSmartphone(
            devices,
            settings.SelectedRegisteredDeviceId,
            snap.OnlinePairedSmartphoneIds);
        if (primary is null)
        {
            RegisteredPhoneName = "Not Paired";
            SmartphonePairedStatus = "Not Paired";
            SmartphoneOnlineStatus = "Not Paired";
            PublicKeyStatusText = "No Smartphone Public Key Pinned";
        }
        else
        {
            RegisteredPhoneName = primary.Name;
            bool pairedOnServer = snap.PairedSmartphoneIds.Contains(primary.DeviceId, StringComparer.Ordinal);
            bool onlineOnServer = snap.OnlinePairedSmartphoneIds.Contains(primary.DeviceId, StringComparer.Ordinal);

            SmartphonePairedStatus = primary.IsEnabled
                ? (pairedOnServer ? $"Paired ({primary.Name})" : $"Locally Pinned ({primary.Name})")
                : $"Disabled ({primary.Name})";

            SmartphoneOnlineStatus = snap.IsWebSocketAuthenticated
                ? (onlineOnServer ? "Online (Connected to Relay)" : "Offline")
                : "Unknown (Windows Offline)";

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
        else
        {
            LastVerificationResultText = "Not Yet Verified";
        }

        _primaryPairedDeviceId = primary?.DeviceId;

        var prereq = AuthenticationPrerequisiteEvaluator.Evaluate(
            snap,
            storeIntegrityOk,
            primary,
            _internetManager.HasActiveRemoteAuthentication,
            isRequestInFlight: false);

        CanRequestFingerprint = prereq.RequestCommandEnabled;
        RequestButtonHint = prereq.RequestCommandEnabled
            ? $"Ready to request cryptographic fingerprint authorization from {primary!.Name} ({primary.DeviceId}). (Windows unlock integration is not implemented.)"
            : prereq.BlockingReason;
    }

    private async Task RequestLiveFingerprintFromDashboardAsync()
    {
        if (string.IsNullOrWhiteSpace(_primaryPairedDeviceId))
        {
            return;
        }

        _navigate("Authentication");
        try
        {
            await _internetManager.RequestRemoteFingerprintAuthenticationAsync(
                _primaryPairedDeviceId,
                AuthenticationPurpose.WorkstationUnlock);
        }
        catch (Exception ex)
        {
            LastVerificationResultText = $"Request Blocked: {ex.Message}";
        }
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

    private void ApplyInternetSnapshot(InternetConnectionSnapshot snap, WindowsDeviceIdentityInfo? fallbackIdentity = null)
    {
        var identity = snap.WindowsIdentity ?? fallbackIdentity;
        if (!string.IsNullOrWhiteSpace(snap.ServerBaseUrl))
        {
            ServerAddressText = snap.ServerBaseUrl;
        }
        ConnectionModeText = ConnectionsViewModel.FormatConnectionMode(snap.ConnectionMode);

        // State 1: Server Connected
        ServerConnectedStatus = snap.IsServerReachable
            ? (snap.LastHealth?.IsHealthy == true
                ? $"Online ({snap.LastHealth.Database}/{snap.LastHealth.DatabaseProvider}, v{snap.LastHealth.Version})"
                : "Reachable (Degraded)")
            : (snap.State == InternetConnectionState.NotConfigured ? "Not Configured" : "Offline");

        // State 2: Windows Device Registered
        WindowsDeviceRegistrationStatus = identity?.IsRevoked == true
            ? "Revoked on Server"
            : (snap.IsDeviceRegistered || identity?.IsRegisteredOnServer == true
                ? $"Registered ({identity?.DeviceId ?? "Windows"})"
                : "Not Registered");

        // State 3: Device Session Authenticated
        DeviceSessionAuthStatus = snap.IsWebSocketAuthenticated
            ? "Authenticated (PoP Session + WebSocket)"
            : (snap.IsSessionAuthenticated
                ? "Session Authenticated (WebSocket Offline)"
                : (snap.State == InternetConnectionState.SessionExpired ? "Session Expired" : "Not Authenticated"));

        WebSocketStatusText = ConnectionsViewModel.FormatInternetState(snap.State);

        LastCommunicationText = snap.LastCommunicationUtc.HasValue
            ? snap.LastCommunicationUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
            : "Never";

        ServiceStatusText = snap.IsWebSocketAuthenticated
            ? "Internet Relay Authenticated"
            : (snap.IsServerReachable
                ? "Server Online • WebSocket Offline"
                : "Engine Ready • Server Offline");
    }

    private void ApplyBluetoothCapability(BluetoothCapabilityStatus bt)
    {
        if (!bt.HasBluetoothHardware || !bt.IsLowEnergySupported || !bt.IsBluetoothEnabled)
        {
            BluetoothAvailability = "Bluetooth unavailable — Internet connection supported.";
            BluetoothScanningStatus = "Inactive (Optional)";
            ProximityAvailabilityText = "Bluetooth unavailable — Internet connection supported.";
        }
        else
        {
            BluetoothAvailability = bt.StatusSummary;
            BluetoothScanningStatus = bt.IsScanning ? "Scanning Active" : "Ready (Optional Idle)";
            ProximityAvailabilityText = "Optional BLE discovery ready (RSSI is never proximity proof)";
        }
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
        if (dispatcher is null || dispatcher.CheckAccess()) action();
        else dispatcher.Invoke(action);
    }
}
