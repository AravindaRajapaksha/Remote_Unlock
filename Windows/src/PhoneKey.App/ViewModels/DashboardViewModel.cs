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
    private readonly IDesktopServiceBridge _serviceBridge;
    private readonly IWindowsDeviceIdentityStore _identityStore;
    private readonly IWindowsIntegrationDiagnosticsService _integrationDiagnostics;
    private readonly Action<string> _navigate;
    private int _refreshingGuard;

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

    // Windows integration (Phase 07 truthful indicators — NEVER displays "Windows Unlock Ready")
    private string _windowsIntegrationStatus = "Not Implemented — Remote Cryptographic Authorization Only (windowsUnlockAuthority: false)";
    private string _backgroundServiceStatus = "Checking local IPC...";
    private string _credentialProviderStatus = "Unregistered on Host (Isolated Prototype — Safe)";
    private string _authenticationCompatibilityStatus = "Inspecting host account & LSA compatibility...";
    private string _recoveryReadinessStatus = "Inspecting Windows sign-in providers...";

    public DashboardViewModel(
        ISystemInfoProvider systemInfoProvider,
        IBluetoothScanner bluetoothScanner,
        ITrustedDeviceStore deviceStore,
        IAuthenticationEngine authEngine,
        IPhoneKeyTransport transport,
        ISettingsStore settingsStore,
        IInternetConnectionManager internetManager,
        IDesktopServiceBridge serviceBridge,
        IWindowsDeviceIdentityStore identityStore,
        IWindowsIntegrationDiagnosticsService integrationDiagnostics,
        Action<string> navigate)
    {
        _systemInfoProvider = systemInfoProvider;
        _bluetoothScanner = bluetoothScanner;
        _deviceStore = deviceStore;
        _authEngine = authEngine;
        _transport = transport;
        _settingsStore = settingsStore;
        _internetManager = internetManager;
        _serviceBridge = serviceBridge;
        _identityStore = identityStore;
        _integrationDiagnostics = integrationDiagnostics;
        _navigate = navigate;

        RefreshCommand = new AsyncRelayCommand(RefreshWithBridgeSyncAsync);
        OpenConnectionsCommand = new RelayCommand(() => _navigate("Connections"));
        ManageDevicesCommand = new RelayCommand(() => _navigate("Devices"));
        TestAuthEngineCommand = new RelayCommand(() => _navigate("Authentication"));
        ViewActivityCommand = new RelayCommand(() => _navigate("ActivityHistory"));
        OpenSettingsCommand = new RelayCommand(() => _navigate("Settings"));
        RequestFingerprintCommand = new AsyncRelayCommand(RequestLiveFingerprintFromDashboardAsync, () => CanRequestFingerprint);

        _authEngine.StateChanged += (_, state) => Dispatch(() =>
        {
            if (_serviceBridge.CurrentState.OperatingMode == PhoneKeyOperatingMode.DesktopMode)
            {
                AuthStateText = FormatAuthState(state);
            }
        });
        _bluetoothScanner.CapabilityChanged += (_, cap) => Dispatch(() => ApplyBluetoothCapability(cap));
        _serviceBridge.StateChanged += (_, state) => Dispatch(() =>
        {
            ApplyEffectiveState(state);
            _ = RefreshAsync();
        });
    }

    private async Task RefreshWithBridgeSyncAsync()
    {
        await _serviceBridge.RefreshAsync();
        await RefreshAsync();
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
    public string BackgroundServiceStatus { get => _backgroundServiceStatus; private set => SetProperty(ref _backgroundServiceStatus, value); }
    public string CredentialProviderStatus { get => _credentialProviderStatus; private set => SetProperty(ref _credentialProviderStatus, value); }
    public string AuthenticationCompatibilityStatus { get => _authenticationCompatibilityStatus; private set => SetProperty(ref _authenticationCompatibilityStatus, value); }
    public string RecoveryReadinessStatus { get => _recoveryReadinessStatus; private set => SetProperty(ref _recoveryReadinessStatus, value); }

    public AsyncRelayCommand RefreshCommand { get; }
    public RelayCommand OpenConnectionsCommand { get; }
    public RelayCommand ManageDevicesCommand { get; }
    public RelayCommand TestAuthEngineCommand { get; }
    public RelayCommand ViewActivityCommand { get; }
    public RelayCommand OpenSettingsCommand { get; }
    public AsyncRelayCommand RequestFingerprintCommand { get; }

    public async Task RefreshAsync()
    {
        if (Interlocked.Exchange(ref _refreshingGuard, 1) != 0)
        {
            return;
        }

        try
        {
            var sys = _systemInfoProvider.GetSystemInfo();
            ComputerName = sys.ComputerName;
            WindowsVersion = sys.WindowsVersion;
            SystemArchitecture = sys.SystemArchitecture;
            ApplicationVersion = $"v{sys.ApplicationVersion}";

            var settings = await _settingsStore.LoadAsync();
            var effective = _serviceBridge.CurrentState;
            var snap = effective.ConnectionSnapshot;
            ServerAddressText = string.IsNullOrWhiteSpace(snap.ServerBaseUrl)
                ? (string.IsNullOrWhiteSpace(settings.ServerBaseUrl) ? "Not Configured" : settings.ServerBaseUrl)
                : snap.ServerBaseUrl;

            var identity = await _identityStore.LoadExistingIdentityAsync();
            ApplyEffectiveState(effective, identity);

            try
            {
                var bt = await _bluetoothScanner.GetCapabilityStatusAsync();
                ApplyBluetoothCapability(bt);
            }
            catch
            {
                BluetoothAvailability = "Bluetooth unavailable — Internet connection supported.";
                BluetoothScanningStatus = "Inactive (Optional)";
                ProximityAvailabilityText = "Bluetooth unavailable — Internet connection supported.";
            }

            try
            {
                using var diagCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                var integration = await _integrationDiagnostics.GetIntegrationStatusAsync(diagCts.Token);
                WindowsIntegrationStatus = integration.WindowsAuthenticationIntegration;
                BackgroundServiceStatus = integration.BackgroundServiceStatus;
                CredentialProviderStatus = integration.CredentialProviderStatus;
                AuthenticationCompatibilityStatus = integration.AuthenticationCompatibility;
                RecoveryReadinessStatus = integration.RecoveryReadiness;
            }
            catch
            {
                WindowsIntegrationStatus = "Not Implemented — Remote Cryptographic Authorization Only (windowsUnlockAuthority: false)";
                BackgroundServiceStatus = "Stopped / Not Running (IPC Unavailable)";
                CredentialProviderStatus = "Unregistered on Host (Safe)";
                AuthenticationCompatibilityStatus = "Host diagnostics timed out — retry Refresh.";
                RecoveryReadinessStatus = "Standard Windows sign-in methods preserved.";
            }

            bool storeIntegrityOk;
            IReadOnlyList<RegisteredDevice> devices;
            string? selectedDeviceId = settings.SelectedRegisteredDeviceId;

            if (effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
            {
                var ipcDevices = await _serviceBridge.GetDevicesSnapshotAsync();
                if (ipcDevices is not null)
                {
                    storeIntegrityOk = ipcDevices.StoreIntegrityOk;
                    devices = ipcDevices.PinnedDevices;
                    selectedDeviceId = ipcDevices.SelectedRegisteredDeviceId;
                }
                else
                {
                    storeIntegrityOk = await _deviceStore.VerifyStoreIntegrityAsync();
                    devices = storeIntegrityOk ? await _deviceStore.GetAllAsync() : Array.Empty<RegisteredDevice>();
                }
            }
            else
            {
                storeIntegrityOk = await _deviceStore.VerifyStoreIntegrityAsync();
                devices = storeIntegrityOk ? await _deviceStore.GetAllAsync() : Array.Empty<RegisteredDevice>();
            }

            if (!storeIntegrityOk)
            {
                RegisteredPhoneName = "Store Integrity Failure";
                SmartphonePairedStatus = "Integrity Check Failed (Fail-Closed)";
                SmartphoneOnlineStatus = "Blocked";
                PublicKeyStatusText = "Blocked — unauthorized file modification detected";
                CanRequestFingerprint = false;
                return;
            }

            var primary = AuthenticationPrerequisiteEvaluator.SelectBestSmartphone(
                devices,
                selectedDeviceId,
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

                string onlineQualifier = effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode
                    ? "Online (via Background Service)"
                    : "Online (Connected to Relay)";

                SmartphoneOnlineStatus = snap.IsWebSocketAuthenticated
                    ? (onlineOnServer ? onlineQualifier : "Offline")
                    : "Unknown (Relay Disconnected)";

                PublicKeyStatusText = $"ECDSA P-256 ({primary.PublicKey.FingerprintSha256[..17]}...)";
            }

            var wf = effective.AuthWorkflow;
            bool isServiceMode = effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;

            AuthStateText = wf.State != AuthenticationState.Idle
                ? FormatAuthState(wf.State)
                : FormatAuthState(_authEngine.CurrentState);

            var activeCh = isServiceMode ? null : _authEngine.CurrentChallenge;
            var lastCompletedCh = isServiceMode ? null : _authEngine.LastCompletedChallenge;
            string? lastChallengeId = wf.ChallengeId ?? effective.LastCompletedChallengeId ?? activeCh?.ChallengeId ?? lastCompletedCh?.ChallengeId;
            DateTimeOffset? lastIssuedUtc = wf.IssuedAtUtc ?? effective.LastCompletedChallengeIssuedAtUtc ?? activeCh?.IssuedAtUtc ?? lastCompletedCh?.IssuedAtUtc;

            LastAuthRequestText = !string.IsNullOrWhiteSpace(lastChallengeId)
                ? (lastIssuedUtc.HasValue
                    ? $"{lastChallengeId} ({lastIssuedUtc.Value.ToLocalTime():HH:mm:ss})"
                    : lastChallengeId)
                : "None";

            var (_, dashCountdown, _) = AuthenticationPrerequisiteEvaluator.FormatChallengeDisplay(
                wf,
                activeCh,
                lastCompletedCh,
                isServiceMode ? wf.State : _authEngine.CurrentState,
                DateTimeOffset.UtcNow);
            ChallengeExpirationText = dashCountdown == "--" ? "No active challenge" : dashCountdown;

            var outcome = wf.LastOutcome ?? (isServiceMode ? null : _authEngine.LastOutcome);
            LastVerificationResultText = outcome is not null
                ? $"{outcome.Status}: {outcome.Message}"
                : "Not Yet Verified";

            _primaryPairedDeviceId = primary?.DeviceId;

            var prereq = AuthenticationPrerequisiteEvaluator.Evaluate(
                snap,
                storeIntegrityOk,
                primary,
                _serviceBridge.HasActiveRemoteAuthentication,
                isRequestInFlight: false,
                effective.OperatingMode);

            CanRequestFingerprint = prereq.RequestCommandEnabled;
            string modeHint = isServiceMode ? "via Background Service IPC" : "via Desktop Relay";
            RequestButtonHint = prereq.RequestCommandEnabled
                ? $"Ready to request cryptographic fingerprint authorization from {primary!.Name} ({primary.DeviceId}) {modeHint}. (Windows unlock integration is not implemented.)"
                : prereq.BlockingReason;
        }
        finally
        {
            Interlocked.Exchange(ref _refreshingGuard, 0);
        }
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
            await _serviceBridge.RequestFingerprintAuthenticationAsync(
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

    private void ApplyEffectiveState(EffectiveRelayState effective, WindowsDeviceIdentityInfo? fallbackIdentity = null)
    {
        var snap = effective.ConnectionSnapshot;
        bool isServiceMode = effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;

        var identity = snap.WindowsIdentity ?? fallbackIdentity;
        if (!string.IsNullOrWhiteSpace(snap.ServerBaseUrl))
        {
            ServerAddressText = snap.ServerBaseUrl;
        }

        ConnectionModeText = effective.OperatingModeLabel;

        // State 1: Server Connected
        ServerConnectedStatus = snap.IsServerReachable
            ? (snap.LastHealth?.IsHealthy == true
                ? $"Online ({snap.LastHealth.Database}/{snap.LastHealth.DatabaseProvider}, v{snap.LastHealth.Version}{(isServiceMode ? " • IPC" : string.Empty)})"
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
            ? (isServiceMode
                ? "Authenticated via Background Service (IPC)"
                : "Authenticated (Desktop PoP + WebSocket)")
            : (snap.IsSessionAuthenticated
                ? "Session Authenticated (Relay Disconnected)"
                : (snap.State == InternetConnectionState.SessionExpired ? "Session Expired" : "Not Authenticated"));

        WebSocketStatusText = isServiceMode
            ? (snap.IsWebSocketAuthenticated
                ? "Connected via Background Service"
                : $"Background Service — {ConnectionsViewModel.FormatInternetState(snap.State)}")
            : ConnectionsViewModel.FormatInternetState(snap.State);

        LastCommunicationText = snap.LastCommunicationUtc.HasValue
            ? snap.LastCommunicationUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
            : "Never";

        ServiceStatusText = isServiceMode
            ? (snap.IsWebSocketAuthenticated
                ? "Connected via Background Service"
                : $"Background Service Mode • {ConnectionsViewModel.FormatInternetState(snap.State)}")
            : (snap.IsWebSocketAuthenticated
                ? "Desktop Mode • Relay Authenticated"
                : (snap.IsServerReachable
                    ? "Desktop Mode • Server Online (WS Offline)"
                    : "Desktop Mode • Service Unavailable"));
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
