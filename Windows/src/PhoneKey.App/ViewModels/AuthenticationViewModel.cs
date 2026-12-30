using System.Collections.ObjectModel;
using System.Windows.Threading;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.App.ViewModels;

public sealed class AuthenticationViewModel : ViewModelBase, IDisposable
{
    private readonly IAuthenticationEngine _authEngine;
    private readonly ITrustedDeviceStore _deviceStore;
    private readonly ISettingsStore _settingsStore;
    private readonly ISystemInfoProvider _systemInfo;
    private readonly IPhoneKeyTransport _transport;
    private readonly IInternetConnectionManager _internetManager;
    private readonly IDesktopServiceBridge _serviceBridge;
    private readonly IActivityHistoryStore _activityHistory;
    private readonly ILogger<AuthenticationViewModel>? _logger;
    private readonly DispatcherTimer _countdownTimer;

    private DevelopmentAuthSimulator? _simulator;
    private RegisteredDevice? _selectedDevice;
    private bool _isSuppressingSelectionSave;
    private bool _isRequestPending;
    private bool _lastStoreIntegrityOk = true;
    private string? _lastLoggedPrerequisiteSignature;

    private AuthenticationPrerequisiteReport _prerequisiteReport = new();
    private string _selectedPhoneName = "Not Paired";
    private string _selectedPhoneKeyFingerprint = "No smartphone public key pinned";
    private string _engineStatus = "Ready";
    private string _workflowDetail = "Ready to send a live cryptographic fingerprint challenge to an online paired smartphone.";
    private string _currentChallengeStatus = "No active challenge";
    private string _countdownText = "--";
    private string _connectionStatus = "Disconnected from PhoneKey relay";
    private string _lastVerificationResult = "No verification completed yet.";
    private bool _canRequestRealFingerprint;
    private bool _canCancelRequest;
    private bool _isSimulatorEnabled;
    private string _simulatorKeyFingerprint = "Simulator disabled";
    private string _simulatorSummary = "Enable Development Simulator in Settings (or below for testing) to run isolated cryptographic scenarios.";

    public AuthenticationViewModel(
        IAuthenticationEngine authEngine,
        ITrustedDeviceStore deviceStore,
        ISettingsStore settingsStore,
        ISystemInfoProvider systemInfo,
        IPhoneKeyTransport transport,
        IInternetConnectionManager internetManager,
        IDesktopServiceBridge serviceBridge,
        IActivityHistoryStore activityHistory,
        ILogger<AuthenticationViewModel>? logger = null)
    {
        _authEngine = authEngine;
        _deviceStore = deviceStore;
        _settingsStore = settingsStore;
        _systemInfo = systemInfo;
        _transport = transport;
        _internetManager = internetManager;
        _serviceBridge = serviceBridge;
        _activityHistory = activityHistory;
        _logger = logger;

        PinnedSmartphones = new ObservableCollection<RegisteredDevice>();
        SimulationResults = new ObservableCollection<SimulationScenarioResult>();
        AuthHistory = new ObservableCollection<ActivityLogEntry>();

        RequestFingerprintCommand = new AsyncRelayCommand(RequestRealFingerprintAsync, () => CanRequestRealFingerprint);
        CancelRequestCommand = new AsyncRelayCommand(CancelRequestAsync, () => CanCancelRequest);
        IssueTestChallengeCommand = new AsyncRelayCommand(IssueLiveEngineChallengeAsync);
        RefreshPrerequisitesCommand = new AsyncRelayCommand(RefreshLiveStatusAndPrerequisitesAsync);
        RunFullSimulationCommand = new AsyncRelayCommand(RunFullSimulationSuiteAsync, () => IsSimulatorEnabled);
        RunSingleScenarioCommand = new AsyncRelayCommand(RunSingleScenarioAsync, _ => IsSimulatorEnabled);

        _authEngine.StateChanged += (_, s) => Dispatch(() =>
        {
            if (_serviceBridge.CurrentState.OperatingMode == PhoneKeyOperatingMode.DesktopMode)
            {
                RefreshEngineSnapshot(s);
            }
        });
        _serviceBridge.StateChanged += (_, state) => Dispatch(() =>
        {
            ApplyWorkflowSnapshot(state.AuthWorkflow);
            _ = RefreshAsync();
        });
        _internetManager.PairingNotificationReceived += (_, _) => Dispatch(() => _ = RefreshAsync());
        _internetManager.RemoteAuthenticationCompleted += (_, outcome) => Dispatch(() =>
        {
            LastVerificationResult = $"{outcome.Status}: {outcome.Message}";
            RefreshEngineSnapshot(_authEngine.CurrentState);
            RecomputeReadiness();
        });
        _activityHistory.EntryRecorded += (_, entry) =>
        {
            if (entry.Category is ActivityCategory.Authentication or ActivityCategory.Security or ActivityCategory.Simulator or ActivityCategory.Internet or ActivityCategory.Pairing)
            {
                Dispatch(() =>
                {
                    AuthHistory.Insert(0, entry);
                    while (AuthHistory.Count > 50) AuthHistory.RemoveAt(AuthHistory.Count - 1);
                });
            }
        };

        _countdownTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _countdownTimer.Tick += (_, _) => UpdateChallengeCountdown();
        _countdownTimer.Start();
    }

    public ObservableCollection<RegisteredDevice> PinnedSmartphones { get; }
    public ObservableCollection<SimulationScenarioResult> SimulationResults { get; }
    public ObservableCollection<ActivityLogEntry> AuthHistory { get; }

    public RegisteredDevice? SelectedSmartphone
    {
        get => _selectedDevice;
        set
        {
            if (string.Equals(_selectedDevice?.DeviceId, value?.DeviceId, StringComparison.Ordinal) &&
                ReferenceEquals(_selectedDevice, value))
            {
                return;
            }

            _selectedDevice = value;
            OnPropertyChanged();

            if (!_isSuppressingSelectionSave)
            {
                RecomputeReadiness();
                if (value is not null)
                {
                    _ = PersistSelectedDeviceAsync(value.DeviceId);
                }
            }
        }
    }

    public bool HasMultiplePinnedSmartphones => PinnedSmartphones.Count > 1;

    public string SimulationBanner => DevelopmentAuthSimulator.SimulationBanner;
    public string SelectedPhoneName { get => _selectedPhoneName; private set => SetProperty(ref _selectedPhoneName, value); }
    public string SelectedPhoneKeyFingerprint { get => _selectedPhoneKeyFingerprint; private set => SetProperty(ref _selectedPhoneKeyFingerprint, value); }
    public string EngineStatus { get => _engineStatus; private set => SetProperty(ref _engineStatus, value); }
    public string WorkflowDetail { get => _workflowDetail; private set => SetProperty(ref _workflowDetail, value); }
    public string CurrentChallengeStatus { get => _currentChallengeStatus; private set => SetProperty(ref _currentChallengeStatus, value); }
    public string CountdownText { get => _countdownText; private set => SetProperty(ref _countdownText, value); }
    public string ConnectionStatus { get => _connectionStatus; private set => SetProperty(ref _connectionStatus, value); }
    public string LastVerificationResult { get => _lastVerificationResult; private set => SetProperty(ref _lastVerificationResult, value); }
    public string SimulatorKeyFingerprint { get => _simulatorKeyFingerprint; private set => SetProperty(ref _simulatorKeyFingerprint, value); }
    public string SimulatorSummary { get => _simulatorSummary; private set => SetProperty(ref _simulatorSummary, value); }

    public AuthenticationPrerequisiteReport PrerequisiteReport
    {
        get => _prerequisiteReport;
        private set
        {
            if (SetProperty(ref _prerequisiteReport, value))
            {
                OnPropertyChanged(nameof(PrereqBackendAuthenticated));
                OnPropertyChanged(nameof(PrereqWindowsRegistered));
                OnPropertyChanged(nameof(PrereqSmartphoneOnline));
                OnPropertyChanged(nameof(PrereqSmartphoneEnabled));
                OnPropertyChanged(nameof(PrereqPublicKeyPinned));
                OnPropertyChanged(nameof(PrereqBiometricKeyEnrolled));
                OnPropertyChanged(nameof(PrereqProtocolSupported));
                OnPropertyChanged(nameof(PrereqActiveChallenge));
                OnPropertyChanged(nameof(PrereqRequestCommandEnabled));
                OnPropertyChanged(nameof(BlockingReason));
                OnPropertyChanged(nameof(HasBlockingReason));
            }
        }
    }

    public string PrereqBackendAuthenticated => FormatYesNo(PrerequisiteReport.BackendAuthenticated);
    public string PrereqWindowsRegistered => FormatYesNo(PrerequisiteReport.WindowsRegistrationValid);
    public string PrereqSmartphoneOnline => FormatYesNo(PrerequisiteReport.SmartphoneOnline);
    public string PrereqSmartphoneEnabled => FormatYesNo(PrerequisiteReport.SmartphoneEnabled);
    public string PrereqPublicKeyPinned => FormatYesNo(PrerequisiteReport.PublicKeyPinned);
    public string PrereqBiometricKeyEnrolled => FormatYesNo(PrerequisiteReport.BiometricSigningKeyEnrolled);
    public string PrereqProtocolSupported => FormatYesNo(PrerequisiteReport.LiveProtocolSupported);
    public string PrereqActiveChallenge => FormatYesNo(PrerequisiteReport.ActiveChallengeInProgress);
    public string PrereqRequestCommandEnabled => FormatYesNo(PrerequisiteReport.RequestCommandEnabled);
    public string BlockingReason => PrerequisiteReport.BlockingReason;
    public bool HasBlockingReason => !PrerequisiteReport.RequestCommandEnabled;

    public bool CanRequestRealFingerprint
    {
        get => _canRequestRealFingerprint;
        private set
        {
            SetProperty(ref _canRequestRealFingerprint, value);
            // Always notify ICommand listeners so WPF Buttons never remain stale
            RequestFingerprintCommand.RaiseCanExecuteChanged();
        }
    }

    public bool CanCancelRequest
    {
        get => _canCancelRequest;
        private set
        {
            SetProperty(ref _canCancelRequest, value);
            CancelRequestCommand.RaiseCanExecuteChanged();
        }
    }

    public bool IsSimulatorEnabled
    {
        get => _isSimulatorEnabled;
        set
        {
            if (SetProperty(ref _isSimulatorEnabled, value))
            {
                EnsureSimulatorLifecycle();
                RunFullSimulationCommand.RaiseCanExecuteChanged();
                RunSingleScenarioCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public AsyncRelayCommand RequestFingerprintCommand { get; }
    public AsyncRelayCommand CancelRequestCommand { get; }
    public AsyncRelayCommand IssueTestChallengeCommand { get; }
    public AsyncRelayCommand RefreshPrerequisitesCommand { get; }
    public AsyncRelayCommand RunFullSimulationCommand { get; }
    public AsyncRelayCommand RunSingleScenarioCommand { get; }

    private async Task RefreshLiveStatusAndPrerequisitesAsync()
    {
        var effective = await _serviceBridge.RefreshAsync();
        if (effective.OperatingMode == PhoneKeyOperatingMode.DesktopMode &&
            _internetManager.CurrentSnapshot.IsWebSocketAuthenticated)
        {
            try
            {
                await _internetManager.RefreshServerDevicesAsync();
            }
            catch (Exception ex)
            {
                _logger?.LogDebug(ex, "Live server device refresh skipped.");
            }
        }

        await RefreshAsync();
    }

    public async Task RefreshAsync()
    {
        var effective = _serviceBridge.CurrentState;
        bool isServiceMode = effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;

        var settings = (isServiceMode ? await _serviceBridge.GetSettingsAsync() : null)
            ?? await _settingsStore.LoadAsync();
        IsSimulatorEnabled = settings.EnableDevelopmentSimulator;

        IReadOnlyList<RegisteredDevice> devices;
        string? selectedDeviceId = settings.SelectedRegisteredDeviceId;
        if (isServiceMode)
        {
            var ipcDevices = await _serviceBridge.GetDevicesSnapshotAsync();
            if (ipcDevices is not null)
            {
                _lastStoreIntegrityOk = ipcDevices.StoreIntegrityOk;
                devices = ipcDevices.PinnedDevices;
                selectedDeviceId = ipcDevices.SelectedRegisteredDeviceId;
            }
            else
            {
                _lastStoreIntegrityOk = await _deviceStore.VerifyStoreIntegrityAsync();
                devices = _lastStoreIntegrityOk ? await _deviceStore.GetAllAsync() : Array.Empty<RegisteredDevice>();
            }
        }
        else
        {
            _lastStoreIntegrityOk = await _deviceStore.VerifyStoreIntegrityAsync();
            devices = _lastStoreIntegrityOk ? await _deviceStore.GetAllAsync() : Array.Empty<RegisteredDevice>();
        }

        var netSnap = effective.ConnectionSnapshot;

        var chosen = AuthenticationPrerequisiteEvaluator.SelectBestSmartphone(
            devices,
            selectedDeviceId,
            netSnap.OnlinePairedSmartphoneIds);

        _isSuppressingSelectionSave = true;
        try
        {
            PinnedSmartphones.Clear();
            foreach (var d in devices)
            {
                PinnedSmartphones.Add(d);
            }
            OnPropertyChanged(nameof(HasMultiplePinnedSmartphones));
            _selectedDevice = chosen;
            OnPropertyChanged(nameof(SelectedSmartphone));
        }
        finally
        {
            _isSuppressingSelectionSave = false;
        }

        RecomputeReadiness();
        ApplyWorkflowSnapshot(effective.AuthWorkflow);
        UpdateChallengeCountdown();

        var recent = (isServiceMode ? await _serviceBridge.GetActivityHistoryAsync(50) : null)
            ?? await _activityHistory.GetRecentAsync(50);
        AuthHistory.Clear();
        foreach (var e in recent.Where(x => x.Category is ActivityCategory.Authentication or ActivityCategory.Security or ActivityCategory.Simulator))
        {
            AuthHistory.Add(e);
        }
    }

    public static bool EvaluateCanRequestLiveAuthentication(
        InternetConnectionSnapshot netSnap,
        bool storeIntegrityOk,
        RegisteredDevice? selected,
        bool hasActiveRemoteAuth,
        bool isRequestInFlight,
        out string statusSummary)
    {
        var report = AuthenticationPrerequisiteEvaluator.Evaluate(
            netSnap, storeIntegrityOk, selected, hasActiveRemoteAuth, isRequestInFlight);
        statusSummary = report.ConnectionSummary;
        return report.RequestCommandEnabled;
    }

    private void RecomputeReadiness()
    {
        var effective = _serviceBridge.CurrentState;
        var netSnap = effective.ConnectionSnapshot;
        bool hasActive = _serviceBridge.HasActiveRemoteAuthentication;
        bool isServiceMode = effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;

        var report = AuthenticationPrerequisiteEvaluator.Evaluate(
            netSnap,
            _lastStoreIntegrityOk,
            _selectedDevice,
            hasActive,
            _isRequestPending,
            effective.OperatingMode);

        PrerequisiteReport = report;

        if (!_lastStoreIntegrityOk)
        {
            SelectedPhoneName = "Store Integrity Failure";
            SelectedPhoneKeyFingerprint = "Blocked (HMAC mismatch)";
        }
        else if (_selectedDevice is not null)
        {
            string onlineTag = report.SmartphoneOnline ? "Online" : "Offline";
            string enabledTag = _selectedDevice.IsEnabled ? "Enabled" : "Disabled";
            SelectedPhoneName = $"{_selectedDevice.Name} [{_selectedDevice.DeviceId}] ({enabledTag} • {onlineTag})";
            SelectedPhoneKeyFingerprint = $"{_selectedDevice.PublicKey.Algorithm} • {_selectedDevice.PublicKey.FingerprintSha256}";
        }
        else
        {
            SelectedPhoneName = "Not Paired";
            SelectedPhoneKeyFingerprint = "No smartphone public key pinned";
        }

        ConnectionStatus = report.ConnectionSummary;
        CanRequestRealFingerprint = report.RequestCommandEnabled;
        CanCancelRequest = hasActive || _isRequestPending || (!isServiceMode && _authEngine.CurrentChallenge is not null &&
            _authEngine.CurrentState is AuthenticationState.AuthenticationRequested or AuthenticationState.WaitingForPhoneApproval);

        if (!hasActive && !_isRequestPending &&
            effective.AuthWorkflow.State == AuthenticationState.Idle &&
            (isServiceMode || _authEngine.CurrentState == AuthenticationState.Idle))
        {
            EngineStatus = report.RequestCommandEnabled ? "Ready" : FormatFriendlyState(_authEngine.CurrentState, false);
            string routeNote = isServiceMode ? "via Background Service IPC" : "via Desktop Relay";
            WorkflowDetail = report.RequestCommandEnabled && _selectedDevice is not null
                ? $"Ready to request fingerprint authorization from {_selectedDevice.Name} ({_selectedDevice.DeviceId}) {routeNote}. Windows unlock integration is not implemented."
                : report.BlockingReason;
        }

        LogPrerequisiteDiagnosticsIfChanged(report, effective.OperatingMode);
    }

    private void LogPrerequisiteDiagnosticsIfChanged(AuthenticationPrerequisiteReport r, PhoneKeyOperatingMode mode)
    {
        string sig =
            $"Mode={mode}|BackendAuth={r.BackendAuthenticated}|WinReg={r.WindowsRegistrationValid}|StoreOk={r.TrustedStoreIntegrityVerified}|" +
            $"Device={r.SelectedDeviceId ?? "none"}|Online={r.SmartphoneOnline}|Enabled={r.SmartphoneEnabled}|" +
            $"KeyPinned={r.PublicKeyPinned}|BioKey={r.BiometricSigningKeyEnrolled}|Proto={r.LiveProtocolSupported}|" +
            $"ActiveChallenge={r.ActiveChallengeInProgress}|CmdEnabled={r.RequestCommandEnabled}|Reason={r.BlockingReason}";

        if (string.Equals(_lastLoggedPrerequisiteSignature, sig, StringComparison.Ordinal))
        {
            return;
        }

        _lastLoggedPrerequisiteSignature = sig;
        _logger?.LogInformation("Live Fingerprint Auth Prerequisites: {Diagnostics}", sig);
    }

    private async Task PersistSelectedDeviceAsync(string deviceId)
    {
        try
        {
            if (_serviceBridge.CurrentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
            {
                await _serviceBridge.SelectPrimaryDeviceAsync(deviceId);
                return;
            }

            var settings = await _settingsStore.LoadAsync();
            if (!string.Equals(settings.SelectedRegisteredDeviceId, deviceId, StringComparison.Ordinal))
            {
                settings.SelectedRegisteredDeviceId = deviceId;
                await _settingsStore.SaveAsync(settings);
            }
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Unable to persist selected smartphone '{DeviceId}'.", deviceId);
        }
    }

    private async Task RequestRealFingerprintAsync()
    {
        if (_selectedDevice is null)
        {
            LastVerificationResult = "No paired smartphone available.";
            return;
        }

        _isRequestPending = true;
        CanRequestRealFingerprint = false;
        EngineStatus = "Request Sent";
        WorkflowDetail = $"Issuing fresh single-use ECDSA P-256 challenge to {_selectedDevice.Name} ({_selectedDevice.DeviceId})...";

        try
        {
            var workflow = await _serviceBridge.RequestFingerprintAuthenticationAsync(
                _selectedDevice.DeviceId,
                AuthenticationPurpose.WorkstationUnlock);

            ApplyWorkflowSnapshot(workflow);
        }
        catch (Exception ex)
        {
            EngineStatus = "Authentication Rejected";
            WorkflowDetail = ex.Message;
            LastVerificationResult = $"Request Blocked: {ex.Message}";
        }
        finally
        {
            _isRequestPending = false;
            RecomputeReadiness();
            UpdateChallengeCountdown();
        }
    }

    private async Task IssueLiveEngineChallengeAsync()
    {
        try
        {
            var sys = _systemInfo.GetSystemInfo();
            var settings = await _settingsStore.LoadAsync();
            var devices = await _deviceStore.GetAllAsync();
            string targetId = _selectedDevice?.DeviceId ?? devices.FirstOrDefault()?.DeviceId ?? "unregistered_preview_target";

            var challenge = await _authEngine.IssueChallengeAsync(
                sys.LaptopDeviceId,
                targetId,
                AuthenticationPurpose.SessionVerification,
                TimeSpan.FromSeconds(settings.ChallengeTimeoutSeconds));

            CurrentChallengeStatus = $"Local Preview Challenge: {challenge.ChallengeId} (32-byte CSPRNG nonce; not transmitted)";
            CanCancelRequest = true;
            UpdateChallengeCountdown();
        }
        catch (Exception ex)
        {
            LastVerificationResult = ex.Message;
        }
    }

    private async Task CancelRequestAsync()
    {
        try
        {
            bool cancelled = await _serviceBridge.CancelActiveAuthenticationAsync("Cancelled by Windows user");
            if (!cancelled && _serviceBridge.CurrentState.OperatingMode == PhoneKeyOperatingMode.DesktopMode)
            {
                _authEngine.CancelActiveAuthentication();
            }

            CanCancelRequest = false;
            EngineStatus = "Cancelled";
            CurrentChallengeStatus = "Active challenge cancelled.";
            CountdownText = "Cancelled";
            WorkflowDetail = "Authentication request cancelled on Windows and smartphone notified.";
        }
        finally
        {
            RecomputeReadiness();
        }
    }

    private void ApplyWorkflowSnapshot(RemoteAuthWorkflowSnapshot wf)
    {
        if (wf.State != AuthenticationState.Idle)
        {
            EngineStatus = wf.StatusTitle;
            WorkflowDetail = wf.StatusDetail;
        }
        else
        {
            EngineStatus = CanRequestRealFingerprint ? "Ready" : "Idle";
            WorkflowDetail = CanRequestRealFingerprint && _selectedDevice is not null
                ? $"Ready to request fingerprint authorization from {_selectedDevice.Name} ({_selectedDevice.DeviceId}). Windows unlock integration is not implemented."
                : PrerequisiteReport.BlockingReason;
        }

        if (wf.LastOutcome is { } outcome)
        {
            LastVerificationResult = $"{outcome.Status}: {outcome.Message}";
        }
        else if (wf.State is AuthenticationState.AuthenticationCancelled or AuthenticationState.AuthenticationExpired or AuthenticationState.ConnectionLost or AuthenticationState.DeviceUnavailable or AuthenticationState.Error)
        {
            LastVerificationResult = $"{wf.StatusTitle}: {wf.StatusDetail}";
        }

        RecomputeReadiness();
        UpdateChallengeCountdown();
    }

    private async Task RunFullSimulationSuiteAsync()
    {
        if (!IsSimulatorEnabled) return;
        EnsureSimulatorLifecycle();

        var sys = _systemInfo.GetSystemInfo();
        var results = await _simulator!.RunFullSuiteAsync(sys.LaptopDeviceId);

        SimulationResults.Clear();
        foreach (var r in results)
        {
            SimulationResults.Add(r);
        }

        int passed = results.Count(r => r.PassedExpectation);
        SimulatorSummary = $"{DevelopmentAuthSimulator.SimulationBanner} — {passed}/{results.Count} scenarios matched expected cryptographic security behavior.";
        LastVerificationResult = SimulatorSummary;
    }

    private async Task RunSingleScenarioAsync(object? parameter)
    {
        if (!IsSimulatorEnabled || parameter is not string key) return;
        EnsureSimulatorLifecycle();

        string laptopId = _systemInfo.GetSystemInfo().LaptopDeviceId;
        SimulationScenarioResult result = key switch
        {
            "Valid" => await _simulator!.RunValidSignatureAsync(laptopId),
            "Invalid" => await _simulator!.RunInvalidSignatureAsync(laptopId),
            "WrongKey" => await _simulator!.RunWrongPublicKeyAsync(laptopId),
            "Expired" => await _simulator!.RunExpiredChallengeAsync(laptopId),
            "Reused" => await _simulator!.RunReusedChallengeAsync(laptopId),
            "UnknownDevice" => await _simulator!.RunUnknownDeviceAsync(laptopId),
            "DisabledDevice" => await _simulator!.RunDisabledDeviceAsync(laptopId),
            "ModifiedChallenge" => await _simulator!.RunModifiedChallengeAsync(laptopId),
            "Malformed" => await _simulator!.RunMalformedResponseAsync(laptopId),
            "UnsupportedProtocol" => await _simulator!.RunUnsupportedProtocolAsync(laptopId),
            "Timeout" => await _simulator!.RunConnectionTimeoutAsync(laptopId),
            "Cancelled" => await _simulator!.RunCancelledRequestAsync(laptopId),
            _ => await _simulator!.RunValidSignatureAsync(laptopId)
        };

        SimulationResults.Insert(0, result);
        SimulatorSummary = $"{DevelopmentAuthSimulator.SimulationBanner} — [{(result.PassedExpectation ? "PASS" : "FAIL")}] {result.ScenarioName}: {result.Summary}";
        LastVerificationResult = SimulatorSummary;
    }

    private void EnsureSimulatorLifecycle()
    {
        if (IsSimulatorEnabled)
        {
            _simulator ??= new DevelopmentAuthSimulator(_activityHistory);
            SimulatorKeyFingerprint = _simulator.SimulatedPublicKeyFingerprint;
            SimulatorSummary = $"{DevelopmentAuthSimulator.SimulationBanner} — Ephemeral isolated ECDSA P-256 key ready.";
        }
        else
        {
            _simulator?.Dispose();
            _simulator = null;
            SimulatorKeyFingerprint = "Simulator disabled";
            SimulatorSummary = "Development simulator is disabled (production default). Enable it in Settings to test isolated cryptographic scenarios.";
        }
    }

    private void RefreshEngineSnapshot(AuthenticationState state)
    {
        EngineStatus = FormatFriendlyState(state, CanRequestRealFingerprint);
        if (_authEngine.LastOutcome is { } outcome)
        {
            LastVerificationResult = $"{outcome.Status}: {outcome.Message}";
        }
        RecomputeReadiness();
    }

    private static string FormatYesNo(bool value) => value ? "Yes" : "No";

    private static string FormatFriendlyState(AuthenticationState state, bool readyForRequest) => state switch
    {
        AuthenticationState.Idle => readyForRequest ? "Ready" : "Idle",
        AuthenticationState.DeviceUnavailable => "Smartphone Offline / Unavailable",
        AuthenticationState.AuthenticationRequested => "Request Sent",
        AuthenticationState.WaitingForPhoneApproval => "Fingerprint Required — Waiting for Signed Response",
        AuthenticationState.VerifyingSignature => "Verifying Signature",
        AuthenticationState.AuthorizationVerified => "Authentication Verified",
        AuthenticationState.AuthorizationRejected => "Authentication Rejected",
        AuthenticationState.AuthenticationCancelled => "Cancelled",
        AuthenticationState.AuthenticationExpired => "Challenge Expired",
        AuthenticationState.ConnectionLost => "Connection Lost",
        AuthenticationState.Error => "Error",
        _ => state.ToString()
    };

    private void UpdateChallengeCountdown()
    {
        var effective = _serviceBridge.CurrentState;
        var wf = effective.AuthWorkflow;
        bool isServiceMode = effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;
        var now = DateTimeOffset.UtcNow;

        if (wf.IsInProgress && wf.ExpiresAtUtc is { } wfExp && wfExp <= now)
        {
            _ = _serviceBridge.CheckAndExpireActiveAuthenticationAsync();
        }

        var (challengeStatus, countdown, canCancel) = AuthenticationPrerequisiteEvaluator.FormatChallengeDisplay(
            wf,
            isServiceMode ? null : _authEngine.CurrentChallenge,
            isServiceMode ? null : _authEngine.LastCompletedChallenge,
            isServiceMode ? wf.State : _authEngine.CurrentState,
            now);

        CurrentChallengeStatus = challengeStatus;
        CountdownText = countdown;
        CanCancelRequest = canCancel;

        if (!canCancel &&
            !isServiceMode &&
            _authEngine.CurrentChallenge is null &&
            _authEngine.CurrentState is AuthenticationState.AuthenticationRequested or AuthenticationState.WaitingForPhoneApproval)
        {
            EngineStatus = "Challenge Expired";
        }
    }

    private static void Dispatch(Action action)
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess()) action();
        else dispatcher.Invoke(action);
    }

    public void Dispose()
    {
        _countdownTimer.Stop();
        _simulator?.Dispose();
    }
}
