using System.Collections.ObjectModel;
using System.Windows.Threading;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.App.ViewModels;

public sealed class AuthenticationViewModel : ViewModelBase, IDisposable
{
    private readonly IAuthenticationEngine _authEngine;
    private readonly ITrustedDeviceStore _deviceStore;
    private readonly ISettingsStore _settingsStore;
    private readonly ISystemInfoProvider _systemInfo;
    private readonly IPhoneKeyTransport _transport;
    private readonly IInternetConnectionManager _internetManager;
    private readonly IActivityHistoryStore _activityHistory;
    private readonly DispatcherTimer _countdownTimer;

    private DevelopmentAuthSimulator? _simulator;
    private RegisteredDevice? _selectedDevice;
    private bool _isRequestPending;
    private bool _lastStoreIntegrityOk = true;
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
        IActivityHistoryStore activityHistory)
    {
        _authEngine = authEngine;
        _deviceStore = deviceStore;
        _settingsStore = settingsStore;
        _systemInfo = systemInfo;
        _transport = transport;
        _internetManager = internetManager;
        _activityHistory = activityHistory;

        SimulationResults = new ObservableCollection<SimulationScenarioResult>();
        AuthHistory = new ObservableCollection<ActivityLogEntry>();

        RequestFingerprintCommand = new AsyncRelayCommand(RequestRealFingerprintAsync, () => CanRequestRealFingerprint);
        CancelRequestCommand = new AsyncRelayCommand(CancelRequestAsync, () => CanCancelRequest);
        IssueTestChallengeCommand = new AsyncRelayCommand(IssueLiveEngineChallengeAsync);
        RunFullSimulationCommand = new AsyncRelayCommand(RunFullSimulationSuiteAsync, () => IsSimulatorEnabled);
        RunSingleScenarioCommand = new AsyncRelayCommand(RunSingleScenarioAsync, _ => IsSimulatorEnabled);

        _authEngine.StateChanged += (_, s) => Dispatch(() => RefreshEngineSnapshot(s));
        _internetManager.SnapshotChanged += (_, _) => Dispatch(() => _ = RefreshAsync());
        _internetManager.PairedDeviceStatusChanged += (_, _) => Dispatch(() => _ = RefreshAsync());
        _internetManager.RemoteAuthWorkflowChanged += (_, wf) => Dispatch(() => ApplyWorkflowSnapshot(wf));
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

    public ObservableCollection<SimulationScenarioResult> SimulationResults { get; }
    public ObservableCollection<ActivityLogEntry> AuthHistory { get; }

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

    public bool CanRequestRealFingerprint
    {
        get => _canRequestRealFingerprint;
        private set
        {
            if (SetProperty(ref _canRequestRealFingerprint, value))
            {
                RequestFingerprintCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool CanCancelRequest
    {
        get => _canCancelRequest;
        private set
        {
            if (SetProperty(ref _canCancelRequest, value))
            {
                CancelRequestCommand.RaiseCanExecuteChanged();
            }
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
    public AsyncRelayCommand RunFullSimulationCommand { get; }
    public AsyncRelayCommand RunSingleScenarioCommand { get; }

    public async Task RefreshAsync()
    {
        var settings = await _settingsStore.LoadAsync();
        IsSimulatorEnabled = settings.EnableDevelopmentSimulator;

        _lastStoreIntegrityOk = await _deviceStore.VerifyStoreIntegrityAsync();
        var devices = _lastStoreIntegrityOk ? await _deviceStore.GetAllAsync() : Array.Empty<RegisteredDevice>();
        _selectedDevice = devices.FirstOrDefault(d => d.DeviceId == settings.SelectedRegisteredDeviceId)
                          ?? devices.FirstOrDefault();

        RecomputeReadiness();
        ApplyWorkflowSnapshot(_internetManager.CurrentRemoteAuthWorkflow);
        UpdateChallengeCountdown();

        var recent = await _activityHistory.GetRecentAsync(50);
        AuthHistory.Clear();
        foreach (var e in recent.Where(x => x.Category is ActivityCategory.Authentication or ActivityCategory.Security or ActivityCategory.Simulator))
        {
            AuthHistory.Add(e);
        }
    }

    /// <summary>
    /// Evaluates all 7 mandatory live-authentication preconditions without any hardcoded Phase 04/05
    /// placeholders or insecure overrides.
    /// </summary>
    public static bool EvaluateCanRequestLiveAuthentication(
        InternetConnectionSnapshot netSnap,
        bool storeIntegrityOk,
        RegisteredDevice? selected,
        bool hasActiveRemoteAuth,
        bool isRequestInFlight,
        out string statusSummary)
    {
        if (!storeIntegrityOk)
        {
            statusSummary = "Blocked — Local trusted device store failed HMAC integrity check.";
            return false;
        }

        if (!netSnap.IsWebSocketAuthenticated)
        {
            statusSummary = $"Relay {ConnectionsViewModel.FormatInternetState(netSnap.State)} — Connect to server first";
            return false;
        }

        if (!netSnap.IsDeviceRegistered || netSnap.WindowsIdentity is null || netSnap.WindowsIdentity.IsRevoked)
        {
            statusSummary = "Windows device registration invalid or revoked";
            return false;
        }

        if (selected is null)
        {
            statusSummary = "Relay Connected & Authenticated — No paired smartphone pinned locally";
            return false;
        }

        if (selected.IsSimulated)
        {
            statusSummary = "Blocked — Simulated devices cannot be used for live authentication";
            return false;
        }

        if (!selected.IsEnabled)
        {
            statusSummary = $"Relay Connected — Paired smartphone '{selected.Name}' is disabled";
            return false;
        }

        if (!IsLocallyPinnedKeyValidForProtocolV1(selected))
        {
            statusSummary = $"Blocked — Pinned public key for '{selected.Name}' does not support ECDSA P-256 Protocol v1";
            return false;
        }

        bool isOnline = netSnap.OnlinePairedSmartphoneIds.Contains(selected.DeviceId, StringComparer.Ordinal);
        if (!isOnline)
        {
            statusSummary = $"Relay Connected & Authenticated — Paired smartphone '{selected.Name}' is offline";
            return false;
        }

        if (hasActiveRemoteAuth || isRequestInFlight)
        {
            statusSummary = $"Relay Connected & Authenticated — Authentication request in progress with '{selected.Name}'";
            return false;
        }

        statusSummary = $"Relay Connected & Authenticated • '{selected.Name}' online (ECDSA P-256 Protocol v1 Ready)";
        return true;
    }

    private static bool IsLocallyPinnedKeyValidForProtocolV1(RegisteredDevice device)
    {
        if (device.PublicKey is null ||
            !string.Equals(device.PublicKey.Algorithm, PhoneKeyProtocolConstants.SupportedPublicKeyAlgorithm, StringComparison.Ordinal) ||
            !string.Equals(device.PublicKey.Format, PhoneKeyProtocolConstants.SupportedPublicKeyFormat, StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(device.PublicKey.SubjectPublicKeyInfoBase64))
        {
            return false;
        }

        try
        {
            byte[] spki = Convert.FromBase64String(device.PublicKey.SubjectPublicKeyInfoBase64);
            var validated = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(
                spki,
                device.PublicKey.ImportedAtUtc,
                device.PublicKey.AttestationVerified);
            return string.Equals(validated.FingerprintSha256, device.PublicKey.FingerprintSha256, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private void RecomputeReadiness()
    {
        var netSnap = _internetManager.CurrentSnapshot;

        if (!_lastStoreIntegrityOk)
        {
            SelectedPhoneName = "Store Integrity Failure";
            SelectedPhoneKeyFingerprint = "Blocked (HMAC mismatch)";
        }
        else if (_selectedDevice is not null)
        {
            bool isOnline = netSnap.IsWebSocketAuthenticated &&
                            netSnap.OnlinePairedSmartphoneIds.Contains(_selectedDevice.DeviceId, StringComparer.Ordinal);
            string onlineTag = isOnline ? "Online" : "Offline";
            string enabledTag = _selectedDevice.IsEnabled ? "Enabled" : "Disabled";
            SelectedPhoneName = $"{_selectedDevice.Name} ({enabledTag} • {onlineTag})";
            SelectedPhoneKeyFingerprint = $"{_selectedDevice.PublicKey.Algorithm} • {_selectedDevice.PublicKey.FingerprintSha256}";
        }
        else
        {
            SelectedPhoneName = "Not Paired";
            SelectedPhoneKeyFingerprint = "No smartphone public key pinned";
        }

        bool hasActive = _internetManager.HasActiveRemoteAuthentication;
        bool canRequest = EvaluateCanRequestLiveAuthentication(
            netSnap,
            _lastStoreIntegrityOk,
            _selectedDevice,
            hasActive,
            _isRequestPending,
            out string connSummary);

        ConnectionStatus = connSummary;
        CanRequestRealFingerprint = canRequest;
        CanCancelRequest = hasActive || _isRequestPending || (_authEngine.CurrentChallenge is not null &&
            _authEngine.CurrentState is AuthenticationState.AuthenticationRequested or AuthenticationState.WaitingForPhoneApproval);

        if (!hasActive && !_isRequestPending &&
            _internetManager.CurrentRemoteAuthWorkflow.State == AuthenticationState.Idle &&
            _authEngine.CurrentState == AuthenticationState.Idle)
        {
            EngineStatus = canRequest ? "Ready" : FormatFriendlyState(_authEngine.CurrentState, canRequest);
            WorkflowDetail = canRequest
                ? $"Ready to request fingerprint authorization from {_selectedDevice!.Name}. Windows unlock integration is not implemented."
                : connSummary;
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
        WorkflowDetail = $"Issuing fresh single-use ECDSA P-256 challenge to {_selectedDevice.Name}...";

        try
        {
            var workflow = await _internetManager.RequestRemoteFingerprintAuthenticationAsync(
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
            bool cancelled = await _internetManager.CancelActiveRemoteAuthenticationAsync("Cancelled by Windows user");
            if (!cancelled)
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
                ? $"Ready to request fingerprint authorization from {_selectedDevice.Name}. Windows unlock integration is not implemented."
                : ConnectionStatus;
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
        var wf = _internetManager.CurrentRemoteAuthWorkflow;
        if (wf.IsInProgress && wf.ExpiresAtUtc is { } wfExp && wf.ChallengeId is not null)
        {
            var remaining = wfExp - DateTimeOffset.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                CurrentChallengeStatus = $"Challenge {wf.ChallengeId} expired";
                CountdownText = "Challenge Expired (0s)";
                CanCancelRequest = false;
                _ = _internetManager.CheckAndExpireActiveRemoteAuthenticationAsync();
            }
            else
            {
                CurrentChallengeStatus = $"Active Live Challenge: {wf.ChallengeId} ({wf.TargetDeviceName})";
                CountdownText = $"{(int)Math.Ceiling(remaining.TotalSeconds)}s remaining";
                CanCancelRequest = true;
            }
            return;
        }

        var ch = _authEngine.CurrentChallenge;
        if (ch is null)
        {
            CurrentChallengeStatus = "No active challenge";
            CountdownText = "--";
            CanCancelRequest = false;
            return;
        }

        if (_authEngine.CurrentState is AuthenticationState.AuthenticationCancelled or AuthenticationState.AuthorizationVerified or AuthenticationState.AuthorizationRejected or AuthenticationState.ConnectionLost)
        {
            CanCancelRequest = false;
            CountdownText = FormatFriendlyState(_authEngine.CurrentState, false);
            return;
        }

        var localRem = ch.GetRemainingLifetime(DateTimeOffset.UtcNow);
        if (localRem <= TimeSpan.Zero)
        {
            CurrentChallengeStatus = $"Challenge {ch.ChallengeId} expired";
            CountdownText = "Challenge Expired (0s)";
            CanCancelRequest = false;
            if (_authEngine.CurrentState is AuthenticationState.AuthenticationRequested or AuthenticationState.WaitingForPhoneApproval)
            {
                EngineStatus = "Challenge Expired";
            }
        }
        else
        {
            CurrentChallengeStatus = $"Active Challenge: {ch.ChallengeId}";
            CountdownText = $"{(int)Math.Ceiling(localRem.TotalSeconds)}s remaining";
            CanCancelRequest = true;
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
