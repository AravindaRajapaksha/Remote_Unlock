using System.Collections.ObjectModel;
using System.Windows.Threading;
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
    private readonly IActivityHistoryStore _activityHistory;
    private readonly DispatcherTimer _countdownTimer;

    private DevelopmentAuthSimulator? _simulator;

    private string _selectedPhoneName = "Not Registered";
    private string _engineStatus = "Idle";
    private string _currentChallengeStatus = "No active challenge";
    private string _countdownText = "--";
    private string _connectionStatus = "Disconnected (Android Phase 02 BLE GATT pending)";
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
        CancelRequestCommand = new RelayCommand(CancelRequest, () => CanCancelRequest);
        IssueTestChallengeCommand = new AsyncRelayCommand(IssueLiveEngineChallengeAsync);
        RunFullSimulationCommand = new AsyncRelayCommand(RunFullSimulationSuiteAsync, () => IsSimulatorEnabled);
        RunSingleScenarioCommand = new AsyncRelayCommand(RunSingleScenarioAsync, _ => IsSimulatorEnabled);

        _authEngine.StateChanged += (_, s) => Dispatch(() => RefreshEngineSnapshot(s));
        _internetManager.SnapshotChanged += (_, _) => Dispatch(() => _ = RefreshAsync());
        _internetManager.RemoteAuthenticationCompleted += (_, outcome) => Dispatch(() =>
        {
            LastVerificationResult = $"{outcome.Status}: {outcome.Message}";
            RefreshEngineSnapshot(_authEngine.CurrentState);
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
    public string EngineStatus { get => _engineStatus; private set => SetProperty(ref _engineStatus, value); }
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
    public RelayCommand CancelRequestCommand { get; }
    public AsyncRelayCommand IssueTestChallengeCommand { get; }
    public AsyncRelayCommand RunFullSimulationCommand { get; }
    public AsyncRelayCommand RunSingleScenarioCommand { get; }

    public async Task RefreshAsync()
    {
        var settings = await _settingsStore.LoadAsync();
        IsSimulatorEnabled = settings.EnableDevelopmentSimulator;

        bool storeOk = await _deviceStore.VerifyStoreIntegrityAsync();
        var devices = storeOk ? await _deviceStore.GetAllAsync() : Array.Empty<RegisteredDevice>();
        var selected = devices.FirstOrDefault(d => d.DeviceId == settings.SelectedRegisteredDeviceId)
                       ?? devices.FirstOrDefault();

        var netSnap = _internetManager.CurrentSnapshot;
        SelectedPhoneName = selected is not null
            ? $"{selected.Name} ({(selected.IsEnabled ? "Enabled" : "Disabled")})"
            : "Not Paired";

        ConnectionStatus = netSnap.IsWebSocketAuthenticated
            ? $"Relay Connected & Authenticated ({netSnap.OnlinePairedSmartphoneIds.Count} paired smartphone online; Android Phase 05 pending)"
            : $"Relay {ConnectionsViewModel.FormatInternetState(netSnap.State)} — Android Phase 05 integration pending";

        CanRequestRealFingerprint = selected is { IsEnabled: true, ConnectionState: DeviceConnectionState.Connected }
                                    && _transport.IsProtocolSupportedByPeer;

        RefreshEngineSnapshot(_authEngine.CurrentState);
        UpdateChallengeCountdown();

        var recent = await _activityHistory.GetRecentAsync(50);
        AuthHistory.Clear();
        foreach (var e in recent.Where(x => x.Category is ActivityCategory.Authentication or ActivityCategory.Security or ActivityCategory.Simulator))
        {
            AuthHistory.Add(e);
        }
    }

    private async Task RequestRealFingerprintAsync()
    {
        var sys = _systemInfo.GetSystemInfo();
        var settings = await _settingsStore.LoadAsync();
        var devices = await _deviceStore.GetAllAsync();
        var target = devices.FirstOrDefault(d => d.DeviceId == settings.SelectedRegisteredDeviceId) ?? devices.FirstOrDefault();
        if (target is null)
        {
            LastVerificationResult = "No registered smartphone available.";
            return;
        }

        var outcome = await _authEngine.ExecuteTransportAuthenticationAsync(
            sys.LaptopDeviceId,
            target,
            AuthenticationPurpose.WorkstationUnlock,
            TimeSpan.FromSeconds(settings.ChallengeTimeoutSeconds));

        LastVerificationResult = $"{outcome.Status}: {outcome.Message}";
        UpdateChallengeCountdown();
    }

    private async Task IssueLiveEngineChallengeAsync()
    {
        try
        {
            var sys = _systemInfo.GetSystemInfo();
            var settings = await _settingsStore.LoadAsync();
            var devices = await _deviceStore.GetAllAsync();
            string targetId = devices.FirstOrDefault()?.DeviceId ?? "unregistered_preview_target";

            var challenge = await _authEngine.IssueChallengeAsync(
                sys.LaptopDeviceId,
                targetId,
                AuthenticationPurpose.SessionVerification,
                TimeSpan.FromSeconds(settings.ChallengeTimeoutSeconds));

            CurrentChallengeStatus = $"Active Challenge: {challenge.ChallengeId} (32-byte CSPRNG nonce)";
            CanCancelRequest = true;
            UpdateChallengeCountdown();
        }
        catch (Exception ex)
        {
            LastVerificationResult = ex.Message;
        }
    }

    private void CancelRequest()
    {
        if (_authEngine.CancelActiveAuthentication())
        {
            CanCancelRequest = false;
            CurrentChallengeStatus = "Active challenge cancelled.";
            CountdownText = "Cancelled";
            RefreshEngineSnapshot(_authEngine.CurrentState);
        }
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
            SimulatorSummary = "Development simulator is disabled (production default). Enable it in Settings to test cryptographic scenarios.";
        }
    }

    private void RefreshEngineSnapshot(AuthenticationState state)
    {
        EngineStatus = state.ToString();
        if (_authEngine.LastOutcome is { } outcome)
        {
            LastVerificationResult = $"{outcome.Status}: {outcome.Message}";
        }
    }

    private void UpdateChallengeCountdown()
    {
        var ch = _authEngine.CurrentChallenge;
        if (ch is null)
        {
            CurrentChallengeStatus = "No active challenge";
            CountdownText = "--";
            CanCancelRequest = false;
            return;
        }

        if (_authEngine.CurrentState is AuthenticationState.AuthenticationCancelled or AuthenticationState.AuthorizationVerified or AuthenticationState.AuthorizationRejected)
        {
            CanCancelRequest = false;
            CountdownText = _authEngine.CurrentState.ToString();
            return;
        }

        var remaining = ch.GetRemainingLifetime(DateTimeOffset.UtcNow);
        if (remaining <= TimeSpan.Zero)
        {
            CurrentChallengeStatus = $"Challenge {ch.ChallengeId} expired";
            CountdownText = "Expired (0s)";
            CanCancelRequest = false;
            if (_authEngine.CurrentState == AuthenticationState.AuthenticationRequested)
            {
                EngineStatus = nameof(AuthenticationState.AuthenticationExpired);
            }
        }
        else
        {
            CurrentChallengeStatus = $"Active Challenge: {ch.ChallengeId}";
            CountdownText = $"{(int)Math.Ceiling(remaining.TotalSeconds)}s remaining";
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
