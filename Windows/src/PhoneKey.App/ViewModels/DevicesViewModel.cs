using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using QRCoder;

namespace PhoneKey.App.ViewModels;

/// <summary>
/// Manages paired/trusted smartphones (locally HMAC-pinned public keys synced with the PhoneKey
/// backend server) and interactive short-lived QR-code pairing sessions with explicit user approval.
/// </summary>
public sealed class DevicesViewModel : ViewModelBase, IDisposable
{
    private readonly DeviceRegistrationService _registrationService;
    private readonly ITrustedDeviceStore _store;
    private readonly IInternetConnectionManager _internetManager;
    private readonly IDesktopServiceBridge _serviceBridge;
    private readonly IInternetPairingService _internetPairingService;
    private readonly Action _onDevicesChanged;
    private readonly DispatcherTimer _pairingCountdownTimer;

    private DeviceListItem? _selectedDevice;
    private string _statusMessage = string.Empty;
    private bool _hasError;
    private bool _showManualRegistrationForm;
    private string _newDeviceId = string.Empty;
    private string _newDeviceName = string.Empty;
    private string _newDeviceBluetoothAddress = string.Empty;
    private string _newPublicKeySpkiBase64 = string.Empty;
    private string _renameInput = string.Empty;
    private string _inspectedKeySummary = "Select a registered smartphone to inspect its validated X.509 ECDSA P-256 public key.";

    // QR Pairing UI state
    private PairingSessionInfo? _activePairingSession;
    private BitmapImage? _qrCodeImage;
    private string _pairingStatusText = "Connect to the PhoneKey server and click 'Create QR Pairing Session' to pair a smartphone.";
    private string _pairingCountdownText = "--";
    private IncomingPairingClaim? _pendingClaim;
    private string _pendingClaimDetails = string.Empty;

    public sealed class DeviceListItem
    {
        public required string DeviceId { get; init; }
        public required string Name { get; init; }
        public required string DeviceType { get; init; }
        public required DateTimeOffset RegisteredAtUtc { get; init; }
        public DateTimeOffset? LastVerifiedAuthUtc { get; init; }
        public bool IsEnabled { get; init; }
        public bool IsRevoked { get; init; }
        public bool IsOnline { get; init; }
        public bool IsLocallyPinned { get; init; }
        public required string PublicKeyFingerprint { get; init; }
        public string? PublicKeyAlgorithm { get; init; }
        public string? PublicKeyFormat { get; init; }
        public bool AttestationVerified { get; init; }
        public string? BluetoothAddress { get; init; }

        public string OnlineStatusLabel => IsRevoked
            ? "Revoked"
            : (IsOnline ? "Online" : (IsLocallyPinned ? "Offline (Pinned)" : "Offline (Server)"));

        public string TrustSourceLabel => IsLocallyPinned ? "Pinned Locally (HMAC)" : "Server Only (Unpinned)";
    }

    public DevicesViewModel(
        DeviceRegistrationService registrationService,
        ITrustedDeviceStore store,
        IInternetConnectionManager internetManager,
        IDesktopServiceBridge serviceBridge,
        IInternetPairingService internetPairingService,
        Action onDevicesChanged)
    {
        _registrationService = registrationService;
        _store = store;
        _internetManager = internetManager;
        _serviceBridge = serviceBridge;
        _internetPairingService = internetPairingService;
        _onDevicesChanged = onDevicesChanged;

        Devices = new ObservableCollection<DeviceListItem>();

        RefreshCommand = new AsyncRelayCommand(LoadDevicesAsync);
        CreatePairingSessionCommand = new AsyncRelayCommand(CreatePairingSessionAsync);
        CancelPairingSessionCommand = new AsyncRelayCommand(CancelPairingSessionAsync, () => HasActivePairingSession);
        ApprovePairingClaimCommand = new AsyncRelayCommand(ApprovePendingClaimAsync, () => HasPendingClaim);
        RejectPairingClaimCommand = new RelayCommand(RejectPendingClaim, () => HasPendingClaim);

        ToggleManualFormCommand = new RelayCommand(() => ShowManualRegistrationForm = !ShowManualRegistrationForm);
        RegisterPublicKeyCommand = new AsyncRelayCommand(RegisterManualPublicKeyAsync);
        RenameDeviceCommand = new AsyncRelayCommand(RenameSelectedDeviceAsync, () => SelectedDevice is not null && !SelectedDevice.IsRevoked);
        ToggleEnabledCommand = new AsyncRelayCommand(ToggleSelectedEnabledAsync, () => SelectedDevice is not null && !SelectedDevice.IsRevoked);
        RemoveDeviceCommand = new AsyncRelayCommand(RevokeAndRemoveSelectedDeviceAsync, () => SelectedDevice is not null);

        _internetPairingService.PairingClaimReceived += (_, claim) => Dispatch(() => ApplyPendingClaim(claim));
        _internetPairingService.ActiveSessionChanged += (_, session) => Dispatch(() => ApplyPairingSession(session));
        _internetManager.PairedDeviceStatusChanged += (_, _) => Dispatch(() => _ = LoadDevicesAsync());
        _serviceBridge.StateChanged += (_, _) => Dispatch(() => _ = LoadDevicesAsync());

        _pairingCountdownTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _pairingCountdownTimer.Tick += (_, _) => UpdatePairingCountdown();
        _pairingCountdownTimer.Start();
    }

    public ObservableCollection<DeviceListItem> Devices { get; }

    public string AndroidIntegrationNotice =>
        "PhoneKey Android Internet, Keystore biometric signing, and QR-code pairing are active. Generate a short-lived QR code below, scan it in PhoneKey Android, and explicitly approve the smartphone to pin its ECDSA P-256 public key locally.";

    public DeviceListItem? SelectedDevice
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

    // QR Pairing properties
    public bool HasActivePairingSession => _activePairingSession is not null;
    public string ActivePairingId => _activePairingSession?.PairingId ?? "--";
    public BitmapImage? QrCodeImage { get => _qrCodeImage; private set => SetProperty(ref _qrCodeImage, value); }
    public string PairingStatusText { get => _pairingStatusText; private set => SetProperty(ref _pairingStatusText, value); }
    public string PairingCountdownText { get => _pairingCountdownText; private set => SetProperty(ref _pairingCountdownText, value); }
    public bool HasPendingClaim => _pendingClaim is not null;
    public string PendingClaimDetails { get => _pendingClaimDetails; private set => SetProperty(ref _pendingClaimDetails, value); }

    public AsyncRelayCommand RefreshCommand { get; }
    public AsyncRelayCommand CreatePairingSessionCommand { get; }
    public AsyncRelayCommand CancelPairingSessionCommand { get; }
    public AsyncRelayCommand ApprovePairingClaimCommand { get; }
    public RelayCommand RejectPairingClaimCommand { get; }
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
                StatusMessage = "CRITICAL: Local trusted device store HMAC integrity verification failed (fail-closed).";
                Devices.Clear();
                OnPropertyChanged(nameof(HasNoDevices));
                return;
            }

            var localDevices = await _registrationService.GetRegisteredDevicesAsync();
            var serverMap = new Dictionary<string, ServerDeviceSummary>(StringComparer.Ordinal);
            var effective = _serviceBridge.CurrentState;
            var effectiveSnap = effective.ConnectionSnapshot;
            bool isServiceMode = effective.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode;
            bool syncedFromServer = false;

            if (!isServiceMode && _internetManager.CurrentSnapshot.IsSessionAuthenticated)
            {
                try
                {
                    var remoteDevices = await _internetManager.RefreshServerDevicesAsync();
                    foreach (var rd in remoteDevices.Where(d => string.Equals(d.DeviceType, "ANDROID", StringComparison.OrdinalIgnoreCase)))
                    {
                        serverMap[rd.DeviceId] = rd;
                    }
                    syncedFromServer = true;
                }
                catch
                {
                    // Fall back cleanly to local HMAC store when offline
                }
            }

            string? selectedId = SelectedDevice?.DeviceId;
            var merged = new List<DeviceListItem>();

            foreach (var local in localDevices)
            {
                serverMap.TryGetValue(local.DeviceId, out var remote);
                bool isOnlineFromAuthoritativeState = remote?.IsOnline
                    ?? effectiveSnap.OnlinePairedSmartphoneIds.Contains(local.DeviceId, StringComparer.Ordinal);
                merged.Add(new DeviceListItem
                {
                    DeviceId = local.DeviceId,
                    Name = local.Name,
                    DeviceType = "ANDROID",
                    RegisteredAtUtc = local.RegisteredAtUtc,
                    LastVerifiedAuthUtc = local.LastVerifiedAuthUtc,
                    IsEnabled = local.IsEnabled && (remote?.IsEnabled ?? true),
                    IsRevoked = remote?.IsRevoked ?? false,
                    IsOnline = isOnlineFromAuthoritativeState,
                    IsLocallyPinned = true,
                    PublicKeyFingerprint = local.PublicKey.FingerprintSha256,
                    PublicKeyAlgorithm = local.PublicKey.Algorithm,
                    PublicKeyFormat = local.PublicKey.Format,
                    AttestationVerified = local.PublicKey.AttestationVerified,
                    BluetoothAddress = local.BluetoothAddress
                });
                serverMap.Remove(local.DeviceId);
            }

            // Show server-known owner Android devices not yet pinned locally (never auto-trusted!)
            foreach (var remote in serverMap.Values)
            {
                merged.Add(new DeviceListItem
                {
                    DeviceId = remote.DeviceId,
                    Name = remote.DisplayName,
                    DeviceType = remote.DeviceType,
                    RegisteredAtUtc = remote.RegisteredAtUtc,
                    LastVerifiedAuthUtc = null,
                    IsEnabled = remote.IsEnabled,
                    IsRevoked = remote.IsRevoked,
                    IsOnline = remote.IsOnline,
                    IsLocallyPinned = false,
                    PublicKeyFingerprint = remote.PublicKeyFingerprint,
                    PublicKeyAlgorithm = remote.PublicKeyAlgorithm,
                    PublicKeyFormat = remote.PublicKeyFormat,
                    AttestationVerified = false
                });
            }

            Devices.Clear();
            foreach (var item in merged)
            {
                Devices.Add(item);
            }

            SelectedDevice = Devices.FirstOrDefault(d => d.DeviceId == selectedId) ?? Devices.FirstOrDefault();
            OnPropertyChanged(nameof(HasNoDevices));
            HasError = false;
            string syncSource = isServiceMode
                ? (effectiveSnap.IsWebSocketAuthenticated ? "synced via Background Service IPC" : "local HMAC store • Background Service offline")
                : (syncedFromServer ? "synced with backend server" : "local HMAC store");
            StatusMessage = Devices.Count == 0
                ? (syncedFromServer
                    ? "No smartphones paired yet (Status: Not Paired). Create a QR pairing session below and scan it with PhoneKey Android."
                    : "No smartphones registered locally. Local HMAC store integrity verified.")
                : $"Loaded {Devices.Count} smartphone record(s) ({syncSource}).";
        }
        catch (Exception ex)
        {
            HasError = true;
            StatusMessage = $"Unable to load devices: {ex.Message}";
        }
    }

    private async Task CreatePairingSessionAsync()
    {
        try
        {
            if (_serviceBridge.CurrentState.OperatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
            {
                HasError = false;
                PairingStatusText = "Background Service Mode is active (PhoneKey.Service owns the relay WebSocket). Stop PhoneKey.Service temporarily if you need to pair a new smartphone via Desktop QR pairing.";
                StatusMessage = PairingStatusText;
                return;
            }

            if (!_internetManager.CurrentSnapshot.IsWebSocketAuthenticated)
            {
                var snap = await _internetManager.ConnectAsync();
                if (!snap.IsWebSocketAuthenticated)
                {
                    HasError = true;
                    PairingStatusText = $"Connect to the PhoneKey server first: {snap.StatusMessage}";
                    StatusMessage = PairingStatusText;
                    return;
                }
            }

            var session = await _internetPairingService.CreatePairingSessionAsync(expiresInSeconds: 180);
            ApplyPairingSession(session);
            HasError = false;
            StatusMessage = $"Short-lived QR pairing session '{session.PairingId}' created. Expires in 180s.";
        }
        catch (Exception ex)
        {
            HasError = true;
            PairingStatusText = $"Unable to create pairing session: {ex.Message}";
            StatusMessage = PairingStatusText;
        }
    }

    private async Task CancelPairingSessionAsync()
    {
        await _internetPairingService.CancelActiveSessionAsync();
        ApplyPairingSession(null);
        PairingStatusText = "Pairing session cancelled.";
        StatusMessage = PairingStatusText;
    }

    private async Task ApprovePendingClaimAsync()
    {
        if (_pendingClaim is null) return;

        var confirm = System.Windows.MessageBox.Show(
            $"Approve pairing with smartphone '{_pendingClaim.AndroidDisplayName}'?\n\n" +
            $"Device ID:\n{_pendingClaim.AndroidDeviceId}\n\n" +
            $"ECDSA P-256 Public Key SHA-256:\n{_pendingClaim.AndroidPublicKeyFingerprint}\n\n" +
            "Verify this fingerprint matches your smartphone before approving.",
            "Confirm Smartphone Pairing",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            var registered = await _internetPairingService.ApprovePendingClaimAsync();
            HasError = false;
            PairingStatusText = $"Approved and locally pinned '{registered.Name}' ({registered.DeviceId}).";
            StatusMessage = PairingStatusText;
            ApplyPendingClaim(null);
            ApplyPairingSession(null);
            await LoadDevicesAsync();
            _onDevicesChanged();
        }
        catch (Exception ex)
        {
            HasError = true;
            PairingStatusText = $"Pairing approval rejected: {ex.Message}";
            StatusMessage = PairingStatusText;
        }
    }

    private void RejectPendingClaim()
    {
        _internetPairingService.RejectPendingClaim();
        ApplyPendingClaim(null);
        ApplyPairingSession(null);
        PairingStatusText = "Incoming smartphone pairing claim rejected and session cancelled.";
        StatusMessage = PairingStatusText;
    }

    private void ApplyPairingSession(PairingSessionInfo? session)
    {
        _activePairingSession = session;
        if (session is null)
        {
            QrCodeImage = null;
            PairingCountdownText = "--";
            if (_pendingClaim is not null)
            {
                ApplyPendingClaim(null);
            }
        }
        else
        {
            QrCodeImage = RenderQrCodeBitmap(session.QrPayloadJson);
            PairingStatusText = session.Status == "CLAIM_RECEIVED"
                ? $"Claim received for {session.PairingId} — inspect smartphone fingerprint below to approve or reject."
                : $"Active QR session {session.PairingId}. Contains short-lived pairing metadata only (no private keys or session tokens).";
            UpdatePairingCountdown();
        }

        OnPropertyChanged(nameof(HasActivePairingSession));
        OnPropertyChanged(nameof(ActivePairingId));
        CancelPairingSessionCommand.RaiseCanExecuteChanged();
    }

    private void ApplyPendingClaim(IncomingPairingClaim? claim)
    {
        _pendingClaim = claim;
        PendingClaimDetails = claim is null
            ? string.Empty
            : $"Requesting Phone : {claim.AndroidDisplayName}\n" +
              $"Android Device ID: {claim.AndroidDeviceId}\n" +
              $"Pairing Session  : {claim.PairingId}\n" +
              $"Public Key SHA256: {claim.AndroidPublicKeyFingerprint}";

        OnPropertyChanged(nameof(HasPendingClaim));
        ApprovePairingClaimCommand.RaiseCanExecuteChanged();
        RejectPairingClaimCommand.RaiseCanExecuteChanged();
    }

    private void UpdatePairingCountdown()
    {
        if (_activePairingSession is null)
        {
            return;
        }

        var remaining = _activePairingSession.ExpiresAtUtc - DateTimeOffset.UtcNow;
        if (remaining <= TimeSpan.Zero)
        {
            PairingCountdownText = "Expired";
            PairingStatusText = $"Pairing session {_activePairingSession.PairingId} expired. Create a new QR session.";
            QrCodeImage = null;
            _activePairingSession = null;
            ApplyPendingClaim(null);
            OnPropertyChanged(nameof(HasActivePairingSession));
            CancelPairingSessionCommand.RaiseCanExecuteChanged();
        }
        else
        {
            PairingCountdownText = $"{(int)Math.Ceiling(remaining.TotalSeconds)}s remaining";
        }
    }

    private static BitmapImage? RenderQrCodeBitmap(string payloadText)
    {
        try
        {
            using var generator = new QRCodeGenerator();
            using var qrData = generator.CreateQrCode(payloadText, QRCodeGenerator.ECCLevel.M);
            using var pngCode = new PngByteQRCode(qrData);
            byte[] pngBytes = pngCode.GetGraphic(8);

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
            StatusMessage = $"Registered '{registered.Name}' with validated ECDSA P-256 public key.";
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
            string targetId = SelectedDevice.DeviceId;
            if (SelectedDevice.IsLocallyPinned)
            {
                await _registrationService.RenameDeviceAsync(targetId, RenameInput);
            }

            if (_internetManager.CurrentSnapshot.IsSessionAuthenticated)
            {
                try
                {
                    await _internetManager.RenameServerDeviceAsync(targetId, RenameInput.Trim());
                }
                catch
                {
                    // Device may be local-only if manually imported without server registration
                }
            }

            HasError = false;
            StatusMessage = $"Renamed device '{targetId}' to '{RenameInput.Trim()}'.";
            await LoadDevicesAsync();
            _onDevicesChanged();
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
            string targetId = SelectedDevice.DeviceId;
            bool nextEnabled = !SelectedDevice.IsEnabled;

            if (SelectedDevice.IsLocallyPinned)
            {
                await _registrationService.SetDeviceEnabledAsync(targetId, nextEnabled);
            }

            if (_internetManager.CurrentSnapshot.IsSessionAuthenticated)
            {
                try
                {
                    await _internetManager.SetServerDeviceEnabledAsync(targetId, nextEnabled);
                }
                catch
                {
                    // Local-only device
                }
            }

            HasError = false;
            StatusMessage = $"Device '{SelectedDevice.Name}' is now {(nextEnabled ? "enabled" : "disabled")}.";
            await LoadDevicesAsync();
            _onDevicesChanged();
        }
        catch (Exception ex)
        {
            HasError = true;
            StatusMessage = $"Unable to update device status: {ex.Message}";
        }
    }

    private async Task RevokeAndRemoveSelectedDeviceAsync()
    {
        if (SelectedDevice is null) return;

        var confirm = System.Windows.MessageBox.Show(
            $"Revoke and remove smartphone '{SelectedDevice.Name}' ({SelectedDevice.DeviceId})?\n\n" +
            "This deletes its pinned public key locally and revokes its pairing/sessions on the backend server if connected.",
            "Revoke & Remove Device",
            MessageBoxButton.YesNo,
            MessageBoxImage.Warning);

        if (confirm != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            string name = SelectedDevice.Name;
            string id = SelectedDevice.DeviceId;

            if (_internetManager.CurrentSnapshot.IsSessionAuthenticated && !SelectedDevice.IsRevoked)
            {
                try
                {
                    await _internetManager.RevokeServerDeviceAsync(id, "Revoked by user from Windows PhoneKey");
                }
                catch
                {
                    // Ignore if device was local-only
                }
            }

            await _registrationService.RemoveDeviceAsync(id);
            HasError = false;
            StatusMessage = $"Revoked and removed trusted device '{name}'.";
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
            InspectedKeySummary = "Select a registered smartphone to inspect its validated X.509 ECDSA P-256 public key.";
            return;
        }

        InspectedKeySummary =
            $"Device ID      : {SelectedDevice.DeviceId}\n" +
            $"Trust Source   : {SelectedDevice.TrustSourceLabel}\n" +
            $"Live Status    : {SelectedDevice.OnlineStatusLabel} | Enabled: {SelectedDevice.IsEnabled}\n" +
            $"Algorithm      : {SelectedDevice.PublicKeyAlgorithm ?? "EC-P256"} ({SelectedDevice.PublicKeyFormat ?? "X.509-SPKI-DER"})\n" +
            $"SHA-256 FP     : {SelectedDevice.PublicKeyFingerprint}\n" +
            $"Key Attestation: {(SelectedDevice.AttestationVerified ? "Hardware-Backed Verified" : "Not Yet Verified (Android Phase 05 pending)")}";
    }

    private static void Dispatch(Action action)
    {
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        if (dispatcher is null || dispatcher.CheckAccess()) action();
        else dispatcher.Invoke(action);
    }

    public void Dispose()
    {
        _pairingCountdownTimer.Stop();
    }
}
