using System.Collections.Specialized;
using System.IO;
using PhoneKey.App.ViewModels;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Logging;
using PhoneKey.Infrastructure.Storage;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class SettingsViewModelTests
{
    private static RegisteredDevice CreateDevice(string deviceId, string name) => new()
    {
        DeviceId = deviceId,
        Name = name,
        RegisteredAtUtc = DateTimeOffset.UtcNow.AddDays(-1),
        IsEnabled = true,
        PublicKey = new DevicePublicKey
        {
            Algorithm = "ECDSA_P256",
            Format = "X509_SPKI_BASE64",
            SubjectPublicKeyInfoBase64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            FingerprintSha256 = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF",
            ImportedAtUtc = DateTimeOffset.UtcNow.AddDays(-1)
        }
    };

    private static (SettingsViewModel ViewModel, JsonSettingsStore SettingsStore, string TempDir) CreateHarness(
        IReadOnlyList<RegisteredDevice> devices,
        Func<string, string, bool> confirmAction)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "PhoneKeySettingsVmTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        var paths = new AppDataPaths(tempDir);
        var settingsStore = new JsonSettingsStore(paths);
        var deviceStore = new FakeTrustedDeviceStore(devices);
        var startupManager = new FakeStartupManager();
        var clock = new SystemClock();
        var proximity = new ProximityEvaluator(clock);
        var authEngine = new AuthenticationEngine(
            new ChallengeManager(clock),
            deviceStore,
            new EcdsaP256SignatureVerifier(),
            clock);
        var diagnosticsExporter = new DiagnosticsExporter(
            paths,
            new FakeSystemInfoProvider(),
            new FakeBluetoothScanner(),
            deviceStore,
            new FakeActivityHistoryStore());

        var vm = new SettingsViewModel(
            settingsStore,
            startupManager,
            deviceStore,
            proximity,
            authEngine,
            diagnosticsExporter,
            paths,
            onSettingsSaved: () => { },
            navigate: _ => { },
            internetManager: null,
            identityStore: null,
            confirmAction: confirmAction);

        return (vm, settingsStore, tempDir);
    }

    private static async Task ExecuteSaveAndWaitAsync(SettingsViewModel vm)
    {
        var tcs = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        void Handler(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
        {
            if (e.PropertyName == nameof(SettingsViewModel.StatusMessage) &&
                !string.IsNullOrWhiteSpace(vm.StatusMessage))
            {
                tcs.TrySetResult(vm.StatusMessage);
            }
        }

        vm.PropertyChanged += Handler;
        try
        {
            vm.SaveCommand.Execute(null);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            using var reg = cts.Token.Register(() => tcs.TrySetCanceled());
            await tcs.Task;
        }
        finally
        {
            vm.PropertyChanged -= Handler;
        }
    }

    [Fact]
    public async Task LoadAsync_PopulatesRegisteredDevicesBeforeSelectedDeviceId_PreservingSelectionAcrossWpfComboBoxReset()
    {
        var devices = new[]
        {
            CreateDevice("and_old_offline_1", "Samsung Old 1"),
            CreateDevice("and_old_offline_2", "Samsung Old 2"),
            CreateDevice("and_0be7f02b9ca2f68f", "Samsung SM-G990B2")
        };

        var (vm, settingsStore, tempDir) = CreateHarness(devices, (_, _) => true);
        try
        {
            var initialConsentAt = new DateTimeOffset(2026, 12, 27, 13, 19, 13, TimeSpan.Zero);
            await settingsStore.SaveAsync(new AppSettings
            {
                SettingsSchemaVersion = AppSettings.CurrentSettingsSchemaVersion,
                ServerBaseUrl = "https://192.168.10.82:8443",
                ConnectionProfile = NetworkConnectionProfile.LocalWifi,
                AllowInsecureLoopbackHttp = false,
                RemoteAuthorizationEnabled = true,
                RemoteAuthorizationConsentRecorded = true,
                RemoteAuthorizationConsentAtUtc = initialConsentAt,
                SelectedRegisteredDeviceId = "and_0be7f02b9ca2f68f"
            });

            // Simulate WPF ComboBox SelectedValue binding clearing SelectedRegisteredDeviceId on Clear()
            vm.RegisteredDevices.CollectionChanged += (_, args) =>
            {
                if (args.Action == NotifyCollectionChangedAction.Reset)
                {
                    vm.SelectedRegisteredDeviceId = null;
                }
            };

            await vm.LoadAsync();

            Assert.Equal(3, vm.RegisteredDevices.Count);
            Assert.Equal("and_0be7f02b9ca2f68f", vm.SelectedRegisteredDeviceId);

            // Saving settings must preserve both SelectedRegisteredDeviceId and existing consent metadata.
            await ExecuteSaveAndWaitAsync(vm);

            var reloaded = await settingsStore.LoadAsync();
            Assert.Equal(AppSettings.CurrentSettingsSchemaVersion, reloaded.SettingsSchemaVersion);
            Assert.Equal("and_0be7f02b9ca2f68f", reloaded.SelectedRegisteredDeviceId);
            Assert.True(reloaded.RemoteAuthorizationEnabled);
            Assert.True(reloaded.RemoteAuthorizationConsentRecorded);
            Assert.Equal(initialConsentAt, reloaded.RemoteAuthorizationConsentAtUtc);
            Assert.True(reloaded.IsRemoteAuthorizationAuthorized);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task SaveAsync_PreservesPreviousSelectedRegisteredDeviceId_WhenSelectionClearedIncidentally()
    {
        var devices = new[]
        {
            CreateDevice("and_0be7f02b9ca2f68f", "Samsung SM-G990B2")
        };

        var (vm, settingsStore, tempDir) = CreateHarness(devices, (_, _) => true);
        try
        {
            await settingsStore.SaveAsync(new AppSettings
            {
                SettingsSchemaVersion = AppSettings.CurrentSettingsSchemaVersion,
                ServerBaseUrl = "https://192.168.10.82:8443",
                ConnectionProfile = NetworkConnectionProfile.LocalWifi,
                AllowInsecureLoopbackHttp = false,
                RemoteAuthorizationEnabled = true,
                RemoteAuthorizationConsentRecorded = true,
                RemoteAuthorizationConsentAtUtc = DateTimeOffset.UtcNow,
                SelectedRegisteredDeviceId = "and_0be7f02b9ca2f68f"
            });

            await vm.LoadAsync();
            vm.SelectedRegisteredDeviceId = null;

            await ExecuteSaveAndWaitAsync(vm);

            var reloaded = await settingsStore.LoadAsync();
            Assert.Equal("and_0be7f02b9ca2f68f", reloaded.SelectedRegisteredDeviceId);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task SaveAsync_MigratedUnconsentedSetting_RequiresExplicitConfirmation_AndFailsClosedWhenDeclined()
    {
        var devices = new[]
        {
            CreateDevice("and_0be7f02b9ca2f68f", "Samsung SM-G990B2")
        };

        bool allowConsent = false;
        int promptCount = 0;
        string lastPromptTitle = string.Empty;

        var (vm, settingsStore, tempDir) = CreateHarness(devices, (title, _) =>
        {
            promptCount++;
            lastPromptTitle = title;
            return allowConsent;
        });

        try
        {
            // Write legacy v2 settings file with remoteAuthorizationEnabled=true and NO consent field.
            string legacyV2Json = """
            {
              "settingsSchemaVersion": 2,
              "serverBaseUrl": "https://192.168.10.82:8443",
              "connectionProfile": "LocalWifi",
              "allowInsecureLoopbackHttp": false,
              "remoteAuthorizationEnabled": true,
              "selectedRegisteredDeviceId": "and_0be7f02b9ca2f68f"
            }
            """;
            await File.WriteAllTextAsync(Path.Combine(tempDir, "settings.json"), legacyV2Json);

            await vm.LoadAsync();

            Assert.True(vm.RemoteAuthorizationEnabled);
            Assert.Contains("Consent required", vm.RemoteAuthorizationConsentStatus, StringComparison.OrdinalIgnoreCase);
            Assert.Equal("and_0be7f02b9ca2f68f", vm.SelectedRegisteredDeviceId);

            // 1. Declining confirmation must fail closed and leave settings unconsented.
            allowConsent = false;
            await ExecuteSaveAndWaitAsync(vm);
            Assert.Equal(1, promptCount);
            Assert.Equal("Confirm Remote Authorization Consent", lastPromptTitle);
            Assert.Contains("not granted", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);

            var afterDecline = await settingsStore.LoadAsync();
            Assert.False(afterDecline.IsRemoteAuthorizationAuthorized);
            Assert.False(afterDecline.RemoteAuthorizationConsentRecorded);

            // 2. Approving confirmation must record schema v3 consent + UTC timestamp + preserve selected device.
            allowConsent = true;
            await ExecuteSaveAndWaitAsync(vm);
            Assert.Equal(2, promptCount);
            Assert.Contains("Settings saved", vm.StatusMessage, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("Explicit user consent recorded", vm.RemoteAuthorizationConsentStatus, StringComparison.OrdinalIgnoreCase);

            var afterApprove = await settingsStore.LoadAsync();
            Assert.Equal(AppSettings.CurrentSettingsSchemaVersion, afterApprove.SettingsSchemaVersion);
            Assert.True(afterApprove.RemoteAuthorizationEnabled);
            Assert.True(afterApprove.RemoteAuthorizationConsentRecorded);
            Assert.NotNull(afterApprove.RemoteAuthorizationConsentAtUtc);
            Assert.True(afterApprove.IsRemoteAuthorizationAuthorized);
            Assert.Equal("and_0be7f02b9ca2f68f", afterApprove.SelectedRegisteredDeviceId);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public async Task SaveAsync_ExplicitOptOut_RecordsConsentMetadataAndBlocksRemoteAuthorization()
    {
        var devices = new[] { CreateDevice("and_0be7f02b9ca2f68f", "Samsung SM-G990B2") };
        int promptCount = 0;

        var (vm, settingsStore, tempDir) = CreateHarness(devices, (_, _) =>
        {
            promptCount++;
            return true;
        });

        try
        {
            await settingsStore.SaveAsync(new AppSettings
            {
                SettingsSchemaVersion = AppSettings.CurrentSettingsSchemaVersion,
                ServerBaseUrl = "https://192.168.10.82:8443",
                ConnectionProfile = NetworkConnectionProfile.LocalWifi,
                AllowInsecureLoopbackHttp = false,
                RemoteAuthorizationEnabled = true,
                RemoteAuthorizationConsentRecorded = true,
                RemoteAuthorizationConsentAtUtc = DateTimeOffset.UtcNow.AddHours(-1),
                SelectedRegisteredDeviceId = "and_0be7f02b9ca2f68f"
            });

            await vm.LoadAsync();
            vm.RemoteAuthorizationEnabled = false;
            await ExecuteSaveAndWaitAsync(vm);

            Assert.Equal(0, promptCount);
            var reloaded = await settingsStore.LoadAsync();
            Assert.False(reloaded.RemoteAuthorizationEnabled);
            Assert.True(reloaded.RemoteAuthorizationConsentRecorded);
            Assert.False(reloaded.IsRemoteAuthorizationAuthorized);
            Assert.Equal("and_0be7f02b9ca2f68f", reloaded.SelectedRegisteredDeviceId);
        }
        finally
        {
            if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true);
        }
    }

    private sealed class FakeTrustedDeviceStore : ITrustedDeviceStore
    {
        private readonly List<RegisteredDevice> _devices;

        public FakeTrustedDeviceStore(IReadOnlyList<RegisteredDevice> devices)
            => _devices = devices.ToList();

        public Task<IReadOnlyList<RegisteredDevice>> GetAllAsync(CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<RegisteredDevice>>(_devices.ToList());

        public Task<RegisteredDevice?> GetByIdAsync(string deviceId, CancellationToken cancellationToken = default)
            => Task.FromResult(_devices.FirstOrDefault(d => d.DeviceId == deviceId));

        public Task SaveOrUpdateAsync(RegisteredDevice device, CancellationToken cancellationToken = default)
        {
            _devices.RemoveAll(d => d.DeviceId == device.DeviceId);
            _devices.Add(device);
            return Task.CompletedTask;
        }

        public Task<bool> RemoveAsync(string deviceId, CancellationToken cancellationToken = default)
            => Task.FromResult(_devices.RemoveAll(d => d.DeviceId == deviceId) > 0);

        public Task<bool> VerifyStoreIntegrityAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(true);
    }

    private sealed class FakeStartupManager : IStartupManager
    {
        private bool _enabled;
        public bool IsLaunchOnSignInEnabled() => _enabled;
        public void SetLaunchOnSignIn(bool enabled) => _enabled = enabled;
    }

    private sealed class FakeSystemInfoProvider : ISystemInfoProvider
    {
        public LaptopSystemInfo GetSystemInfo() => new()
        {
            LaptopDeviceId = "win_test_device",
            ComputerName = "RUSALA_SM02",
            WindowsVersion = "Windows 11 Home 25H2",
            SystemArchitecture = "X64",
            ApplicationVersion = "1.0.0",
            RuntimeFramework = ".NET 10.0"
        };
    }

#pragma warning disable CS0067
    private sealed class FakeBluetoothScanner : IBluetoothScanner
    {
        public event EventHandler<DiscoveredBluetoothDevice>? DeviceDiscovered;
        public event EventHandler<BluetoothCapabilityStatus>? CapabilityChanged;
        public event EventHandler<string>? ScanStopped;

        public bool IsScanning => false;

        public Task<BluetoothCapabilityStatus> GetCapabilityStatusAsync(CancellationToken cancellationToken = default)
            => Task.FromResult(new BluetoothCapabilityStatus
            {
                HasBluetoothHardware = false,
                IsBluetoothEnabled = false,
                IsLowEnergySupported = false,
                StatusSummary = "Bluetooth unavailable — Internet connection supported."
            });

        public Task StartScanAsync(TimeSpan duration, CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task StopScanAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public IReadOnlyList<DiscoveredBluetoothDevice> GetDiscoveredDevices() => Array.Empty<DiscoveredBluetoothDevice>();
        public void ClearDiscoveredDevices() { }
    }

    private sealed class FakeActivityHistoryStore : IActivityHistoryStore
    {
        public event EventHandler<ActivityLogEntry>? EntryRecorded;

        public Task<IReadOnlyList<ActivityLogEntry>> GetRecentAsync(int maxCount = 500, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<ActivityLogEntry>>(Array.Empty<ActivityLogEntry>());

        public Task RecordAsync(
            ActivityCategory category,
            ActivityOutcome outcome,
            string eventName,
            string description,
            string? deviceName = null,
            CancellationToken cancellationToken = default)
            => Task.CompletedTask;

        public Task ClearAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
#pragma warning restore CS0067
}
