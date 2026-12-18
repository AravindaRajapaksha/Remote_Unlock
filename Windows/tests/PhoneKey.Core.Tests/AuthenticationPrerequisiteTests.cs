using System.Security.Cryptography;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Models;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class AuthenticationPrerequisiteTests
{
    private static RegisteredDevice CreatePinnedPhone(string id, string name, bool enabled = true, bool simulated = false)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(
            key.ExportSubjectPublicKeyInfo(),
            DateTimeOffset.UtcNow);
        return new RegisteredDevice
        {
            DeviceId = id,
            Name = name,
            PublicKey = pub,
            RegisteredAtUtc = DateTimeOffset.UtcNow,
            IsEnabled = enabled,
            IsSimulated = simulated
        };
    }

    private static InternetConnectionSnapshot CreateReadySnapshot(string onlinePhoneId, int protocolVersion = 1) => new()
    {
        State = InternetConnectionState.ConnectedAndAuthenticated,
        IsServerReachable = true,
        IsDeviceRegistered = true,
        IsSessionAuthenticated = true,
        IsWebSocketConnected = true,
        IsWebSocketAuthenticated = true,
        LastHealth = new ServerHealthStatus
        {
            Status = "ok",
            Service = "phonekey-server",
            Version = "1.0.0",
            ProtocolVersion = protocolVersion,
            Database = "connected",
            DatabaseProvider = "sqlite",
            ActiveWebSocketConnections = 2,
            WindowsUnlockAuthority = false,
            TimestampUtc = DateTimeOffset.UtcNow
        },
        WindowsIdentity = new WindowsDeviceIdentityInfo
        {
            DeviceId = "win_test_01",
            OwnerKey = "owner_rusal",
            DisplayName = "RUSALA_SM02",
            PublicKeyAlgorithm = "EC-P256",
            PublicKeyFormat = "X.509-SPKI-DER",
            PublicKeySpkiBase64 = "stub",
            PublicKeyFingerprint = "AA:BB",
            KeyStorageProvider = "WindowsCng",
            IsRegisteredOnServer = true,
            RegisteredServerUrl = "http://127.0.0.1:8443",
            IsRevoked = false
        },
        PairedSmartphoneIds = [onlinePhoneId],
        OnlinePairedSmartphoneIds = [onlinePhoneId]
    };

    [Fact]
    public void Evaluate_ReturnsEnabled_OnlyWhenAllLegitimatePrerequisitesAreSatisfied()
    {
        var phone = CreatePinnedPhone("and_s21fe_01", "Samsung SM-G990B2");
        var snap = CreateReadySnapshot(phone.DeviceId);

        var report = AuthenticationPrerequisiteEvaluator.Evaluate(
            snap,
            storeIntegrityOk: true,
            selected: phone,
            hasActiveRemoteAuth: false,
            isRequestInFlight: false);

        Assert.True(report.BackendAuthenticated);
        Assert.True(report.WindowsRegistrationValid);
        Assert.True(report.TrustedStoreIntegrityVerified);
        Assert.True(report.SmartphoneSelected);
        Assert.True(report.SmartphoneOnline);
        Assert.True(report.SmartphoneEnabled);
        Assert.True(report.PublicKeyPinned);
        Assert.True(report.BiometricSigningKeyEnrolled);
        Assert.True(report.LiveProtocolSupported);
        Assert.False(report.ActiveChallengeInProgress);
        Assert.True(report.RequestCommandEnabled);
    }

    [Fact]
    public void Evaluate_RemainsDisabledWithExactBlockingReason_WhenAnySingleSecurityPrerequisiteIsMissing()
    {
        var phone = CreatePinnedPhone("and_s21fe_01", "Samsung SM-G990B2");
        var ready = CreateReadySnapshot(phone.DeviceId);

        // 1. Store integrity failure
        var rIntegrity = AuthenticationPrerequisiteEvaluator.Evaluate(ready, false, phone, false, false);
        Assert.False(rIntegrity.RequestCommandEnabled);
        Assert.Contains("HMAC integrity", rIntegrity.BlockingReason);

        // 2. Backend not authenticated
        var rOfflineBackend = AuthenticationPrerequisiteEvaluator.Evaluate(
            ready with { IsWebSocketAuthenticated = false, State = InternetConnectionState.Disconnected },
            true, phone, false, false);
        Assert.False(rOfflineBackend.RequestCommandEnabled);
        Assert.False(rOfflineBackend.BackendAuthenticated);

        // 3. Windows registration revoked
        var rWinRevoked = AuthenticationPrerequisiteEvaluator.Evaluate(
            ready with { WindowsIdentity = ready.WindowsIdentity! with { IsRevoked = true } },
            true, phone, false, false);
        Assert.False(rWinRevoked.RequestCommandEnabled);
        Assert.False(rWinRevoked.WindowsRegistrationValid);

        // 4. No smartphone paired
        var rNoPhone = AuthenticationPrerequisiteEvaluator.Evaluate(ready, true, null, false, false);
        Assert.False(rNoPhone.RequestCommandEnabled);
        Assert.False(rNoPhone.SmartphoneSelected);

        // 5. Smartphone offline (including reinstall hint when activeWS >= 2)
        var rOfflinePhone = AuthenticationPrerequisiteEvaluator.Evaluate(
            ready with { OnlinePairedSmartphoneIds = Array.Empty<string>() },
            true, phone, false, false);
        Assert.False(rOfflinePhone.RequestCommandEnabled);
        Assert.False(rOfflinePhone.SmartphoneOnline);
        Assert.Contains(phone.DeviceId, rOfflinePhone.BlockingReason);
        Assert.Contains("reinstalling", rOfflinePhone.BlockingReason);

        // 6. Smartphone disabled
        var disabledPhone = phone with { IsEnabled = false };
        var rDisabled = AuthenticationPrerequisiteEvaluator.Evaluate(ready, true, disabledPhone, false, false);
        Assert.False(rDisabled.RequestCommandEnabled);
        Assert.False(rDisabled.SmartphoneEnabled);

        // 7. Corrupted / unpinned public key
        var badKeyPhone = phone with
        {
            PublicKey = phone.PublicKey with { FingerprintSha256 = "00:00:00:00" }
        };
        var rBadKey = AuthenticationPrerequisiteEvaluator.Evaluate(ready, true, badKeyPhone, false, false);
        Assert.False(rBadKey.RequestCommandEnabled);
        Assert.False(rBadKey.PublicKeyPinned);
        Assert.False(rBadKey.BiometricSigningKeyEnrolled);

        // 8. Incompatible server protocol version
        var rBadProto = AuthenticationPrerequisiteEvaluator.Evaluate(
            ready with { LastHealth = ready.LastHealth! with { ProtocolVersion = 99 } },
            true, phone, false, false);
        Assert.False(rBadProto.RequestCommandEnabled);
        Assert.False(rBadProto.LiveProtocolSupported);

        // 9. Active challenge in progress
        var rActive = AuthenticationPrerequisiteEvaluator.Evaluate(ready, true, phone, true, false);
        Assert.False(rActive.RequestCommandEnabled);
        Assert.True(rActive.ActiveChallengeInProgress);

        // 10. Simulated device must NEVER enable live authentication
        var simPhone = CreatePinnedPhone("and_sim_01", "Simulated Phone", simulated: true);
        var rSim = AuthenticationPrerequisiteEvaluator.Evaluate(
            CreateReadySnapshot(simPhone.DeviceId), true, simPhone, false, false);
        Assert.False(rSim.RequestCommandEnabled);
    }

    [Fact]
    public void SelectBestSmartphone_PrefersOnlineEnabledPairedPhoneOverStaleOfflinePhone()
    {
        var staleOffline = CreatePinnedPhone("and_old_offline", "Samsung SM-G990B2 (Old)");
        var currentOnline = CreatePinnedPhone("and_new_online", "Samsung SM-G990B2");

        // Even when staleOffline is first in store AND saved as preferredDeviceId, select online enabled phone!
        var chosen = AuthenticationPrerequisiteEvaluator.SelectBestSmartphone(
            [staleOffline, currentOnline],
            preferredDeviceId: staleOffline.DeviceId,
            onlinePairedIds: [currentOnline.DeviceId]);

        Assert.NotNull(chosen);
        Assert.Equal(currentOnline.DeviceId, chosen!.DeviceId);

        var report = AuthenticationPrerequisiteEvaluator.Evaluate(
            CreateReadySnapshot(currentOnline.DeviceId),
            storeIntegrityOk: true,
            selected: chosen,
            hasActiveRemoteAuth: false,
            isRequestInFlight: false);
        Assert.True(report.RequestCommandEnabled);
    }
}
