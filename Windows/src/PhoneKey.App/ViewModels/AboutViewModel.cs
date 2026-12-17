using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Protocol;

namespace PhoneKey.App.ViewModels;

public sealed class AboutViewModel : ViewModelBase
{
    public AboutViewModel(ISystemInfoProvider systemInfo)
    {
        var sys = systemInfo.GetSystemInfo();
        ApplicationVersion = $"Version {sys.ApplicationVersion}";
        RuntimeFramework = sys.RuntimeFramework;
        LaptopDeviceId = sys.LaptopDeviceId;
        ProtocolSummary = $"Protocol v{PhoneKeyProtocolConstants.CurrentProtocolVersion} • {PhoneKeyProtocolConstants.SupportedSignatureAlgorithm} • {PhoneKeyProtocolConstants.SupportedPublicKeyFormat}";
        ProposedGattUuid = BleProtocolContract.ProposedServiceUuid.ToString();
    }

    public string ApplicationName => "PhoneKey";
    public string Tagline => "Your Phone. Your Key.";
    public string Publisher => "Nuranova Solutions";
    public string ApplicationVersion { get; }
    public string RuntimeFramework { get; }
    public string LaptopDeviceId { get; }
    public string ProtocolSummary { get; }
    public string ProposedGattUuid { get; }
    public string TargetEcosystem => "Samsung Galaxy S21 FE (Android) ↔ Lenovo V14 (Windows 11)";
    public string SecuritySummary =>
        "PhoneKey uses biometric-backed ECDSA P-256 cryptographic challenge-response authentication over HTTPS/WSS internet relay (with optional local Bluetooth). " +
        "Windows device identity private keys are protected by Windows CNG / DPAPI and never leave the device; trusted smartphone public keys are protected by DPAPI-keyed HMAC-SHA256 integrity checks. " +
        "Raw fingerprint data, Android private keys, and Windows passwords are never stored or transmitted.";
    public string CurrentPhaseNotice =>
        "Phase 04 Windows Internet Integration Complete (REST PoP + Authenticated WebSocket + QR Pairing) • Android Phase 05 Internet/Keystore Integration Pending • Windows Credential Provider Unlock Not Yet Implemented.";
}
