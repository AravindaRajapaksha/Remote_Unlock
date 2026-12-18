using System.Text.Json.Serialization;

namespace PhoneKey.Core.Models;

/// <summary>
/// Explicit PhoneKey network deployment profile (Phase 08A).
/// Controls transport security rules and whether pinned local LAN certificates are permitted.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum NetworkConnectionProfile
{
    /// <summary>
    /// Existing loopback + USB ADB reverse development workflow (http://127.0.0.1:8443).
    /// </summary>
    UsbDevelopment,

    /// <summary>
    /// Self-hosted LAN HTTPS/WSS workflow using an explicitly pinned local ECDSA P-256 server certificate.
    /// Never requires cloud hosting, domains, USB cables, Bluetooth, VPNs, or router port forwarding.
    /// </summary>
    LocalWifi,

    /// <summary>
    /// Production internet HTTPS/WSS workflow using standard OS CA certificate validation only.
    /// Never permits cleartext HTTP or pinned self-signed certificates.
    /// </summary>
    PublicInternet
}

/// <summary>
/// Non-secret local server TLS trust pin explicitly approved by the user for Local Wi-Fi Mode.
/// Survives PC DHCP LAN IP changes via constant-time SPKI SHA-256 verification.
/// Never stores private keys, session tokens, or enrollment secrets.
/// </summary>
public sealed record PinnedLocalServerTrust
{
    public required string ServerId { get; init; }
    public required string DisplayName { get; init; }
    public required string CertFingerprintSha256 { get; init; }
    public required string SpkiPinSha256 { get; init; }
    public required string LastKnownBaseUrl { get; init; }
    public DateTimeOffset EnrolledAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? CertNotAfterUtc { get; init; }
}

/// <summary>
/// Non-secret QR payload schema (`PHONEKEY_LOCAL_WIFI_V1`) scanned by PhoneKey Android
/// to explicitly enroll this PC's self-hosted Local Wi-Fi HTTPS/WSS server certificate trust.
/// </summary>
public sealed record LocalWifiQrPayload
{
    public string Type { get; init; } = "PHONEKEY_LOCAL_WIFI_V1";
    public int ProtocolVersion { get; init; } = 1;
    public required string ServerId { get; init; }
    public required string ComputerName { get; init; }
    public required string LanIp { get; init; }
    public required int Port { get; init; }
    public required string HttpsBaseUrl { get; init; }
    public required string CertFingerprintSha256 { get; init; }
    public required string SpkiPinSha256 { get; init; }
    public string? CertNotAfterUtc { get; init; }
    public string? OwnerKey { get; init; }
}

/// <summary>
/// Active private RFC 1918 IPv4 network interface detected on the Windows PC.
/// </summary>
public sealed record LocalLanAdapterInfo
{
    public required string AdapterName { get; init; }
    public required string Ipv4Address { get; init; }
    public bool IsLikelyVirtual { get; init; }
    public int Priority { get; init; }
}

/// <summary>
/// Snapshot of the locally self-hosted PhoneKey Local Wi-Fi backend server and host network state.
/// </summary>
public sealed record LocalWifiServerStatus
{
    public bool IsLocalServerRunning { get; init; }
    public string ServerId { get; init; } = string.Empty;
    public string ComputerName { get; init; } = Environment.MachineName;
    public string AdapterName { get; init; } = "Not Detected";
    public string LanIp { get; init; } = string.Empty;
    public int Port { get; init; } = 8443;
    public string HttpsBaseUrl { get; init; } = string.Empty;
    public string WssUrl { get; init; } = string.Empty;
    public string CertFingerprintSha256 { get; init; } = string.Empty;
    public string SpkiPinSha256 { get; init; } = string.Empty;
    public DateTimeOffset? CertNotAfterUtc { get; init; }
    public bool LanOnlyRestricted { get; init; } = true;
    public bool DiscoveryEnabled { get; init; }
    public int? DiscoveryUdpPort { get; init; }
    public int? Pid { get; init; }
    public string? InfoFilePath { get; init; }
    public string? QrPayloadJson { get; init; }
    public string StatusSummary { get; init; } = "Local Wi-Fi server not running.";
    public IReadOnlyList<LocalLanAdapterInfo> AvailableAdapters { get; init; } = Array.Empty<LocalLanAdapterInfo>();
}
