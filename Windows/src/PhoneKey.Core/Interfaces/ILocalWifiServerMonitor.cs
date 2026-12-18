using PhoneKey.Core.Models;

namespace PhoneKey.Core.Interfaces;

/// <summary>
/// Inspects the host Windows PC's private LAN network interfaces and the locally self-hosted
/// PhoneKey backend's non-secret Local Wi-Fi TLS metadata (`local-server-info.json`).
/// </summary>
public interface ILocalWifiServerMonitor
{
    Task<LocalWifiServerStatus> InspectAsync(string? ownerKey = null, CancellationToken cancellationToken = default);
}
