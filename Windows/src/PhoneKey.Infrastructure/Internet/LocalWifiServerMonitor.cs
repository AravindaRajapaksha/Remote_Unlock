using System.Diagnostics;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Inspects the Windows PC's private RFC 1918 network adapters and reads the locally self-hosted
/// PhoneKey Server's non-secret `local-server-info.json` using relative path discovery (never
/// hardcoding developer-specific absolute folder paths).
/// </summary>
public sealed class LocalWifiServerMonitor : ILocalWifiServerMonitor
{
    private static readonly Regex VirtualAdapterPattern = new(
        "(vethernet|wsl|hyper-v|virtualbox|vmware|docker|tailscale|zerotier|wireguard|nordlynx|tun|tap|loopback|bluetooth|teredo|isatap)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex PreferredAdapterPattern = new(
        "(wi-fi|wifi|wlan|wireless|ethernet)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private readonly string? _explicitInfoPath;

    public LocalWifiServerMonitor(string? explicitInfoPath = null)
    {
        _explicitInfoPath = explicitInfoPath;
    }

    public Task<LocalWifiServerStatus> InspectAsync(
        string? ownerKey = null,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() => InspectInternal(ownerKey), cancellationToken);
    }

    public static IReadOnlyList<LocalLanAdapterInfo> DetectPrivateLanAdapters()
    {
        var results = new List<LocalLanAdapterInfo>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Tunnel)
                {
                    continue;
                }

                string combinedName = $"{nic.Name} {nic.Description}";
                bool isVirtual = VirtualAdapterPattern.IsMatch(combinedName);
                int priority = isVirtual
                    ? 10
                    : (PreferredAdapterPattern.IsMatch(combinedName) ? 100 : 80);

                var props = nic.GetIPProperties();
                foreach (var unicast in props.UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily != AddressFamily.InterNetwork)
                    {
                        continue;
                    }

                    if (!ServerUrlPolicy.IsPrivateRfc1918Ipv4(unicast.Address))
                    {
                        continue;
                    }

                    string ipStr = unicast.Address.ToString();
                    int adjustedPriority = (!isVirtual && ipStr.StartsWith("192.168.", StringComparison.Ordinal))
                        ? priority + 10
                        : priority;

                    results.Add(new LocalLanAdapterInfo
                    {
                        AdapterName = nic.Name,
                        Ipv4Address = ipStr,
                        IsLikelyVirtual = isVirtual,
                        Priority = adjustedPriority
                    });
                }
            }
        }
        catch
        {
            // Return whatever adapters were enumerated cleanly
        }

        return results
            .OrderByDescending(a => a.Priority)
            .ThenBy(a => a.AdapterName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private LocalWifiServerStatus InspectInternal(string? ownerKey)
    {
        var adapters = DetectPrivateLanAdapters();
        var primaryAdapter = adapters.FirstOrDefault();

        string? infoPath = ResolveLocalServerInfoPath();
        if (infoPath is not null && File.Exists(infoPath))
        {
            try
            {
                string raw = File.ReadAllText(infoPath);
                var dto = JsonSerializer.Deserialize<LocalServerInfoFileDto>(raw, JsonOptions);
                if (dto is not null && !string.IsNullOrWhiteSpace(dto.ServerId))
                {
                    string pidPath = Path.Combine(Path.GetDirectoryName(infoPath)!, "local-server.pid");
                    bool isRunning = IsPidAliveNodeProcess(dto.Pid, pidPath);

                    string effectiveLanIp = !string.IsNullOrWhiteSpace(dto.LanIp)
                        ? dto.LanIp
                        : (primaryAdapter?.Ipv4Address ?? "127.0.0.1");
                    int effectivePort = dto.Port > 0 ? dto.Port : 8443;
                    string httpsBaseUrl = !string.IsNullOrWhiteSpace(dto.HttpsBaseUrl)
                        ? dto.HttpsBaseUrl
                        : $"https://{effectiveLanIp}:{effectivePort}";

                    var qrPayload = new LocalWifiQrPayload
                    {
                        Type = "PHONEKEY_LOCAL_WIFI_V1",
                        ProtocolVersion = 1,
                        ServerId = dto.ServerId,
                        ComputerName = string.IsNullOrWhiteSpace(dto.ComputerName) ? Environment.MachineName : dto.ComputerName,
                        LanIp = effectiveLanIp,
                        Port = effectivePort,
                        HttpsBaseUrl = httpsBaseUrl,
                        CertFingerprintSha256 = dto.CertFingerprintSha256 ?? string.Empty,
                        SpkiPinSha256 = dto.SpkiPinSha256 ?? string.Empty,
                        CertNotAfterUtc = dto.CertNotAfterUtc,
                        OwnerKey = string.IsNullOrWhiteSpace(ownerKey) ? null : ownerKey.Trim()
                    };

                    DateTimeOffset? notAfter = DateTimeOffset.TryParse(dto.CertNotAfterUtc, out var parsedExpiry)
                        ? parsedExpiry.ToUniversalTime()
                        : null;

                    return new LocalWifiServerStatus
                    {
                        IsLocalServerRunning = isRunning,
                        ServerId = dto.ServerId,
                        ComputerName = qrPayload.ComputerName,
                        AdapterName = string.IsNullOrWhiteSpace(dto.AdapterName)
                            ? (primaryAdapter?.AdapterName ?? "Loopback Only")
                            : dto.AdapterName,
                        LanIp = effectiveLanIp,
                        Port = effectivePort,
                        HttpsBaseUrl = httpsBaseUrl,
                        WssUrl = string.IsNullOrWhiteSpace(dto.WssUrl)
                            ? $"wss://{effectiveLanIp}:{effectivePort}/ws"
                            : dto.WssUrl,
                        CertFingerprintSha256 = qrPayload.CertFingerprintSha256,
                        SpkiPinSha256 = qrPayload.SpkiPinSha256,
                        CertNotAfterUtc = notAfter,
                        LanOnlyRestricted = dto.LanOnlyRestricted ?? true,
                        DiscoveryEnabled = dto.DiscoveryEnabled ?? false,
                        DiscoveryUdpPort = dto.DiscoveryUdpPort,
                        Pid = isRunning ? dto.Pid : null,
                        InfoFilePath = infoPath,
                        QrPayloadJson = !string.IsNullOrWhiteSpace(qrPayload.SpkiPinSha256)
                            ? JsonSerializer.Serialize(qrPayload, JsonOptions)
                            : null,
                        StatusSummary = isRunning
                            ? $"Running (LAN HTTPS/WSS · PID {dto.Pid} · Private LAN Only)"
                            : "Stopped — Local TLS certificate exists. Run scripts/start-phonekey-wifi.ps1 to start Local Wi-Fi Mode.",
                        AvailableAdapters = adapters
                    };
                }
            }
            catch
            {
                // Fall through to adapter-only fallback cleanly
            }
        }

        string detectedIp = primaryAdapter?.Ipv4Address ?? string.Empty;
        return new LocalWifiServerStatus
        {
            IsLocalServerRunning = false,
            ComputerName = Environment.MachineName,
            AdapterName = primaryAdapter?.AdapterName ?? "No Active Private Wi-Fi / LAN Adapter",
            LanIp = detectedIp,
            Port = 8443,
            HttpsBaseUrl = string.IsNullOrWhiteSpace(detectedIp) ? string.Empty : $"https://{detectedIp}:8443",
            WssUrl = string.IsNullOrWhiteSpace(detectedIp) ? string.Empty : $"wss://{detectedIp}:8443/ws",
            StatusSummary = "Not Running — Start the local server with scripts/start-phonekey-wifi.ps1 to generate the local ECDSA TLS certificate and QR code.",
            AvailableAdapters = adapters
        };
    }

    private string? ResolveLocalServerInfoPath()
    {
        if (!string.IsNullOrWhiteSpace(_explicitInfoPath))
        {
            return _explicitInfoPath;
        }

        string? envOverride = Environment.GetEnvironmentVariable("PHONEKEY_LOCAL_TLS_INFO_PATH");
        if (!string.IsNullOrWhiteSpace(envOverride) && File.Exists(envOverride))
        {
            return envOverride;
        }

        // Prefer active Session 0 Service public non-secret metadata mirror when present and live.
        string servicePublicInfo = Path.Combine(AppDataPaths.DefaultPublicTlsInfoDirectory, "local-server-info.json");
        string servicePublicPid = Path.Combine(AppDataPaths.DefaultPublicTlsInfoDirectory, "local-server.pid");
        if (File.Exists(servicePublicInfo) && IsPidAliveNodeProcess(null, servicePublicPid))
        {
            return servicePublicInfo;
        }

        string[] startDirs = { AppContext.BaseDirectory, Environment.CurrentDirectory };
        foreach (string start in startDirs)
        {
            if (string.IsNullOrWhiteSpace(start)) continue;
            var dir = new DirectoryInfo(start);
            for (int depth = 0; depth < 8 && dir is not null; depth++)
            {
                string candidate = Path.Combine(dir.FullName, "Server", "data", "local-tls", "local-server-info.json");
                if (File.Exists(candidate))
                {
                    return candidate;
                }
                dir = dir.Parent;
            }
        }

        if (File.Exists(servicePublicInfo))
        {
            return servicePublicInfo;
        }

        return null;
    }

    private static bool IsPidAliveNodeProcess(int? infoPid, string pidFilePath)
    {
        int? pid = infoPid;
        if (File.Exists(pidFilePath))
        {
            if (int.TryParse(File.ReadAllText(pidFilePath).Trim(), out int filePid))
            {
                pid = filePid;
            }
        }
        else
        {
            // local-server.pid is deleted on clean server shutdown
            return false;
        }

        if (!pid.HasValue || pid.Value <= 0)
        {
            return false;
        }

        try
        {
            // Process.GetProcessesByName uses NtQuerySystemInformation without opening a
            // privileged handle, so non-elevated Session 1 clients can safely detect a live
            // Session 0 node.exe process owned by NT SERVICE\PhoneKeyBackgroundService.
            var nodeProcs = Process.GetProcessesByName("node");
            bool found = false;
            foreach (var p in nodeProcs)
            {
                try
                {
                    if (p.Id == pid.Value)
                    {
                        found = true;
                    }
                }
                finally
                {
                    p.Dispose();
                }
            }
            return found;
        }
        catch
        {
            return false;
        }
    }

    private sealed class LocalServerInfoFileDto
    {
        public string? ServerId { get; set; }
        public string? ComputerName { get; set; }
        public string? AdapterName { get; set; }
        public string? LanIp { get; set; }
        public int Port { get; set; }
        public string? HttpsBaseUrl { get; set; }
        public string? WssUrl { get; set; }
        public string? CertFingerprintSha256 { get; set; }
        public string? SpkiPinSha256 { get; set; }
        public string? CertNotAfterUtc { get; set; }
        public bool? LanOnlyRestricted { get; set; }
        public bool? DiscoveryEnabled { get; set; }
        public int? DiscoveryUdpPort { get; set; }
        public int? Pid { get; set; }
    }
}
