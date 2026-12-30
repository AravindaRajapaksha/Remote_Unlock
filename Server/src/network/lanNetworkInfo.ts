import net from 'node:net';
import os from 'node:os';

export interface LanInterfaceInfo {
  adapterName: string;
  ipv4: string;
  netmask: string;
  cidr: string;
  isLikelyVirtual: boolean;
  priority: number;
}

export interface LocalWifiQrPayload {
  type: 'PHONEKEY_LOCAL_WIFI_V1';
  protocolVersion: number;
  serverId: string;
  computerName: string;
  lanIp: string;
  port: number;
  httpsBaseUrl: string;
  certFingerprintSha256: string;
  spkiPinSha256: string;
  certNotAfterUtc: string;
}

export interface LocalWifiRuntimeInfo {
  deploymentMode: 'local_wifi';
  serverId: string;
  computerName: string;
  adapterName: string;
  lanIp: string;
  availableLanInterfaces: LanInterfaceInfo[];
  bindAddress: string;
  port: number;
  httpsBaseUrl: string;
  wssUrl: string;
  certFingerprintSha256: string;
  spkiPinSha256: string;
  certNotBeforeUtc: string;
  certNotAfterUtc: string;
  sanIps: string[];
  lanOnlyRestricted: boolean;
  discoveryEnabled: boolean;
  discoveryUdpPort: number | null;
  mdnsEnabled: boolean;
  pid: number;
  startedAtUtc: string;
  qrPayload: LocalWifiQrPayload;
  windowsUnlockAuthority: false;
}

const VIRTUAL_ADAPTER_PATTERN =
  /(vethernet|wsl|hyper-v|virtualbox|vmware|docker|tailscale|zerotier|wireguard|nordlynx|tun|tap|loopback|bluetooth|teredo|isatap)/i;

const PREFERRED_WIFI_LAN_PATTERN = /(wi-fi|wifi|wlan|wireless|ethernet|en0|en1|eth0|wlp)/i;

/**
 * Returns true if the supplied IPv4 string belongs to RFC 1918 private LAN space:
 * 10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16.
 */
export function isPrivateRfc1918Ipv4(ip: string): boolean {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return false;
  }
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 172 && b !== undefined && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

/**
 * Returns true if the supplied remote IP address is strictly loopback (127.0.0.0/8 or ::1).
 */
export function isLoopbackIp(rawIp: string | undefined | null): boolean {
  if (!rawIp) return false;
  let cleaned = rawIp.trim().toLowerCase();
  if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
    cleaned = cleaned.slice(1, -1);
  }
  const zoneIdx = cleaned.indexOf('%');
  if (zoneIdx !== -1) {
    cleaned = cleaned.slice(0, zoneIdx);
  }
  if (cleaned.startsWith('::ffff:')) {
    cleaned = cleaned.slice('::ffff:'.length);
  }
  const version = net.isIP(cleaned);
  if (version === 4) {
    return cleaned.startsWith('127.');
  }
  if (version === 6) {
    return cleaned === '::1';
  }
  return false;
}

/**
 * Returns true if the supplied remote IP address is loopback or private LAN (RFC 1918 IPv4,
 * IPv4-mapped IPv6 ::ffff:192.168.x.x, IPv6 loopback ::1, or IPv6 ULA fc00::/7 / link-local fe80::/10).
 * Rejects all public internet IP addresses fail-closed.
 */
export function isPrivateLanOrLoopbackIp(rawIp: string | undefined | null): boolean {
  if (!rawIp) return false;
  let cleaned = rawIp.trim().toLowerCase();
  if (cleaned.startsWith('[') && cleaned.endsWith(']')) {
    cleaned = cleaned.slice(1, -1);
  }
  // Strip IPv6 zone index (e.g., fe80::1%eth0)
  const zoneIdx = cleaned.indexOf('%');
  if (zoneIdx !== -1) {
    cleaned = cleaned.slice(0, zoneIdx);
  }
  // Handle IPv4-mapped IPv6 (e.g., ::ffff:192.168.1.25)
  if (cleaned.startsWith('::ffff:')) {
    cleaned = cleaned.slice('::ffff:'.length);
  }

  const version = net.isIP(cleaned);
  if (version === 4) {
    if (cleaned.startsWith('127.')) return true;
    return isPrivateRfc1918Ipv4(cleaned);
  }
  if (version === 6) {
    if (cleaned === '::1') return true;
    // Match full 16-bit first group strictly so compressed 00fc::1/00fd::1 are NOT misclassified
    // as ULA (fc00::/7) and the full link-local fe80::/10 range (fe80..febf) is recognized.
    if (/^f[cd][0-9a-f]{2}:/.test(cleaned) || /^fe[89ab][0-9a-f]:/.test(cleaned)) {
      return true;
    }
  }
  return false;
}

/**
 * Detects active RFC 1918 private IPv4 network interfaces on this host, ordered by preference
 * (physical Wi-Fi / Ethernet adapters first, virtual/WSL/Docker adapters last).
 */
export function detectPrivateLanInterfaces(): LanInterfaceInfo[] {
  const ifaces = os.networkInterfaces();
  const found: LanInterfaceInfo[] = [];

  for (const [adapterName, addresses] of Object.entries(ifaces)) {
    if (!addresses) continue;
    for (const addr of addresses) {
      if (addr.internal || addr.family !== 'IPv4') continue;
      if (!isPrivateRfc1918Ipv4(addr.address)) continue;

      const isLikelyVirtual = VIRTUAL_ADAPTER_PATTERN.test(adapterName);
      let priority = 50;
      if (!isLikelyVirtual && PREFERRED_WIFI_LAN_PATTERN.test(adapterName)) {
        priority = 100;
      } else if (!isLikelyVirtual) {
        priority = 80;
      } else {
        priority = 10;
      }
      // Slightly prefer 192.168.x.x / 10.x.x.x over virtual 172.16-31.x.x (often Hyper-V/WSL)
      if (!isLikelyVirtual && addr.address.startsWith('192.168.')) {
        priority += 10;
      }

      found.push({
        adapterName,
        ipv4: addr.address,
        netmask: addr.netmask,
        cidr: addr.cidr ?? `${addr.address}/24`,
        isLikelyVirtual,
        priority,
      });
    }
  }

  return found.sort((a, b) => b.priority - a.priority || a.adapterName.localeCompare(b.adapterName));
}

export function selectPrimaryLanInterface(
  preferredHost?: string,
  interfaces: LanInterfaceInfo[] = detectPrivateLanInterfaces(),
): LanInterfaceInfo | null {
  if (preferredHost && preferredHost !== '0.0.0.0' && preferredHost !== '::') {
    const exact = interfaces.find((i) => i.ipv4 === preferredHost);
    if (exact) return exact;
  }
  return interfaces[0] ?? null;
}
