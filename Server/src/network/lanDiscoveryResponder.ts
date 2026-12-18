import dgram from 'node:dgram';
import type { Logger } from 'pino';
import { PROTOCOL_CONSTANTS } from '../models/protocol.js';
import { isPrivateLanOrLoopbackIp } from './lanNetworkInfo.js';

export const PHONEKEY_MDNS_SERVICE_TYPE = '_phonekey._tcp.local';
export const PHONEKEY_DISCOVERY_MULTICAST_ADDR = '239.255.84.43';
export const PHONEKEY_DISCOVERY_PROBE_TYPE = 'PHONEKEY_DISCOVER_V1';
export const PHONEKEY_DISCOVERY_RESPONSE_TYPE = 'PHONEKEY_DISCOVER_RESPONSE_V1';

export interface LocalDiscoveryInfo {
  serverId: string;
  computerName: string;
  lanIp: string;
  port: number;
  spkiPinSha256: string;
}

export interface LanDiscoveryAdvertisement {
  type: typeof PHONEKEY_DISCOVERY_RESPONSE_TYPE;
  protocolVersion: number;
  serverId: string;
  computerName: string;
  lanIp: string;
  port: number;
  tls: true;
  httpsBaseUrl: string;
  spkiPinPrefix: string;
  discoveryIsNotTrust: true;
}

function encodeDnsName(name: string): Buffer {
  const labels = name
    .replace(/\.$/, '')
    .split('.')
    .filter(Boolean);
  const parts: Buffer[] = [];
  for (const label of labels) {
    const b = Buffer.from(label, 'utf8').subarray(0, 63);
    parts.push(Buffer.from([b.length]), b);
  }
  parts.push(Buffer.from([0x00]));
  return Buffer.concat(parts);
}

function encodeDnsRecord(name: string, type: number, rclass: number, ttl: number, rdata: Buffer): Buffer {
  const header = Buffer.alloc(10);
  header.writeUInt16BE(type, 0);
  header.writeUInt16BE(rclass, 2);
  header.writeUInt32BE(ttl, 4);
  header.writeUInt16BE(rdata.length, 8);
  return Buffer.concat([encodeDnsName(name), header, rdata]);
}

function encodeTxtRdata(entries: string[]): Buffer {
  const bufs = entries.map((e) => {
    const b = Buffer.from(e, 'utf8').subarray(0, 255);
    return Buffer.concat([Buffer.from([b.length]), b]);
  });
  return Buffer.concat(bufs);
}

function sanitizeLabel(raw: string): string {
  const s = raw
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
  return s.length > 0 ? s.slice(0, 40) : 'PhoneKey-PC';
}

function buildMdnsResponsePacket(info: LocalDiscoveryInfo): Buffer {
  const safeHostLabel = sanitizeLabel(info.computerName).toLowerCase();
  const instanceName = `${sanitizeLabel(info.computerName)}.${PHONEKEY_MDNS_SERVICE_TYPE}`;
  const targetHost = `${safeHostLabel}.local`;
  const pinPrefix = info.spkiPinSha256.replace(/:/g, '').slice(0, 16);

  const header = Buffer.alloc(12);
  header.writeUInt16BE(0, 0); // ID = 0 per RFC 6762
  header.writeUInt16BE(0x8400, 2); // QR=1 (Response), AA=1 (Authoritative)
  header.writeUInt16BE(0, 4); // QDCOUNT
  header.writeUInt16BE(4, 6); // ANCOUNT (PTR, SRV, TXT, A)
  header.writeUInt16BE(0, 8); // NSCOUNT
  header.writeUInt16BE(0, 10); // ARCOUNT

  const ptrRecord = encodeDnsRecord(PHONEKEY_MDNS_SERVICE_TYPE, 12, 0x0001, 120, encodeDnsName(instanceName));

  const srvPrefix = Buffer.alloc(6);
  srvPrefix.writeUInt16BE(0, 0); // priority
  srvPrefix.writeUInt16BE(0, 2); // weight
  srvPrefix.writeUInt16BE(info.port, 4);
  const srvRecord = encodeDnsRecord(
    instanceName,
    33,
    0x8001, // cache-flush + IN
    120,
    Buffer.concat([srvPrefix, encodeDnsName(targetHost)]),
  );

  const txtRecord = encodeDnsRecord(
    instanceName,
    16,
    0x8001,
    120,
    encodeTxtRdata([
      `v=${PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION}`,
      `sid=${info.serverId}`,
      `name=${info.computerName.slice(0, 48)}`,
      'tls=1',
      `pin=${pinPrefix}`,
      'mode=local_wifi',
    ]),
  );

  const ipParts = info.lanIp.split('.').map((p) => Number(p));
  const ipBuf =
    ipParts.length === 4 && ipParts.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)
      ? Buffer.from(ipParts)
      : Buffer.from([127, 0, 0, 1]);
  const aRecord = encodeDnsRecord(targetHost, 1, 0x8001, 120, ipBuf);

  return Buffer.concat([header, ptrRecord, srvRecord, txtRecord, aRecord]);
}

function packetMentionsPhoneKeyService(msg: Buffer): boolean {
  if (msg.length < 12) return false;
  const flags = msg.readUInt16BE(2);
  // Only respond to DNS Queries (QR bit = 0)
  if ((flags & 0x8000) !== 0) return false;
  const ascii = msg.toString('latin1').toLowerCase();
  return ascii.includes('_phonekey') || ascii.includes('_services');
}

/**
 * Local-network-only discovery responder supporting BOTH:
 * 1. RFC 6762/6763 mDNS / DNS-SD (`_phonekey._tcp.local` on 224.0.0.251:5353) for Android NsdManager.
 * 2. Direct LAN UDP discovery probe (`UDP 45843` + multicast `239.255.84.43`) as a reliable fallback
 *    on consumer Wi-Fi routers that filter mDNS multicast.
 *
 * Security invariant: Discovery advertisements contain ONLY unauthenticated non-secret hints.
 * Clients MUST verify the full pinned TLS certificate/SPKI before sending credentials or auth frames.
 */
export class LanDiscoveryResponder {
  private udpSocket: dgram.Socket | null = null;
  private mdnsSocket: dgram.Socket | null = null;
  private boundUdpPort: number | null = null;

  constructor(
    private readonly info: LocalDiscoveryInfo,
    private readonly options: {
      udpPort: number;
      enableMdns: boolean;
      logger: Logger;
    },
  ) {}

  getBoundUdpPort(): number | null {
    return this.boundUdpPort;
  }

  buildAdvertisement(): LanDiscoveryAdvertisement {
    return {
      type: PHONEKEY_DISCOVERY_RESPONSE_TYPE,
      protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
      serverId: this.info.serverId,
      computerName: this.info.computerName,
      lanIp: this.info.lanIp,
      port: this.info.port,
      tls: true,
      httpsBaseUrl: `https://${this.info.lanIp}:${this.info.port}`,
      spkiPinPrefix: this.info.spkiPinSha256.replace(/:/g, '').slice(0, 16),
      discoveryIsNotTrust: true,
    };
  }

  async start(): Promise<void> {
    await this.startUdpProbeResponder();
    if (this.options.enableMdns) {
      await this.startMdnsResponder();
    }
  }

  async stop(): Promise<void> {
    const closeSocket = (sock: dgram.Socket | null): Promise<void> =>
      new Promise((resolve) => {
        if (!sock) {
          resolve();
          return;
        }
        try {
          sock.close(() => resolve());
        } catch {
          resolve();
        }
      });

    await Promise.all([closeSocket(this.udpSocket), closeSocket(this.mdnsSocket)]);
    this.udpSocket = null;
    this.mdnsSocket = null;
    this.boundUdpPort = null;
  }

  private async startUdpProbeResponder(): Promise<void> {
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    this.udpSocket = sock;

    sock.on('error', (err) => {
      this.options.logger.debug({ err }, 'LAN UDP discovery socket error');
    });

    sock.on('message', (msg, rinfo) => {
      // Strictly ignore non-LAN / public IP probes
      if (!isPrivateLanOrLoopbackIp(rinfo.address)) {
        return;
      }
      if (msg.length > 512) {
        return;
      }
      try {
        const parsed = JSON.parse(msg.toString('utf8')) as { type?: unknown };
        if (parsed.type !== PHONEKEY_DISCOVERY_PROBE_TYPE) {
          return;
        }
        const reply = Buffer.from(JSON.stringify(this.buildAdvertisement()), 'utf8');
        sock.send(reply, rinfo.port, rinfo.address, (err) => {
          if (err) {
            this.options.logger.debug({ err }, 'Failed to send LAN discovery reply');
          }
        });
      } catch {
        // Ignore malformed non-PhoneKey UDP packets silently
      }
    });

    await new Promise<void>((resolve) => {
      sock.once('error', () => {
        this.options.logger.warn(
          { port: this.options.udpPort },
          'LAN UDP discovery listener could not bind; manual IP entry remains available',
        );
        resolve();
      });

      sock.bind(this.options.udpPort, '0.0.0.0', () => {
        const addr = sock.address();
        this.boundUdpPort = typeof addr === 'object' ? addr.port : this.options.udpPort;
        try {
          sock.addMembership(PHONEKEY_DISCOVERY_MULTICAST_ADDR);
        } catch {
          // Unicast/broadcast discovery still works even if multicast group join is restricted
        }
        this.options.logger.info(
          { udpPort: this.boundUdpPort, lanIp: this.info.lanIp },
          'PhoneKey LAN UDP discovery responder active (unauthenticated hints only)',
        );
        resolve();
      });
    });
  }

  private async startMdnsResponder(): Promise<void> {
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    this.mdnsSocket = sock;

    sock.on('error', (err) => {
      this.options.logger.debug({ err }, 'mDNS responder socket notice');
    });

    sock.on('message', (msg, rinfo) => {
      if (!isPrivateLanOrLoopbackIp(rinfo.address)) {
        return;
      }
      if (!packetMentionsPhoneKeyService(msg)) {
        return;
      }
      const responsePacket = buildMdnsResponsePacket(this.info);
      sock.send(responsePacket, 5353, '224.0.0.251', () => {
        // Best-effort mDNS multicast reply
      });
    });

    await new Promise<void>((resolve) => {
      sock.once('error', () => {
        this.options.logger.debug('mDNS UDP 5353 unavailable; falling back to LAN UDP discovery responder');
        resolve();
      });

      sock.bind(5353, '0.0.0.0', () => {
        try {
          sock.addMembership('224.0.0.251');
          sock.setMulticastTTL(255);
          // Send initial unsolicited mDNS announcement for immediate Android NsdManager pickup
          const announcement = buildMdnsResponsePacket(this.info);
          sock.send(announcement, 5353, '224.0.0.251');
        } catch {
          // Best-effort multicast announcement
        }
        this.options.logger.info(
          { service: PHONEKEY_MDNS_SERVICE_TYPE, lanIp: this.info.lanIp, port: this.info.port },
          'PhoneKey mDNS/DNS-SD responder active',
        );
        resolve();
      });
    });
  }
}
