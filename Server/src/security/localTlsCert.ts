import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { formatColonFingerprintSha256 } from './crypto.js';

export interface LocalTlsMaterial {
  serverId: string;
  hostName: string;
  keyPath: string;
  certPath: string;
  metadataPath: string;
  keyPem: string;
  certPem: string;
  certFingerprintSha256: string;
  spkiPinSha256: string;
  sanIps: string[];
  sanDnsNames: string[];
  notBeforeUtc: string;
  notAfterUtc: string;
  regeneratedCert: boolean;
}

interface StoredTlsIdentityMetadata {
  serverId: string;
  hostName: string;
  spkiPinSha256: string;
  certFingerprintSha256: string;
  sanIps: string[];
  sanDnsNames: string[];
  notBeforeUtc: string;
  notAfterUtc: string;
}

// -----------------------------------------------------------------------------
// Minimal RFC 5280 ASN.1 DER Encoder (zero external OpenSSL binary required!)
// -----------------------------------------------------------------------------

function derLength(len: number): Buffer {
  if (len < 0x80) return Buffer.from([len]);
  const bytes: number[] = [];
  let rem = len;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSequence(items: Buffer[]): Buffer {
  return derTag(0x30, Buffer.concat(items));
}

function derSet(items: Buffer[]): Buffer {
  return derTag(0x31, Buffer.concat(items));
}

function derExplicit(tagNum: number, inner: Buffer): Buffer {
  return derTag(0xa0 | tagNum, inner);
}

function derInteger(bytes: Buffer): Buffer {
  let b = bytes;
  while (b.length > 1 && b[0] === 0x00 && (b[1]! & 0x80) === 0) {
    b = b.subarray(1);
  }
  if (b.length === 0) {
    b = Buffer.from([0x00]);
  } else if ((b[0]! & 0x80) !== 0) {
    b = Buffer.concat([Buffer.from([0x00]), b]);
  }
  return derTag(0x02, b);
}

function derSmallInt(n: number): Buffer {
  if (n === 0) return derTag(0x02, Buffer.from([0x00]));
  const bytes: number[] = [];
  let rem = n;
  while (rem > 0) {
    bytes.unshift(rem & 0xff);
    rem >>= 8;
  }
  return derInteger(Buffer.from(bytes));
}

function derBitString(bytes: Buffer, unusedBits = 0): Buffer {
  return derTag(0x03, Buffer.concat([Buffer.from([unusedBits]), bytes]));
}

function derOctetString(bytes: Buffer): Buffer {
  return derTag(0x04, bytes);
}

function derBoolean(val: boolean): Buffer {
  return derTag(0x01, Buffer.from([val ? 0xff : 0x00]));
}

function derOid(oid: string): Buffer {
  const parts = oid.split('.').map((p) => Number(p));
  const out: number[] = [parts[0]! * 40 + parts[1]!];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i]!;
    const encoded: number[] = [val & 0x7f];
    val >>>= 7;
    while (val > 0) {
      encoded.unshift((val & 0x7f) | 0x80);
      val >>>= 7;
    }
    out.push(...encoded);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8String(str: string): Buffer {
  return derTag(0x0c, Buffer.from(str, 'utf8'));
}

function derTime(date: Date): Buffer {
  const y = date.getUTCFullYear();
  const pad = (v: number) => String(v).padStart(2, '0');
  const rest = `${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  if (y >= 1950 && y <= 2049) {
    return derTag(0x17, Buffer.from(`${pad(y % 100)}${rest}`, 'ascii')); // UTCTime
  }
  return derTag(0x18, Buffer.from(`${String(y).padStart(4, '0')}${rest}`, 'ascii')); // GeneralizedTime
}

function derName(attrs: Array<{ oid: string; value: string }>): Buffer {
  return derSequence(
    attrs.map((a) => derSet([derSequence([derOid(a.oid), derUtf8String(a.value)])])),
  );
}

function ipv4ToBytes(ip: string): Buffer | null {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return Buffer.from(parts);
}

function buildSanExtension(dnsNames: string[], ips: string[]): Buffer {
  const entries: Buffer[] = [];

  for (const dns of dnsNames) {
    entries.push(derTag(0x82, Buffer.from(dns, 'ascii'))); // dNSName [2]
  }
  for (const ip of ips) {
    if (ip === '::1') {
      entries.push(
        derTag(0x87, Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])), // iPAddress [7] IPv6 loopback
      );
      continue;
    }
    const v4 = ipv4ToBytes(ip);
    if (v4) {
      entries.push(derTag(0x87, v4)); // iPAddress [7] IPv4
    }
  }

  const sanValue = derSequence(entries);
  return derSequence([derOid('2.5.29.17'), derOctetString(sanValue)]);
}

function buildSelfSignedEcdsaP256CertPem(params: {
  privateKey: crypto.KeyObject;
  publicKeySpkiDer: Buffer;
  commonName: string;
  serverId: string;
  dnsNames: string[];
  ips: string[];
  notBefore: Date;
  notAfter: Date;
}): { certPem: string; certDer: Buffer } {
  // RFC 5280 positive 16-byte random serial number (MSB cleared so positive unsigned)
  const serialBytes = crypto.randomBytes(16);
  serialBytes[0] = (serialBytes[0]! & 0x7f) | 0x01;

  // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
  const sigAlgId = derSequence([derOid('1.2.840.10045.4.3.2')]);

  const dn = derName([
    { oid: '2.5.4.10', value: 'Nuranova Solutions PhoneKey Local' },
    { oid: '2.5.4.11', value: params.serverId },
    { oid: '2.5.4.3', value: params.commonName },
  ]);

  const validity = derSequence([derTime(params.notBefore), derTime(params.notAfter)]);

  // BasicConstraints: critical, CA:FALSE (self-signed leaf server identity)
  const basicConstraintsExt = derSequence([
    derOid('2.5.29.19'),
    derBoolean(true),
    derOctetString(derSequence([])),
  ]);

  // KeyUsage: critical, digitalSignature (bit 0 -> 0x80, 7 unused bits)
  const keyUsageExt = derSequence([
    derOid('2.5.29.15'),
    derBoolean(true),
    derOctetString(derBitString(Buffer.from([0x80]), 7)),
  ]);

  // ExtendedKeyUsage: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
  const ekuExt = derSequence([
    derOid('2.5.29.37'),
    derOctetString(derSequence([derOid('1.3.6.1.5.5.7.3.1')])),
  ]);

  // SubjectKeyIdentifier: SHA-256 truncated to 20 bytes of SPKI
  const skiHash = crypto.createHash('sha256').update(params.publicKeySpkiDer).digest().subarray(0, 20);
  const skiExt = derSequence([derOid('2.5.29.14'), derOctetString(derOctetString(skiHash))]);

  const sanExt = buildSanExtension(params.dnsNames, params.ips);

  const extensions = derExplicit(3, derSequence([basicConstraintsExt, keyUsageExt, ekuExt, skiExt, sanExt]));

  const tbsCertificate = derSequence([
    derExplicit(0, derSmallInt(2)), // X.509 v3
    derInteger(serialBytes),
    sigAlgId,
    dn,
    validity,
    dn,
    params.publicKeySpkiDer,
    extensions,
  ]);

  const signatureDer = crypto.sign('sha256', tbsCertificate, {
    key: params.privateKey,
    dsaEncoding: 'der',
  });

  const certDer = derSequence([tbsCertificate, sigAlgId, derBitString(signatureDer, 0)]);
  const b64 = certDer.toString('base64').match(/.{1,64}/g)?.join('\n') ?? certDer.toString('base64');
  const certPem = `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
  return { certPem, certDer };
}

function sanitizeMdnsHostname(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-]/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '');
  return cleaned.length > 0 ? cleaned.slice(0, 48) : 'phonekey-pc';
}

/**
 * Loads or securely provisions this PC's persistent ECDSA P-256 Local Wi-Fi TLS server identity.
 *
 * Security & DHCP resilience:
 * - The ECDSA P-256 private key (`server-key.pem`) is generated once and preserved across
 *   restarts and DHCP LAN IP changes, keeping `spkiPinSha256` stable for enrolled devices.
 * - If the PC's private LAN IPv4 address changes or the leaf certificate has < 30 days left,
 *   the leaf X.509 v3 certificate is re-signed with the SAME private key and updated IP SANs.
 * - Never exports or logs the private key; sets restrictive file permissions where supported.
 */
export function ensureLocalTlsCertificate(params: {
  tlsDir: string;
  lanIpv4Addresses: string[];
  hostName?: string;
  validityDays?: number;
  forceRegenerateCert?: boolean;
}): LocalTlsMaterial {
  const resolvedDir = path.resolve(params.tlsDir);
  fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });

  const keyPath = path.join(resolvedDir, 'server-key.pem');
  const certPath = path.join(resolvedDir, 'server-cert.pem');
  const metadataPath = path.join(resolvedDir, 'server-identity.json');

  const hostName = (params.hostName ?? os.hostname()).trim() || 'PhoneKey-PC';
  const mdnsHost = `${sanitizeMdnsHostname(hostName)}.local`;

  const desiredIps = Array.from(
    new Set(['127.0.0.1', '::1', ...params.lanIpv4Addresses.map((ip) => ip.trim()).filter(Boolean)]),
  ).sort();
  const desiredDns = Array.from(new Set(['localhost', mdnsHost])).sort();

  let privateKey: crypto.KeyObject;
  let keyPem: string;
  let serverId: string;

  if (fs.existsSync(keyPath)) {
    keyPem = fs.readFileSync(keyPath, 'utf8');
    privateKey = crypto.createPrivateKey(keyPem);
    if (fs.existsSync(metadataPath)) {
      try {
        const meta = JSON.parse(fs.readFileSync(metadataPath, 'utf8')) as Partial<StoredTlsIdentityMetadata>;
        serverId =
          typeof meta.serverId === 'string' && meta.serverId.startsWith('srv_')
            ? meta.serverId
            : `srv_${crypto.randomBytes(8).toString('hex')}`;
      } catch {
        serverId = `srv_${crypto.randomBytes(8).toString('hex')}`;
      }
    } else {
      serverId = `srv_${crypto.randomBytes(8).toString('hex')}`;
    }
  } else {
    const generated = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    privateKey = generated.privateKey;
    keyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    serverId = `srv_${crypto.randomBytes(8).toString('hex')}`;
    fs.writeFileSync(keyPath, keyPem, { encoding: 'utf8', mode: 0o600 });
    try {
      fs.chmodSync(keyPath, 0o600);
    } catch {
      // Best effort on Windows NTFS
    }
  }

  const publicKey = crypto.createPublicKey(privateKey);
  const publicKeySpkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const spkiPinSha256 = formatColonFingerprintSha256(publicKeySpkiDer);

  // Reuse existing cert if valid, >= 30 days remaining, same SPKI, and contains all desired LAN IPs
  if (!params.forceRegenerateCert && fs.existsSync(certPath) && fs.existsSync(metadataPath)) {
    try {
      const existingCertPem = fs.readFileSync(certPath, 'utf8');
      const existingMeta = JSON.parse(
        fs.readFileSync(metadataPath, 'utf8'),
      ) as StoredTlsIdentityMetadata;
      const x509 = new crypto.X509Certificate(existingCertPem);
      const validToMs = Date.parse(x509.validTo);
      const validFromMs = Date.parse(x509.validFrom);
      const nowMs = Date.now();
      const thirtyDaysMs = 30 * 24 * 60 * 60 * 1000;
      const allIpsPresent = desiredIps.every((ip) => (existingMeta.sanIps ?? []).includes(ip));
      const allDnsPresent = desiredDns.every((d) => (existingMeta.sanDnsNames ?? []).includes(d));

      if (
        existingMeta.spkiPinSha256 === spkiPinSha256 &&
        allIpsPresent &&
        allDnsPresent &&
        !Number.isNaN(validToMs) &&
        !Number.isNaN(validFromMs) &&
        validFromMs <= nowMs &&
        validToMs - nowMs > thirtyDaysMs
      ) {
        return {
          serverId,
          hostName,
          keyPath,
          certPath,
          metadataPath,
          keyPem,
          certPem: existingCertPem,
          certFingerprintSha256: x509.fingerprint256.toUpperCase(),
          spkiPinSha256,
          sanIps: existingMeta.sanIps,
          sanDnsNames: existingMeta.sanDnsNames,
          notBeforeUtc: new Date(validFromMs).toISOString(),
          notAfterUtc: new Date(validToMs).toISOString(),
          regeneratedCert: false,
        };
      }
    } catch {
      // Re-sign leaf cert cleanly below using the SAME persistent private key
    }
  }

  const validityDays = Math.min(Math.max(params.validityDays ?? 365, 7), 825);
  // Backdate NotBefore by 5 minutes to tolerate slight phone/PC clock skew
  const notBefore = new Date(Date.now() - 5 * 60 * 1000);
  const notAfter = new Date(Date.now() + validityDays * 24 * 60 * 60 * 1000);

  const { certPem } = buildSelfSignedEcdsaP256CertPem({
    privateKey,
    publicKeySpkiDer,
    commonName: `PhoneKey Local (${hostName})`,
    serverId,
    dnsNames: desiredDns,
    ips: desiredIps,
    notBefore,
    notAfter,
  });

  // Self-verify generated X.509 v3 DER/PEM using Node's native OpenSSL parser
  const parsed = new crypto.X509Certificate(certPem);
  if (!parsed.verify(publicKey)) {
    throw new Error('Self-verification of generated local TLS ECDSA P-256 certificate failed.');
  }

  const certFingerprintSha256 = parsed.fingerprint256.toUpperCase();
  fs.writeFileSync(certPath, certPem, { encoding: 'utf8', mode: 0o644 });

  const meta: StoredTlsIdentityMetadata = {
    serverId,
    hostName,
    spkiPinSha256,
    certFingerprintSha256,
    sanIps: desiredIps,
    sanDnsNames: desiredDns,
    notBeforeUtc: notBefore.toISOString(),
    notAfterUtc: notAfter.toISOString(),
  };
  fs.writeFileSync(metadataPath, JSON.stringify(meta, null, 2), { encoding: 'utf8', mode: 0o644 });

  return {
    serverId,
    hostName,
    keyPath,
    certPath,
    metadataPath,
    keyPem,
    certPem,
    certFingerprintSha256,
    spkiPinSha256,
    sanIps: desiredIps,
    sanDnsNames: desiredDns,
    notBeforeUtc: notBefore.toISOString(),
    notAfterUtc: notAfter.toISOString(),
    regeneratedCert: true,
  };
}
