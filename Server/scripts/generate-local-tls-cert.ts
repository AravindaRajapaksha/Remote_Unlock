import path from 'node:path';
import { detectPrivateLanInterfaces, selectPrimaryLanInterface } from '../src/network/lanNetworkInfo.js';
import { ensureLocalTlsCertificate } from '../src/security/localTlsCert.js';

const args = process.argv.slice(2);
const force = args.includes('--force');
const dirIdx = args.indexOf('--dir');
const tlsDir =
  dirIdx !== -1 && args[dirIdx + 1]
    ? args[dirIdx + 1]!
    : process.env.LOCAL_TLS_DIR || './data/local-tls';

const interfaces = detectPrivateLanInterfaces();
const primary = selectPrimaryLanInterface(process.env.LOCAL_BIND_ADDRESS, interfaces);
const sanIps = interfaces.map((i) => i.ipv4);

const material = ensureLocalTlsCertificate({
  tlsDir: path.resolve(tlsDir),
  lanIpv4Addresses: sanIps,
  forceRegenerateCert: force,
});

console.log('PhoneKey Local Wi-Fi TLS Certificate Ready (ECDSA P-256 X.509 v3)');
console.log(`  Server ID:        ${material.serverId}`);
console.log(`  Computer Name:    ${material.hostName}`);
console.log(`  Primary LAN IP:   ${primary ? `${primary.ipv4} (${primary.adapterName})` : '127.0.0.1 (no active private LAN adapter detected)'}`);
console.log(`  SAN IPs:          ${material.sanIps.join(', ')}`);
console.log(`  Cert Path:        ${material.certPath}`);
console.log(`  Cert SHA-256:     ${material.certFingerprintSha256}`);
console.log(`  SPKI Pin SHA-256: ${material.spkiPinSha256}`);
console.log(`  Valid Until UTC:  ${material.notAfterUtc}`);
console.log(`  Leaf Re-signed:   ${material.regeneratedCert ? 'Yes' : 'No (reused existing valid cert)'}`);
