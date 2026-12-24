import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { loadConfig } from '../src/config/env.js';
import { PROTOCOL_CONSTANTS } from '../src/models/protocol.js';
import {
  PHONEKEY_DISCOVERY_PROBE_TYPE,
  PHONEKEY_DISCOVERY_RESPONSE_TYPE,
} from '../src/network/lanDiscoveryResponder.js';
import {
  isPrivateLanOrLoopbackIp,
  isPrivateRfc1918Ipv4,
} from '../src/network/lanNetworkInfo.js';
import { encodeProofOfPossessionPayload } from '../src/security/challengeCodec.js';
import {
  generateEphemeralP256KeyPair,
  generateSecureRandomBase64,
  signEcdsaP256Der,
} from '../src/security/crypto.js';
import { ensureLocalTlsCertificate } from '../src/security/localTlsCert.js';
import { createTestHarness, type TestHarness } from './helpers/testServer.js';

function httpsJsonRequest(params: {
  port: number;
  method?: string;
  urlPath: string;
  ca?: string;
  headers?: Record<string, string>;
  body?: unknown;
}): Promise<{ statusCode: number; body: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const payload = params.body !== undefined ? JSON.stringify(params.body) : undefined;
    const req = https.request(
      {
        hostname: '127.0.0.1',
        port: params.port,
        path: params.urlPath,
        method: params.method ?? 'GET',
        ca: params.ca,
        rejectUnauthorized: true,
        headers: {
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
          ...(params.headers ?? {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({
            statusCode: res.statusCode ?? 0,
            body: text ? (JSON.parse(text) as Record<string, unknown>) : {},
          });
        });
      },
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function waitForWsMessage(ws: WebSocket): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('WS message timeout')), 5000);
    ws.once('message', (data) => {
      clearTimeout(timer);
      resolve(JSON.parse(data.toString('utf8')) as Record<string, unknown>);
    });
    ws.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

function buildRegisterBody(ownerKey: string, deviceId: string, deviceType: 'WINDOWS' | 'ANDROID') {
  const kp = generateEphemeralP256KeyPair();
  const timestampUtc = new Date().toISOString();
  const nonceBase64 = generateSecureRandomBase64(32);
  const pop = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_REGISTER_DOMAIN, [
    ownerKey,
    deviceId,
    deviceType,
    kp.publicKeyFingerprint,
    timestampUtc,
    nonceBase64,
  ]);
  return {
    kp,
    body: {
      ownerKey,
      ownerDisplayName: 'Local Wi-Fi Owner',
      deviceId,
      displayName: deviceType === 'WINDOWS' ? 'Lenovo V14' : 'Galaxy S21 FE',
      deviceType,
      publicKeySpkiBase64: kp.publicKeySpkiBase64,
      timestampUtc,
      nonceBase64,
      proofOfPossessionSignatureBase64: signEcdsaP256Der(kp.privateKey, pop),
    },
  };
}

describe('Phase 08A Self-Hosted Local Wi-Fi Mode', () => {
  const harnesses: TestHarness[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (harnesses.length > 0) {
      const h = harnesses.pop();
      if (h) await h.teardown();
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) {
        try {
          fs.rmSync(dir, { recursive: true, force: true });
        } catch {
          // Ignore transient Windows handle release race
        }
      }
    }
  });

  it('strictly classifies RFC 1918 private LAN and loopback IPs while rejecting public IPs', () => {
    expect(isPrivateRfc1918Ipv4('10.0.0.1')).toBe(true);
    expect(isPrivateRfc1918Ipv4('172.16.0.1')).toBe(true);
    expect(isPrivateRfc1918Ipv4('172.31.255.254')).toBe(true);
    expect(isPrivateRfc1918Ipv4('192.168.1.42')).toBe(true);

    expect(isPrivateRfc1918Ipv4('172.15.255.255')).toBe(false);
    expect(isPrivateRfc1918Ipv4('172.32.0.1')).toBe(false);
    expect(isPrivateRfc1918Ipv4('192.169.1.1')).toBe(false);
    expect(isPrivateRfc1918Ipv4('8.8.8.8')).toBe(false);
    expect(isPrivateRfc1918Ipv4('203.0.113.10')).toBe(false);

    expect(isPrivateLanOrLoopbackIp('127.0.0.1')).toBe(true);
    expect(isPrivateLanOrLoopbackIp('::1')).toBe(true);
    expect(isPrivateLanOrLoopbackIp('::ffff:192.168.1.25')).toBe(true);
    expect(isPrivateLanOrLoopbackIp('fd12:3456:789a::1')).toBe(true);
    expect(isPrivateLanOrLoopbackIp('fe80::1%eth0')).toBe(true);

    expect(isPrivateLanOrLoopbackIp('1.1.1.1')).toBe(false);
    expect(isPrivateLanOrLoopbackIp('::ffff:8.8.4.4')).toBe(false);
    expect(isPrivateLanOrLoopbackIp('2001:4860:4860::8888')).toBe(false);
    expect(isPrivateLanOrLoopbackIp('')).toBe(false);
    expect(isPrivateLanOrLoopbackIp(undefined)).toBe(false);
  });

  it('generates a persistent ECDSA P-256 local TLS cert and preserves SPKI pin across DHCP IP changes', () => {
    const tlsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'phonekey-local-tls-'));
    tempDirs.push(tlsDir);

    const first = ensureLocalTlsCertificate({
      tlsDir,
      lanIpv4Addresses: ['192.168.1.42'],
      hostName: 'LENOVO-V14',
    });
    expect(first.regeneratedCert).toBe(true);
    expect(first.serverId.startsWith('srv_')).toBe(true);
    expect(first.sanIps).toContain('192.168.1.42');
    expect(first.sanIps).toContain('127.0.0.1');

    const x509First = new crypto.X509Certificate(first.certPem);
    expect(x509First.subjectAltName).toContain('IP Address:192.168.1.42');

    // Second call with same IP reuses existing cert without regenerating
    const second = ensureLocalTlsCertificate({
      tlsDir,
      lanIpv4Addresses: ['192.168.1.42'],
      hostName: 'LENOVO-V14',
    });
    expect(second.regeneratedCert).toBe(false);
    expect(second.serverId).toBe(first.serverId);
    expect(second.spkiPinSha256).toBe(first.spkiPinSha256);
    expect(second.certFingerprintSha256).toBe(first.certFingerprintSha256);

    // DHCP changes PC IP to 192.168.1.99: leaf cert re-signs with NEW IP SAN while keeping IDENTICAL serverId & SPKI pin!
    const afterDhcp = ensureLocalTlsCertificate({
      tlsDir,
      lanIpv4Addresses: ['192.168.1.99'],
      hostName: 'LENOVO-V14',
    });
    expect(afterDhcp.regeneratedCert).toBe(true);
    expect(afterDhcp.serverId).toBe(first.serverId);
    expect(afterDhcp.spkiPinSha256).toBe(first.spkiPinSha256);
    expect(afterDhcp.sanIps).toContain('192.168.1.99');
    const x509AfterDhcp = new crypto.X509Certificate(afterDhcp.certPem);
    expect(x509AfterDhcp.subjectAltName).toContain('IP Address:192.168.1.99');
  });

  it('validates Local Wi-Fi configuration fail-closed (mandatory HTTPS, no public bind IP)', () => {
    expect(() =>
      loadConfig({
        DEPLOYMENT_MODE: 'local_wifi',
        REQUIRE_HTTPS: false,
      }),
    ).toThrow(/REQUIRE_HTTPS/);

    expect(() =>
      loadConfig({
        DEPLOYMENT_MODE: 'local_wifi',
        ALLOW_INSECURE_LOOPBACK_HTTP: true,
      }),
    ).toThrow(/ALLOW_INSECURE_LOOPBACK_HTTP/);

    expect(() =>
      loadConfig({
        DEPLOYMENT_MODE: 'local_wifi',
        LOCAL_BIND_ADDRESS: '203.0.113.5',
      }),
    ).toThrow(/not a valid local\/private LAN bind address/);

    const valid = loadConfig({
      DEPLOYMENT_MODE: 'local_wifi',
      LOCAL_BIND_ADDRESS: '127.0.0.1',
    });
    expect(valid.DEPLOYMENT_MODE).toBe('local_wifi');
    expect(valid.REQUIRE_HTTPS).toBe(true);
    expect(valid.ALLOW_INSECURE_LOOPBACK_HTTP).toBe(false);
    expect(valid.LOCAL_WIFI_RESTRICT_TO_PRIVATE_LAN).toBe(true);
  });

  it('serves live Local Wi-Fi HTTPS/WSS with pinned cert verification, rejects untrusted certs & plaintext HTTP, and answers LAN UDP discovery', async () => {
    const tlsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'phonekey-wifi-srv-'));
    tempDirs.push(tlsDir);

    const h = await createTestHarness({
      DEPLOYMENT_MODE: 'local_wifi',
      LOCAL_BIND_ADDRESS: '127.0.0.1',
      LOCAL_TLS_DIR: tlsDir,
      ENABLE_LAN_DISCOVERY: true,
      LOCAL_DISCOVERY_PORT: 0,
      LOCAL_MDNS_ENABLED: false,
    });
    harnesses.push(h);

    expect(h.server.isDirectTls).toBe(true);
    const localInfo = h.server.getLocalWifiInfo();
    expect(localInfo).not.toBeNull();
    expect(localInfo?.deploymentMode).toBe('local_wifi');
    expect(localInfo?.windowsUnlockAuthority).toBe(false);
    expect(localInfo?.qrPayload.type).toBe('PHONEKEY_LOCAL_WIFI_V1');

    const certPem = fs.readFileSync(path.join(tlsDir, 'server-cert.pem'), 'utf8');
    expect(fs.existsSync(path.join(tlsDir, 'local-server-info.json'))).toBe(true);
    expect(fs.existsSync(path.join(tlsDir, 'local-server.pid'))).toBe(true);

    // 1. Plaintext HTTP against local HTTPS server fails
    await expect(
      new Promise<void>((resolve, reject) => {
        const req = http.get({ hostname: '127.0.0.1', port: h.port, path: '/api/v1/health' }, (res) => {
          reject(new Error(`Unexpected HTTP status ${res.statusCode}`));
        });
        req.on('error', () => resolve());
      }),
    ).resolves.toBeUndefined();

    // 2. HTTPS WITHOUT pinning this server's local certificate MUST FAIL TLS validation!
    await expect(
      httpsJsonRequest({
        port: h.port,
        urlPath: '/api/v1/health',
      }),
    ).rejects.toThrow();

    // 3. HTTPS WITH pinned local certificate succeeds
    const healthRes = await httpsJsonRequest({
      port: h.port,
      urlPath: '/api/v1/health',
      ca: certPem,
    });
    expect(healthRes.statusCode).toBe(200);
    expect(healthRes.body.deploymentMode).toBe('local_wifi');
    expect(healthRes.body.windowsUnlockAuthority).toBe(false);
    expect(healthRes.body.localSpkiPinSha256).toBe(localInfo?.spkiPinSha256);

    const infoRes = await httpsJsonRequest({
      port: h.port,
      urlPath: '/api/v1/local-wifi/info',
      ca: certPem,
    });
    expect(infoRes.statusCode).toBe(200);
    expect(infoRes.body.serverId).toBe(localInfo?.serverId);
    expect((infoRes.body.qrPayload as { type: string }).type).toBe('PHONEKEY_LOCAL_WIFI_V1');

    // 4. Register device over pinned HTTPS & establish authenticated WSS connection
    const reg = buildRegisterBody('owner_wifi', 'win_wifi_01', 'WINDOWS');
    const regRes = await httpsJsonRequest({
      port: h.port,
      method: 'POST',
      urlPath: '/api/v1/devices/register',
      ca: certPem,
      body: reg.body,
    });
    expect(regRes.statusCode).toBe(201);
    const sessionToken = (regRes.body.session as { sessionToken: string }).sessionToken;

    const ws = new WebSocket(`wss://127.0.0.1:${h.port}/ws`, {
      ca: certPem,
      rejectUnauthorized: true,
    });
    const welcome = await waitForWsMessage(ws);
    expect(welcome.type).toBe('DEVICE_CONNECT');

    ws.send(
      JSON.stringify({
        protocolVersion: 1,
        correlationId: 'wifi_auth_1',
        type: 'DEVICE_AUTH',
        payload: { sessionToken },
      }),
    );
    const authAck = await waitForWsMessage(ws);
    expect(authAck.type).toBe('DEVICE_AUTH_ACK');
    expect(h.server.wsHub.getConnectionCount()).toBe(1);
    ws.close();

    // 5. LAN UDP discovery probe receives unauthenticated hint with matching serverId & spkiPinPrefix
    const discoveryPort = localInfo?.discoveryUdpPort;
    expect(discoveryPort).toBeGreaterThan(0);

    const discoveryReply = await new Promise<Record<string, unknown>>((resolve, reject) => {
      const client = dgram.createSocket('udp4');
      const timer = setTimeout(() => {
        client.close();
        reject(new Error('LAN UDP discovery timed out'));
      }, 3000);
      client.on('message', (msg) => {
        clearTimeout(timer);
        client.close();
        resolve(JSON.parse(msg.toString('utf8')) as Record<string, unknown>);
      });
      const probe = Buffer.from(JSON.stringify({ type: PHONEKEY_DISCOVERY_PROBE_TYPE }), 'utf8');
      client.send(probe, discoveryPort!, '127.0.0.1', (err) => {
        if (err) {
          clearTimeout(timer);
          client.close();
          reject(err);
        }
      });
    });

    expect(discoveryReply.type).toBe(PHONEKEY_DISCOVERY_RESPONSE_TYPE);
    expect(discoveryReply.serverId).toBe(localInfo?.serverId);
    expect(discoveryReply.port).toBe(h.port);
    expect(discoveryReply.tls).toBe(true);
    expect(discoveryReply.discoveryIsNotTrust).toBe(true);
  });

  it('preserves existing USB Development Mode device registrations when switching to Local Wi-Fi Mode on the same SQLite DB', async () => {
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'phonekey-wifi-migrate-'));
    tempDirs.push(tempDir);
    const dbPath = path.join(tempDir, 'shared.db');
    const tlsDir = path.join(tempDir, 'local-tls');

    // Step 1: Register Windows device in existing USB Development Mode (HTTP loopback)
    const usbHarness = await createTestHarness(
      { DEPLOYMENT_MODE: 'usb_development' },
      { existingDbPath: dbPath, skipMigrations: false },
    );
    const reg = buildRegisterBody('owner_migrate', 'win_usb_existing', 'WINDOWS');
    const usbReg = await fetch(`${usbHarness.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(reg.body),
    });
    expect(usbReg.status).toBe(201);
    const usbSession = ((await usbReg.json()) as { session: { sessionToken: string } }).session.sessionToken;
    await usbHarness.server.stop();

    // Step 2: Start Local Wi-Fi Mode against the EXACT same SQLite database
    const wifiHarness = await createTestHarness(
      {
        DEPLOYMENT_MODE: 'local_wifi',
        LOCAL_BIND_ADDRESS: '127.0.0.1',
        LOCAL_TLS_DIR: tlsDir,
        ENABLE_LAN_DISCOVERY: false,
      },
      { existingDbPath: dbPath, skipMigrations: true },
    );
    harnesses.push(wifiHarness);

    const certPem = fs.readFileSync(path.join(tlsDir, 'server-cert.pem'), 'utf8');
    const devicesRes = await httpsJsonRequest({
      port: wifiHarness.port,
      urlPath: '/api/v1/devices',
      ca: certPem,
      headers: { Authorization: `Bearer ${usbSession}` },
    });
    expect(devicesRes.statusCode).toBe(200);
    const devices = devicesRes.body.devices as Array<{ deviceId: string }>;
    expect(devices.map((d) => d.deviceId)).toContain('win_usb_existing');
  });

  it('cleanly supersedes stale Android WebSocket on rapid Wi-Fi reconnect without duplicate activeWebSocketConnections', async () => {
    const tlsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'phonekey-wifi-reconn-'));
    tempDirs.push(tlsDir);

    const h = await createTestHarness({
      DEPLOYMENT_MODE: 'local_wifi',
      LOCAL_BIND_ADDRESS: '127.0.0.1',
      LOCAL_TLS_DIR: tlsDir,
      ENABLE_LAN_DISCOVERY: false,
    });
    harnesses.push(h);
    const certPem = fs.readFileSync(path.join(tlsDir, 'server-cert.pem'), 'utf8');

    const winReg = buildRegisterBody('owner_reconn', 'win_reconn_01', 'WINDOWS');
    const winRes = await httpsJsonRequest({
      port: h.port,
      method: 'POST',
      urlPath: '/api/v1/devices/register',
      ca: certPem,
      body: winReg.body,
    });
    expect(winRes.statusCode).toBe(201);
    const winToken = (winRes.body.session as { sessionToken: string }).sessionToken;

    const andReg = buildRegisterBody('owner_reconn', 'and_reconn_01', 'ANDROID');
    const andRes = await httpsJsonRequest({
      port: h.port,
      method: 'POST',
      urlPath: '/api/v1/devices/register',
      ca: certPem,
      body: andReg.body,
    });
    expect(andRes.statusCode).toBe(201);
    const andToken = (andRes.body.session as { sessionToken: string }).sessionToken;

    // Connect Windows & initial Android WSS
    const winWs = new WebSocket(`wss://127.0.0.1:${h.port}/ws`, { ca: certPem, rejectUnauthorized: true });
    await waitForWsMessage(winWs);
    winWs.send(JSON.stringify({ protocolVersion: 1, correlationId: 'win_1', type: 'DEVICE_AUTH', payload: { sessionToken: winToken } }));
    await waitForWsMessage(winWs);

    const andWs1 = new WebSocket(`wss://127.0.0.1:${h.port}/ws`, { ca: certPem, rejectUnauthorized: true });
    await waitForWsMessage(andWs1);
    andWs1.send(JSON.stringify({ protocolVersion: 1, correlationId: 'and_1', type: 'DEVICE_AUTH', payload: { sessionToken: andToken } }));
    await waitForWsMessage(andWs1);
    expect(h.server.wsHub.getConnectionCount()).toBe(2);

    // Simulate rapid Android reconnect while old socket has not yet closed (Wi-Fi toggle half-open)
    const oldClosed = new Promise<number>((resolve) => andWs1.once('close', (code) => resolve(code)));
    const andWs2 = new WebSocket(`wss://127.0.0.1:${h.port}/ws`, { ca: certPem, rejectUnauthorized: true });
    await waitForWsMessage(andWs2);
    andWs2.send(JSON.stringify({ protocolVersion: 1, correlationId: 'and_2', type: 'DEVICE_AUTH', payload: { sessionToken: andToken } }));
    const ack2 = await waitForWsMessage(andWs2);
    expect(ack2.type).toBe('DEVICE_AUTH_ACK');

    // Immediately after supersession, connection count MUST remain exactly 2 (zero stale duplicates!)
    expect(h.server.wsHub.getConnectionCount()).toBe(2);
    expect(h.server.wsHub.isDeviceOnline('and_reconn_01')).toBe(true);
    expect(await oldClosed).toBe(4409);

    // Ensure old socket's close event did NOT mark Android offline or corrupt count
    expect(h.server.wsHub.isDeviceOnline('and_reconn_01')).toBe(true);
    expect(h.server.wsHub.getConnectionCount()).toBe(2);

    // Clean disconnect marks Android offline and drops active count to 1 (Windows only)
    const and2Closed = new Promise<void>((resolve) => andWs2.once('close', () => resolve()));
    andWs2.close();
    await and2Closed;
    await new Promise((r) => setTimeout(r, 50));
    expect(h.server.wsHub.isDeviceOnline('and_reconn_01')).toBe(false);
    expect(h.server.wsHub.getConnectionCount()).toBe(1);

    winWs.close();
  });
});
