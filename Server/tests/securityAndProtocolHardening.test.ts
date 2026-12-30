import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { SimulatedPhoneKeyClient } from '../scripts/sim-shared.js';
import { PROTOCOL_CONSTANTS } from '../src/models/protocol.js';
import { isPrivateLanOrLoopbackIp } from '../src/network/lanNetworkInfo.js';
import { encodeProofOfPossessionPayload } from '../src/security/challengeCodec.js';
import {
  generateEphemeralP256KeyPair,
  generateSecureRandomBase64,
  sha256Hex,
  signEcdsaP256Der,
} from '../src/security/crypto.js';
import { createTestHarness, type TestHarness } from './helpers/testServer.js';

function httpsJsonRequest(params: {
  port: number;
  method?: string;
  urlPath: string;
  ca: string;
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
          ...(payload
            ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) }
            : {}),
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

function buildRegisterBody(
  ownerKey: string,
  deviceId: string,
  deviceType: 'WINDOWS' | 'ANDROID',
  overrideKey?: {
    publicKeySpkiBase64: string;
    publicKeyFingerprint: string;
    privateKey: ReturnType<typeof generateEphemeralP256KeyPair>['privateKey'];
  },
) {
  const kp = overrideKey ?? generateEphemeralP256KeyPair();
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
      ownerDisplayName: 'Hardening Test Owner',
      deviceId,
      displayName: deviceId,
      deviceType,
      publicKeySpkiBase64: kp.publicKeySpkiBase64,
      timestampUtc,
      nonceBase64,
      proofOfPossessionSignatureBase64: signEcdsaP256Der(kp.privateKey, pop),
    },
  };
}

describe('Server Security, Transactional & Protocol Hardening Regressions', () => {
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
          // Ignore transient handle cleanup
        }
      }
    }
  });

  it('strictly validates IPv6 ULA (fc00::/7) and link-local (fe80::/10) first 16-bit groups', () => {
    expect(isPrivateLanOrLoopbackIp('fc00::1')).toBe(true);
    expect(isPrivateLanOrLoopbackIp('fd12:3456:789a::1')).toBe(true);
    expect(isPrivateLanOrLoopbackIp('fe80::1')).toBe(true);
    expect(isPrivateLanOrLoopbackIp('fe81::1')).toBe(true);
    expect(isPrivateLanOrLoopbackIp('febf::1')).toBe(true);

    expect(isPrivateLanOrLoopbackIp('fc::1')).toBe(false);
    expect(isPrivateLanOrLoopbackIp('fd::1')).toBe(false);
    expect(isPrivateLanOrLoopbackIp('fec0::1')).toBe(false);
    expect(isPrivateLanOrLoopbackIp('fc.attacker.com')).toBe(false);
    expect(isPrivateLanOrLoopbackIp('fd.attacker.com')).toBe(false);
  });

  it('blocks unpaired rogue LAN peers from enumerating, modifying, or revoking other devices in open Local Wi-Fi Mode', async () => {
    const tlsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'phonekey-lan-iso-'));
    tempDirs.push(tlsDir);

    const h = await createTestHarness({
      DEPLOYMENT_MODE: 'local_wifi',
      LOCAL_BIND_ADDRESS: '127.0.0.1',
      LOCAL_TLS_DIR: tlsDir,
      ENABLE_LAN_DISCOVERY: false,
    });
    harnesses.push(h);
    const certPem = fs.readFileSync(path.join(tlsDir, 'server-cert.pem'), 'utf8');

    const victimWin = buildRegisterBody('owner_phonekey', 'win_victim_01', 'WINDOWS');
    const winRes = await httpsJsonRequest({
      port: h.port,
      method: 'POST',
      urlPath: '/api/v1/devices/register',
      ca: certPem,
      body: victimWin.body,
    });
    expect(winRes.statusCode).toBe(201);

    // Rogue LAN device guesses predictable ownerKey 'owner_phonekey'
    const roguePhone = buildRegisterBody('owner_phonekey', 'and_rogue_99', 'ANDROID');
    const rogueRes = await httpsJsonRequest({
      port: h.port,
      method: 'POST',
      urlPath: '/api/v1/devices/register',
      ca: certPem,
      body: roguePhone.body,
    });
    expect(rogueRes.statusCode).toBe(201);
    const rogueToken = (rogueRes.body.session as { sessionToken: string }).sessionToken;

    // 1. Rogue peer cannot enumerate victim Windows device
    const listRes = await httpsJsonRequest({
      port: h.port,
      urlPath: '/api/v1/devices',
      ca: certPem,
      headers: { Authorization: `Bearer ${rogueToken}` },
    });
    expect(listRes.statusCode).toBe(200);
    const visibleIds = (listRes.body.devices as Array<{ deviceId: string }>).map((d) => d.deviceId);
    expect(visibleIds).toEqual(['and_rogue_99']);

    // 2. Rogue peer cannot rename or disable victim PC
    const patchRes = await httpsJsonRequest({
      port: h.port,
      method: 'PATCH',
      urlPath: '/api/v1/devices/win_victim_01',
      ca: certPem,
      headers: { Authorization: `Bearer ${rogueToken}` },
      body: { isEnabled: false },
    });
    expect(patchRes.statusCode).toBe(403);
    expect((patchRes.body.error as { code: string }).code).toBe(
      'PAIRING_REQUIRED_FOR_REMOTE_MANAGEMENT',
    );

    // 3. Rogue peer cannot revoke victim PC
    const revokeRes = await httpsJsonRequest({
      port: h.port,
      method: 'POST',
      urlPath: '/api/v1/devices/win_victim_01/revoke',
      ca: certPem,
      headers: { Authorization: `Bearer ${rogueToken}` },
      body: { reason: 'Malicious LAN revocation attempt' },
    });
    expect(revokeRes.statusCode).toBe(403);
    expect((revokeRes.body.error as { code: string }).code).toBe(
      'PAIRING_REQUIRED_FOR_REMOTE_MANAGEMENT',
    );
  });

  it('preserves single-use pke_ enrollment token when device registration rolls back on duplicate public key', async () => {
    const bootstrapSecret = 'S3cur3_Bootstrap_Secret_For_Tx_Rollback_Test_9911!';
    const h = await createTestHarness({
      REGISTRATION_ENROLLMENT_SECRET: bootstrapSecret,
    });
    harnesses.push(h);

    const winReg = buildRegisterBody('owner_tx_test', 'win_tx_01', 'WINDOWS');
    const winRes = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-PhoneKey-Enrollment-Token': bootstrapSecret,
      },
      body: JSON.stringify(winReg.body),
    });
    expect(winRes.status).toBe(201);
    const winToken = ((await winRes.json()) as { session: { sessionToken: string } }).session
      .sessionToken;

    // Mint a single-use pke_ token for Android
    const tokRes = await fetch(`${h.baseUrl}/api/v1/owners/enrollment-tokens`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${winToken}`,
      },
      body: JSON.stringify({ allowedDeviceType: 'ANDROID', expiresInSeconds: 300 }),
    });
    expect(tokRes.status).toBe(201);
    const pkeToken = ((await tokRes.json()) as { enrollmentToken: string }).enrollmentToken;
    expect(pkeToken.startsWith('pke_')).toBe(true);

    // Attempt registration using the SAME public key as win_tx_01 -> fails with 409 DUPLICATE_PUBLIC_KEY
    const dupAttempt = buildRegisterBody('owner_tx_test', 'and_dup_key_01', 'ANDROID', winReg.kp);
    const dupRes = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-PhoneKey-Enrollment-Token': pkeToken,
      },
      body: JSON.stringify(dupAttempt.body),
    });
    expect(dupRes.status).toBe(409);

    // The single-use pke_ token MUST still be unconsumed and succeed with a valid fresh Android key!
    const legitAttempt = buildRegisterBody('owner_tx_test', 'and_legit_02', 'ANDROID');
    const legitRes = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-PhoneKey-Enrollment-Token': pkeToken,
      },
      body: JSON.stringify(legitAttempt.body),
    });
    expect(legitRes.status).toBe(201);

    // Reusing the token a second time after successful commit MUST fail with 403 ENROLLMENT_TOKEN_CONSUMED
    const replayAttempt = buildRegisterBody('owner_tx_test', 'and_replay_03', 'ANDROID');
    const replayRes = await fetch(`${h.baseUrl}/api/v1/devices/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-PhoneKey-Enrollment-Token': pkeToken,
      },
      body: JSON.stringify(replayAttempt.body),
    });
    expect(replayRes.status).toBe(403);
  });

  it('rejects VERIFIED before AUTH_RESPONSE, cleans up offline Windows AUTH_RESPONSE, and notifies Windows on Android pairing cancel', async () => {
    const h = await createTestHarness();
    harnesses.push(h);

    const win = new SimulatedPhoneKeyClient(h.baseUrl, {
      ownerKey: 'owner_proto_edge',
      deviceId: 'win_edge_01',
      displayName: 'Win Edge',
      deviceType: 'WINDOWS',
    });
    const android = new SimulatedPhoneKeyClient(h.baseUrl, {
      ownerKey: 'owner_proto_edge',
      deviceId: 'and_edge_01',
      displayName: 'Android Edge',
      deviceType: 'ANDROID',
    });
    await win.register();
    await android.register();
    await win.connectWebSocket();
    await android.connectWebSocket();

    // 1. Android-initiated pairing cancel notifies originating Windows device with Windows deviceId
    const p1 = await win.apiRequest<{ pairingId: string; pairingSecret: string }>(
      'POST',
      '/api/v1/pairing/sessions',
      {},
    );
    expect(p1.status).toBe(201);

    const claimPop1 = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CLAIM_DOMAIN, [
      p1.data.pairingId,
      sha256Hex(p1.data.pairingSecret),
      android.deviceId,
      win.deviceId,
      android.publicKeyFingerprint,
    ]);
    const claimRes1 = await android.apiRequest(
      'POST',
      `/api/v1/pairing/sessions/${p1.data.pairingId}/claim`,
      {
        pairingSecret: p1.data.pairingSecret,
        proofOfPossessionSignatureBase64: signEcdsaP256Der(android.privateKey, claimPop1),
      },
    );
    expect(claimRes1.status).toBe(200);
    await win.waitForMessage((m) => m.type === 'PAIRING_NOTIFICATION');

    const cancelRes = await android.apiRequest(
      'POST',
      `/api/v1/pairing/sessions/${p1.data.pairingId}/cancel`,
    );
    expect(cancelRes.status).toBe(200);
    const winCancelNotif = await win.waitForMessage(
      (m) =>
        m.type === 'PAIRING_NOTIFICATION' &&
        (m.payload as Record<string, unknown>).event === 'PAIRING_CANCELLED',
    );
    expect((winCancelNotif.payload as Record<string, unknown>).windowsDeviceId).toBe(win.deviceId);

    // 2. Pair normally via QR confirm
    const p2 = await win.apiRequest<{ pairingId: string; pairingSecret: string }>(
      'POST',
      '/api/v1/pairing/sessions',
      {},
    );
    const claimPop2 = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CLAIM_DOMAIN, [
      p2.data.pairingId,
      sha256Hex(p2.data.pairingSecret),
      android.deviceId,
      win.deviceId,
      android.publicKeyFingerprint,
    ]);
    await android.apiRequest('POST', `/api/v1/pairing/sessions/${p2.data.pairingId}/claim`, {
      pairingSecret: p2.data.pairingSecret,
      proofOfPossessionSignatureBase64: signEcdsaP256Der(android.privateKey, claimPop2),
    });
    const confirmPop2 = encodeProofOfPossessionPayload(
      PROTOCOL_CONSTANTS.POP_PAIRING_CONFIRM_DOMAIN,
      [p2.data.pairingId, win.deviceId, android.deviceId, android.publicKeyFingerprint],
    );
    const confirmRes = await win.apiRequest(
      'POST',
      `/api/v1/pairing/sessions/${p2.data.pairingId}/confirm`,
      {
        androidDeviceId: android.deviceId,
        androidPublicKeyFingerprint: android.publicKeyFingerprint,
        approvalSignatureBase64: signEcdsaP256Der(win.privateKey, confirmPop2),
      },
    );
    expect(confirmRes.status).toBe(200);

    // 3. Premature VERIFIED before AUTH_RESPONSE MUST fail
    android.sendWs('AUTH_SESSION_REQUEST', {
      targetWindowsDeviceId: win.deviceId,
      purpose: 'WORKSTATION_UNLOCK',
    });
    const reqMsg = await win.waitForMessage((m) => m.type === 'AUTH_SESSION_REQUEST');
    const authSessionId = (reqMsg.payload as { authSessionId: string }).authSessionId;

    win.sendWs('AUTH_VERIFICATION_RESULT', {
      authSessionId,
      verified: true,
      status: 'Verified',
      message: 'Premature verify attempt',
    });
    const prematureErr = await win.waitForMessage((m) => m.type === 'ERROR');
    expect((prematureErr.payload as { code: string }).code).toBe(
      'AUTH_RESPONSE_REQUIRED_BEFORE_VERIFY',
    );

    // 4. Forward valid challenge, then disconnect Windows BEFORE Android sends AUTH_RESPONSE
    const now = new Date();
    const challenge = {
      protocolVersion: 1,
      challengeId: 'chk_offline_cleanup_01',
      nonceBase64: generateSecureRandomBase64(32),
      laptopDeviceId: win.deviceId,
      smartphoneDeviceId: android.deviceId,
      purpose: 'WORKSTATION_UNLOCK',
      issuedAtUtc: now.toISOString(),
      expiresAtUtc: new Date(now.getTime() + 60_000).toISOString(),
    };
    win.sendWs('AUTH_CHALLENGE', { authSessionId, challenge });
    await android.waitForMessage((m) => m.type === 'AUTH_CHALLENGE');

    win.disconnectWebSocket();
    await new Promise((r) => setTimeout(r, 80));

    android.sendWs('AUTH_RESPONSE', {
      authSessionId,
      response: {
        protocolVersion: 1,
        challengeId: challenge.challengeId,
        smartphoneDeviceId: android.deviceId,
        signatureAlgorithm: PROTOCOL_CONSTANTS.SUPPORTED_SIGNATURE_ALGORITHM,
        signatureBase64: generateSecureRandomBase64(64),
        respondedAtUtc: new Date().toISOString(),
      },
    });
    const offlineErr = await android.waitForMessage((m) => m.type === 'ERROR');
    expect((offlineErr.payload as { code: string }).code).toBe('WINDOWS_DEVICE_OFFLINE');

    // AuthSession MUST be CANCELLED (never stuck in RESPONSE_FORWARDED)
    const statusRes = await android.apiRequest<{ status: string }>(
      'GET',
      `/api/v1/auth-sessions/${authSessionId}`,
    );
    expect(statusRes.status).toBe(200);
    expect(statusRes.data.status).toBe('CANCELLED');

    android.disconnectWebSocket();
  });

  it('evaluates rightmost trusted X-Forwarded-Proto hop on WebSocket upgrade (blocks leftmost client spoofing)', async () => {
    const h = await createTestHarness({
      REQUIRE_HTTPS: true,
      TRUST_PROXY_HOPS: 1,
    });
    harnesses.push(h);

    const ws = new WebSocket(h.wsUrl, {
      headers: { 'X-Forwarded-Proto': 'https, http' },
    });

    const result = await new Promise<{ code: number; errorCode?: string }>((resolve) => {
      let errorCode: string | undefined;
      ws.on('message', (data) => {
        const msg = JSON.parse(data.toString('utf8')) as { payload?: { code?: string } };
        errorCode = msg.payload?.code;
      });
      ws.on('close', (code) => resolve({ code, errorCode }));
    });

    expect(result.code).toBe(4403);
    expect(result.errorCode).toBe('WSS_REQUIRED');
  });
});
