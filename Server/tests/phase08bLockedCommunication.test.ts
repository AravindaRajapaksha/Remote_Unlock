import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { encodeProofOfPossessionPayload } from '../src/security/challengeCodec.js';
import { PROTOCOL_CONSTANTS } from '../src/models/protocol.js';
import { generateEphemeralP256KeyPair, sha256Hex, signEcdsaP256Der } from '../src/security/crypto.js';
import { createTestHarness, type TestHarness } from './helpers/testServer.js';

function httpsJson(opts: {
  port: number;
  method?: string;
  urlPath: string;
  ca: string;
  headers?: Record<string, string>;
  body?: unknown;
}): Promise<{ statusCode: number; body: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const payload = opts.body ? JSON.stringify(opts.body) : undefined;
    const req = https.request(
      {
        hostname: '127.0.0.1',
        port: opts.port,
        path: opts.urlPath,
        method: opts.method ?? 'GET',
        ca: opts.ca,
        rejectUnauthorized: true,
        headers: {
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
          ...(opts.headers ?? {}),
        },
      },
      (res) => {
        let data = '';
        res.on('data', (c) => (data += c));
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            body: data ? (JSON.parse(data) as Record<string, unknown>) : {},
          });
        });
      },
    );
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function waitForMsg(ws: WebSocket, predicate?: (m: Record<string, unknown>) => boolean, timeoutMs = 5000): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.off('message', onMsg);
      reject(new Error('Timed out waiting for WebSocket message'));
    }, timeoutMs);
    const onMsg = (raw: WebSocket.RawData) => {
      const parsed = JSON.parse(raw.toString('utf8')) as Record<string, unknown>;
      if (!predicate || predicate(parsed)) {
        clearTimeout(timer);
        ws.off('message', onMsg);
        resolve(parsed);
      }
    };
    ws.on('message', onMsg);
  });
}

function buildRegBody(ownerKey: string, deviceId: string, deviceType: 'WINDOWS' | 'ANDROID') {
  const kp = generateEphemeralP256KeyPair();
  const timestampUtc = new Date().toISOString();
  const nonceBase64 = crypto.randomBytes(32).toString('base64');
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
      ownerDisplayName: ownerKey,
      deviceId,
      displayName: deviceType === 'WINDOWS' ? 'LENOVO-V14' : 'Galaxy S21 FE',
      deviceType,
      publicKeySpkiBase64: kp.publicKeySpkiBase64,
      timestampUtc,
      nonceBase64,
      proofOfPossessionSignatureBase64: signEcdsaP256Der(kp.privateKey, pop),
    },
  };
}

describe('Phase 08B Locked Windows Communication Relay', () => {
  const harnesses: TestHarness[] = [];
  const tempDirs: string[] = [];

  afterEach(async () => {
    while (harnesses.length > 0) {
      await harnesses.pop()!.teardown();
    }
    while (tempDirs.length > 0) {
      const d = tempDirs.pop()!;
      try {
        fs.rmSync(d, { recursive: true, force: true });
      } catch {
        // Ignore Windows file lock cleanup race
      }
    }
  });

  it('relays WINDOWS_SESSION_STATE strictly to paired Android, blocks Android spoofing, exposes state in GET /api/v1/devices, and handles locked phone-initiated auth', async () => {
    const tlsDir = fs.mkdtempSync(path.join(os.tmpdir(), 'phonekey-08b-'));
    tempDirs.push(tlsDir);

    const h = await createTestHarness({
      DEPLOYMENT_MODE: 'local_wifi',
      LOCAL_BIND_ADDRESS: '127.0.0.1',
      LOCAL_TLS_DIR: tlsDir,
      ENABLE_LAN_DISCOVERY: false,
    });
    harnesses.push(h);
    const certPem = fs.readFileSync(path.join(tlsDir, 'server-cert.pem'), 'utf8');

    // Register Windows + Paired Android + Unpaired Android
    const win = buildRegBody('owner_08b', 'win_08b_01', 'WINDOWS');
    const and = buildRegBody('owner_08b', 'and_08b_01', 'ANDROID');
    const unpaired = buildRegBody('owner_08b', 'and_unpaired_02', 'ANDROID');

    const winReg = await httpsJson({ port: h.port, method: 'POST', urlPath: '/api/v1/devices/register', ca: certPem, body: win.body });
    const andReg = await httpsJson({ port: h.port, method: 'POST', urlPath: '/api/v1/devices/register', ca: certPem, body: and.body });
    const unpReg = await httpsJson({ port: h.port, method: 'POST', urlPath: '/api/v1/devices/register', ca: certPem, body: unpaired.body });

    const winToken = (winReg.body.session as { sessionToken: string }).sessionToken;
    const andToken = (andReg.body.session as { sessionToken: string }).sessionToken;
    const unpToken = (unpReg.body.session as { sessionToken: string }).sessionToken;

    // Pair Windows <-> Android via QR pairing workflow
    const pairCreate = await httpsJson({
      port: h.port,
      method: 'POST',
      urlPath: '/api/v1/pairing/sessions',
      ca: certPem,
      headers: { Authorization: `Bearer ${winToken}` },
      body: { expiresInSeconds: 180 },
    });
    const pairingId = pairCreate.body.pairingId as string;
    const pairingSecret = pairCreate.body.pairingSecret as string;

    const claimPop = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CLAIM_DOMAIN, [
      pairingId,
      sha256Hex(pairingSecret),
      'and_08b_01',
      'win_08b_01',
      and.kp.publicKeyFingerprint,
    ]);
    const claimRes = await httpsJson({
      port: h.port,
      method: 'POST',
      urlPath: `/api/v1/pairing/sessions/${pairingId}/claim`,
      ca: certPem,
      headers: { Authorization: `Bearer ${andToken}` },
      body: { pairingSecret, proofOfPossessionSignatureBase64: signEcdsaP256Der(and.kp.privateKey, claimPop) },
    });
    expect(claimRes.statusCode).toBe(200);

    const confirmPop = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CONFIRM_DOMAIN, [
      pairingId,
      'win_08b_01',
      'and_08b_01',
      and.kp.publicKeyFingerprint,
    ]);
    const confRes = await httpsJson({
      port: h.port,
      method: 'POST',
      urlPath: `/api/v1/pairing/sessions/${pairingId}/confirm`,
      ca: certPem,
      headers: { Authorization: `Bearer ${winToken}` },
      body: {
        androidDeviceId: 'and_08b_01',
        androidPublicKeyFingerprint: and.kp.publicKeyFingerprint,
        approvalSignatureBase64: signEcdsaP256Der(win.kp.privateKey, confirmPop),
      },
    });
    expect(confRes.statusCode).toBe(200);

    // Connect Windows & both Androids over WSS
    const winWs = new WebSocket(`wss://127.0.0.1:${h.port}/ws`, { ca: certPem, rejectUnauthorized: true });
    await waitForMsg(winWs, (m) => m.type === 'DEVICE_CONNECT');
    winWs.send(JSON.stringify({ protocolVersion: 1, correlationId: 'wa_1', type: 'DEVICE_AUTH', payload: { sessionToken: winToken } }));
    await waitForMsg(winWs, (m) => m.type === 'DEVICE_AUTH_ACK');

    const andWs = new WebSocket(`wss://127.0.0.1:${h.port}/ws`, { ca: certPem, rejectUnauthorized: true });
    await waitForMsg(andWs, (m) => m.type === 'DEVICE_CONNECT');
    andWs.send(JSON.stringify({ protocolVersion: 1, correlationId: 'aa_1', type: 'DEVICE_AUTH', payload: { sessionToken: andToken } }));
    await waitForMsg(andWs, (m) => m.type === 'DEVICE_AUTH_ACK');

    const unpWs = new WebSocket(`wss://127.0.0.1:${h.port}/ws`, { ca: certPem, rejectUnauthorized: true });
    await waitForMsg(unpWs, (m) => m.type === 'DEVICE_CONNECT');
    unpWs.send(JSON.stringify({ protocolVersion: 1, correlationId: 'ua_1', type: 'DEVICE_AUTH', payload: { sessionToken: unpToken } }));
    await waitForMsg(unpWs, (m) => m.type === 'DEVICE_AUTH_ACK');

    // 1. Android attempting to spoof WINDOWS_SESSION_STATE MUST be rejected
    const spoofErrP = waitForMsg(andWs, (m) => m.type === 'ERROR');
    andWs.send(JSON.stringify({
      protocolVersion: 1,
      correlationId: 'spoof_wss',
      type: 'WINDOWS_SESSION_STATE',
      payload: { sessionState: 'UNLOCKED' },
    }));
    const spoofErr = await spoofErrP;
    expect((spoofErr.payload as { code: string }).code).toBe('WINDOWS_DEVICE_REQUIRED');

    // 2. Windows publishes LOCKED -> paired Android receives WINDOWS_SESSION_STATE, unpaired does NOT!
    let unpairedSawState = false;
    unpWs.on('message', (raw) => {
      const m = JSON.parse(raw.toString('utf8')) as { type: string };
      if (m.type === 'WINDOWS_SESSION_STATE') unpairedSawState = true;
    });

    const lockedBroadcastP = waitForMsg(andWs, (m) => m.type === 'WINDOWS_SESSION_STATE');
    winWs.send(JSON.stringify({
      protocolVersion: 1,
      correlationId: 'win_lock_1',
      type: 'WINDOWS_SESSION_STATE',
      payload: { sessionState: 'LOCKED', observedAtUtc: new Date().toISOString() },
    }));
    const lockedBroadcast = await lockedBroadcastP;
    expect((lockedBroadcast.payload as { sessionState: string; deviceId: string }).sessionState).toBe('LOCKED');
    expect((lockedBroadcast.payload as { deviceId: string }).deviceId).toBe('win_08b_01');
    await new Promise((r) => setTimeout(r, 80));
    expect(unpairedSawState).toBe(false);

    // 3. GET /api/v1/devices exposes live windowsSessionState = LOCKED
    const devRes = await httpsJson({
      port: h.port,
      urlPath: '/api/v1/devices',
      ca: certPem,
      headers: { Authorization: `Bearer ${andToken}` },
    });
    const devs = devRes.body.devices as Array<{ deviceId: string; windowsSessionState?: string }>;
    const winDto = devs.find((d) => d.deviceId === 'win_08b_01');
    expect(winDto?.windowsSessionState).toBe('LOCKED');

    // 4. Unpaired Android attempting AUTH_SESSION_REQUEST is rejected with DEVICES_NOT_PAIRED
    const unpErrP = waitForMsg(unpWs, (m) => m.type === 'ERROR');
    unpWs.send(JSON.stringify({
      protocolVersion: 1,
      correlationId: 'unp_auth_1',
      type: 'AUTH_SESSION_REQUEST',
      payload: { targetWindowsDeviceId: 'win_08b_01', purpose: 'WORKSTATION_UNLOCK' },
    }));
    const unpErr = await unpErrP;
    expect((unpErr.payload as { code: string }).code).toBe('DEVICES_NOT_PAIRED');

    // 5. Paired Android initiates Authenticate PC while Windows is LOCKED + duplicate request blocked
    const winReqP = waitForMsg(winWs, (m) => m.type === 'AUTH_SESSION_REQUEST');
    andWs.send(JSON.stringify({
      protocolVersion: 1,
      correlationId: 'and_req_1',
      type: 'AUTH_SESSION_REQUEST',
      payload: { targetWindowsDeviceId: 'win_08b_01', purpose: 'WORKSTATION_UNLOCK' },
    }));
    const winReq = await winReqP;
    const authSessionId = (winReq.payload as { authSessionId: string }).authSessionId;
    expect(authSessionId).toBeTruthy();

    // Conflicting duplicate phone-initiated request is rejected fail-closed
    const dupErrP = waitForMsg(andWs, (m) => m.type === 'ERROR');
    andWs.send(JSON.stringify({
      protocolVersion: 1,
      correlationId: 'and_req_dup',
      type: 'AUTH_SESSION_REQUEST',
      payload: { targetWindowsDeviceId: 'win_08b_01', purpose: 'WORKSTATION_UNLOCK' },
    }));
    const dupErr = await dupErrP;
    expect((dupErr.payload as { code: string }).code).toBe('CONFLICTING_AUTH_SESSION');

    // Windows issues single-use AUTH_CHALLENGE -> Android returns signed AUTH_RESPONSE -> Windows verifies
    const now = new Date();
    const challenge = {
      protocolVersion: 1,
      challengeId: 'chk_08b_locked_01',
      nonceBase64: crypto.randomBytes(32).toString('base64'),
      laptopDeviceId: 'win_08b_01',
      smartphoneDeviceId: 'and_08b_01',
      purpose: 'WORKSTATION_UNLOCK',
      issuedAtUtc: now.toISOString(),
      expiresAtUtc: new Date(now.getTime() + 60_000).toISOString(),
    };
    const chP = waitForMsg(andWs, (m) => m.type === 'AUTH_CHALLENGE');
    winWs.send(JSON.stringify({
      protocolVersion: 1,
      correlationId: 'and_req_1',
      type: 'AUTH_CHALLENGE',
      payload: { authSessionId, challenge },
    }));
    await chP;

    const respP = waitForMsg(winWs, (m) => m.type === 'AUTH_RESPONSE');
    andWs.send(JSON.stringify({
      protocolVersion: 1,
      correlationId: 'and_req_1',
      type: 'AUTH_RESPONSE',
      payload: {
        authSessionId,
        response: {
          protocolVersion: 1,
          challengeId: challenge.challengeId,
          smartphoneDeviceId: 'and_08b_01',
          signatureAlgorithm: PROTOCOL_CONSTANTS.SUPPORTED_SIGNATURE_ALGORITHM,
          signatureBase64: crypto.randomBytes(64).toString('base64'),
          respondedAtUtc: new Date().toISOString(),
        },
      },
    }));
    await respP;

    // Windows replies with AUTH_VERIFICATION_RESULT (verified=true, locked message) -> synced to Android
    const verP = waitForMsg(andWs, (m) => m.type === 'AUTH_VERIFICATION_RESULT');
    winWs.send(JSON.stringify({
      protocolVersion: 1,
      correlationId: 'and_req_1',
      type: 'AUTH_VERIFICATION_RESULT',
      payload: {
        authSessionId,
        verified: true,
        status: 'Verified',
        message: 'PhoneKey authorization verified — Windows remains locked.',
      },
    }));
    const verMsg = await verP;
    expect((verMsg.payload as { verified: boolean; message: string }).verified).toBe(true);
    expect((verMsg.payload as { message: string }).message).toBe(
      'PhoneKey authorization verified — Windows remains locked.',
    );

    winWs.close();
    andWs.close();
    unpWs.close();
  });
});
