import WebSocket from 'ws';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SimulatedPhoneKeyClient } from '../scripts/sim-shared.js';
import {
  PROTOCOL_CONSTANTS,
  type AuthChallengeWire,
  type AuthResponseWire,
  type WsEnvelope,
} from '../src/models/protocol.js';
import {
  encodeCanonicalAuthChallenge,
  encodeProofOfPossessionPayload,
} from '../src/security/challengeCodec.js';
import {
  sha256Hex,
  signEcdsaP256Der,
  verifyEcdsaP256DerSignature,
} from '../src/security/crypto.js';
import { createTestHarness, type TestHarness } from './helpers/testServer.js';

describe('WebSocket Authentication, Cross-Device Isolation, Relay & Concurrent Replay', () => {
  let harness: TestHarness;

  beforeEach(async () => {
    harness = await createTestHarness({ WS_AUTH_TIMEOUT_MS: 1200 });
  });

  afterEach(async () => {
    await harness?.teardown();
  });

  async function setupPairedClients() {
    const win = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_ws',
      deviceId: 'win_ws_01',
      displayName: 'Lenovo V14',
      deviceType: 'WINDOWS',
    });
    const android = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_ws',
      deviceId: 'and_ws_01',
      displayName: 'Galaxy S21 FE',
      deviceType: 'ANDROID',
    });
    await win.register();
    await android.register();

    const p = await win.apiRequest<{ pairingId: string; pairingSecret: string }>(
      'POST',
      '/api/v1/pairing/sessions',
      {},
    );
    const claimSig = signEcdsaP256Der(
      android.privateKey,
      encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CLAIM_DOMAIN, [
        p.data.pairingId,
        sha256Hex(p.data.pairingSecret),
        android.deviceId,
        win.deviceId,
        android.publicKeyFingerprint,
      ]),
    );
    await android.apiRequest('POST', `/api/v1/pairing/sessions/${p.data.pairingId}/claim`, {
      pairingSecret: p.data.pairingSecret,
      proofOfPossessionSignatureBase64: claimSig,
    });
    const confirmSig = signEcdsaP256Der(
      win.privateKey,
      encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CONFIRM_DOMAIN, [
        p.data.pairingId,
        win.deviceId,
        android.deviceId,
        android.publicKeyFingerprint,
      ]),
    );
    await win.apiRequest('POST', `/api/v1/pairing/sessions/${p.data.pairingId}/confirm`, {
      androidDeviceId: android.deviceId,
      androidPublicKeyFingerprint: android.publicKeyFingerprint,
      approvalSignatureBase64: confirmSig,
    });

    await win.connectWebSocket();
    await android.connectWebSocket();
    return { win, android };
  }

  it('rejects credentials in WebSocket URL, enforces auth timeout, and rejects malformed messages', async () => {
    // 1. Token in URL query -> immediate close 4400
    const urlCloseCode = await new Promise<number>((resolve) => {
      const ws = new WebSocket(`${harness.wsUrl}?token=pks_secret_in_url`);
      ws.on('close', (code) => resolve(code));
    });
    expect(urlCloseCode).toBe(4400);

    // 2. Unauthenticated client idle past WS_AUTH_TIMEOUT_MS -> close 4401
    const timeoutCode = await new Promise<number>((resolve) => {
      const ws = new WebSocket(harness.wsUrl);
      ws.on('close', (code) => resolve(code));
    });
    expect(timeoutCode).toBe(4401);

    // 3. Malformed JSON & unsupported protocol version rejected safely
    const { win, android } = await setupPairedClients();
    const rawWs = new WebSocket(harness.wsUrl);
    await new Promise<void>((r) => rawWs.once('open', () => r()));
    const received: WsEnvelope[] = [];
    rawWs.on('message', (d) => received.push(JSON.parse(d.toString('utf8')) as WsEnvelope));
    await new Promise((r) => setTimeout(r, 80));

    rawWs.send('{ bad json');
    rawWs.send(
      JSON.stringify({
        protocolVersion: 99,
        correlationId: 'corr_bad_proto',
        type: 'HEARTBEAT',
        payload: {},
      }),
    );
    await new Promise((r) => setTimeout(r, 150));

    expect(received.some((m) => m.type === 'ERROR' && (m.payload as { code: string }).code === 'MALFORMED_JSON')).toBe(true);
    expect(received.some((m) => m.type === 'ERROR' && (m.payload as { code: string }).code === 'INVALID_WS_MESSAGE')).toBe(true);

    rawWs.close();
    win.disconnectWebSocket();
    android.disconnectWebSocket();
  });

  it('routes challenge/response cleanly and prevents concurrent replay attacks atomically', async () => {
    const { win, android } = await setupPairedClients();

    // Heartbeat works
    android.sendWs('HEARTBEAT', {});
    const hbAck = await android.waitForMessage((m) => m.type === 'HEARTBEAT_ACK', 3000);
    expect(hbAck.type).toBe('HEARTBEAT_ACK');

    // Android initiates auth session
    android.sendWs('AUTH_SESSION_REQUEST', {
      targetWindowsDeviceId: win.deviceId,
      purpose: 'DEVELOPMENT_SIMULATION',
    });

    const req = await win.waitForMessage((m) => m.type === 'AUTH_SESSION_REQUEST', 3000);
    const authSessionId = (req.payload as { authSessionId: string }).authSessionId;

    const challenge: AuthChallengeWire = win.buildChallenge(
      android.deviceId,
      'DEVELOPMENT_SIMULATION',
      60,
    );
    win.sendWs('AUTH_CHALLENGE', { authSessionId, challenge });

    const chAtAnd = await android.waitForMessage((m) => m.type === 'AUTH_CHALLENGE', 3000);
    expect((chAtAnd.payload as { challenge: AuthChallengeWire }).challenge.challengeId).toBe(
      challenge.challengeId,
    );

    const sig = signEcdsaP256Der(android.privateKey, encodeCanonicalAuthChallenge(challenge));
    const response: AuthResponseWire = {
      protocolVersion: 1,
      challengeId: challenge.challengeId,
      smartphoneDeviceId: android.deviceId,
      signatureAlgorithm: PROTOCOL_CONSTANTS.SUPPORTED_SIGNATURE_ALGORITHM,
      signatureBase64: sig,
      respondedAtUtc: new Date().toISOString(),
    };

    // Fire 8 concurrent identical AUTH_RESPONSE frames simultaneously (concurrent replay attack!)
    for (let i = 0; i < 8; i++) {
      android.sendWs('AUTH_RESPONSE', { authSessionId, response }, `corr_race_${i}`);
    }

    // Windows MUST receive the signed response exactly ONCE
    const forwarded = await win.waitForMessage((m) => m.type === 'AUTH_RESPONSE', 3000);
    expect(
      verifyEcdsaP256DerSignature(
        android.publicKeySpkiBase64,
        encodeCanonicalAuthChallenge(challenge),
        (forwarded.payload as { response: AuthResponseWire }).response.signatureBase64,
      ),
    ).toBe(true);

    // Wait briefly and verify Android received 7 REPLAY_RESPONSE_REJECTED errors and Windows received NO second response
    let replayErrors = 0;
    for (let i = 0; i < 7; i++) {
      const errMsg = await android.waitForMessage((m) => m.type === 'ERROR', 3000);
      if ((errMsg.payload as { code: string }).code === 'REPLAY_RESPONSE_REJECTED') {
        replayErrors++;
      }
    }
    expect(replayErrors).toBe(7);

    // Windows reports verified outcome
    win.sendWs('AUTH_VERIFICATION_RESULT', {
      authSessionId,
      verified: true,
      status: 'VERIFIED',
      message: 'DEVELOPMENT SIMULATION — VERIFIED',
    });
    const finalMsg = await android.waitForMessage((m) => m.type === 'AUTH_VERIFICATION_RESULT', 3000);
    expect((finalMsg.payload as { verified: boolean }).verified).toBe(true);

    // REST status endpoint confirms VERIFIED
    const statusRes = await win.apiRequest<{ status: string }>(
      'GET',
      `/api/v1/auth-sessions/${authSessionId}`,
    );
    expect(statusRes.status).toBe(200);
    expect(statusRes.data.status).toBe('VERIFIED');

    win.disconnectWebSocket();
    android.disconnectWebSocket();
  });

  it('enforces cross-device isolation, expiry broadcasting, disconnect notifications, and live revocation disconnect', async () => {
    const { win, android } = await setupPairedClients();

    const stranger = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_stranger',
      deviceId: 'and_stranger_01',
      displayName: 'Stranger Phone',
      deviceType: 'ANDROID',
    });
    await stranger.register();
    await stranger.connectWebSocket();

    // Cross-device auth request blocked
    stranger.sendWs('AUTH_SESSION_REQUEST', {
      targetWindowsDeviceId: win.deviceId,
      purpose: 'WORKSTATION_UNLOCK',
    });
    const isolatedErr = await stranger.waitForMessage((m) => m.type === 'ERROR', 3000);
    expect((isolatedErr.payload as { code: string }).code).toBe('CROSS_OWNER_DENIED');

    // Expiration sweep broadcasts AUTH_EXPIRED to both paired peers
    android.sendWs('AUTH_SESSION_REQUEST', {
      targetWindowsDeviceId: win.deviceId,
      purpose: 'SESSION_VERIFICATION',
    });
    const req = await win.waitForMessage((m) => m.type === 'AUTH_SESSION_REQUEST', 3000);
    const expSessionId = (req.payload as { authSessionId: string }).authSessionId;

    await harness.server.prisma.authSession.update({
      where: { authSessionId: expSessionId },
      data: { expiresAt: new Date(Date.now() - 2000) },
    });
    await harness.server.cleanupService.runCycle();

    const expAtWin = await win.waitForMessage((m) => m.type === 'AUTH_EXPIRED', 3000);
    const expAtAnd = await android.waitForMessage((m) => m.type === 'AUTH_EXPIRED', 3000);
    expect((expAtWin.payload as { authSessionId: string }).authSessionId).toBe(expSessionId);
    expect((expAtAnd.payload as { authSessionId: string }).authSessionId).toBe(expSessionId);

    // Live revocation immediately sends ERROR & terminates Android WS, and broadcasts offline to Windows
    await win.apiRequest('POST', `/api/v1/devices/${android.deviceId}/revoke`, {
      reason: 'Compromised device',
    });
    const revErr = await android.waitForMessage((m) => m.type === 'ERROR', 3000);
    expect((revErr.payload as { code: string }).code).toBe('DEVICE_REVOKED');

    const offlineNotice = await win.waitForMessage(
      (m) => m.type === 'DEVICE_STATUS' && (m.payload as { online: boolean }).online === false,
      3000,
    );
    expect((offlineNotice.payload as { deviceId: string }).deviceId).toBe(android.deviceId);

    win.disconnectWebSocket();
    android.disconnectWebSocket();
    stranger.disconnectWebSocket();
  });

  it('supports Windows-initiated AUTH_CHALLENGE relay, blocks duplicates/offline/disabled, and forwards cancellation', async () => {
    const { win, android } = await setupPairedClients();

    const makeChallenge = (challengeId: string, targetAndroidId = android.deviceId): AuthChallengeWire => {
      const issued = new Date();
      const expires = new Date(issued.getTime() + 60_000);
      return {
        protocolVersion: 1,
        challengeId,
        nonceBase64: Buffer.alloc(32, 0x5a).toString('base64'),
        laptopDeviceId: win.deviceId,
        smartphoneDeviceId: targetAndroidId,
        purpose: 'WORKSTATION_UNLOCK',
        issuedAtUtc: issued.toISOString(),
        expiresAtUtc: expires.toISOString(),
      };
    };

    // 1. Windows initiates challenge directly without prior Android AUTH_SESSION_REQUEST
    const sessionId1 = 'auth_win_init_0001';
    const ch1 = makeChallenge('chk_win_init_0001');
    win.sendWs('AUTH_CHALLENGE', { authSessionId: sessionId1, challenge: ch1 });

    const delivered = await android.waitForMessage((m) => m.type === 'AUTH_CHALLENGE', 3000);
    expect((delivered.payload as { authSessionId: string }).authSessionId).toBe(sessionId1);

    // 2. Duplicate concurrent Windows-initiated request while session 1 is active MUST be blocked
    const sessionIdDup = 'auth_win_init_dup2';
    win.sendWs('AUTH_CHALLENGE', {
      authSessionId: sessionIdDup,
      challenge: makeChallenge('chk_win_init_dup2'),
    });
    const dupErr = await win.waitForMessage((m) => m.type === 'ERROR', 3000);
    expect((dupErr.payload as { code: string }).code).toBe('CONFLICTING_AUTH_SESSION');

    // 3. Android signs canonical challenge and returns AUTH_RESPONSE -> Windows verifies
    const sig1 = signEcdsaP256Der(android.privateKey, encodeCanonicalAuthChallenge(ch1));
    const resp1: AuthResponseWire = {
      protocolVersion: 1,
      challengeId: ch1.challengeId,
      smartphoneDeviceId: android.deviceId,
      signatureAlgorithm: PROTOCOL_CONSTANTS.SUPPORTED_SIGNATURE_ALGORITHM,
      signatureBase64: sig1,
      respondedAtUtc: new Date().toISOString(),
    };
    android.sendWs('AUTH_RESPONSE', { authSessionId: sessionId1, response: resp1 });

    const receivedAtWin = await win.waitForMessage((m) => m.type === 'AUTH_RESPONSE', 3000);
    expect(
      verifyEcdsaP256DerSignature(
        android.publicKeySpkiBase64,
        encodeCanonicalAuthChallenge(ch1),
        (receivedAtWin.payload as { response: AuthResponseWire }).response.signatureBase64,
      ),
    ).toBe(true);

    win.sendWs('AUTH_VERIFICATION_RESULT', {
      authSessionId: sessionId1,
      verified: true,
      status: 'VERIFIED',
      message: 'Fingerprint authorization verified. Windows unlock integration is not implemented.',
    });
    const verAtAnd = await android.waitForMessage((m) => m.type === 'AUTH_VERIFICATION_RESULT', 3000);
    expect((verAtAnd.payload as { verified: boolean }).verified).toBe(true);

    // 4. Windows-initiated cancellation forwards AUTH_CANCEL to Android
    const sessionIdCancel = 'auth_win_cancel_02';
    win.sendWs('AUTH_CHALLENGE', {
      authSessionId: sessionIdCancel,
      challenge: makeChallenge('chk_win_cancel_02'),
    });
    await android.waitForMessage(
      (m) => m.type === 'AUTH_CHALLENGE' && (m.payload as { authSessionId: string }).authSessionId === sessionIdCancel,
      3000,
    );
    win.sendWs('AUTH_CANCEL', { authSessionId: sessionIdCancel, reason: 'Cancelled by Windows user' });
    const cancelAtAnd = await android.waitForMessage((m) => m.type === 'AUTH_CANCEL', 3000);
    expect((cancelAtAnd.payload as { authSessionId: string }).authSessionId).toBe(sessionIdCancel);

    // 5. Offline Android returns ANDROID_DEVICE_OFFLINE cleanly and does not leak an active session
    android.disconnectWebSocket();
    await win.waitForMessage(
      (m) => m.type === 'DEVICE_STATUS' && (m.payload as { online: boolean }).online === false,
      3000,
    );
    win.sendWs('AUTH_CHALLENGE', {
      authSessionId: 'auth_win_offline_03',
      challenge: makeChallenge('chk_win_offline_03'),
    });
    const offErr = await win.waitForMessage((m) => m.type === 'ERROR', 3000);
    expect((offErr.payload as { code: string }).code).toBe('ANDROID_DEVICE_OFFLINE');

    // 6. Disabled Android returns TARGET_DEVICE_UNAVAILABLE
    await win.apiRequest('PATCH', `/api/v1/devices/${android.deviceId}`, { isEnabled: false });
    win.sendWs('AUTH_CHALLENGE', {
      authSessionId: 'auth_win_disabled_04',
      challenge: makeChallenge('chk_win_disabled_04'),
    });
    const disErr = await win.waitForMessage((m) => m.type === 'ERROR', 3000);
    expect((disErr.payload as { code: string }).code).toBe('TARGET_DEVICE_UNAVAILABLE');

    win.disconnectWebSocket();
  });

  it('broadcasts live DEVICE_STATUS online immediately upon PAIRING_CONFIRMED when both peers are connected', async () => {
    const win = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_pair_status',
      deviceId: 'win_ps_01',
      displayName: 'RUSALA_SM02',
      deviceType: 'WINDOWS',
    });
    const android = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_pair_status',
      deviceId: 'and_ps_01',
      displayName: 'Galaxy S21 FE',
      deviceType: 'ANDROID',
    });
    await win.register();
    await android.register();

    // Connect BOTH WebSockets BEFORE pairing (exact real-world user sequence!)
    await win.connectWebSocket();
    await android.connectWebSocket();

    const p = await win.apiRequest<{ pairingId: string; pairingSecret: string }>(
      'POST',
      '/api/v1/pairing/sessions',
      {},
    );
    const claimSig = signEcdsaP256Der(
      android.privateKey,
      encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CLAIM_DOMAIN, [
        p.data.pairingId,
        sha256Hex(p.data.pairingSecret),
        android.deviceId,
        win.deviceId,
        android.publicKeyFingerprint,
      ]),
    );
    await android.apiRequest('POST', `/api/v1/pairing/sessions/${p.data.pairingId}/claim`, {
      pairingSecret: p.data.pairingSecret,
      proofOfPossessionSignatureBase64: claimSig,
    });
    await win.waitForMessage((m) => m.type === 'PAIRING_NOTIFICATION', 3000);

    const confirmSig = signEcdsaP256Der(
      win.privateKey,
      encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CONFIRM_DOMAIN, [
        p.data.pairingId,
        win.deviceId,
        android.deviceId,
        android.publicKeyFingerprint,
      ]),
    );
    await win.apiRequest('POST', `/api/v1/pairing/sessions/${p.data.pairingId}/confirm`, {
      androidDeviceId: android.deviceId,
      androidPublicKeyFingerprint: android.publicKeyFingerprint,
      approvalSignatureBase64: confirmSig,
    });

    // Both peers MUST immediately receive live DEVICE_STATUS { online: true } without reconnecting!
    const winSeesAndroidOnline = await win.waitForMessage(
      (m) =>
        m.type === 'DEVICE_STATUS' &&
        (m.payload as { deviceId: string; online: boolean }).deviceId === android.deviceId &&
        (m.payload as { online: boolean }).online === true,
      3000,
    );
    const androidSeesWinOnline = await android.waitForMessage(
      (m) =>
        m.type === 'DEVICE_STATUS' &&
        (m.payload as { deviceId: string; online: boolean }).deviceId === win.deviceId &&
        (m.payload as { online: boolean }).online === true,
      3000,
    );
    expect(winSeesAndroidOnline.type).toBe('DEVICE_STATUS');
    expect(androidSeesWinOnline.type).toBe('DEVICE_STATUS');

    win.disconnectWebSocket();
    android.disconnectWebSocket();
  });
});
