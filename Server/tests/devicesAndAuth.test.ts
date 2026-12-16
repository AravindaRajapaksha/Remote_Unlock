import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SimulatedPhoneKeyClient } from '../scripts/sim-shared.js';
import { PROTOCOL_CONSTANTS } from '../src/models/protocol.js';
import { encodeProofOfPossessionPayload } from '../src/security/challengeCodec.js';
import { generateSecureRandomBase64, signEcdsaP256Der } from '../src/security/crypto.js';
import { createTestHarness, type TestHarness } from './helpers/testServer.js';

describe('Device Registration, Ownership, Sessions & Revocation', () => {
  let harness: TestHarness;

  beforeEach(async () => {
    harness = await createTestHarness();
  });

  afterEach(async () => {
    await harness?.teardown();
  });

  it('registers devices with valid ECDSA P-256 PoP and rejects invalid PoP or duplicates', async () => {
    const win = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_alice',
      deviceId: 'win_alice_01',
      displayName: 'Lenovo V14',
      deviceType: 'WINDOWS',
    });

    // Reject forged PoP signature
    const badReg = await win.apiRequest(
      'POST',
      '/api/v1/devices/register',
      {
        ownerKey: win.ownerKey,
        deviceId: win.deviceId,
        displayName: win.displayName,
        deviceType: win.deviceType,
        publicKeySpkiBase64: win.publicKeySpkiBase64,
        timestampUtc: new Date().toISOString(),
        nonceBase64: generateSecureRandomBase64(32),
        proofOfPossessionSignatureBase64: Buffer.from('forged-signature-bytes-invalid').toString(
          'base64',
        ),
      },
      false,
    );
    expect(badReg.status).toBe(400);

    // Valid PoP succeeds
    const goodReg = await win.register();
    expect(goodReg.status).toBe(201);
    expect(win.sessionToken).toBeTruthy();

    // Duplicate deviceId rejected
    const dupReg = await win.register();
    expect(dupReg.status).toBe(409);
  });

  it('rejects unauthenticated requests, tokens in URLs, and cross-owner device management', async () => {
    const aliceWin = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_alice',
      deviceId: 'win_alice_01',
      displayName: 'Alice Laptop',
      deviceType: 'WINDOWS',
    });
    const bobWin = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_bob',
      deviceId: 'win_bob_01',
      displayName: 'Bob Laptop',
      deviceType: 'WINDOWS',
    });

    await aliceWin.register();
    await bobWin.register();

    // Missing token -> 401
    const noAuth = await aliceWin.apiRequest('GET', '/api/v1/devices', undefined, false);
    expect(noAuth.status).toBe(401);

    // Token in URL query -> 401 explicitly prohibited
    const urlTokenRes = await fetch(
      `${harness.baseUrl}/api/v1/devices?token=${encodeURIComponent(aliceWin.sessionToken!)}`,
    );
    expect(urlTokenRes.status).toBe(401);

    // Cross-owner rename & revoke -> 403
    const crossRename = await bobWin.apiRequest('PATCH', `/api/v1/devices/${aliceWin.deviceId}`, {
      displayName: 'Hijacked',
    });
    expect(crossRename.status).toBe(403);

    const crossRevoke = await bobWin.apiRequest(
      'POST',
      `/api/v1/devices/${aliceWin.deviceId}/revoke`,
      { reason: 'Malicious' },
    );
    expect(crossRevoke.status).toBe(403);

    // Owner rename succeeds
    const ownRename = await aliceWin.apiRequest('PATCH', `/api/v1/devices/${aliceWin.deviceId}`, {
      displayName: 'Alice Lenovo V14',
    });
    expect(ownRename.status).toBe(200);
  });

  it('authenticates via PoP challenge-response login, rotates session atomically, and enforces revocation', async () => {
    const android = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_alice',
      deviceId: 'and_alice_01',
      displayName: 'Samsung Galaxy S21 FE',
      deviceType: 'ANDROID',
    });
    await android.register();

    const oldToken = android.sessionToken!;
    const rotated = await android.apiRequest<{ sessionToken: string }>(
      'POST',
      '/api/v1/auth/session/rotate',
    );
    expect(rotated.status).toBe(200);
    expect(rotated.data.sessionToken).not.toBe(oldToken);

    // Old token immediately invalidated in transaction
    const oldTokenCheck = await fetch(`${harness.baseUrl}/api/v1/devices`, {
      headers: { Authorization: `Bearer ${oldToken}` },
    });
    expect(oldTokenCheck.status).toBe(401);

    // PoP Login works with fresh challenge, and replaying the same login nonce is rejected
    const chRes = await android.apiRequest<{ nonceId: string; nonceBase64: string }>(
      'POST',
      '/api/v1/auth/session/challenge',
      { deviceId: android.deviceId },
      false,
    );
    const sig = signEcdsaP256Der(
      android.privateKey,
      encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_SESSION_LOGIN_DOMAIN, [
        android.deviceId,
        chRes.data.nonceId,
        chRes.data.nonceBase64,
      ]),
    );
    const login1 = await android.apiRequest<{ sessionToken: string }>(
      'POST',
      '/api/v1/auth/session/verify',
      { deviceId: android.deviceId, nonceId: chRes.data.nonceId, signatureBase64: sig },
      false,
    );
    expect(login1.status).toBe(200);
    android.sessionToken = login1.data.sessionToken;

    const loginReplay = await android.apiRequest(
      'POST',
      '/api/v1/auth/session/verify',
      { deviceId: android.deviceId, nonceId: chRes.data.nonceId, signatureBase64: sig },
      false,
    );
    expect(loginReplay.status).toBe(401);

    // Revoke device -> blocks further API & login
    const rev = await android.apiRequest('POST', `/api/v1/devices/${android.deviceId}/revoke`, {
      reason: 'Lost phone',
    });
    expect(rev.status).toBe(200);

    const afterRevoke = await android.apiRequest('GET', '/api/v1/devices');
    expect(afterRevoke.status).toBe(401);

    const challengeAfterRevoke = await android.apiRequest(
      'POST',
      '/api/v1/auth/session/challenge',
      { deviceId: android.deviceId },
      false,
    );
    expect(challengeAfterRevoke.status).toBe(403);
  });
});
