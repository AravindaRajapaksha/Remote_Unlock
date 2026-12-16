import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { SimulatedPhoneKeyClient } from '../scripts/sim-shared.js';
import { PROTOCOL_CONSTANTS } from '../src/models/protocol.js';
import { encodeProofOfPossessionPayload } from '../src/security/challengeCodec.js';
import { sha256Hex, signEcdsaP256Der } from '../src/security/crypto.js';
import { createTestHarness, type TestHarness } from './helpers/testServer.js';

describe('Secure QR Pairing — Expiration, Brute-Force Lockout, Key Binding & Replay Protection', () => {
  let harness: TestHarness;

  beforeEach(async () => {
    harness = await createTestHarness();
  });

  afterEach(async () => {
    await harness?.teardown();
  });

  it('enforces explicit Windows approval, prevents key substitution, and blocks pairing replay', async () => {
    const win = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_pair',
      deviceId: 'win_pair_01',
      displayName: 'Lenovo V14',
      deviceType: 'WINDOWS',
    });
    const android = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_pair',
      deviceId: 'and_pair_01',
      displayName: 'Galaxy S21 FE',
      deviceType: 'ANDROID',
    });
    await win.register();
    await android.register();

    // Android cannot initiate pairing sessions
    const badCreate = await android.apiRequest('POST', '/api/v1/pairing/sessions', {});
    expect(badCreate.status).toBe(403);

    const created = await win.apiRequest<{ pairingId: string; pairingSecret: string }>(
      'POST',
      '/api/v1/pairing/sessions',
      { expiresInSeconds: 180 },
    );
    expect(created.status).toBe(201);

    const claimPop = signEcdsaP256Der(
      android.privateKey,
      encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CLAIM_DOMAIN, [
        created.data.pairingId,
        sha256Hex(created.data.pairingSecret),
        android.deviceId,
        win.deviceId,
        android.publicKeyFingerprint,
      ]),
    );
    const claimed = await android.apiRequest(
      'POST',
      `/api/v1/pairing/sessions/${created.data.pairingId}/claim`,
      {
        pairingSecret: created.data.pairingSecret,
        proofOfPossessionSignatureBase64: claimPop,
      },
    );
    expect(claimed.status).toBe(200);

    // Key substitution attempt during confirmation must fail
    const badFpConfirm = await win.apiRequest(
      'POST',
      `/api/v1/pairing/sessions/${created.data.pairingId}/confirm`,
      {
        androidDeviceId: android.deviceId,
        androidPublicKeyFingerprint: '00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF',
        approvalSignatureBase64: claimPop,
      },
    );
    expect(badFpConfirm.status).toBe(400);

    // Valid explicit Windows confirmation succeeds
    const approvalSig = signEcdsaP256Der(
      win.privateKey,
      encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CONFIRM_DOMAIN, [
        created.data.pairingId,
        win.deviceId,
        android.deviceId,
        android.publicKeyFingerprint,
      ]),
    );
    const confirmed = await win.apiRequest(
      'POST',
      `/api/v1/pairing/sessions/${created.data.pairingId}/confirm`,
      {
        androidDeviceId: android.deviceId,
        androidPublicKeyFingerprint: android.publicKeyFingerprint,
        approvalSignatureBase64: approvalSig,
      },
    );
    expect(confirmed.status).toBe(200);

    // Replaying confirmation or claim on consumed pairing session -> 409 Conflict
    const replayConfirm = await win.apiRequest(
      'POST',
      `/api/v1/pairing/sessions/${created.data.pairingId}/confirm`,
      {
        androidDeviceId: android.deviceId,
        androidPublicKeyFingerprint: android.publicKeyFingerprint,
        approvalSignatureBase64: approvalSig,
      },
    );
    expect(replayConfirm.status).toBe(409);
  });

  it('rejects expired pairing sessions and locks out brute-force secret attempts', async () => {
    const win = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_sec',
      deviceId: 'win_sec_01',
      displayName: 'Lenovo V14',
      deviceType: 'WINDOWS',
    });
    const android = new SimulatedPhoneKeyClient(harness.baseUrl, {
      ownerKey: 'owner_sec',
      deviceId: 'and_sec_01',
      displayName: 'Galaxy S21 FE',
      deviceType: 'ANDROID',
    });
    await win.register();
    await android.register();

    // Test expiration via direct DB timestamp backdate
    const expPair = await win.apiRequest<{ pairingId: string; pairingSecret: string }>(
      'POST',
      '/api/v1/pairing/sessions',
      {},
    );
    await harness.server.prisma.pairingSession.update({
      where: { pairingId: expPair.data.pairingId },
      data: { expiresAt: new Date(Date.now() - 5000) },
    });

    const expClaim = await android.apiRequest(
      'POST',
      `/api/v1/pairing/sessions/${expPair.data.pairingId}/claim`,
      {
        pairingSecret: expPair.data.pairingSecret,
        proofOfPossessionSignatureBase64: Buffer.from('placeholder-unused-on-expired').toString(
          'base64',
        ),
      },
    );
    expect(expClaim.status).toBe(410);

    // Test brute-force lockout after 5 wrong secrets
    const lockPair = await win.apiRequest<{ pairingId: string; pairingSecret: string }>(
      'POST',
      '/api/v1/pairing/sessions',
      {},
    );

    for (let i = 1; i <= 5; i++) {
      const attempt = await android.apiRequest(
        'POST',
        `/api/v1/pairing/sessions/${lockPair.data.pairingId}/claim`,
        {
          pairingSecret: `psec_wrong_secret_guess_number_${i}_padding`,
          proofOfPossessionSignatureBase64: Buffer.from('placeholder-sig-for-wrong-secret').toString(
            'base64',
          ),
        },
      );
      expect(attempt.status).toBe(i < 5 ? 400 : 429);
    }

    // Even the real secret is now rejected because the session is LOCKED
    const afterLock = await android.apiRequest(
      'POST',
      `/api/v1/pairing/sessions/${lockPair.data.pairingId}/claim`,
      {
        pairingSecret: lockPair.data.pairingSecret,
        proofOfPossessionSignatureBase64: Buffer.from('placeholder-sig-after-lock').toString(
          'base64',
        ),
      },
    );
    expect(afterLock.status).toBe(429);
  });
});
