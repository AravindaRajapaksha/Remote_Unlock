import fs from 'node:fs';
import path from 'node:path';
import { PGlite } from '@electric-sql/pglite';
import { PGLiteSocketServer } from '@electric-sql/pglite-socket';
import { createPhoneKeyServer } from '../src/app.js';
import {
  PROTOCOL_CONSTANTS,
  type AuthChallengeWire,
  type AuthResponseWire,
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
import { SIMULATION_BANNER, SimulatedPhoneKeyClient } from './sim-shared.js';

function assert(condition: unknown, label: string): void {
  if (!condition) {
    throw new Error(`FAILED scenario assertion: ${label}`);
  }
  console.log(`  [PASS] ${label}`);
}

/**
 * Full 14-scenario simulated Android <-> PhoneKey Server <-> Windows demonstration.
 * Runs standalone against an ephemeral real PostgreSQL (PGlite TCP) instance when SERVER_URL is
 * not set, OR targets a live server via SERVER_URL=http://127.0.0.1:8443.
 */
async function main(): Promise<void> {
  console.log('========================================================================');
  console.log(`  ${SIMULATION_BANNER}`);
  console.log('========================================================================\n');

  let baseUrl = process.env.SERVER_URL;
  let cleanupEmbedded: (() => Promise<void>) | null = null;

  if (!baseUrl) {
    const db = new PGlite();
    await db.waitReady;
    const migrationSql = fs.readFileSync(
      path.resolve(process.cwd(), 'prisma/migrations/20261216000000_init/migration.sql'),
      'utf8',
    );
    await db.exec(migrationSql);

    const pgPort = 55432 + Math.floor(Math.random() * 500);
    const pgServer = new PGLiteSocketServer({ db, host: '127.0.0.1', port: pgPort });
    await pgServer.start();

    const server = createPhoneKeyServer({
      configOverrides: {
        NODE_ENV: 'test',
        HOST: '127.0.0.1',
        PORT: 0,
        DATABASE_URL: `postgresql://postgres:postgres@127.0.0.1:${pgPort}/postgres?schema=public&sslmode=disable&connection_limit=1`,
        LOG_LEVEL: 'silent',
        RATE_LIMIT_MAX_REQUESTS: 500,
        AUTH_RATE_LIMIT_MAX_REQUESTS: 200,
      },
    });
    const bound = await server.start();
    baseUrl = `http://${bound.host}:${bound.port}`;

    cleanupEmbedded = async () => {
      await server.stop();
      await pgServer.stop();
      await db.close();
    };
  }

  try {
    const ownerKey = `owner_sim_${Date.now()}`;
    const windows = new SimulatedPhoneKeyClient(baseUrl, {
      ownerKey,
      deviceId: `sim_win_${Date.now()}`,
      displayName: 'Simulated Lenovo V14',
      deviceType: 'WINDOWS',
    });
    const android = new SimulatedPhoneKeyClient(baseUrl, {
      ownerKey,
      deviceId: `sim_and_${Date.now()}`,
      displayName: 'Simulated Samsung Galaxy S21 FE',
      deviceType: 'ANDROID',
    });
    const rogueAndroid = new SimulatedPhoneKeyClient(baseUrl, {
      ownerKey: `other_owner_${Date.now()}`,
      deviceId: `sim_rogue_${Date.now()}`,
      displayName: 'Unauthorized Android',
      deviceType: 'ANDROID',
    });

    // 1. Secure PoP Registration
    assert((await windows.register()).status === 201, '1. Secure PoP registration — Simulated Windows');
    assert((await android.register()).status === 201, '2. Secure PoP registration — Simulated Android');
    assert((await rogueAndroid.register()).status === 201, '3. Registered separate unauthorized device for isolation test');

    // 2. Connect both clients via authenticated WebSocket
    const winAck = await windows.connectWebSocket();
    const andAck = await android.connectWebSocket();
    await rogueAndroid.connectWebSocket();
    assert(winAck.type === 'DEVICE_AUTH_ACK' && andAck.type === 'DEVICE_AUTH_ACK', '4. Both clients authenticated via in-band DEVICE_AUTH WebSocket');

    // 3. Explicit QR pairing approval & independent local public key pinning
    const pairCreate = await windows.apiRequest<{ pairingId: string; pairingSecret: string }>(
      'POST',
      '/api/v1/pairing/sessions',
      { expiresInSeconds: 180 },
    );
    assert(pairCreate.status === 201, '5. Windows created short-lived QR pairing session');

    const claimPop = signEcdsaP256Der(
      android.privateKey,
      encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CLAIM_DOMAIN, [
        pairCreate.data.pairingId,
        sha256Hex(pairCreate.data.pairingSecret),
        android.deviceId,
        windows.deviceId,
        android.publicKeyFingerprint,
      ]),
    );
    const claimRes = await android.apiRequest(
      'POST',
      `/api/v1/pairing/sessions/${pairCreate.data.pairingId}/claim`,
      { pairingSecret: pairCreate.data.pairingSecret, proofOfPossessionSignatureBase64: claimPop },
    );
    assert(claimRes.status === 200, '6. Android claimed pairing secret with cryptographic Proof-of-Possession');

    const claimNotif = await windows.waitForMessage((m) => m.type === 'PAIRING_NOTIFICATION', 5000);
    assert(claimNotif.type === 'PAIRING_NOTIFICATION', '7. Windows received live PAIRING_CLAIM_RECEIVED WebSocket notification');

    const confirmSig = signEcdsaP256Der(
      windows.privateKey,
      encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CONFIRM_DOMAIN, [
        pairCreate.data.pairingId,
        windows.deviceId,
        android.deviceId,
        android.publicKeyFingerprint,
      ]),
    );
    const confirmRes = await windows.apiRequest<{ androidPublicKeySpkiBase64: string }>(
      'POST',
      `/api/v1/pairing/sessions/${pairCreate.data.pairingId}/confirm`,
      {
        androidDeviceId: android.deviceId,
        androidPublicKeyFingerprint: android.publicKeyFingerprint,
        approvalSignatureBase64: confirmSig,
      },
    );
    assert(confirmRes.status === 200, '8. Windows explicitly approved pairing & pinned Android public key');
    const pinnedAndroidSpki = confirmRes.data.androidPublicKeySpkiBase64;

    // 4. Disconnection & Reconnection + DEVICE_STATUS updates
    android.disconnectWebSocket();
    const offlineStatus = await windows.waitForMessage(
      (m) => m.type === 'DEVICE_STATUS' && (m.payload as { online: boolean }).online === false,
      5000,
    );
    assert((offlineStatus.payload as { deviceId: string }).deviceId === android.deviceId, '9. Windows received offline DEVICE_STATUS update on Android disconnect');

    const reconnectedAck = await android.reconnectWithBackoff(3);
    const onlineStatus = await windows.waitForMessage(
      (m) => m.type === 'DEVICE_STATUS' && (m.payload as { online: boolean }).online === true,
      5000,
    );
    assert(
      reconnectedAck.type === 'DEVICE_AUTH_ACK' && (onlineStatus.payload as { online: boolean }).online === true,
      '10. Android reconnected with backoff & Windows received online DEVICE_STATUS update',
    );

    // 5. Full Valid Remote Challenge-Response Flow (Genuine ECDSA P-256 Signature + Independent Verification)
    android.sendWs('AUTH_SESSION_REQUEST', {
      targetWindowsDeviceId: windows.deviceId,
      purpose: 'DEVELOPMENT_SIMULATION',
      isSimulated: true,
    });
    const reqAtWin = await windows.waitForMessage((m) => m.type === 'AUTH_SESSION_REQUEST', 5000);
    const authSessionId = (reqAtWin.payload as { authSessionId: string }).authSessionId;
    const challenge = windows.buildChallenge(android.deviceId, 'DEVELOPMENT_SIMULATION', 60);
    windows.sendWs('AUTH_CHALLENGE', { authSessionId, challenge }, reqAtWin.correlationId);

    const chAtAnd = await android.waitForMessage((m) => m.type === 'AUTH_CHALLENGE', 5000);
    const validSig = signEcdsaP256Der(android.privateKey, encodeCanonicalAuthChallenge(challenge));
    const signedResponse: AuthResponseWire = {
      protocolVersion: 1,
      challengeId: challenge.challengeId,
      smartphoneDeviceId: android.deviceId,
      signatureAlgorithm: PROTOCOL_CONSTANTS.SUPPORTED_SIGNATURE_ALGORITHM,
      signatureBase64: validSig,
      respondedAtUtc: new Date().toISOString(),
    };
    android.sendWs('AUTH_RESPONSE', { authSessionId, response: signedResponse }, chAtAnd.correlationId);

    const respAtWin = await windows.waitForMessage((m) => m.type === 'AUTH_RESPONSE', 5000);
    const isValid = verifyEcdsaP256DerSignature(
      pinnedAndroidSpki,
      encodeCanonicalAuthChallenge(challenge),
      (respAtWin.payload as { response: AuthResponseWire }).response.signatureBase64,
    );
    assert(isValid, '11. Valid challenge routing, genuine ECDSA P-256 signature & independent Windows verification');

    windows.sendWs('AUTH_VERIFICATION_RESULT', {
      authSessionId,
      verified: true,
      status: 'VERIFIED',
      message: `${SIMULATION_BANNER} — AUTHORIZATION VERIFIED (WINDOWS UNLOCK NOT IMPLEMENTED)`,
    });
    const finalAtAnd = await android.waitForMessage((m) => m.type === 'AUTH_VERIFICATION_RESULT', 5000);
    assert((finalAtAnd.payload as { verified: boolean }).verified === true, '12. Android received Windows verification result');

    // 6. Replayed response rejection
    android.sendWs('AUTH_RESPONSE', { authSessionId, response: signedResponse });
    const replayErr = await android.waitForMessage((m) => m.type === 'ERROR', 5000);
    assert(
      (replayErr.payload as { code: string }).code === 'REPLAY_RESPONSE_REJECTED',
      '13. Replayed signed response rejected atomically by relay server',
    );

    // 7. Invalid signature rejection (independent verification by Windows)
    android.sendWs('AUTH_SESSION_REQUEST', {
      targetWindowsDeviceId: windows.deviceId,
      purpose: 'DEVELOPMENT_SIMULATION',
      isSimulated: true,
    });
    const req2 = await windows.waitForMessage((m) => m.type === 'AUTH_SESSION_REQUEST', 5000);
    const session2 = (req2.payload as { authSessionId: string }).authSessionId;
    const ch2 = windows.buildChallenge(android.deviceId, 'DEVELOPMENT_SIMULATION', 60);
    windows.sendWs('AUTH_CHALLENGE', { authSessionId: session2, challenge: ch2 });
    await android.waitForMessage((m) => m.type === 'AUTH_CHALLENGE', 5000);

    const tamperedBuf = Buffer.from(
      signEcdsaP256Der(android.privateKey, encodeCanonicalAuthChallenge(ch2)),
      'base64',
    );
    tamperedBuf[tamperedBuf.length - 1]! ^= 0xff;
    android.sendWs('AUTH_RESPONSE', {
      authSessionId: session2,
      response: {
        protocolVersion: 1,
        challengeId: ch2.challengeId,
        smartphoneDeviceId: android.deviceId,
        signatureAlgorithm: PROTOCOL_CONSTANTS.SUPPORTED_SIGNATURE_ALGORITHM,
        signatureBase64: tamperedBuf.toString('base64'),
      },
    });
    const resp2AtWin = await windows.waitForMessage((m) => m.type === 'AUTH_RESPONSE', 5000);
    const invalidVerified = verifyEcdsaP256DerSignature(
      pinnedAndroidSpki,
      encodeCanonicalAuthChallenge(ch2),
      (resp2AtWin.payload as { response: AuthResponseWire }).response.signatureBase64,
    );
    assert(!invalidVerified, '14. Tampered/invalid signature rejected by independent Windows verification');

    // 8. Expired challenge rejection
    const expiredChallenge: AuthChallengeWire = {
      ...windows.buildChallenge(android.deviceId, 'DEVELOPMENT_SIMULATION', 30),
      issuedAtUtc: new Date(Date.now() - 60000).toISOString(),
      expiresAtUtc: new Date(Date.now() - 1000).toISOString(),
    };
    android.sendWs('AUTH_SESSION_REQUEST', {
      targetWindowsDeviceId: windows.deviceId,
      purpose: 'DEVELOPMENT_SIMULATION',
    });
    const req3 = await windows.waitForMessage((m) => m.type === 'AUTH_SESSION_REQUEST', 5000);
    windows.sendWs('AUTH_CHALLENGE', {
      authSessionId: (req3.payload as { authSessionId: string }).authSessionId,
      challenge: expiredChallenge,
    });
    const expiredErr = await windows.waitForMessage((m) => m.type === 'ERROR', 5000);
    assert(
      (expiredErr.payload as { code: string }).code === 'INVALID_CHALLENGE_LIFETIME',
      '15. Expired challenge rejected by relay server',
    );

    // 9. Unauthorized cross-owner device rejection
    rogueAndroid.sendWs('AUTH_SESSION_REQUEST', {
      targetWindowsDeviceId: windows.deviceId,
      purpose: 'DEVELOPMENT_SIMULATION',
    });
    const unauthErr = await rogueAndroid.waitForMessage((m) => m.type === 'ERROR', 5000);
    assert(
      (unauthErr.payload as { code: string }).code === 'CROSS_OWNER_DENIED',
      '16. Unauthorized cross-owner device request rejected',
    );

    // 10. Revoked device rejection (forcibly terminates WS & blocks API access)
    const revRes = await windows.apiRequest('POST', `/api/v1/devices/${android.deviceId}/revoke`, {
      reason: 'Simulation revocation test',
    });
    assert(revRes.status === 200, '17. Windows owner revoked paired Android device');
    const afterRevokeApi = await android.apiRequest('GET', '/api/v1/devices');
    assert(afterRevokeApi.status === 401 || afterRevokeApi.status === 403, '18. Revoked Android device immediately denied further access');

    windows.disconnectWebSocket();
    android.disconnectWebSocket();
    rogueAndroid.disconnectWebSocket();

    console.log('\nALL 18 SIMULATED END-TO-END SECURITY CHECKS PASSED!');
    console.log(`NOTE: ${SIMULATION_BANNER}`);
  } finally {
    if (cleanupEmbedded) {
      await cleanupEmbedded();
    }
  }
}

main().catch((err: unknown) => {
  console.error('\nSimulation E2E failed:', err);
  process.exit(1);
});
