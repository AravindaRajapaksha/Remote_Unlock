import { PROTOCOL_CONSTANTS, type AuthChallengeWire } from '../src/models/protocol.js';
import {
  encodeCanonicalAuthChallenge,
  encodeProofOfPossessionPayload,
} from '../src/security/challengeCodec.js';
import {
  generatePrefixedId,
  sha256Hex,
  signEcdsaP256Der,
} from '../src/security/crypto.js';
import { SIMULATION_BANNER, SimulatedPhoneKeyClient } from './sim-shared.js';

/**
 * Standalone Development-Only Simulated Android Client.
 * Usage: npm run sim:android -- --url http://127.0.0.1:8443 --owner owner_demo --pairing-id pair_... --secret psec_...
 */
async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const serverUrl = getArg(args, '--url') ?? process.env.SERVER_URL ?? 'http://127.0.0.1:8443';
  const ownerKey = getArg(args, '--owner') ?? 'owner_dev_demo';
  const pairingId = getArg(args, '--pairing-id');
  const pairingSecret = getArg(args, '--secret');
  const deviceId = getArg(args, '--device-id') ?? generatePrefixedId('sim_and', 6);

  if (!pairingId || !pairingSecret) {
    console.error('Usage: npm run sim:android -- --owner <owner> --pairing-id <id> --secret <secret>');
    process.exit(2);
  }

  console.log('========================================================================');
  console.log(`  ${SIMULATION_BANNER}`);
  console.log('========================================================================');

  const android = new SimulatedPhoneKeyClient(serverUrl, {
    ownerKey,
    deviceId,
    displayName: 'Simulated Samsung Galaxy S21 FE',
    deviceType: 'ANDROID',
  });

  const reg = await android.register();
  if (reg.status !== 201) {
    throw new Error(`Android registration failed: ${JSON.stringify(reg.data)}`);
  }
  console.log(`[AND] Registered ${android.deviceId} | PubKey FP: ${android.publicKeyFingerprint}`);

  await android.connectWebSocket();

  // Discover target Windows device via devices list to bind PoP claim cleanly
  const listRes = await android.apiRequest<{
    devices: Array<{ deviceId: string; deviceType: string }>;
  }>('GET', '/api/v1/devices');
  const windowsDevice = listRes.data.devices.find((d) => d.deviceType === 'WINDOWS');
  if (!windowsDevice) {
    throw new Error('No registered Windows device found under this owner.');
  }

  const claimPayload = encodeProofOfPossessionPayload(PROTOCOL_CONSTANTS.POP_PAIRING_CLAIM_DOMAIN, [
    pairingId,
    sha256Hex(pairingSecret),
    android.deviceId,
    windowsDevice.deviceId,
    android.publicKeyFingerprint,
  ]);
  const popSig = signEcdsaP256Der(android.privateKey, claimPayload);

  const claimRes = await android.apiRequest('POST', `/api/v1/pairing/sessions/${pairingId}/claim`, {
    pairingSecret,
    proofOfPossessionSignatureBase64: popSig,
  });
  if (claimRes.status !== 200) {
    throw new Error(`Pairing claim failed: ${JSON.stringify(claimRes.data)}`);
  }

  console.log('[AND] Pairing claim submitted — awaiting Windows explicit approval...');
  await android.waitForMessage(
    (m) =>
      m.type === 'PAIRING_NOTIFICATION' &&
      (m.payload as { event?: string }).event === 'PAIRING_CONFIRMED',
    15000,
  );
  console.log('[AND] Pairing confirmed by Windows!');

  // Request authentication session
  android.sendWs('AUTH_SESSION_REQUEST', {
    targetWindowsDeviceId: windowsDevice.deviceId,
    purpose: 'DEVELOPMENT_SIMULATION',
    isSimulated: true,
  });

  const challengeMsg = await android.waitForMessage((m) => m.type === 'AUTH_CHALLENGE', 10000);
  const { authSessionId, challenge } = challengeMsg.payload as {
    authSessionId: string;
    challenge: AuthChallengeWire;
  };
  console.log(`[AND] Received challenge ${challenge.challengeId}; signing canonical bytes (simulated biometric)...`);

  const signatureBase64 = signEcdsaP256Der(android.privateKey, encodeCanonicalAuthChallenge(challenge));
  android.sendWs(
    'AUTH_RESPONSE',
    {
      authSessionId,
      response: {
        protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
        challengeId: challenge.challengeId,
        smartphoneDeviceId: android.deviceId,
        signatureAlgorithm: PROTOCOL_CONSTANTS.SUPPORTED_SIGNATURE_ALGORITHM,
        signatureBase64,
        respondedAtUtc: new Date().toISOString(),
      },
    },
    challengeMsg.correlationId,
  );

  const resultMsg = await android.waitForMessage((m) => m.type === 'AUTH_VERIFICATION_RESULT', 10000);
  console.log(`[AND] Received verification result:`, JSON.stringify(resultMsg.payload, null, 2));
  android.disconnectWebSocket();
}

function getArg(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

main().catch((err: unknown) => {
  console.error('[AND] Fatal error:', err);
  process.exit(1);
});
