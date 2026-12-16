import { PROTOCOL_CONSTANTS, type AuthChallengeWire, type AuthResponseWire } from '../src/models/protocol.js';
import {
  encodeCanonicalAuthChallenge,
  encodeProofOfPossessionPayload,
} from '../src/security/challengeCodec.js';
import {
  generatePrefixedId,
  signEcdsaP256Der,
  verifyEcdsaP256DerSignature,
} from '../src/security/crypto.js';
import { SIMULATION_BANNER, SimulatedPhoneKeyClient } from './sim-shared.js';

/**
 * Standalone Development-Only Simulated Windows Client.
 * Usage: npm run sim:windows -- --url http://127.0.0.1:8443 --owner owner_demo
 */
async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const serverUrl = getArg(args, '--url') ?? process.env.SERVER_URL ?? 'http://127.0.0.1:8443';
  const ownerKey = getArg(args, '--owner') ?? 'owner_dev_demo';
  const deviceId = getArg(args, '--device-id') ?? generatePrefixedId('sim_win', 6);

  console.log('========================================================================');
  console.log(`  ${SIMULATION_BANNER}`);
  console.log('========================================================================');

  const win = new SimulatedPhoneKeyClient(serverUrl, {
    ownerKey,
    deviceId,
    displayName: 'Simulated Lenovo V14 (Windows 11)',
    deviceType: 'WINDOWS',
  });

  const reg = await win.register();
  if (reg.status !== 201) {
    throw new Error(`Windows registration failed: ${JSON.stringify(reg.data)}`);
  }
  console.log(`[WIN] Registered ${win.deviceId} | PubKey FP: ${win.publicKeyFingerprint}`);

  const ack = await win.connectWebSocket();
  console.log(`[WIN] WebSocket authenticated: ${ack.type}`);

  // Create QR pairing session
  const pairRes = await win.apiRequest<{
    pairingId: string;
    pairingSecret: string;
    expiresAtUtc: string;
  }>('POST', '/api/v1/pairing/sessions', { expiresInSeconds: 300 });

  if (pairRes.status !== 201) {
    throw new Error(`Pairing session creation failed: ${JSON.stringify(pairRes.data)}`);
  }

  console.log('\n[WIN] Pairing Session Ready (pass these to sim:android):');
  console.log(`  --owner ${ownerKey} --pairing-id ${pairRes.data.pairingId} --secret ${pairRes.data.pairingSecret}`);
  console.log(`  Expires: ${pairRes.data.expiresAtUtc}\n`);

  const trustedPhoneKeys = new Map<string, string>();
  const activeChallenges = new Map<string, AuthChallengeWire>();

  // Listen loop
  while (true) {
    const msg = await win.waitForMessage(() => true, 300000);
    if (msg.type === 'PAIRING_NOTIFICATION') {
      const p = msg.payload as {
        event: string;
        pairingId: string;
        androidDeviceId?: string;
        androidPublicKeySpkiBase64?: string;
        androidPublicKeyFingerprint?: string;
      };
      if (p.event === 'PAIRING_CLAIM_RECEIVED' && p.androidDeviceId && p.androidPublicKeyFingerprint) {
        console.log(`[WIN] Android claim received from ${p.androidDeviceId} (FP: ${p.androidPublicKeyFingerprint})`);
        const confirmPayload = encodeProofOfPossessionPayload(
          PROTOCOL_CONSTANTS.POP_PAIRING_CONFIRM_DOMAIN,
          [p.pairingId, win.deviceId, p.androidDeviceId, p.androidPublicKeyFingerprint],
        );
        const approvalSignatureBase64 = signEcdsaP256Der(win.privateKey, confirmPayload);

        const confirmRes = await win.apiRequest<{ androidPublicKeySpkiBase64: string }>(
          'POST',
          `/api/v1/pairing/sessions/${p.pairingId}/confirm`,
          {
            androidDeviceId: p.androidDeviceId,
            androidPublicKeyFingerprint: p.androidPublicKeyFingerprint,
            approvalSignatureBase64,
          },
        );
        if (confirmRes.status === 200) {
          trustedPhoneKeys.set(p.androidDeviceId, confirmRes.data.androidPublicKeySpkiBase64);
          console.log(`[WIN] Pairing APPROVED and Android public key independently pinned locally.`);
        }
      }
    } else if (msg.type === 'AUTH_SESSION_REQUEST') {
      const p = msg.payload as {
        authSessionId: string;
        androidDeviceId: string;
        purpose: AuthChallengeWire['purpose'];
      };
      console.log(`[WIN] Auth request received (${p.authSessionId}) from ${p.androidDeviceId}`);
      const challenge = win.buildChallenge(p.androidDeviceId, p.purpose, 60);
      activeChallenges.set(p.authSessionId, challenge);
      win.sendWs('AUTH_CHALLENGE', { authSessionId: p.authSessionId, challenge }, msg.correlationId);
      console.log(`[WIN] Issued & sent canonical challenge ${challenge.challengeId}`);
    } else if (msg.type === 'AUTH_RESPONSE') {
      const p = msg.payload as { authSessionId: string; response: AuthResponseWire };
      const challenge = activeChallenges.get(p.authSessionId);
      const pinnedSpki = challenge ? trustedPhoneKeys.get(challenge.smartphoneDeviceId) : undefined;
      activeChallenges.delete(p.authSessionId);

      let verified = false;
      if (challenge && pinnedSpki && p.response.challengeId === challenge.challengeId) {
        const canonicalBytes = encodeCanonicalAuthChallenge(challenge);
        verified = verifyEcdsaP256DerSignature(pinnedSpki, canonicalBytes, p.response.signatureBase64);
      }

      const message = verified
        ? `${SIMULATION_BANNER} — AUTHORIZATION VERIFIED (WINDOWS UNLOCK NOT IMPLEMENTED)`
        : `${SIMULATION_BANNER} — AUTHORIZATION REJECTED`;

      console.log(`[WIN] Independent ECDSA P-256 verification: ${message}`);
      win.sendWs(
        'AUTH_VERIFICATION_RESULT',
        {
          authSessionId: p.authSessionId,
          verified,
          status: verified ? 'VERIFIED' : 'INVALID_SIGNATURE',
          message,
        },
        msg.correlationId,
      );
    }
  }
}

function getArg(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

main().catch((err: unknown) => {
  console.error('[WIN] Fatal error:', err);
  process.exit(1);
});
