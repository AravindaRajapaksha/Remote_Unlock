import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { PROTOCOL_CONSTANTS, type AuthChallengeWire } from '../src/models/protocol.js';
import { encodeCanonicalAuthChallenge } from '../src/security/challengeCodec.js';
import {
  generateEphemeralP256KeyPair,
  generateSecureRandomBase64,
  signEcdsaP256Der,
  validateP256PublicKeySpki,
  verifyEcdsaP256DerSignature,
} from '../src/security/crypto.js';

describe('Cryptographic Primitives & Canonical Challenge Codec', () => {
  it('validates NIST P-256 SPKI public keys and rejects non-P-256 curves (P-384)', () => {
    const p256 = generateEphemeralP256KeyPair();
    const validated = validateP256PublicKeySpki(p256.publicKeySpkiBase64);

    expect(validated.algorithm).toBe('EC-P256');
    expect(validated.format).toBe('X.509-SPKI-DER');
    expect(validated.fingerprintSha256).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);

    const { publicKey: p384Pub } = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const p384B64 = p384Pub.export({ format: 'der', type: 'spki' }).toString('base64');
    expect(() => validateP256PublicKeySpki(p384B64)).toThrow();
    expect(() => validateP256PublicKeySpki('%%%NOT-BASE64%%%')).toThrow();
  });

  it('produces deterministic canonical binary challenge payloads sensitive to every field', () => {
    const challenge: AuthChallengeWire = {
      protocolVersion: PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION,
      challengeId: 'chk_0123456789abcdef',
      nonceBase64: generateSecureRandomBase64(32),
      laptopDeviceId: 'win_lenovo_v14',
      smartphoneDeviceId: 'and_s21_fe',
      purpose: 'WORKSTATION_UNLOCK',
      issuedAtUtc: '2026-12-16T12:00:00.000Z',
      expiresAtUtc: '2026-12-16T12:01:00.000Z',
    };

    const b1 = encodeCanonicalAuthChallenge(challenge);
    const b2 = encodeCanonicalAuthChallenge({ ...challenge });
    const diffLaptop = encodeCanonicalAuthChallenge({
      ...challenge,
      laptopDeviceId: 'win_attacker',
    });
    const diffPurpose = encodeCanonicalAuthChallenge({
      ...challenge,
      purpose: 'SESSION_VERIFICATION',
    });

    expect(b1.equals(b2)).toBe(true);
    expect(b1.subarray(0, 26).toString('ascii')).toBe('PHONEKEY-AUTH-CHALLENGE-V1');
    expect(b1.equals(diffLaptop)).toBe(false);
    expect(b1.equals(diffPurpose)).toBe(false);
  });

  it('verifies valid RFC 3279 DER ECDSA P-256 signatures and rejects tampered signatures or wrong keys', () => {
    const phoneKey = generateEphemeralP256KeyPair();
    const attackerKey = generateEphemeralP256KeyPair();
    const payload = Buffer.from('canonical-phonekey-payload', 'utf8');

    const validSig = signEcdsaP256Der(phoneKey.privateKey, payload);
    expect(verifyEcdsaP256DerSignature(phoneKey.publicKeySpkiBase64, payload, validSig)).toBe(true);
    expect(verifyEcdsaP256DerSignature(attackerKey.publicKeySpkiBase64, payload, validSig)).toBe(
      false,
    );

    const tampered = Buffer.from(validSig, 'base64');
    tampered[tampered.length - 1]! ^= 0xff;
    expect(
      verifyEcdsaP256DerSignature(phoneKey.publicKeySpkiBase64, payload, tampered.toString('base64')),
    ).toBe(false);
  });
});
