import crypto from 'node:crypto';
import { PROTOCOL_CONSTANTS } from '../models/protocol.js';
import { badRequest } from '../utils/errors.js';

export interface ValidatedPublicKey {
  algorithm: string;
  format: string;
  spkiBase64: string;
  fingerprintSha256: string;
}

/**
 * Generates cryptographically secure random bytes encoded as Base64.
 */
export function generateSecureRandomBase64(byteLength = 32): string {
  if (byteLength < 16 || byteLength > 128) {
    throw new RangeError('Random byte length must be between 16 and 128 bytes.');
  }
  return crypto.randomBytes(byteLength).toString('base64');
}

/**
 * Generates an opaque, URL-safe high-entropy token (256-bit default).
 */
export function generateOpaqueToken(prefix: string, byteLength = 32): string {
  return `${prefix}_${crypto.randomBytes(byteLength).toString('base64url')}`;
}

/**
 * Generates a unique random identifier with prefix.
 */
export function generatePrefixedId(prefix: string, byteLength = 16): string {
  return `${prefix}_${crypto.randomBytes(byteLength).toString('hex')}`;
}

export function sha256Hex(input: string | Buffer): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}

export function formatColonFingerprintSha256(derBytes: Buffer): string {
  const hex = crypto.createHash('sha256').update(derBytes).digest('hex').toUpperCase();
  const pairs: string[] = [];
  for (let i = 0; i < hex.length; i += 2) {
    pairs.push(hex.slice(i, i + 2));
  }
  return pairs.join(':');
}

export function timingSafeEqualHex(aHex: string, bHex: string): boolean {
  if (aHex.length !== bHex.length || aHex.length === 0) {
    return false;
  }
  const aBuf = Buffer.from(aHex, 'hex');
  const bBuf = Buffer.from(bHex, 'hex');
  if (aBuf.length !== bBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(aBuf, bBuf);
}

/**
 * Strictly validates an X.509 SubjectPublicKeyInfo (DER, Base64) ECDSA P-256 (secp256r1/prime256v1)
 * public key. Rejects weak curves, non-EC keys, malformed DER, and unexpected lengths.
 *
 * Fully interoperable with:
 * - Windows .NET: ECDsa.ImportSubjectPublicKeyInfo / ExportSubjectPublicKeyInfo
 * - Android Java Keystore: PublicKey.getEncoded() for ECGenParameterSpec("secp256r1")
 */
export function validateP256PublicKeySpki(spkiBase64: string): ValidatedPublicKey {
  const trimmed = spkiBase64.trim();
  if (!trimmed || trimmed.length > 512) {
    throw badRequest('INVALID_PUBLIC_KEY', 'Public key SPKI Base64 string is empty or oversized.');
  }

  let derBytes: Buffer;
  try {
    derBytes = Buffer.from(trimmed, 'base64');
  } catch {
    throw badRequest('INVALID_PUBLIC_KEY', 'Public key is not valid Base64.');
  }

  // Re-encode check rejects garbage characters silently ignored by Node's base64 decoder
  if (
    derBytes.length < 64 ||
    derBytes.length > 256 ||
    derBytes.toString('base64') !== trimmed.replace(/\s+/g, '')
  ) {
    throw badRequest(
      'INVALID_PUBLIC_KEY',
      'Public key Base64 encoding or DER length is invalid for ECDSA P-256 SPKI.',
    );
  }

  let keyObject: crypto.KeyObject;
  try {
    keyObject = crypto.createPublicKey({
      key: derBytes,
      format: 'der',
      type: 'spki',
    });
  } catch {
    throw badRequest(
      'INVALID_PUBLIC_KEY',
      'Public key could not be parsed as a valid X.509 SubjectPublicKeyInfo DER structure.',
    );
  }

  if (keyObject.asymmetricKeyType !== 'ec') {
    throw badRequest('INVALID_PUBLIC_KEY', 'Only Elliptic Curve (EC) public keys are permitted.');
  }

  const curve = keyObject.asymmetricKeyDetails?.namedCurve;
  if (curve !== 'prime256v1') {
    throw badRequest(
      'INVALID_PUBLIC_KEY',
      `Unsupported elliptic curve '${curve ?? 'unknown'}'. Only NIST P-256 (prime256v1 / secp256r1) is supported.`,
    );
  }

  // Canonicalize DER output
  const canonicalDer = keyObject.export({ format: 'der', type: 'spki' });
  return {
    algorithm: PROTOCOL_CONSTANTS.SUPPORTED_PUBLIC_KEY_ALGORITHM,
    format: PROTOCOL_CONSTANTS.SUPPORTED_PUBLIC_KEY_FORMAT,
    spkiBase64: canonicalDer.toString('base64'),
    fingerprintSha256: formatColonFingerprintSha256(canonicalDer),
  };
}

/**
 * Verifies an RFC 3279 ASN.1 DER-encoded ECDSA P-256 SHA-256 signature.
 * Directly interoperable with .NET DSASignatureFormat.Rfc3279DerSequence and Java SHA256withECDSA.
 */
export function verifyEcdsaP256DerSignature(
  spkiBase64: string,
  canonicalPayload: Buffer,
  signatureBase64: string,
): boolean {
  try {
    const trimmedSig = signatureBase64.trim();
    if (!trimmedSig || trimmedSig.length > 256) {
      return false;
    }

    const sigBytes = Buffer.from(trimmedSig, 'base64');
    if (
      sigBytes.length === 0 ||
      sigBytes.length > PROTOCOL_CONSTANTS.MAX_SIGNATURE_BYTES ||
      sigBytes.toString('base64') !== trimmedSig.replace(/\s+/g, '')
    ) {
      return false;
    }

    const validatedKey = validateP256PublicKeySpki(spkiBase64);
    const keyObject = crypto.createPublicKey({
      key: Buffer.from(validatedKey.spkiBase64, 'base64'),
      format: 'der',
      type: 'spki',
    });

    return crypto.verify(
      'sha256',
      canonicalPayload,
      { key: keyObject, dsaEncoding: 'der' },
      sigBytes,
    );
  } catch {
    return false;
  }
}

/**
 * Helper used exclusively by development simulation clients and automated tests.
 */
export function signEcdsaP256Der(privateKey: crypto.KeyObject, canonicalPayload: Buffer): string {
  const sig = crypto.sign('sha256', canonicalPayload, {
    key: privateKey,
    dsaEncoding: 'der',
  });
  return sig.toString('base64');
}

export function generateEphemeralP256KeyPair(): {
  publicKeySpkiBase64: string;
  publicKeyFingerprint: string;
  privateKey: crypto.KeyObject;
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const spkiDer = publicKey.export({ format: 'der', type: 'spki' });
  return {
    publicKeySpkiBase64: spkiDer.toString('base64'),
    publicKeyFingerprint: formatColonFingerprintSha256(spkiDer),
    privateKey,
  };
}
