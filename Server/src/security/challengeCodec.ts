import { PROTOCOL_CONSTANTS, type AuthChallengeWire } from '../models/protocol.js';

function writeLengthPrefixed(chunks: Buffer[], data: Buffer): void {
  if (data.length > 0xffff) {
    throw new RangeError('Field exceeds uint16 wire length limit.');
  }
  const lenBuf = Buffer.alloc(2);
  lenBuf.writeUInt16BE(data.length, 0);
  chunks.push(lenBuf, data);
}

function writeLengthPrefixedUtf8(chunks: Buffer[], value: string): void {
  writeLengthPrefixed(chunks, Buffer.from(value, 'utf8'));
}

/**
 * Deterministic binary encoding for PhoneKey Authentication Challenges.
 *
 * BYTE-FOR-BYTE IDENTICAL to:
 * - Windows: PhoneKey.Core.Protocol.ChallengePayloadCodec.EncodeCanonicalSignableBytes
 * - Android Phase 02: DataOutputStream big-endian binary writer
 *
 * Layout:
 * [26 bytes]  ASCII domain separator ("PHONEKEY-AUTH-CHALLENGE-V1")
 * [2 bytes]   uint16 ProtocolVersion (big-endian)
 * [2+N bytes] uint16 byte-length + UTF-8 ChallengeId
 * [2+N bytes] uint16 byte-length + raw Nonce bytes (>= 32 bytes)
 * [2+N bytes] uint16 byte-length + UTF-8 LaptopDeviceId
 * [2+N bytes] uint16 byte-length + UTF-8 SmartphoneDeviceId
 * [2+N bytes] uint16 byte-length + UTF-8 Purpose token
 * [8 bytes]   int64  IssuedAtUtc Unix milliseconds (big-endian)
 * [8 bytes]   int64  ExpiresAtUtc Unix milliseconds (big-endian)
 */
export function encodeCanonicalAuthChallenge(challenge: AuthChallengeWire): Buffer {
  const chunks: Buffer[] = [];
  chunks.push(Buffer.from(PROTOCOL_CONSTANTS.CHALLENGE_DOMAIN_SEPARATOR, 'ascii'));

  const versionBuf = Buffer.alloc(2);
  versionBuf.writeUInt16BE(challenge.protocolVersion, 0);
  chunks.push(versionBuf);

  writeLengthPrefixedUtf8(chunks, challenge.challengeId);
  writeLengthPrefixed(chunks, Buffer.from(challenge.nonceBase64, 'base64'));
  writeLengthPrefixedUtf8(chunks, challenge.laptopDeviceId);
  writeLengthPrefixedUtf8(chunks, challenge.smartphoneDeviceId);
  writeLengthPrefixedUtf8(chunks, challenge.purpose);

  const issuedMs = BigInt(Date.parse(challenge.issuedAtUtc));
  const expiresMs = BigInt(Date.parse(challenge.expiresAtUtc));

  const issuedBuf = Buffer.alloc(8);
  issuedBuf.writeBigInt64BE(issuedMs, 0);
  chunks.push(issuedBuf);

  const expiresBuf = Buffer.alloc(8);
  expiresBuf.writeBigInt64BE(expiresMs, 0);
  chunks.push(expiresBuf);

  return Buffer.concat(chunks);
}

/**
 * Deterministic binary encoding for server Proof-of-Possession (PoP) signatures
 * (device registration, session login, pairing claim, pairing confirmation).
 */
export function encodeProofOfPossessionPayload(domainSeparator: string, fields: string[]): Buffer {
  const chunks: Buffer[] = [];
  chunks.push(Buffer.from(domainSeparator, 'ascii'));

  const versionBuf = Buffer.alloc(2);
  versionBuf.writeUInt16BE(PROTOCOL_CONSTANTS.CURRENT_PROTOCOL_VERSION, 0);
  chunks.push(versionBuf);

  for (const field of fields) {
    writeLengthPrefixedUtf8(chunks, field);
  }
  return Buffer.concat(chunks);
}
