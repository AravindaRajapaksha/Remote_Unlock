package com.nuranova.phonekey.protocol;

import androidx.annotation.NonNull;

import com.nuranova.phonekey.model.AuthChallenge;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Deterministic big-endian binary encoder for PhoneKey authentication challenges.
 *
 * <p>BYTE-FOR-BYTE IDENTICAL to:
 * <ul>
 *     <li>Windows: {@code PhoneKey.Core.Protocol.ChallengePayloadCodec.EncodeCanonicalSignableBytes}</li>
 *     <li>Server: {@code Server/src/security/challengeCodec.ts -> encodeCanonicalAuthChallenge}</li>
 * </ul>
 *
 * <pre>
 * [26 bytes]  ASCII domain separator ("PHONEKEY-AUTH-CHALLENGE-V1")
 * [2 bytes]   uint16 ProtocolVersion (big-endian)
 * [2+N bytes] uint16 byte-length + UTF-8 ChallengeId
 * [2+N bytes] uint16 byte-length + raw Nonce bytes (>= 32 bytes)
 * [2+N bytes] uint16 byte-length + UTF-8 LaptopDeviceId
 * [2+N bytes] uint16 byte-length + UTF-8 SmartphoneDeviceId
 * [2+N bytes] uint16 byte-length + UTF-8 Purpose token
 * [8 bytes]   int64  IssuedAtUtc Unix milliseconds (big-endian)
 * [8 bytes]   int64  ExpiresAtUtc Unix milliseconds (big-endian)
 * </pre>
 */
public final class ChallengePayloadCodec {

    private ChallengePayloadCodec() {}

    @NonNull
    public static byte[] encodeCanonicalSignableBytes(@NonNull AuthChallenge challenge) {
        if (challenge.getProtocolVersion() != ProtocolConstants.CURRENT_PROTOCOL_VERSION) {
            throw new IllegalArgumentException("Unsupported protocol version: " + challenge.getProtocolVersion());
        }
        byte[] nonceBytes = Base64Compat.decode(challenge.getNonceBase64());
        if (nonceBytes.length < ProtocolConstants.MIN_NONCE_BYTES
                || nonceBytes.length > ProtocolConstants.MAX_NONCE_BYTES) {
            throw new IllegalArgumentException("Challenge nonce must be between 32 and 64 random bytes.");
        }

        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
            DataOutputStream dos = new DataOutputStream(baos);

            dos.write(ProtocolConstants.CHALLENGE_DOMAIN_SEPARATOR.getBytes(StandardCharsets.US_ASCII));
            dos.writeShort(challenge.getProtocolVersion());
            writeLengthPrefixedUtf8(dos, challenge.getChallengeId());
            writeLengthPrefixedBytes(dos, nonceBytes);
            writeLengthPrefixedUtf8(dos, challenge.getLaptopDeviceId());
            writeLengthPrefixedUtf8(dos, challenge.getSmartphoneDeviceId());
            writeLengthPrefixedUtf8(dos, challenge.getPurpose());
            dos.writeLong(challenge.getIssuedAtUtcMillis());
            dos.writeLong(challenge.getExpiresAtUtcMillis());

            dos.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected error encoding canonical challenge bytes.", e);
        }
    }

    private static void writeLengthPrefixedUtf8(DataOutputStream dos, String value) throws IOException {
        writeLengthPrefixedBytes(dos, value.getBytes(StandardCharsets.UTF_8));
    }

    private static void writeLengthPrefixedBytes(DataOutputStream dos, byte[] data) throws IOException {
        if (data.length > 0xFFFF) {
            throw new IllegalArgumentException("Field exceeds uint16 wire length limit.");
        }
        dos.writeShort(data.length);
        dos.write(data);
    }
}
