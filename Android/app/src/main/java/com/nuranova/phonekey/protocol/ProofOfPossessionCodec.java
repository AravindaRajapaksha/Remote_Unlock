package com.nuranova.phonekey.protocol;

import androidx.annotation.NonNull;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Deterministic big-endian binary encoder for PhoneKey backend Proof-of-Possession (PoP) payloads.
 *
 * <p>BYTE-FOR-BYTE IDENTICAL to {@code encodeProofOfPossessionPayload} in
 * {@code Server/src/security/challengeCodec.ts} and {@code Windows/ProofOfPossessionCodec.cs}.
 */
public final class ProofOfPossessionCodec {

    private ProofOfPossessionCodec() {}

    @NonNull
    public static byte[] encodePayload(@NonNull String domainSeparator, @NonNull String... fields) {
        if (domainSeparator.trim().isEmpty()) {
            throw new IllegalArgumentException("Domain separator is required.");
        }
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(256);
            DataOutputStream dos = new DataOutputStream(baos);

            dos.write(domainSeparator.getBytes(StandardCharsets.US_ASCII));
            dos.writeShort(ProtocolConstants.CURRENT_PROTOCOL_VERSION);

            for (String field : fields) {
                byte[] utf8 = (field != null ? field : "").getBytes(StandardCharsets.UTF_8);
                if (utf8.length > 0xFFFF) {
                    throw new IllegalArgumentException("PoP field exceeds uint16 wire length limit.");
                }
                dos.writeShort(utf8.length);
                dos.write(utf8);
            }

            dos.flush();
            return baos.toByteArray();
        } catch (IOException e) {
            throw new IllegalStateException("Unexpected error encoding PoP payload.", e);
        }
    }

    /**
     * PoP payload verified by {@code POST /api/v1/devices/register}.
     */
    @NonNull
    public static byte[] encodeRegistrationPayload(
            @NonNull String ownerKey,
            @NonNull String deviceId,
            @NonNull String deviceType,
            @NonNull String publicKeyFingerprint,
            @NonNull String timestampUtcIso,
            @NonNull String nonceBase64
    ) {
        return encodePayload(
                ProtocolConstants.POP_REGISTER_DOMAIN,
                ownerKey,
                deviceId,
                deviceType,
                publicKeyFingerprint,
                timestampUtcIso,
                nonceBase64
        );
    }

    /**
     * PoP payload verified by {@code POST /api/v1/auth/session/verify}.
     */
    @NonNull
    public static byte[] encodeSessionLoginPayload(
            @NonNull String deviceId,
            @NonNull String nonceId,
            @NonNull String nonceBase64
    ) {
        return encodePayload(
                ProtocolConstants.POP_SESSION_LOGIN_DOMAIN,
                deviceId,
                nonceId,
                nonceBase64
        );
    }

    /**
     * PoP payload verified by {@code POST /api/v1/pairing/sessions/:pairingId/claim}.
     * Note: {@code pairingSecret} is SHA-256 hashed to lowercase hex matching Server's secretHash.
     */
    @NonNull
    public static byte[] encodePairingClaimPayload(
            @NonNull String pairingId,
            @NonNull String pairingSecret,
            @NonNull String androidDeviceId,
            @NonNull String windowsDeviceId,
            @NonNull String androidPublicKeyFingerprint
    ) {
        String secretHash = PublicKeyUtils.sha256HexLower(
                pairingSecret.trim().getBytes(StandardCharsets.UTF_8)
        );
        return encodePayload(
                ProtocolConstants.POP_PAIRING_CLAIM_DOMAIN,
                pairingId,
                secretHash,
                androidDeviceId,
                windowsDeviceId,
                androidPublicKeyFingerprint
        );
    }
}
