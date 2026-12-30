package com.nuranova.phonekey.protocol;

import androidx.annotation.NonNull;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Locale;

/**
 * Cryptographic helper ensuring 100% cross-platform ECDSA P-256 compatibility between:
 * - Android Java Keystore ("SHA256withECDSA", X.509 SPKI DER public keys, RFC 3279 ASN.1 DER signatures)
 * - Windows .NET (DSASignatureFormat.Rfc3279DerSequence, ImportSubjectPublicKeyInfo)
 * - Node.js Backend (crypto.verify('sha256', payload, key, derSignature))
 */
public final class PublicKeyUtils {

    private static final int P256_FIELD_BIT_LENGTH = 256;
    private static final int P256_COMPONENT_BYTES = 32;
    // Exact NIST P-256 (secp256r1) domain parameters (prime p and subgroup order n)
    private static final BigInteger SECP256R1_P = new BigInteger(
            "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16
    );
    private static final BigInteger SECP256R1_N = new BigInteger(
            "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
    );

    private PublicKeyUtils() {}

    /**
     * Validates that the supplied X.509 SubjectPublicKeyInfo Base64 string encodes a genuine
     * NIST P-256 (secp256r1) elliptic curve public key.
     */
    @NonNull
    public static ECPublicKey parseAndValidateP256SpkiBase64(@NonNull String spkiBase64) {
        byte[] der = Base64Compat.decode(spkiBase64);
        return parseAndValidateP256Spki(der);
    }

    @NonNull
    public static ECPublicKey parseAndValidateP256Spki(@NonNull byte[] spkiDer) {
        if (spkiDer.length == 0 || spkiDer.length > 256) {
            throw new IllegalArgumentException("Invalid EC P-256 SPKI DER length.");
        }
        try {
            KeyFactory kf = KeyFactory.getInstance("EC");
            PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(spkiDer));
            if (!(pub instanceof ECPublicKey)) {
                throw new IllegalArgumentException("Public key is not an Elliptic Curve key.");
            }
            ECPublicKey ecPub = (ECPublicKey) pub;
            ECParameterSpec params = ecPub.getParams();
            int bitLen = params.getCurve().getField().getFieldSize();
            if (bitLen != P256_FIELD_BIT_LENGTH
                    || !(params.getCurve().getField() instanceof ECFieldFp)
                    || !SECP256R1_P.equals(((ECFieldFp) params.getCurve().getField()).getP())
                    || !SECP256R1_N.equals(params.getOrder())) {
                throw new IllegalArgumentException("Expected NIST P-256 (secp256r1) curve.");
            }
            return ecPub;
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Malformed X.509 SPKI EC P-256 public key: " + e.getMessage(), e);
        }
    }

    /**
     * Computes the canonical PhoneKey SHA-256 fingerprint ("AA:BB:CC:...") over raw SPKI DER bytes.
     * Byte-for-byte identical to Windows DevicePublicKeyValidator and Server computeSpkiFingerprint.
     */
    @NonNull
    public static String computeSha256Fingerprint(@NonNull byte[] spkiDer) {
        byte[] digest = sha256(spkiDer);
        StringBuilder sb = new StringBuilder(digest.length * 3 - 1);
        for (int i = 0; i < digest.length; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(String.format(Locale.US, "%02X", digest[i] & 0xFF));
        }
        return sb.toString();
    }

    @NonNull
    public static String sha256HexLower(@NonNull byte[] data) {
        byte[] digest = sha256(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        }
        return sb.toString();
    }

    @NonNull
    public static byte[] sha256(@NonNull byte[] data) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return md.digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable on JVM", e);
        }
    }

    /**
     * Verifies a RFC 3279 ASN.1 DER ECDSA P-256 signature over canonical payload bytes.
     */
    public static boolean verifyEcdsaP256DerSignature(
            @NonNull byte[] spkiDer,
            @NonNull byte[] canonicalPayload,
            @NonNull byte[] derSignature
    ) {
        if (!isValidDerEcdsaSignatureStructure(derSignature)) {
            return false;
        }
        try {
            ECPublicKey pubKey = parseAndValidateP256Spki(spkiDer);
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(pubKey);
            verifier.update(canonicalPayload);
            return verifier.verify(derSignature);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Validates strict RFC 3279 ASN.1 DER SEQUENCE { INTEGER r, INTEGER s } structure.
     */
    public static boolean isValidDerEcdsaSignatureStructure(@NonNull byte[] der) {
        if (der.length < 8 || der.length > ProtocolConstants.MAX_SIGNATURE_BYTES) {
            return false;
        }
        if (der[0] != 0x30) {
            return false;
        }
        int seqLen = der[1] & 0xFF;
        if ((seqLen & 0x80) != 0 || seqLen + 2 != der.length) {
            return false;
        }
        int offset = 2;
        if (offset + 2 > der.length || der[offset] != 0x02) {
            return false;
        }
        int rLen = der[offset + 1] & 0xFF;
        offset += 2 + rLen;
        if (rLen == 0 || rLen > 33 || offset + 2 > der.length || der[offset] != 0x02) {
            return false;
        }
        int sLen = der[offset + 1] & 0xFF;
        offset += 2 + sLen;
        return sLen > 0 && sLen <= 33 && offset == der.length;
    }

    /**
     * Converts a RFC 3279 ASN.1 DER ECDSA P-256 signature to 64-byte IEEE P1363 (r || s) format
     * for interoperability verification tests.
     */
    @NonNull
    public static byte[] derToIeeeP1363(@NonNull byte[] der) {
        if (!isValidDerEcdsaSignatureStructure(der)) {
            throw new IllegalArgumentException("Invalid ASN.1 DER ECDSA signature.");
        }
        int rLen = der[3] & 0xFF;
        byte[] rBytes = Arrays.copyOfRange(der, 4, 4 + rLen);
        int sTagIdx = 4 + rLen;
        int sLen = der[sTagIdx + 1] & 0xFF;
        byte[] sBytes = Arrays.copyOfRange(der, sTagIdx + 2, sTagIdx + 2 + sLen);

        byte[] p1363 = new byte[P256_COMPONENT_BYTES * 2];
        copyUnsignedFixedWidth(new BigInteger(1, rBytes), p1363, 0, P256_COMPONENT_BYTES);
        copyUnsignedFixedWidth(new BigInteger(1, sBytes), p1363, P256_COMPONENT_BYTES, P256_COMPONENT_BYTES);
        return p1363;
    }

    /**
     * Converts a 64-byte IEEE P1363 (r || s) ECDSA P-256 signature to RFC 3279 ASN.1 DER format.
     */
    @NonNull
    public static byte[] ieeeP1363ToDer(@NonNull byte[] p1363) {
        if (p1363.length != P256_COMPONENT_BYTES * 2) {
            throw new IllegalArgumentException("Expected 64-byte IEEE P1363 signature.");
        }
        byte[] r = new BigInteger(1, Arrays.copyOfRange(p1363, 0, P256_COMPONENT_BYTES)).toByteArray();
        byte[] s = new BigInteger(1, Arrays.copyOfRange(p1363, P256_COMPONENT_BYTES, P256_COMPONENT_BYTES * 2)).toByteArray();

        int seqLen = 2 + r.length + 2 + s.length;
        byte[] der = new byte[2 + seqLen];
        int idx = 0;
        der[idx++] = 0x30;
        der[idx++] = (byte) seqLen;
        der[idx++] = 0x02;
        der[idx++] = (byte) r.length;
        System.arraycopy(r, 0, der, idx, r.length);
        idx += r.length;
        der[idx++] = 0x02;
        der[idx++] = (byte) s.length;
        System.arraycopy(s, 0, der, idx, s.length);
        return der;
    }

    private static void copyUnsignedFixedWidth(BigInteger value, byte[] dest, int destOffset, int width) {
        byte[] raw = value.toByteArray();
        int srcPos = (raw.length > width && raw[0] == 0) ? 1 : 0;
        int len = raw.length - srcPos;
        if (len > width) {
            throw new IllegalArgumentException("ECDSA scalar exceeds 32-byte P-256 field width.");
        }
        System.arraycopy(raw, srcPos, dest, destOffset + (width - len), len);
    }
}
