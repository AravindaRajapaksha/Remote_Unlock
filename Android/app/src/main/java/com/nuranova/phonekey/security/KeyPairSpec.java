package com.nuranova.phonekey.security;

import androidx.annotation.NonNull;

import java.util.Objects;

/**
 * Immutable specification for Phase 02 Android Keystore asymmetric key generation.
 *
 * <p>Defines cryptographic parameters for fingerprint-bound hardware signing keys (EC P-256 or
 * RSA) that will authenticate challenge-response unlock sessions with the Windows companion app.
 * No keys are generated during Phase 01.
 */
public final class KeyPairSpec {

    /**
     * Supported asymmetric signing algorithms for Phase 02 Android Keystore keys.
     */
    public enum Algorithm {
        /**
         * Elliptic Curve P-256 (secp256r1) with SHA256withECDSA signatures.
         * Recommended default for BLE payloads due to compact public keys and signatures.
         */
        EC_P256("EC", "SHA256withECDSA", 256),

        /**
         * RSA-2048 with SHA256withRSA/PSS signatures.
         */
        RSA_2048("RSA", "SHA256withRSA/PSS", 2048);

        private final String keyAlgorithm;
        private final String signatureAlgorithm;
        private final int keySizeBits;

        Algorithm(@NonNull String keyAlgorithm, @NonNull String signatureAlgorithm, int keySizeBits) {
            this.keyAlgorithm = keyAlgorithm;
            this.signatureAlgorithm = signatureAlgorithm;
            this.keySizeBits = keySizeBits;
        }

        @NonNull
        public String getKeyAlgorithm() {
            return keyAlgorithm;
        }

        @NonNull
        public String getSignatureAlgorithm() {
            return signatureAlgorithm;
        }

        public int getKeySizeBits() {
            return keySizeBits;
        }
    }

    private final String keyAlias;
    private final Algorithm algorithm;
    private final boolean requireBiometricPerUse;
    private final boolean invalidatedByBiometricEnrollment;
    private final boolean preferStrongBox;

    private KeyPairSpec(@NonNull Builder builder) {
        this.keyAlias = Objects.requireNonNull(builder.keyAlias, "keyAlias must not be null");
        this.algorithm = Objects.requireNonNull(builder.algorithm, "algorithm must not be null");
        this.requireBiometricPerUse = builder.requireBiometricPerUse;
        this.invalidatedByBiometricEnrollment = builder.invalidatedByBiometricEnrollment;
        this.preferStrongBox = builder.preferStrongBox;
    }

    @NonNull
    public String getKeyAlias() {
        return keyAlias;
    }

    @NonNull
    public Algorithm getAlgorithm() {
        return algorithm;
    }

    /**
     * When {@code true}, private key use requires explicit biometric authentication for every
     * signing operation (authentication validity duration = 0) via {@code CryptoObject}.
     */
    public boolean isRequireBiometricPerUse() {
        return requireBiometricPerUse;
    }

    /**
     * When {@code true}, enrolling a new fingerprint permanently invalidates the hardware key
     * (API 24+), forcing explicit re-pairing with the Windows host.
     */
    public boolean isInvalidatedByBiometricEnrollment() {
        return invalidatedByBiometricEnrollment;
    }

    /**
     * Requests StrongBox KeyMint/Keymaster hardware backing when supported by the device.
     */
    public boolean isPreferStrongBox() {
        return preferStrongBox;
    }

    public static final class Builder {
        private final String keyAlias;
        private Algorithm algorithm = Algorithm.EC_P256;
        private boolean requireBiometricPerUse = true;
        private boolean invalidatedByBiometricEnrollment = true;
        private boolean preferStrongBox = true;

        public Builder(@NonNull String keyAlias) {
            if (keyAlias.trim().isEmpty()) {
                throw new IllegalArgumentException("keyAlias must not be blank");
            }
            this.keyAlias = keyAlias;
        }

        @NonNull
        public Builder setAlgorithm(@NonNull Algorithm algorithm) {
            this.algorithm = Objects.requireNonNull(algorithm, "algorithm must not be null");
            return this;
        }

        @NonNull
        public Builder setRequireBiometricPerUse(boolean requireBiometricPerUse) {
            this.requireBiometricPerUse = requireBiometricPerUse;
            return this;
        }

        @NonNull
        public Builder setInvalidatedByBiometricEnrollment(boolean invalidatedByBiometricEnrollment) {
            this.invalidatedByBiometricEnrollment = invalidatedByBiometricEnrollment;
            return this;
        }

        @NonNull
        public Builder setPreferStrongBox(boolean preferStrongBox) {
            this.preferStrongBox = preferStrongBox;
            return this;
        }

        @NonNull
        public KeyPairSpec build() {
            return new KeyPairSpec(this);
        }
    }
}
