package com.nuranova.phonekey.security;

import androidx.annotation.NonNull;

import java.util.Arrays;
import java.util.Objects;

/**
 * Phase 02 contract for cryptographic challenge-response authentication with the paired
 * Windows 11 Lenovo V14 host.
 *
 * <p>In Phase 02, the Windows host will transmit a fresh cryptographic nonce over BLE, Android
 * will unlock the hardware-backed private key via {@code BiometricPrompt} + {@code CryptoObject},
 * and this authenticator will produce a verifiable {@link SignedAssertion} without ever exposing
 * biometric data or private key material.
 */
public interface ChallengeResponseAuthenticator {

    /**
     * Immutable challenge received from a paired desktop host.
     */
    final class ChallengePayload {
        private final String sessionId;
        private final byte[] nonce;
        private final long issuedAtMillis;

        public ChallengePayload(
                @NonNull String sessionId,
                @NonNull byte[] nonce,
                long issuedAtMillis
        ) {
            this.sessionId = Objects.requireNonNull(sessionId, "sessionId must not be null");
            Objects.requireNonNull(nonce, "nonce must not be null");
            if (nonce.length < 16) {
                throw new IllegalArgumentException("Challenge nonce must be at least 16 bytes");
            }
            this.nonce = Arrays.copyOf(nonce, nonce.length);
            this.issuedAtMillis = issuedAtMillis;
        }

        @NonNull
        public String getSessionId() {
            return sessionId;
        }

        @NonNull
        public byte[] getNonce() {
            return Arrays.copyOf(nonce, nonce.length);
        }

        public long getIssuedAtMillis() {
            return issuedAtMillis;
        }
    }

    /**
     * Immutable signed assertion sent back to the Windows companion service for verification
     * against the registered public key.
     */
    final class SignedAssertion {
        private final String sessionId;
        private final String keyAlias;
        private final byte[] signature;
        private final long signedAtMillis;

        public SignedAssertion(
                @NonNull String sessionId,
                @NonNull String keyAlias,
                @NonNull byte[] signature,
                long signedAtMillis
        ) {
            this.sessionId = Objects.requireNonNull(sessionId, "sessionId must not be null");
            this.keyAlias = Objects.requireNonNull(keyAlias, "keyAlias must not be null");
            Objects.requireNonNull(signature, "signature must not be null");
            this.signature = Arrays.copyOf(signature, signature.length);
            this.signedAtMillis = signedAtMillis;
        }

        @NonNull
        public String getSessionId() {
            return sessionId;
        }

        @NonNull
        public String getKeyAlias() {
            return keyAlias;
        }

        @NonNull
        public byte[] getSignature() {
            return Arrays.copyOf(signature, signature.length);
        }

        public long getSignedAtMillis() {
            return signedAtMillis;
        }
    }

    /**
     * Produces a hardware-signed assertion for the provided desktop challenge.
     */
    @NonNull
    SignedAssertion authenticateChallenge(@NonNull ChallengePayload challenge)
            throws KeystoreOperationException;
}
