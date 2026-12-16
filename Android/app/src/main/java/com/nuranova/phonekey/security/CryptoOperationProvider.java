package com.nuranova.phonekey.security;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.biometric.BiometricPrompt;

/**
 * Phase 02 cryptographic extension point integrated directly into
 * {@link com.nuranova.phonekey.auth.BiometricAuthManager}.
 *
 * <p>In Phase 01, {@link NoOpCryptoOperationProvider} supplies a {@code null} {@code CryptoObject}
 * so {@code BiometricPrompt} performs pure strong biometric verification without fake keys.
 *
 * <p>In Phase 02, an Android Keystore-backed implementation will return a
 * {@link BiometricPrompt.CryptoObject} wrapping an initialized {@link java.security.Signature}
 * tied to a biometric-bound private key. Once the user authenticates with their fingerprint,
 * Android unlocks that {@code Signature} for a single challenge-signing operation.
 */
public interface CryptoOperationProvider {

    /**
     * Returns {@code true} when hardware-backed {@link BiometricPrompt.CryptoObject} binding is
     * active (Phase 02+), or {@code false} during Phase 01 biometric-only verification.
     */
    boolean isCryptoBindingEnabled();

    /**
     * Prepares a fresh {@link BiometricPrompt.CryptoObject} before showing {@link BiometricPrompt}.
     *
     * @return an initialized {@code CryptoObject}, or {@code null} when cryptographic signing is
     *         not yet enabled (Phase 01).
     * @throws KeystoreOperationException if the Android Keystore key is unavailable or invalidated.
     */
    @Nullable
    BiometricPrompt.CryptoObject prepareCryptoObject() throws KeystoreOperationException;

    /**
     * Signs an arbitrary server/PC challenge nonce using the hardware-unlocked {@code CryptoObject}
     * returned inside {@code BiometricPrompt.AuthenticationResult}.
     *
     * @param unlockedCryptoObject the authenticated {@code CryptoObject} from {@code BiometricPrompt}.
     * @param challenge            fresh random challenge bytes received from the Windows host.
     * @return raw asymmetric signature bytes (ECDSA or RSA-PSS).
     * @throws KeystoreOperationException if signing fails.
     */
    @NonNull
    byte[] signChallenge(
            @NonNull BiometricPrompt.CryptoObject unlockedCryptoObject,
            @NonNull byte[] challenge
    ) throws KeystoreOperationException;
}
