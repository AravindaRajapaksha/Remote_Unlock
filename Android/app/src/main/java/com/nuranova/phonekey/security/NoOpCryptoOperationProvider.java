package com.nuranova.phonekey.security;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.biometric.BiometricPrompt;

/**
 * Explicit Phase 01 implementation of {@link CryptoOperationProvider}.
 *
 * <p>Deliberately performs no placeholder cryptography and generates no dummy signatures.
 * Returning {@code null} from {@link #prepareCryptoObject()} instructs
 * {@link com.nuranova.phonekey.auth.BiometricAuthManager} to run genuine AndroidX
 * {@code BIOMETRIC_STRONG} authentication without faking Phase 02 signing behavior.
 */
public final class NoOpCryptoOperationProvider implements CryptoOperationProvider {

    @Override
    public boolean isCryptoBindingEnabled() {
        return false;
    }

    @Nullable
    @Override
    public BiometricPrompt.CryptoObject prepareCryptoObject() {
        return null;
    }

    @NonNull
    @Override
    public byte[] signChallenge(
            @NonNull BiometricPrompt.CryptoObject unlockedCryptoObject,
            @NonNull byte[] challenge
    ) {
        throw new UnsupportedOperationException(
                "Hardware challenge signing is scheduled for Phase 02 (Android Keystore integration)."
        );
    }
}
