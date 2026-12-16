package com.nuranova.phonekey.auth;

import androidx.annotation.Nullable;
import androidx.biometric.BiometricPrompt;

/**
 * Immutable summary of a successful AndroidX {@link BiometricPrompt} authentication event.
 *
 * <p>Privacy &amp; Security Guarantee: This object never contains fingerprint templates, images,
 * sensor identifiers, or raw biometric data. In Phase 02, {@link #getCryptoObject()} will carry
 * the hardware-unlocked {@link BiometricPrompt.CryptoObject} used to sign Windows unlock challenges.
 */
public final class BiometricAuthResult {

    private final int authenticationType;
    private final long authenticatedAtMillis;
    @Nullable
    private final BiometricPrompt.CryptoObject cryptoObject;

    public BiometricAuthResult(
            int authenticationType,
            long authenticatedAtMillis,
            @Nullable BiometricPrompt.CryptoObject cryptoObject
    ) {
        this.authenticationType = authenticationType;
        this.authenticatedAtMillis = authenticatedAtMillis;
        this.cryptoObject = cryptoObject;
    }

    /**
     * Authentication modality reported by AndroidX BiometricPrompt
     * (e.g., {@link BiometricPrompt#AUTHENTICATION_RESULT_TYPE_BIOMETRIC}).
     */
    public int getAuthenticationType() {
        return authenticationType;
    }

    /**
     * Epoch timestamp (in milliseconds) when strong biometric authentication succeeded.
     */
    public long getAuthenticatedAtMillis() {
        return authenticatedAtMillis;
    }

    /**
     * Optional unlocked {@link BiometricPrompt.CryptoObject} for Phase 02 hardware-bound signing.
     * Always {@code null} during Phase 01.
     */
    @Nullable
    public BiometricPrompt.CryptoObject getCryptoObject() {
        return cryptoObject;
    }
}
