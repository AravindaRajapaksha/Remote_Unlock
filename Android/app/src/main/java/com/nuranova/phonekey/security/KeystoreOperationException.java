package com.nuranova.phonekey.security;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

/**
 * Checked exception representing Android Keystore or hardware cryptographic operation failures
 * for Phase 02 asymmetric key management and challenge signing.
 *
 * <p>Examples in Phase 02 include {@code KeyPermanentlyInvalidatedException} after new biometric
 * enrollment, unavailable StrongBox hardware, or signature initialization failures.
 */
public class KeystoreOperationException extends Exception {

    private final boolean keyInvalidated;

    public KeystoreOperationException(@NonNull String message) {
        this(message, null, false);
    }

    public KeystoreOperationException(@NonNull String message, @Nullable Throwable cause) {
        this(message, cause, false);
    }

    public KeystoreOperationException(
            @NonNull String message,
            @Nullable Throwable cause,
            boolean keyInvalidated
    ) {
        super(message, cause);
        this.keyInvalidated = keyInvalidated;
    }

    /**
     * Indicates whether the underlying Android Keystore private key was permanently invalidated
     * (for example, because a new fingerprint was enrolled or screen lock changed).
     */
    public boolean isKeyInvalidated() {
        return keyInvalidated;
    }
}
