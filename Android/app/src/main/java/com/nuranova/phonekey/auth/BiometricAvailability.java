package com.nuranova.phonekey.auth;

import androidx.annotation.NonNull;

/**
 * Domain representation of Class 3 ({@code BIOMETRIC_STRONG}) hardware and enrollment status,
 * decoupled from {@link androidx.biometric.BiometricManager} integer constants.
 */
public enum BiometricAvailability {

    /** Checking device biometric status. */
    CHECKING,

    /** Strong biometric hardware is available and at least one fingerprint/strong biometric is enrolled. */
    AVAILABLE,

    /** Device does not have compatible strong biometric hardware. */
    NO_HARDWARE,

    /** Strong biometric hardware is present, but the user has not enrolled any fingerprints. */
    NONE_ENROLLED,

    /** Biometric hardware is currently busy, disabled, or temporarily unavailable. */
    HARDWARE_UNAVAILABLE,

    /** A system security update is required before strong biometrics can be used. */
    SECURITY_UPDATE_REQUIRED;

    /**
     * Indicates whether biometric authentication can currently be started.
     */
    public boolean isReady() {
        return this == AVAILABLE;
    }

    /**
     * Maps this hardware availability result to its corresponding {@link AuthState}.
     */
    @NonNull
    public AuthState toAuthState() {
        switch (this) {
            case CHECKING:
                return AuthState.INITIALIZING;
            case AVAILABLE:
                return AuthState.BIOMETRIC_AVAILABLE;
            case NO_HARDWARE:
                return AuthState.NO_BIOMETRIC_HARDWARE;
            case NONE_ENROLLED:
                return AuthState.NO_ENROLLED_FINGERPRINTS;
            case HARDWARE_UNAVAILABLE:
            case SECURITY_UPDATE_REQUIRED:
            default:
                return AuthState.BIOMETRIC_HARDWARE_UNAVAILABLE;
        }
    }
}
