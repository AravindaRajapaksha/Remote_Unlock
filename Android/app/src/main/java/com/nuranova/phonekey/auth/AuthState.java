package com.nuranova.phonekey.auth;

/**
 * Exhaustive set of Phase 01 application states for PhoneKey biometric authentication.
 *
 * <p>Every state maps deterministically to distinct UI indicators, messages, animations,
 * and available user actions.
 */
public enum AuthState {

    /** App is inspecting device capabilities and strong biometric hardware status. */
    INITIALIZING,

    /** Class 3 strong biometric hardware is present, available, and has enrolled fingerprints. */
    BIOMETRIC_AVAILABLE,

    /** Native Android BiometricPrompt is active and awaiting the user's fingerprint. */
    FINGERPRINT_AUTH_REQUIRED,

    /** User's fingerprint was verified by strong biometric hardware. */
    AUTHENTICATION_SUCCESSFUL,

    /** Presented fingerprint did not match an enrolled template; user may retry. */
    FINGERPRINT_NOT_RECOGNIZED,

    /** User or system dismissed the biometric prompt before authentication completed. */
    AUTHENTICATION_CANCELLED,

    /** Device lacks Class 3 strong biometric hardware. */
    NO_BIOMETRIC_HARDWARE,

    /** Strong biometric hardware is present, but no fingerprints are enrolled. */
    NO_ENROLLED_FINGERPRINTS,

    /** Strong biometric hardware exists but is temporarily unavailable or requires a security update. */
    BIOMETRIC_HARDWARE_UNAVAILABLE,

    /** Authentication terminated with a biometric error (lockout, timeout, sensor error, etc.). */
    AUTHENTICATION_ERROR;

    /**
     * Returns {@code true} when the user can initiate or retry biometric authentication.
     */
    public boolean canTriggerAuthentication() {
        return this == BIOMETRIC_AVAILABLE
                || this == AUTHENTICATION_SUCCESSFUL
                || this == FINGERPRINT_NOT_RECOGNIZED
                || this == AUTHENTICATION_CANCELLED
                || this == AUTHENTICATION_ERROR;
    }

    /**
     * Returns {@code true} when the native biometric prompt is actively awaiting input.
     */
    public boolean isAuthenticating() {
        return this == FINGERPRINT_AUTH_REQUIRED;
    }
}
