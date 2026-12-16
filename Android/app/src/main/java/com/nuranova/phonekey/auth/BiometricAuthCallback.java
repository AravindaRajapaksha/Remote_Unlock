package com.nuranova.phonekey.auth;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

/**
 * Clean callback contract separating AndroidX {@code BiometricPrompt} lifecycle events from
 * UI presentation and ViewModel state transitions.
 */
public interface BiometricAuthCallback {

    /**
     * Invoked whenever Class 3 strong biometric hardware availability is evaluated or changes.
     */
    void onBiometricAvailabilityChecked(@NonNull BiometricAvailability availability);

    /**
     * Invoked right as the native Android biometric authentication dialog is displayed.
     */
    void onAuthenticationStarted();

    /**
     * Invoked when the user's fingerprint is successfully verified by Android biometric hardware.
     */
    void onAuthenticationSucceeded(@NonNull BiometricAuthResult result);

    /**
     * Invoked when a presented fingerprint is not recognized.
     * The native prompt remains visible so the user can retry immediately.
     *
     * @param consecutiveFailureCount number of consecutive unrecognized touches in this session.
     */
    void onAuthenticationFailed(int consecutiveFailureCount);

    /**
     * Invoked when authentication is cancelled by the user or dismissed by the system.
     *
     * @param errorCode AndroidX BiometricPrompt cancellation error code.
     * @param reason    Optional system-supplied cancellation message.
     */
    void onAuthenticationCancelled(int errorCode, @Nullable CharSequence reason);

    /**
     * Invoked when authentication fails with a non-cancellation error (e.g., lockout, timeout,
     * unable to process, or Phase 02 keystore preparation error).
     *
     * @param errorCode    AndroidX BiometricPrompt error code (or negative internal code).
     * @param errorMessage Human-readable error message from the biometric subsystem.
     * @param isLockout    {@code true} if the sensor entered temporary or permanent lockout.
     */
    void onAuthenticationError(int errorCode, @NonNull CharSequence errorMessage, boolean isLockout);
}
