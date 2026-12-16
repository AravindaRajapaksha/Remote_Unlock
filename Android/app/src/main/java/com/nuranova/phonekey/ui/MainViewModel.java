package com.nuranova.phonekey.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;
import androidx.lifecycle.ViewModel;

import com.nuranova.phonekey.auth.AuthState;
import com.nuranova.phonekey.auth.BiometricAuthResult;
import com.nuranova.phonekey.auth.BiometricAvailability;

import java.util.Objects;

/**
 * Lifecycle-aware ViewModel owning PhoneKey's Phase 01 authentication state machine.
 *
 * <p>Survives configuration changes (such as device rotation) and keeps all state transition
 * rules cleanly separated from Activity view rendering and AndroidX BiometricPrompt internals.
 */
public final class MainViewModel extends ViewModel {

    private final MutableLiveData<AuthUiState> uiStateLiveData =
            new MutableLiveData<>(AuthUiState.initializing());

    @NonNull
    public LiveData<AuthUiState> getUiState() {
        return uiStateLiveData;
    }

    @NonNull
    public AuthUiState getCurrentState() {
        AuthUiState current = uiStateLiveData.getValue();
        return current != null ? current : AuthUiState.initializing();
    }

    /**
     * Transitions the screen into {@link AuthState#INITIALIZING} prior to inspecting biometric hardware.
     */
    public void onInitializing() {
        uiStateLiveData.setValue(AuthUiState.initializing());
    }

    /**
     * Updates state from a Class 3 strong biometric availability check.
     *
     * @param availability      latest hardware/enrollment availability result.
     * @param forceResetToReady when {@code true} (e.g., manual refresh), always transitions to
     *                          {@link AuthState#BIOMETRIC_AVAILABLE} if ready; when {@code false}
     *                          (e.g., lifecycle resume), preserves meaningful recent authentication
     *                          outcomes unless hardware availability changed.
     */
    public void onBiometricAvailabilityUpdated(
            @NonNull BiometricAvailability availability,
            boolean forceResetToReady
    ) {
        Objects.requireNonNull(availability, "availability must not be null");
        AuthUiState current = getCurrentState();

        if (!availability.isReady()) {
            uiStateLiveData.setValue(new AuthUiState(
                    availability.toAuthState(),
                    availability,
                    0,
                    null,
                    null,
                    null,
                    false
            ));
            return;
        }

        boolean shouldTransitionToAvailable = forceResetToReady
                || current.getAuthState() == AuthState.INITIALIZING
                || current.getAuthState() == AuthState.NO_BIOMETRIC_HARDWARE
                || current.getAuthState() == AuthState.NO_ENROLLED_FINGERPRINTS
                || current.getAuthState() == AuthState.BIOMETRIC_HARDWARE_UNAVAILABLE;

        if (shouldTransitionToAvailable) {
            uiStateLiveData.setValue(new AuthUiState(
                    AuthState.BIOMETRIC_AVAILABLE,
                    BiometricAvailability.AVAILABLE,
                    0,
                    null,
                    null,
                    null,
                    false
            ));
        } else if (current.getAvailability() != BiometricAvailability.AVAILABLE) {
            uiStateLiveData.setValue(new AuthUiState(
                    current.getAuthState(),
                    BiometricAvailability.AVAILABLE,
                    current.getFailedAttemptCount(),
                    current.getAuthenticatedAtMillis(),
                    current.getErrorCode(),
                    current.getErrorMessage(),
                    current.isLockout()
            ));
        }
    }

    /**
     * Transitions state to {@link AuthState#FINGERPRINT_AUTH_REQUIRED} as the native prompt opens.
     */
    public void onAuthenticationStarted() {
        uiStateLiveData.setValue(new AuthUiState(
                AuthState.FINGERPRINT_AUTH_REQUIRED,
                BiometricAvailability.AVAILABLE,
                0,
                null,
                null,
                null,
                false
        ));
    }

    /**
     * Transitions state to {@link AuthState#AUTHENTICATION_SUCCESSFUL} with verification timestamp.
     */
    public void onAuthenticationSucceeded(@NonNull BiometricAuthResult result) {
        Objects.requireNonNull(result, "result must not be null");
        uiStateLiveData.setValue(new AuthUiState(
                AuthState.AUTHENTICATION_SUCCESSFUL,
                BiometricAvailability.AVAILABLE,
                0,
                result.getAuthenticatedAtMillis(),
                null,
                null,
                false
        ));
    }

    /**
     * Transitions state to {@link AuthState#FINGERPRINT_NOT_RECOGNIZED} while keeping attempt count.
     */
    public void onAuthenticationFailed(int consecutiveFailureCount) {
        uiStateLiveData.setValue(new AuthUiState(
                AuthState.FINGERPRINT_NOT_RECOGNIZED,
                BiometricAvailability.AVAILABLE,
                Math.max(1, consecutiveFailureCount),
                null,
                null,
                null,
                false
        ));
    }

    /**
     * Transitions state to {@link AuthState#AUTHENTICATION_CANCELLED}.
     */
    public void onAuthenticationCancelled(int errorCode, @Nullable String reason) {
        uiStateLiveData.setValue(new AuthUiState(
                AuthState.AUTHENTICATION_CANCELLED,
                BiometricAvailability.AVAILABLE,
                0,
                null,
                errorCode,
                sanitizeMessage(reason),
                false
        ));
    }

    /**
     * Transitions state to {@link AuthState#AUTHENTICATION_ERROR}.
     */
    public void onAuthenticationError(
            int errorCode,
            @Nullable String errorMessage,
            boolean isLockout
    ) {
        uiStateLiveData.setValue(new AuthUiState(
                AuthState.AUTHENTICATION_ERROR,
                BiometricAvailability.AVAILABLE,
                getCurrentState().getFailedAttemptCount(),
                null,
                errorCode,
                sanitizeMessage(errorMessage),
                isLockout
        ));
    }

    @Nullable
    private static String sanitizeMessage(@Nullable String raw) {
        if (raw == null) {
            return null;
        }
        String trimmed = raw.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
