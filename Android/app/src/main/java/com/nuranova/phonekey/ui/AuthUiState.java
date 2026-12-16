package com.nuranova.phonekey.ui;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.auth.AuthState;
import com.nuranova.phonekey.auth.BiometricAvailability;

import java.util.Objects;

/**
 * Immutable UI snapshot consumed by {@link com.nuranova.phonekey.MainActivity}.
 *
 * <p>Holding all screen state in a single immutable value object guarantees consistent rendering
 * across all 10 application states and across Android configuration changes.
 */
public final class AuthUiState {

    private final AuthState authState;
    private final BiometricAvailability availability;
    private final int failedAttemptCount;
    @Nullable
    private final Long authenticatedAtMillis;
    @Nullable
    private final Integer errorCode;
    @Nullable
    private final String errorMessage;
    private final boolean isLockout;

    public AuthUiState(
            @NonNull AuthState authState,
            @NonNull BiometricAvailability availability,
            int failedAttemptCount,
            @Nullable Long authenticatedAtMillis,
            @Nullable Integer errorCode,
            @Nullable String errorMessage,
            boolean isLockout
    ) {
        this.authState = Objects.requireNonNull(authState, "authState must not be null");
        this.availability = Objects.requireNonNull(availability, "availability must not be null");
        this.failedAttemptCount = Math.max(0, failedAttemptCount);
        this.authenticatedAtMillis = authenticatedAtMillis;
        this.errorCode = errorCode;
        this.errorMessage = errorMessage;
        this.isLockout = isLockout;
    }

    @NonNull
    public static AuthUiState initializing() {
        return new AuthUiState(
                AuthState.INITIALIZING,
                BiometricAvailability.CHECKING,
                0,
                null,
                null,
                null,
                false
        );
    }

    @NonNull
    public AuthState getAuthState() {
        return authState;
    }

    @NonNull
    public BiometricAvailability getAvailability() {
        return availability;
    }

    public int getFailedAttemptCount() {
        return failedAttemptCount;
    }

    @Nullable
    public Long getAuthenticatedAtMillis() {
        return authenticatedAtMillis;
    }

    @Nullable
    public Integer getErrorCode() {
        return errorCode;
    }

    @Nullable
    public String getErrorMessage() {
        return errorMessage;
    }

    public boolean isLockout() {
        return isLockout;
    }

    /**
     * Returns {@code true} when the primary "Authenticate with Fingerprint" button should be enabled.
     */
    public boolean isAuthenticateButtonEnabled() {
        return availability.isReady() && authState.canTriggerAuthentication();
    }

    /**
     * Returns {@code true} when the contextual "Enroll Fingerprint in Settings" button should appear.
     */
    public boolean isEnrollSettingsButtonVisible() {
        return authState == AuthState.NO_ENROLLED_FINGERPRINTS;
    }

    /**
     * Returns {@code true} when biometric hardware requires a system security update.
     */
    public boolean isSecurityUpdateRequired() {
        return availability == BiometricAvailability.SECURITY_UPDATE_REQUIRED;
    }
}
