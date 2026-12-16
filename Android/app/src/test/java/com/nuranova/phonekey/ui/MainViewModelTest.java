package com.nuranova.phonekey.ui;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import androidx.arch.core.executor.testing.InstantTaskExecutorRule;
import androidx.biometric.BiometricPrompt;

import com.nuranova.phonekey.auth.AuthState;
import com.nuranova.phonekey.auth.BiometricAuthResult;
import com.nuranova.phonekey.auth.BiometricAvailability;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;

/**
 * Unit tests verifying all 10 Phase 01 application states and state transitions in
 * {@link MainViewModel}.
 */
public class MainViewModelTest {

    @Rule
    public InstantTaskExecutorRule instantTaskExecutorRule = new InstantTaskExecutorRule();

    private MainViewModel viewModel;

    @Before
    public void setUp() {
        viewModel = new MainViewModel();
    }

    @Test
    public void initialState_isInitializingWithDisabledAuthButton() {
        AuthUiState state = viewModel.getCurrentState();
        assertEquals(AuthState.INITIALIZING, state.getAuthState());
        assertEquals(BiometricAvailability.CHECKING, state.getAvailability());
        assertFalse(state.isAuthenticateButtonEnabled());
        assertFalse(state.isEnrollSettingsButtonVisible());
    }

    @Test
    public void scenario1_phoneHasRegisteredFingerprints_transitionsToBiometricAvailable() {
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.AVAILABLE, false);

        AuthUiState state = viewModel.getCurrentState();
        assertEquals(AuthState.BIOMETRIC_AVAILABLE, state.getAuthState());
        assertEquals(BiometricAvailability.AVAILABLE, state.getAvailability());
        assertTrue(state.isAuthenticateButtonEnabled());
        assertFalse(state.isEnrollSettingsButtonVisible());
    }

    @Test
    public void scenario2_correctFingerprintAuthentication_transitionsThroughRequiredToSuccess() {
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.AVAILABLE, false);
        viewModel.onAuthenticationStarted();

        AuthUiState inProgress = viewModel.getCurrentState();
        assertEquals(AuthState.FINGERPRINT_AUTH_REQUIRED, inProgress.getAuthState());
        assertFalse(inProgress.isAuthenticateButtonEnabled());

        long verifiedAt = 1765868400000L;
        BiometricAuthResult result = new BiometricAuthResult(
                BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC,
                verifiedAt,
                null
        );
        viewModel.onAuthenticationSucceeded(result);

        AuthUiState succeeded = viewModel.getCurrentState();
        assertEquals(AuthState.AUTHENTICATION_SUCCESSFUL, succeeded.getAuthState());
        assertEquals(Long.valueOf(verifiedAt), succeeded.getAuthenticatedAtMillis());
        assertEquals(0, succeeded.getFailedAttemptCount());
        assertTrue(succeeded.isAuthenticateButtonEnabled());
    }

    @Test
    public void scenario3_incorrectFingerprint_updatesNotRecognizedAndCountsAttempts() {
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.AVAILABLE, false);
        viewModel.onAuthenticationStarted();
        viewModel.onAuthenticationFailed(1);

        AuthUiState firstFail = viewModel.getCurrentState();
        assertEquals(AuthState.FINGERPRINT_NOT_RECOGNIZED, firstFail.getAuthState());
        assertEquals(1, firstFail.getFailedAttemptCount());

        viewModel.onAuthenticationFailed(2);
        AuthUiState secondFail = viewModel.getCurrentState();
        assertEquals(AuthState.FINGERPRINT_NOT_RECOGNIZED, secondFail.getAuthState());
        assertEquals(2, secondFail.getFailedAttemptCount());
    }

    @Test
    public void scenario4_authenticationCancellation_transitionsToCancelledAndAllowsRetry() {
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.AVAILABLE, false);
        viewModel.onAuthenticationStarted();
        viewModel.onAuthenticationCancelled(BiometricPrompt.ERROR_NEGATIVE_BUTTON, "Cancel");

        AuthUiState cancelled = viewModel.getCurrentState();
        assertEquals(AuthState.AUTHENTICATION_CANCELLED, cancelled.getAuthState());
        assertEquals(Integer.valueOf(BiometricPrompt.ERROR_NEGATIVE_BUTTON), cancelled.getErrorCode());
        assertTrue(cancelled.isAuthenticateButtonEnabled());
    }

    @Test
    public void scenario5_noEnrolledFingerprints_disablesAuthAndShowsSettingsAction() {
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.NONE_ENROLLED, false);

        AuthUiState state = viewModel.getCurrentState();
        assertEquals(AuthState.NO_ENROLLED_FINGERPRINTS, state.getAuthState());
        assertFalse(state.isAuthenticateButtonEnabled());
        assertTrue(state.isEnrollSettingsButtonVisible());
    }

    @Test
    public void scenario6_biometricHardwareUnavailable_disablesAuth() {
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.HARDWARE_UNAVAILABLE, false);

        AuthUiState state = viewModel.getCurrentState();
        assertEquals(AuthState.BIOMETRIC_HARDWARE_UNAVAILABLE, state.getAuthState());
        assertFalse(state.isAuthenticateButtonEnabled());
        assertFalse(state.isEnrollSettingsButtonVisible());
        assertFalse(state.isSecurityUpdateRequired());
    }

    @Test
    public void securityUpdateRequired_mapsToHardwareUnavailableWithFlag() {
        viewModel.onBiometricAvailabilityUpdated(
                BiometricAvailability.SECURITY_UPDATE_REQUIRED,
                false
        );

        AuthUiState state = viewModel.getCurrentState();
        assertEquals(AuthState.BIOMETRIC_HARDWARE_UNAVAILABLE, state.getAuthState());
        assertTrue(state.isSecurityUpdateRequired());
        assertFalse(state.isAuthenticateButtonEnabled());
    }

    @Test
    public void noBiometricHardware_mapsToNoBiometricHardwareState() {
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.NO_HARDWARE, false);

        AuthUiState state = viewModel.getCurrentState();
        assertEquals(AuthState.NO_BIOMETRIC_HARDWARE, state.getAuthState());
        assertFalse(state.isAuthenticateButtonEnabled());
        assertFalse(state.isEnrollSettingsButtonVisible());
    }

    @Test
    public void authenticationError_recordsCodeMessageAndLockoutFlag() {
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.AVAILABLE, false);
        viewModel.onAuthenticationStarted();
        viewModel.onAuthenticationError(BiometricPrompt.ERROR_LOCKOUT, "Too many attempts", true);

        AuthUiState state = viewModel.getCurrentState();
        assertEquals(AuthState.AUTHENTICATION_ERROR, state.getAuthState());
        assertEquals(Integer.valueOf(BiometricPrompt.ERROR_LOCKOUT), state.getErrorCode());
        assertEquals("Too many attempts", state.getErrorMessage());
        assertTrue(state.isLockout());
        assertTrue(state.isAuthenticateButtonEnabled());
    }

    @Test
    public void resumeAvailabilityCheck_preservesRecentSuccessUnlessHardwareRevoked() {
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.AVAILABLE, false);
        viewModel.onAuthenticationSucceeded(new BiometricAuthResult(
                BiometricPrompt.AUTHENTICATION_RESULT_TYPE_BIOMETRIC,
                1765868400000L,
                null
        ));

        // Returning to foreground while fingerprints remain enrolled preserves verified indicator
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.AVAILABLE, false);
        assertEquals(AuthState.AUTHENTICATION_SUCCESSFUL, viewModel.getCurrentState().getAuthState());
        assertNotNull(viewModel.getCurrentState().getAuthenticatedAtMillis());

        // Manual refresh explicitly resets to BIOMETRIC_AVAILABLE
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.AVAILABLE, true);
        assertEquals(AuthState.BIOMETRIC_AVAILABLE, viewModel.getCurrentState().getAuthState());
        assertNull(viewModel.getCurrentState().getAuthenticatedAtMillis());

        // Removing fingerprints in Settings immediately revokes readiness
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.NONE_ENROLLED, false);
        assertEquals(AuthState.NO_ENROLLED_FINGERPRINTS, viewModel.getCurrentState().getAuthState());

        // Enrolling a fingerprint and returning smoothly transitions back to BIOMETRIC_AVAILABLE
        viewModel.onBiometricAvailabilityUpdated(BiometricAvailability.AVAILABLE, false);
        assertEquals(AuthState.BIOMETRIC_AVAILABLE, viewModel.getCurrentState().getAuthState());
    }
}
