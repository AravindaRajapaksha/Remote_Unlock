package com.nuranova.phonekey.auth;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;

import com.nuranova.phonekey.security.NoOpCryptoOperationProvider;

import org.junit.Test;
import org.mockito.Mockito;

/**
 * Unit tests for {@link BiometricAuthManager} status/error classification and
 * {@link NoOpCryptoOperationProvider} Phase 01 security boundaries.
 */
public class BiometricAuthManagerMappingTest {

    @Test
    public void mapBiometricManagerStatus_mapsAllAndroidXConstantsAccurately() {
        assertEquals(
                BiometricAvailability.AVAILABLE,
                BiometricAuthManager.mapBiometricManagerStatus(BiometricManager.BIOMETRIC_SUCCESS)
        );
        assertEquals(
                BiometricAvailability.NO_HARDWARE,
                BiometricAuthManager.mapBiometricManagerStatus(BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE)
        );
        assertEquals(
                BiometricAvailability.NO_HARDWARE,
                BiometricAuthManager.mapBiometricManagerStatus(BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED)
        );
        assertEquals(
                BiometricAvailability.NONE_ENROLLED,
                BiometricAuthManager.mapBiometricManagerStatus(BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED)
        );
        assertEquals(
                BiometricAvailability.HARDWARE_UNAVAILABLE,
                BiometricAuthManager.mapBiometricManagerStatus(BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE)
        );
        assertEquals(
                BiometricAvailability.SECURITY_UPDATE_REQUIRED,
                BiometricAuthManager.mapBiometricManagerStatus(
                        BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED
                )
        );
        assertEquals(
                BiometricAvailability.HARDWARE_UNAVAILABLE,
                BiometricAuthManager.mapBiometricManagerStatus(BiometricManager.BIOMETRIC_STATUS_UNKNOWN)
        );
    }

    @Test
    public void isCancellationError_identifiesUserAndSystemCancellations() {
        assertTrue(BiometricAuthManager.isCancellationError(BiometricPrompt.ERROR_USER_CANCELED));
        assertTrue(BiometricAuthManager.isCancellationError(BiometricPrompt.ERROR_NEGATIVE_BUTTON));
        assertTrue(BiometricAuthManager.isCancellationError(BiometricPrompt.ERROR_CANCELED));

        assertFalse(BiometricAuthManager.isCancellationError(BiometricPrompt.ERROR_LOCKOUT));
        assertFalse(BiometricAuthManager.isCancellationError(BiometricPrompt.ERROR_TIMEOUT));
        assertFalse(BiometricAuthManager.isCancellationError(BiometricPrompt.ERROR_UNABLE_TO_PROCESS));
    }

    @Test
    public void isLockoutError_identifiesTemporaryAndPermanentLockout() {
        assertTrue(BiometricAuthManager.isLockoutError(BiometricPrompt.ERROR_LOCKOUT));
        assertTrue(BiometricAuthManager.isLockoutError(BiometricPrompt.ERROR_LOCKOUT_PERMANENT));
        assertFalse(BiometricAuthManager.isLockoutError(BiometricPrompt.ERROR_TIMEOUT));
    }

    @Test
    public void mapPromptErrorToAvailability_detectsHardwareAndEnrollmentChanges() {
        assertEquals(
                BiometricAvailability.NONE_ENROLLED,
                BiometricAuthManager.mapPromptErrorToAvailability(BiometricPrompt.ERROR_NO_BIOMETRICS)
        );
        assertEquals(
                BiometricAvailability.NO_HARDWARE,
                BiometricAuthManager.mapPromptErrorToAvailability(BiometricPrompt.ERROR_HW_NOT_PRESENT)
        );
        assertEquals(
                BiometricAvailability.HARDWARE_UNAVAILABLE,
                BiometricAuthManager.mapPromptErrorToAvailability(BiometricPrompt.ERROR_HW_UNAVAILABLE)
        );
        assertEquals(
                BiometricAvailability.SECURITY_UPDATE_REQUIRED,
                BiometricAuthManager.mapPromptErrorToAvailability(
                        BiometricPrompt.ERROR_SECURITY_UPDATE_REQUIRED
                )
        );
        assertNull(BiometricAuthManager.mapPromptErrorToAvailability(BiometricPrompt.ERROR_TIMEOUT));
    }

    @Test
    public void noOpCryptoProvider_doesNotUsePlaceholderCryptography() {
        NoOpCryptoOperationProvider provider = new NoOpCryptoOperationProvider();
        assertFalse(provider.isCryptoBindingEnabled());
        assertNull(provider.prepareCryptoObject());

        BiometricPrompt.CryptoObject mockCrypto = Mockito.mock(BiometricPrompt.CryptoObject.class);
        assertThrows(
                UnsupportedOperationException.class,
                () -> provider.signChallenge(mockCrypto, new byte[32])
        );
    }
}
