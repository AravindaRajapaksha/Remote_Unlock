package com.nuranova.phonekey.auth;

import android.content.Context;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.biometric.BiometricManager;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.FragmentActivity;
import androidx.lifecycle.DefaultLifecycleObserver;
import androidx.lifecycle.LifecycleOwner;

import com.nuranova.phonekey.R;
import com.nuranova.phonekey.security.CryptoOperationProvider;
import com.nuranova.phonekey.security.KeystoreOperationException;
import com.nuranova.phonekey.security.NoOpCryptoOperationProvider;

import java.util.Objects;
import java.util.concurrent.Executor;

/**
 * Encapsulates all AndroidX {@link BiometricManager} and {@link BiometricPrompt} operations for
 * PhoneKey.
 *
 * <p>Architectural guarantees:
 * <ul>
 *     <li>Enforces {@link BiometricManager.Authenticators#BIOMETRIC_STRONG} (Class 3 hardware)
 *         to guarantee compatibility with Phase 02 Android Keystore {@code CryptoObject} signing.</li>
 *     <li>Never accesses, stores, logs, or transmits raw fingerprint data.</li>
 *     <li>Completely decouples biometric framework mechanics from Activity view rendering.</li>
 *     <li>Automatically observes {@link FragmentActivity} lifecycle teardown to avoid leaks.</li>
 * </ul>
 */
public final class BiometricAuthManager implements DefaultLifecycleObserver {

    /**
     * Class 3 strong biometric authenticator requirement (required for Keystore-bound signing).
     */
    public static final int ALLOWED_AUTHENTICATORS =
            BiometricManager.Authenticators.BIOMETRIC_STRONG;

    /**
     * Internal error code reported when Phase 02 CryptoObject preparation fails before prompt display.
     */
    public static final int ERROR_CODE_CRYPTO_INIT_FAILED = -1001;

    private final FragmentActivity activity;
    private final BiometricAuthCallback callback;
    private final CryptoOperationProvider cryptoOperationProvider;
    private final BiometricManager biometricManager;
    private final BiometricPrompt biometricPrompt;

    private boolean isAuthenticating = false;
    private int consecutiveFailureCount = 0;

    /**
     * Creates a Phase 01 {@code BiometricAuthManager} using {@link NoOpCryptoOperationProvider}.
     */
    public BiometricAuthManager(
            @NonNull FragmentActivity activity,
            @NonNull BiometricAuthCallback callback
    ) {
        this(activity, callback, new NoOpCryptoOperationProvider());
    }

    /**
     * Creates a {@code BiometricAuthManager} with an explicit {@link CryptoOperationProvider}
     * extension point for Phase 02 Android Keystore signature binding.
     */
    public BiometricAuthManager(
            @NonNull FragmentActivity activity,
            @NonNull BiometricAuthCallback callback,
            @NonNull CryptoOperationProvider cryptoOperationProvider
    ) {
        this.activity = Objects.requireNonNull(activity, "activity must not be null");
        this.callback = Objects.requireNonNull(callback, "callback must not be null");
        this.cryptoOperationProvider = Objects.requireNonNull(
                cryptoOperationProvider,
                "cryptoOperationProvider must not be null"
        );

        Context appContext = activity.getApplicationContext();
        this.biometricManager = BiometricManager.from(appContext);

        Executor mainExecutor = ContextCompat.getMainExecutor(activity);
        this.biometricPrompt = new BiometricPrompt(
                activity,
                mainExecutor,
                new InternalAuthenticationCallback()
        );

        activity.getLifecycle().addObserver(this);
    }

    /**
     * Queries the Android biometric subsystem for Class 3 strong biometric hardware availability
     * and enrolled fingerprints, notifying {@link BiometricAuthCallback}.
     *
     * @return the evaluated {@link BiometricAvailability}.
     */
    @NonNull
    public BiometricAvailability checkBiometricAvailability() {
        int rawStatus = biometricManager.canAuthenticate(ALLOWED_AUTHENTICATORS);
        BiometricAvailability availability = mapBiometricManagerStatus(rawStatus);
        callback.onBiometricAvailabilityChecked(availability);
        return availability;
    }

    /**
     * Displays the native Android biometric authentication prompt if strong biometric hardware is
     * ready and fingerprints are enrolled.
     *
     * <p>Re-validates hardware availability immediately before invoking {@code BiometricPrompt}
     * so changes made in Android Settings (such as deleting all fingerprints) are handled cleanly.
     */
    public void authenticate() {
        if (isAuthenticating || activity.isFinishing() || activity.isDestroyed()) {
            return;
        }

        BiometricAvailability availability = checkBiometricAvailability();
        if (!availability.isReady()) {
            return;
        }

        BiometricPrompt.CryptoObject cryptoObject;
        try {
            cryptoObject = cryptoOperationProvider.prepareCryptoObject();
        } catch (KeystoreOperationException e) {
            String message = e.getMessage() != null
                    ? e.getMessage()
                    : activity.getString(R.string.state_title_auth_error);
            callback.onAuthenticationError(ERROR_CODE_CRYPTO_INIT_FAILED, message, false);
            return;
        }

        BiometricPrompt.PromptInfo promptInfo = buildPromptInfo();

        isAuthenticating = true;
        consecutiveFailureCount = 0;
        callback.onAuthenticationStarted();

        if (cryptoObject != null) {
            // Phase 02+ path: unlocks the Android Keystore Signature bound to this biometric session.
            biometricPrompt.authenticate(promptInfo, cryptoObject);
        } else {
            // Phase 01 path: genuine strong biometric authentication with no placeholder keys.
            biometricPrompt.authenticate(promptInfo);
        }
    }

    /**
     * Displays the native Android strong biometric dialog bound to an explicit
     * {@link BiometricPrompt.CryptoObject} with contextual prompt text (for example, showing the
     * target Windows computer name and authentication purpose).
     *
     * <p>Never falls back to biometric-only authentication when a {@code CryptoObject} is required.
     */
    public void authenticateWithCryptoObject(
            @NonNull BiometricPrompt.CryptoObject cryptoObject,
            @NonNull String title,
            @NonNull String subtitle,
            @NonNull String description
    ) {
        Objects.requireNonNull(cryptoObject, "cryptoObject must not be null");
        if (isAuthenticating || activity.isFinishing() || activity.isDestroyed()) {
            return;
        }

        BiometricAvailability availability = checkBiometricAvailability();
        if (!availability.isReady()) {
            return;
        }

        BiometricPrompt.PromptInfo promptInfo = new BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setDescription(description)
                .setNegativeButtonText(activity.getString(R.string.prompt_negative_cancel))
                .setAllowedAuthenticators(ALLOWED_AUTHENTICATORS)
                .setConfirmationRequired(false)
                .build();

        isAuthenticating = true;
        consecutiveFailureCount = 0;
        callback.onAuthenticationStarted();
        biometricPrompt.authenticate(promptInfo, cryptoObject);
    }

    /**
     * Cancels an active biometric prompt session, if one is currently open.
     */
    public void cancelAuthentication() {
        if (isAuthenticating) {
            biometricPrompt.cancelAuthentication();
        }
    }

    /**
     * Returns whether a biometric prompt session is currently in progress.
     */
    public boolean isAuthenticating() {
        return isAuthenticating;
    }

    /**
     * Reports whether Phase 02 hardware {@code CryptoObject} binding is active.
     */
    public boolean isCryptoBindingEnabled() {
        return cryptoOperationProvider.isCryptoBindingEnabled();
    }

    @Override
    public void onDestroy(@NonNull LifecycleOwner owner) {
        isAuthenticating = false;
        owner.getLifecycle().removeObserver(this);
    }

    @NonNull
    private BiometricPrompt.PromptInfo buildPromptInfo() {
        return new BiometricPrompt.PromptInfo.Builder()
                .setTitle(activity.getString(R.string.prompt_title))
                .setSubtitle(activity.getString(R.string.prompt_subtitle))
                .setDescription(activity.getString(R.string.prompt_description))
                .setNegativeButtonText(activity.getString(R.string.prompt_negative_cancel))
                .setAllowedAuthenticators(ALLOWED_AUTHENTICATORS)
                .setConfirmationRequired(false)
                .build();
    }

    /**
     * Maps a raw {@link BiometricManager#canAuthenticate(int)} status code to
     * {@link BiometricAvailability}.
     */
    @NonNull
    public static BiometricAvailability mapBiometricManagerStatus(int status) {
        switch (status) {
            case BiometricManager.BIOMETRIC_SUCCESS:
                return BiometricAvailability.AVAILABLE;
            case BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE:
            case BiometricManager.BIOMETRIC_ERROR_UNSUPPORTED:
                return BiometricAvailability.NO_HARDWARE;
            case BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED:
                return BiometricAvailability.NONE_ENROLLED;
            case BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED:
                return BiometricAvailability.SECURITY_UPDATE_REQUIRED;
            case BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE:
            case BiometricManager.BIOMETRIC_STATUS_UNKNOWN:
            default:
                return BiometricAvailability.HARDWARE_UNAVAILABLE;
        }
    }

    /**
     * Returns {@code true} if the given {@link BiometricPrompt} error code represents a user or
     * system cancellation rather than a sensor or authentication error.
     */
    public static boolean isCancellationError(int errorCode) {
        return errorCode == BiometricPrompt.ERROR_USER_CANCELED
                || errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON
                || errorCode == BiometricPrompt.ERROR_CANCELED;
    }

    /**
     * Returns {@code true} if the given {@link BiometricPrompt} error code represents a temporary
     * or permanent biometric lockout due to repeated failed attempts.
     */
    public static boolean isLockoutError(int errorCode) {
        return errorCode == BiometricPrompt.ERROR_LOCKOUT
                || errorCode == BiometricPrompt.ERROR_LOCKOUT_PERMANENT;
    }

    /**
     * Maps prompt-time hardware/enrollment error codes to a {@link BiometricAvailability} update,
     * or returns {@code null} if the error is a transient/session authentication error.
     */
    @Nullable
    public static BiometricAvailability mapPromptErrorToAvailability(int errorCode) {
        switch (errorCode) {
            case BiometricPrompt.ERROR_NO_BIOMETRICS:
                return BiometricAvailability.NONE_ENROLLED;
            case BiometricPrompt.ERROR_HW_NOT_PRESENT:
                return BiometricAvailability.NO_HARDWARE;
            case BiometricPrompt.ERROR_HW_UNAVAILABLE:
                return BiometricAvailability.HARDWARE_UNAVAILABLE;
            case BiometricPrompt.ERROR_SECURITY_UPDATE_REQUIRED:
                return BiometricAvailability.SECURITY_UPDATE_REQUIRED;
            default:
                return null;
        }
    }

    private final class InternalAuthenticationCallback
            extends BiometricPrompt.AuthenticationCallback {

        @Override
        public void onAuthenticationSucceeded(
                @NonNull BiometricPrompt.AuthenticationResult result
        ) {
            super.onAuthenticationSucceeded(result);
            isAuthenticating = false;
            consecutiveFailureCount = 0;

            BiometricAuthResult authResult = new BiometricAuthResult(
                    result.getAuthenticationType(),
                    System.currentTimeMillis(),
                    result.getCryptoObject()
            );
            callback.onAuthenticationSucceeded(authResult);
        }

        @Override
        public void onAuthenticationFailed() {
            super.onAuthenticationFailed();
            // Prompt remains open on unrecognized finger; increment failure counter for UI feedback.
            consecutiveFailureCount++;
            callback.onAuthenticationFailed(consecutiveFailureCount);
        }

        @Override
        public void onAuthenticationError(int errorCode, @NonNull CharSequence errString) {
            super.onAuthenticationError(errorCode, errString);
            isAuthenticating = false;

            if (isCancellationError(errorCode)) {
                callback.onAuthenticationCancelled(errorCode, errString);
                return;
            }

            BiometricAvailability availabilityChange = mapPromptErrorToAvailability(errorCode);
            if (availabilityChange != null) {
                callback.onBiometricAvailabilityChecked(availabilityChange);
                return;
            }

            callback.onAuthenticationError(errorCode, errString, isLockoutError(errorCode));
        }
    }
}
