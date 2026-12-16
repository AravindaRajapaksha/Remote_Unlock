package com.nuranova.phonekey;

import android.animation.AnimatorSet;
import android.animation.ObjectAnimator;
import android.animation.ValueAnimator;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.View;
import android.view.animation.AccelerateDecelerateInterpolator;
import android.view.animation.OvershootInterpolator;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.activity.SystemBarStyle;
import androidx.annotation.ColorRes;
import androidx.annotation.DrawableRes;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.core.widget.ImageViewCompat;
import androidx.lifecycle.ViewModelProvider;

import com.nuranova.phonekey.auth.AuthState;
import com.nuranova.phonekey.auth.BiometricAuthCallback;
import com.nuranova.phonekey.auth.BiometricAuthManager;
import com.nuranova.phonekey.auth.BiometricAuthResult;
import com.nuranova.phonekey.auth.BiometricAvailability;
import com.nuranova.phonekey.databinding.ActivityMainBinding;
import com.nuranova.phonekey.ui.AuthUiState;
import com.nuranova.phonekey.ui.MainViewModel;
import com.nuranova.phonekey.utils.DeviceUtils;

/**
 * Primary screen for PhoneKey Phase 01 (Android Biometric Fingerprint Authentication).
 *
 * <p>Acts strictly as a lifecycle-aware UI controller:
 * <ul>
 *     <li>Delegates all biometric hardware checks and {@code BiometricPrompt} execution to
 *         {@link BiometricAuthManager}.</li>
 *     <li>Delegates all application state transitions to {@link MainViewModel}.</li>
 *     <li>Renders reactive visual feedback, status indicators, and smooth animations for all 10
 *         {@link AuthState} values.</li>
 * </ul>
 */
public class MainActivity extends AppCompatActivity implements BiometricAuthCallback {

    private ActivityMainBinding binding;
    private MainViewModel viewModel;
    private BiometricAuthManager biometricAuthManager;

    private boolean forceNextAvailabilityReset = false;
    @Nullable
    private AuthState lastRenderedState = null;
    @Nullable
    private AnimatorSet activeOrbAnimator = null;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        EdgeToEdge.enable(
                this,
                SystemBarStyle.dark(Color.TRANSPARENT),
                SystemBarStyle.dark(Color.TRANSPARENT)
        );
        super.onCreate(savedInstanceState);

        binding = ActivityMainBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());

        applySystemBarInsets();

        viewModel = new ViewModelProvider(this).get(MainViewModel.class);
        biometricAuthManager = new BiometricAuthManager(this, this);

        populateStaticDeviceInfo();
        bindClickListeners();
        observeUiState();
    }

    @Override
    protected void onResume() {
        super.onResume();
        // Re-evaluate strong biometric hardware on resume so newly enrolled or deleted
        // fingerprints in Android Settings are reflected immediately.
        if (!biometricAuthManager.isAuthenticating()) {
            biometricAuthManager.checkBiometricAvailability();
            if (viewModel.getCurrentState().getAuthState() == AuthState.BIOMETRIC_AVAILABLE
                    && activeOrbAnimator == null) {
                startAmbientPulseAnimation();
            }
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        stopOrbAnimations();
    }

    @Override
    protected void onDestroy() {
        stopOrbAnimations();
        super.onDestroy();
    }

    // -------------------------------------------------------------------------
    // Setup & Window Insets
    // -------------------------------------------------------------------------

    private void applySystemBarInsets() {
        final int initialTopPadding = binding.scrollContainer.getPaddingTop();
        final int initialBottomPadding = binding.scrollContainer.getPaddingBottom();
        final int initialLeftPadding = binding.scrollContainer.getPaddingLeft();
        final int initialRightPadding = binding.scrollContainer.getPaddingRight();

        ViewCompat.setOnApplyWindowInsetsListener(binding.scrollContainer, (view, windowInsets) -> {
            Insets systemBars = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars());
            view.setPadding(
                    initialLeftPadding + systemBars.left,
                    initialTopPadding + systemBars.top,
                    initialRightPadding + systemBars.right,
                    initialBottomPadding + systemBars.bottom
            );
            return windowInsets;
        });
    }

    private void populateStaticDeviceInfo() {
        binding.tvDeviceModelValue.setText(DeviceUtils.getDeviceDisplayName());
        binding.tvAndroidVersionValue.setText(DeviceUtils.getAndroidVersionDisplay());
        binding.tvSecurityPatchValue.setText(DeviceUtils.getSecurityPatchLevel(this));
        binding.tvAppVersion.setText(DeviceUtils.getFormattedAppVersion(this));
    }

    private void bindClickListeners() {
        binding.btnAuthenticate.setOnClickListener(v -> biometricAuthManager.authenticate());

        binding.btnRefreshStatus.setOnClickListener(v -> {
            playRefreshSpinAnimation();
            forceNextAvailabilityReset = true;
            viewModel.onInitializing();
            biometricAuthManager.checkBiometricAvailability();
        });

        binding.btnEnrollSettings.setOnClickListener(v -> openBiometricEnrollmentSettings());
    }

    private void observeUiState() {
        viewModel.getUiState().observe(this, this::renderUiState);
    }

    private void openBiometricEnrollmentSettings() {
        Intent enrollIntent = DeviceUtils.buildBiometricEnrollmentIntent();
        try {
            startActivity(enrollIntent);
        } catch (ActivityNotFoundException primaryNotFound) {
            try {
                startActivity(DeviceUtils.buildSecuritySettingsFallbackIntent());
            } catch (ActivityNotFoundException fallbackNotFound) {
                Toast.makeText(this, R.string.settings_open_failed, Toast.LENGTH_LONG).show();
            }
        }
    }

    // -------------------------------------------------------------------------
    // BiometricAuthCallback Implementation
    // -------------------------------------------------------------------------

    @Override
    public void onBiometricAvailabilityChecked(@NonNull BiometricAvailability availability) {
        boolean forceReset = forceNextAvailabilityReset;
        forceNextAvailabilityReset = false;
        viewModel.onBiometricAvailabilityUpdated(availability, forceReset);
    }

    @Override
    public void onAuthenticationStarted() {
        viewModel.onAuthenticationStarted();
    }

    @Override
    public void onAuthenticationSucceeded(@NonNull BiometricAuthResult result) {
        viewModel.onAuthenticationSucceeded(result);
    }

    @Override
    public void onAuthenticationFailed(int consecutiveFailureCount) {
        viewModel.onAuthenticationFailed(consecutiveFailureCount);
    }

    @Override
    public void onAuthenticationCancelled(int errorCode, @Nullable CharSequence reason) {
        viewModel.onAuthenticationCancelled(errorCode, reason != null ? reason.toString() : null);
    }

    @Override
    public void onAuthenticationError(
            int errorCode,
            @NonNull CharSequence errorMessage,
            boolean isLockout
    ) {
        viewModel.onAuthenticationError(errorCode, errorMessage.toString(), isLockout);
    }

    // -------------------------------------------------------------------------
    // Reactive State Rendering (All 10 Application States)
    // -------------------------------------------------------------------------

    private void renderUiState(@NonNull AuthUiState state) {
        boolean stateChanged = lastRenderedState != state.getAuthState();
        lastRenderedState = state.getAuthState();

        renderAvailabilityBanner(state.getAvailability());
        renderDeviceBiometricClass(state.getAvailability());
        renderPrimaryStateVisuals(state, stateChanged);
        renderButtons(state);
    }

    private void renderAvailabilityBanner(@NonNull BiometricAvailability availability) {
        final int dotColorRes;
        final int pillTintRes;
        final int strokeColorRes;
        final int textRes;

        switch (availability) {
            case AVAILABLE:
                dotColorRes = R.color.state_available;
                pillTintRes = R.color.state_available_tint;
                strokeColorRes = R.color.cyber_cyan_30;
                textRes = R.string.availability_ready;
                break;
            case NO_HARDWARE:
                dotColorRes = R.color.state_error;
                pillTintRes = R.color.state_error_tint;
                strokeColorRes = R.color.state_error;
                textRes = R.string.availability_no_hardware;
                break;
            case NONE_ENROLLED:
                dotColorRes = R.color.state_warning;
                pillTintRes = R.color.state_warning_tint;
                strokeColorRes = R.color.state_warning;
                textRes = R.string.availability_none_enrolled;
                break;
            case SECURITY_UPDATE_REQUIRED:
                dotColorRes = R.color.state_warning;
                pillTintRes = R.color.state_warning_tint;
                strokeColorRes = R.color.state_warning;
                textRes = R.string.availability_security_update;
                break;
            case HARDWARE_UNAVAILABLE:
                dotColorRes = R.color.state_error;
                pillTintRes = R.color.state_error_tint;
                strokeColorRes = R.color.state_error;
                textRes = R.string.availability_hw_unavailable;
                break;
            case CHECKING:
            default:
                dotColorRes = R.color.state_initializing;
                pillTintRes = R.color.state_neutral_tint;
                strokeColorRes = R.color.navy_stroke_highlight;
                textRes = R.string.availability_checking;
                break;
        }

        styleOvalSolid(binding.viewAvailabilityDot, dotColorRes);
        stylePill(binding.layoutAvailabilityBanner, pillTintRes, strokeColorRes);
        binding.tvAvailabilityStatus.setText(textRes);
    }

    private void renderDeviceBiometricClass(@NonNull BiometricAvailability availability) {
        if (availability == BiometricAvailability.AVAILABLE
                || availability == BiometricAvailability.NONE_ENROLLED) {
            binding.tvBiometricClassValue.setText(R.string.value_biometric_strong);
            binding.tvBiometricClassValue.setTextColor(
                    ContextCompat.getColor(this, R.color.cyber_cyan)
            );
        } else if (availability == BiometricAvailability.CHECKING) {
            binding.tvBiometricClassValue.setText(R.string.state_title_initializing);
            binding.tvBiometricClassValue.setTextColor(
                    ContextCompat.getColor(this, R.color.text_secondary)
            );
        } else {
            binding.tvBiometricClassValue.setText(R.string.value_biometric_unavailable);
            binding.tvBiometricClassValue.setTextColor(
                    ContextCompat.getColor(this, R.color.state_warning)
            );
        }
    }

    private void renderPrimaryStateVisuals(@NonNull AuthUiState state, boolean stateChanged) {
        final AuthState authState = state.getAuthState();

        @ColorRes int accentColorRes;
        @ColorRes int badgeTintRes;
        @DrawableRes int orbIconRes;
        @DrawableRes int badgeIconRes;
        String title;
        String detailMessage;
        String metaText;

        switch (authState) {
            case INITIALIZING:
                accentColorRes = R.color.state_initializing;
                badgeTintRes = R.color.state_neutral_tint;
                orbIconRes = R.drawable.ic_fingerprint_cyber;
                badgeIconRes = R.drawable.ic_fingerprint_cyber;
                title = getString(R.string.state_title_initializing);
                detailMessage = getString(R.string.state_msg_initializing);
                metaText = getString(R.string.meta_ready_for_auth);
                stopOrbAnimations();
                break;

            case BIOMETRIC_AVAILABLE:
                accentColorRes = R.color.state_available;
                badgeTintRes = R.color.state_available_tint;
                orbIconRes = R.drawable.ic_fingerprint_cyber;
                badgeIconRes = R.drawable.ic_fingerprint_cyber;
                title = getString(R.string.state_title_biometric_available);
                detailMessage = getString(R.string.state_msg_biometric_available);
                metaText = getString(R.string.meta_ready_for_auth);
                startAmbientPulseAnimation();
                break;

            case FINGERPRINT_AUTH_REQUIRED:
                accentColorRes = R.color.state_authenticating;
                badgeTintRes = R.color.state_available_tint;
                orbIconRes = R.drawable.ic_fingerprint_cyber;
                badgeIconRes = R.drawable.ic_fingerprint_cyber;
                title = getString(R.string.state_title_auth_required);
                detailMessage = getString(R.string.state_msg_auth_required);
                metaText = getString(R.string.btn_authenticating);
                startActiveScanAnimation();
                break;

            case AUTHENTICATION_SUCCESSFUL:
                accentColorRes = R.color.state_success;
                badgeTintRes = R.color.state_success_tint;
                orbIconRes = R.drawable.ic_status_verified;
                badgeIconRes = R.drawable.ic_status_verified;
                title = getString(R.string.state_title_auth_successful);
                detailMessage = getString(R.string.state_msg_auth_successful);
                Long verifiedAt = state.getAuthenticatedAtMillis();
                metaText = verifiedAt != null
                        ? getString(R.string.meta_verified_at, DeviceUtils.formatTimestamp(verifiedAt))
                        : getString(R.string.state_title_auth_successful);
                stopOrbAnimations();
                if (stateChanged) {
                    playSuccessPopAnimation();
                }
                break;

            case FINGERPRINT_NOT_RECOGNIZED:
                accentColorRes = R.color.state_warning;
                badgeTintRes = R.color.state_warning_tint;
                orbIconRes = R.drawable.ic_status_warning;
                badgeIconRes = R.drawable.ic_status_warning;
                title = getString(R.string.state_title_not_recognized);
                int attempts = state.getFailedAttemptCount();
                detailMessage = attempts > 1
                        ? getString(R.string.state_msg_not_recognized_count, attempts)
                        : getString(R.string.state_msg_not_recognized);
                metaText = getString(R.string.meta_failed_attempts, Math.max(1, attempts));
                startActiveScanAnimation();
                playErrorShakeAnimation();
                break;

            case AUTHENTICATION_CANCELLED:
                accentColorRes = R.color.state_cancelled;
                badgeTintRes = R.color.state_neutral_tint;
                orbIconRes = R.drawable.ic_status_cancelled;
                badgeIconRes = R.drawable.ic_status_cancelled;
                title = getString(R.string.state_title_cancelled);
                detailMessage = getString(R.string.state_msg_cancelled);
                metaText = state.getErrorCode() != null
                        ? getString(R.string.meta_error_code, state.getErrorCode())
                        : getString(R.string.meta_ready_for_auth);
                stopOrbAnimations();
                break;

            case NO_BIOMETRIC_HARDWARE:
                accentColorRes = R.color.state_error;
                badgeTintRes = R.color.state_error_tint;
                orbIconRes = R.drawable.ic_status_error;
                badgeIconRes = R.drawable.ic_status_error;
                title = getString(R.string.state_title_no_hardware);
                detailMessage = getString(R.string.state_msg_no_hardware);
                metaText = getString(R.string.value_biometric_unavailable);
                stopOrbAnimations();
                break;

            case NO_ENROLLED_FINGERPRINTS:
                accentColorRes = R.color.state_warning;
                badgeTintRes = R.color.state_warning_tint;
                orbIconRes = R.drawable.ic_status_warning;
                badgeIconRes = R.drawable.ic_status_warning;
                title = getString(R.string.state_title_no_enrolled);
                detailMessage = getString(R.string.state_msg_no_enrolled);
                metaText = getString(R.string.availability_none_enrolled);
                stopOrbAnimations();
                break;

            case BIOMETRIC_HARDWARE_UNAVAILABLE:
                accentColorRes = R.color.state_error;
                badgeTintRes = R.color.state_error_tint;
                orbIconRes = R.drawable.ic_status_warning;
                badgeIconRes = R.drawable.ic_status_warning;
                title = getString(R.string.state_title_hw_unavailable);
                detailMessage = state.isSecurityUpdateRequired()
                        ? getString(R.string.state_msg_security_update)
                        : getString(R.string.state_msg_hw_unavailable);
                metaText = state.isSecurityUpdateRequired()
                        ? getString(R.string.availability_security_update)
                        : getString(R.string.availability_hw_unavailable);
                stopOrbAnimations();
                break;

            case AUTHENTICATION_ERROR:
            default:
                accentColorRes = R.color.state_error;
                badgeTintRes = R.color.state_error_tint;
                orbIconRes = R.drawable.ic_status_error;
                badgeIconRes = R.drawable.ic_status_error;
                title = getString(R.string.state_title_auth_error);
                detailMessage = resolveErrorDescription(state);
                metaText = state.getErrorCode() != null
                        ? getString(R.string.meta_error_code, state.getErrorCode())
                        : getString(R.string.state_title_auth_error);
                stopOrbAnimations();
                if (stateChanged) {
                    playErrorShakeAnimation();
                }
                break;
        }

        int accentColor = ContextCompat.getColor(this, accentColorRes);

        // Update Hero Orb visuals
        binding.ivFingerprintIcon.setImageResource(orbIconRes);
        ImageViewCompat.setImageTintList(
                binding.ivFingerprintIcon,
                ColorStateList.valueOf(accentColor)
        );
        styleOrbStroke(binding.viewOrbCore, accentColorRes, 2);
        styleOrbStroke(binding.viewOrbRingOuter, accentColorRes, 1.5f);
        styleOrbStroke(binding.viewOrbRingInner, accentColorRes, 1.5f);

        binding.tvAuthHeadline.setText(title);
        binding.tvAuthGuidance.setText(detailMessage);

        // Update Authentication Result Indicator Card
        binding.ivResultBadgeIcon.setImageResource(badgeIconRes);
        ImageViewCompat.setImageTintList(
                binding.ivResultBadgeIcon,
                ColorStateList.valueOf(accentColor)
        );
        binding.tvResultBadge.setText(title);
        binding.tvResultBadge.setTextColor(accentColor);
        stylePill(binding.layoutResultBadge, badgeTintRes, accentColorRes);

        binding.tvResultTitle.setText(title);
        binding.tvResultDescription.setText(detailMessage);
        binding.tvResultMeta.setText(metaText);
    }

    private void renderButtons(@NonNull AuthUiState state) {
        boolean canAuthenticate = state.isAuthenticateButtonEnabled();
        binding.btnAuthenticate.setEnabled(canAuthenticate);
        binding.btnAuthenticate.setTextColor(ContextCompat.getColor(
                this,
                canAuthenticate ? R.color.text_primary : R.color.button_disabled_text
        ));

        switch (state.getAuthState()) {
            case FINGERPRINT_AUTH_REQUIRED:
                binding.btnAuthenticate.setText(R.string.btn_authenticating);
                break;
            case AUTHENTICATION_SUCCESSFUL:
                binding.btnAuthenticate.setText(R.string.btn_authenticate_again);
                break;
            case FINGERPRINT_NOT_RECOGNIZED:
            case AUTHENTICATION_CANCELLED:
            case AUTHENTICATION_ERROR:
                binding.btnAuthenticate.setText(R.string.btn_retry_fingerprint);
                break;
            default:
                binding.btnAuthenticate.setText(R.string.btn_authenticate);
                break;
        }

        binding.btnEnrollSettings.setVisibility(
                state.isEnrollSettingsButtonVisible() ? View.VISIBLE : View.GONE
        );
    }

    @NonNull
    private String resolveErrorDescription(@NonNull AuthUiState state) {
        Integer code = state.getErrorCode();
        if (code != null) {
            switch (code) {
                case BiometricPrompt.ERROR_LOCKOUT:
                    return getString(R.string.state_msg_error_lockout);
                case BiometricPrompt.ERROR_LOCKOUT_PERMANENT:
                    return getString(R.string.state_msg_error_lockout_permanent);
                case BiometricPrompt.ERROR_TIMEOUT:
                    return getString(R.string.state_msg_error_timeout);
                case BiometricPrompt.ERROR_UNABLE_TO_PROCESS:
                    return getString(R.string.state_msg_error_unable_to_process);
                default:
                    break;
            }
        }

        String rawMessage = state.getErrorMessage();
        if (rawMessage != null && !rawMessage.isEmpty()) {
            return getString(R.string.state_msg_error_generic, rawMessage);
        }
        return getString(R.string.state_msg_error_unknown, code != null ? code : -1);
    }

    // -------------------------------------------------------------------------
    // Safe Drawable Styling Helpers (always mutate before tinting)
    // -------------------------------------------------------------------------

    private void stylePill(@NonNull View target, @ColorRes int fillRes, @ColorRes int strokeRes) {
        Drawable background = target.getBackground();
        if (background instanceof GradientDrawable) {
            GradientDrawable mutated = (GradientDrawable) background.mutate();
            mutated.setColor(ContextCompat.getColor(this, fillRes));
            mutated.setStroke(dpToPx(1f), ContextCompat.getColor(this, strokeRes));
        }
    }

    private void styleOvalSolid(@NonNull View target, @ColorRes int colorRes) {
        Drawable background = target.getBackground();
        if (background instanceof GradientDrawable) {
            GradientDrawable mutated = (GradientDrawable) background.mutate();
            mutated.setColor(ContextCompat.getColor(this, colorRes));
        }
    }

    private void styleOrbStroke(@NonNull View target, @ColorRes int strokeRes, float strokeWidthDp) {
        Drawable background = target.getBackground();
        if (background instanceof GradientDrawable) {
            GradientDrawable mutated = (GradientDrawable) background.mutate();
            mutated.setStroke(dpToPx(strokeWidthDp), ContextCompat.getColor(this, strokeRes));
        }
    }

    private int dpToPx(float dp) {
        return Math.max(1, Math.round(dp * getResources().getDisplayMetrics().density));
    }

    // -------------------------------------------------------------------------
    // Subtle Cybersecurity Animations
    // -------------------------------------------------------------------------

    private void startAmbientPulseAnimation() {
        stopOrbAnimations();

        ObjectAnimator outerScaleX = ObjectAnimator.ofFloat(binding.viewOrbRingOuter, View.SCALE_X, 0.96f, 1.05f);
        ObjectAnimator outerScaleY = ObjectAnimator.ofFloat(binding.viewOrbRingOuter, View.SCALE_Y, 0.96f, 1.05f);
        ObjectAnimator outerAlpha = ObjectAnimator.ofFloat(binding.viewOrbRingOuter, View.ALPHA, 0.25f, 0.55f);

        ObjectAnimator innerScaleX = ObjectAnimator.ofFloat(binding.viewOrbRingInner, View.SCALE_X, 0.98f, 1.03f);
        ObjectAnimator innerScaleY = ObjectAnimator.ofFloat(binding.viewOrbRingInner, View.SCALE_Y, 0.98f, 1.03f);

        configureInfinitePulse(outerScaleX, 2200L);
        configureInfinitePulse(outerScaleY, 2200L);
        configureInfinitePulse(outerAlpha, 2200L);
        configureInfinitePulse(innerScaleX, 2200L);
        configureInfinitePulse(innerScaleY, 2200L);

        AnimatorSet set = new AnimatorSet();
        set.playTogether(outerScaleX, outerScaleY, outerAlpha, innerScaleX, innerScaleY);
        set.setInterpolator(new AccelerateDecelerateInterpolator());
        set.start();
        activeOrbAnimator = set;
    }

    private void startActiveScanAnimation() {
        stopOrbAnimations();

        ObjectAnimator outerScaleX = ObjectAnimator.ofFloat(binding.viewOrbRingOuter, View.SCALE_X, 0.92f, 1.12f);
        ObjectAnimator outerScaleY = ObjectAnimator.ofFloat(binding.viewOrbRingOuter, View.SCALE_Y, 0.92f, 1.12f);
        ObjectAnimator outerAlpha = ObjectAnimator.ofFloat(binding.viewOrbRingOuter, View.ALPHA, 0.75f, 0.15f);

        ObjectAnimator innerScaleX = ObjectAnimator.ofFloat(binding.viewOrbRingInner, View.SCALE_X, 0.95f, 1.08f);
        ObjectAnimator innerScaleY = ObjectAnimator.ofFloat(binding.viewOrbRingInner, View.SCALE_Y, 0.95f, 1.08f);
        ObjectAnimator innerAlpha = ObjectAnimator.ofFloat(binding.viewOrbRingInner, View.ALPHA, 0.85f, 0.35f);

        configureInfinitePulse(outerScaleX, 900L);
        configureInfinitePulse(outerScaleY, 900L);
        configureInfinitePulse(outerAlpha, 900L);
        configureInfinitePulse(innerScaleX, 900L);
        configureInfinitePulse(innerScaleY, 900L);
        configureInfinitePulse(innerAlpha, 900L);

        AnimatorSet set = new AnimatorSet();
        set.playTogether(outerScaleX, outerScaleY, outerAlpha, innerScaleX, innerScaleY, innerAlpha);
        set.setInterpolator(new AccelerateDecelerateInterpolator());
        set.start();
        activeOrbAnimator = set;
    }

    private void configureInfinitePulse(@NonNull ObjectAnimator animator, long durationMs) {
        animator.setDuration(durationMs);
        animator.setRepeatCount(ValueAnimator.INFINITE);
        animator.setRepeatMode(ValueAnimator.REVERSE);
    }

    private void stopOrbAnimations() {
        if (activeOrbAnimator != null) {
            activeOrbAnimator.cancel();
            activeOrbAnimator = null;
        }
        if (binding != null) {
            binding.viewOrbRingOuter.setScaleX(1f);
            binding.viewOrbRingOuter.setScaleY(1f);
            binding.viewOrbRingOuter.setAlpha(0.45f);
            binding.viewOrbRingInner.setScaleX(1f);
            binding.viewOrbRingInner.setScaleY(1f);
            binding.viewOrbRingInner.setAlpha(0.7f);
            binding.viewOrbCore.setScaleX(1f);
            binding.viewOrbCore.setScaleY(1f);
        }
    }

    private void playSuccessPopAnimation() {
        ObjectAnimator scaleX = ObjectAnimator.ofFloat(binding.viewOrbCore, View.SCALE_X, 0.88f, 1.08f, 1f);
        ObjectAnimator scaleY = ObjectAnimator.ofFloat(binding.viewOrbCore, View.SCALE_Y, 0.88f, 1.08f, 1f);
        AnimatorSet pop = new AnimatorSet();
        pop.playTogether(scaleX, scaleY);
        pop.setDuration(420L);
        pop.setInterpolator(new OvershootInterpolator(1.4f));
        pop.start();
    }

    private void playErrorShakeAnimation() {
        ObjectAnimator shake = ObjectAnimator.ofFloat(
                binding.orbStageContainer,
                View.TRANSLATION_X,
                0f, -14f, 14f, -10f, 10f, -5f, 5f, 0f
        );
        shake.setDuration(380L);
        shake.start();
    }

    private void playRefreshSpinAnimation() {
        ObjectAnimator spin = ObjectAnimator.ofFloat(binding.btnRefreshStatus, View.ROTATION, 0f, 360f);
        spin.setDuration(420L);
        spin.setInterpolator(new AccelerateDecelerateInterpolator());
        spin.start();
    }
}
