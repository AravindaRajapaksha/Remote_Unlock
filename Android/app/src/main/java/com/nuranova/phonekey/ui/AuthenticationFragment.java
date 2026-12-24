package com.nuranova.phonekey.ui;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.nuranova.phonekey.MainActivity;
import com.nuranova.phonekey.PhoneKeyApplication;
import com.nuranova.phonekey.R;
import com.nuranova.phonekey.databinding.FragmentAuthenticationBinding;
import com.nuranova.phonekey.model.PairedComputer;
import com.nuranova.phonekey.model.RemoteAuthState;
import com.nuranova.phonekey.model.WindowsSessionState;
import com.nuranova.phonekey.network.PhoneKeyConnectionManager;
import com.nuranova.phonekey.protocol.ProtocolConstants;

/**
 * Dedicated Authentication screen supporting all 19 remote authentication states, challenge
 * expiration countdown, fingerprint-authorized signing, and a clearly separated local biometric test.
 */
public final class AuthenticationFragment extends Fragment {

    private FragmentAuthenticationBinding binding;

    @Nullable
    @Override
    public View onCreateView(
            @NonNull LayoutInflater inflater,
            @Nullable ViewGroup container,
            @Nullable Bundle savedInstanceState
    ) {
        binding = FragmentAuthenticationBinding.inflate(inflater, container, false);
        return binding.getRoot();
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        MainActivity host = (MainActivity) requireActivity();
        PhoneKeyConnectionManager mgr = ((PhoneKeyApplication) host.getApplication()).getConnectionManager();

        binding.btnRequestRemoteAuth.setOnClickListener(v ->
                mgr.requestAuthenticationForSelectedComputer(ProtocolConstants.PURPOSE_WORKSTATION_UNLOCK)
        );
        binding.btnCancelRemoteAuth.setOnClickListener(v -> mgr.cancelActiveAuthentication());
        binding.btnLocalFingerprintTest.setOnClickListener(v -> host.runLocalBiometricSelfTest());

        mgr.getRemoteAuthState().observe(getViewLifecycleOwner(), this::renderRemoteAuth);
        host.getLocalBiometricViewModel().getUiState().observe(getViewLifecycleOwner(), ui -> {
            if (binding == null) return;
            binding.tvAuthBiometricAvailability.setText("Biometric Hardware: " + ui.getAvailability().name());
            binding.tvLocalBiometricStatus.setText(
                    "Local Self-Test Status: " + ui.getAuthState().name()
                            + " (verifies local sensor only — never authorizes Windows)."
            );
            binding.btnLocalFingerprintTest.setEnabled(ui.isAuthenticateButtonEnabled());
        });
    }

    private void renderRemoteAuth(@NonNull PhoneKeyConnectionManager.RemoteAuthSnapshot snap) {
        if (binding == null) return;

        PairedComputer pc = snap.selectedComputer;
        if (pc != null) {
            binding.tvAuthSelectedComputer.setText(pc.getDisplayName() + " (" + pc.getDeviceId() + ")");
            WindowsSessionState ws = pc.isOnline() ? pc.getWindowsSessionState() : WindowsSessionState.UNKNOWN;
            binding.tvAuthComputerStatus.setText(
                    "Status: " + (pc.isOnline() ? "Online & Paired" : "Offline")
                            + " • Windows Session: " + ws.getDisplayLabel()
            );
        } else {
            binding.tvAuthSelectedComputer.setText("No Paired Computer Selected");
            binding.tvAuthComputerStatus.setText("Status: Pair a Windows computer via QR code first");
        }
        String activePurpose = snap.activeChallenge != null
                ? snap.activeChallenge.getPurpose()
                : ProtocolConstants.PURPOSE_WORKSTATION_UNLOCK;
        binding.tvAuthPurposeLabel.setText("Purpose: " + activePurpose + " (Remote Cryptographic Verification)");

        binding.tvRemoteAuthStateBadge.setText(snap.state.getDisplayLabel().toUpperCase(java.util.Locale.US));
        binding.tvRemoteAuthHeadline.setText(snap.headline);
        binding.tvRemoteAuthDetail.setText(snap.detailMessage);

        int colorRes;
        switch (snap.state) {
            case AUTHORIZATION_VERIFIED:
                colorRes = R.color.state_success;
                break;
            case AUTHORIZATION_REJECTED:
            case ERROR:
            case CONNECTION_LOST:
                colorRes = R.color.state_error;
                break;
            case CHALLENGE_EXPIRED:
            case FINGERPRINT_REJECTED:
            case AUTHENTICATION_CANCELLED:
                colorRes = R.color.state_warning;
                break;
            default:
                colorRes = R.color.electric_blue;
                break;
        }
        binding.tvRemoteAuthHeadline.setTextColor(ContextCompat.getColor(requireContext(), colorRes));

        if (snap.activeChallenge != null && snap.remainingChallengeMillis > 0L) {
            long sec = (snap.remainingChallengeMillis + 999L) / 1000L;
            binding.tvAuthChallengeCountdown.setText(
                    "Challenge " + snap.activeChallenge.getChallengeId() + " • Expires in " + sec + "s"
            );
        } else {
            binding.tvAuthChallengeCountdown.setText("Challenge Countdown: --");
        }

        boolean inFlight = snap.state == RemoteAuthState.REQUESTING_AUTHENTICATION
                || snap.state == RemoteAuthState.WAITING_FOR_CHALLENGE
                || snap.state == RemoteAuthState.FINGERPRINT_REQUIRED
                || snap.state == RemoteAuthState.AUTHENTICATING
                || snap.state == RemoteAuthState.SIGNING_CHALLENGE
                || snap.state == RemoteAuthState.SENDING_RESPONSE
                || snap.state == RemoteAuthState.WAITING_FOR_WINDOWS_VERIFICATION;

        boolean canRequest = !inFlight && pc != null && pc.isOnline() && pc.isLocallyPinned();
        binding.btnRequestRemoteAuth.setEnabled(canRequest);
        binding.btnRequestRemoteAuth.setAlpha(canRequest ? 1.0f : 0.45f);
        binding.btnCancelRemoteAuth.setEnabled(inFlight);
        binding.btnCancelRemoteAuth.setAlpha(inFlight ? 1.0f : 0.45f);
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        binding = null;
    }
}
