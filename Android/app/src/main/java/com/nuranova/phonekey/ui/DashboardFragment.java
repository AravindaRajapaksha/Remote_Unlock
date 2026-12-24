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
import com.nuranova.phonekey.auth.BiometricAvailability;
import com.nuranova.phonekey.databinding.FragmentDashboardBinding;
import com.nuranova.phonekey.model.ConnectionState;
import com.nuranova.phonekey.model.PairedComputer;
import com.nuranova.phonekey.model.WindowsSessionState;
import com.nuranova.phonekey.network.PhoneKeyConnectionManager;
import com.nuranova.phonekey.protocol.IsoTimestampParser;
import com.nuranova.phonekey.protocol.ProtocolConstants;
import com.nuranova.phonekey.utils.DeviceUtils;

import java.util.List;

/**
 * PhoneKey Dashboard displaying branding, backend connection status, Android registration,
 * authenticated WebSocket status, biometric readiness, computer counts, and quick actions.
 */
public final class DashboardFragment extends Fragment {

    private FragmentDashboardBinding binding;
    private PhoneKeyConnectionManager mgr;
    @Nullable private PairedComputer selectedComputerCache;

    @Nullable
    @Override
    public View onCreateView(
            @NonNull LayoutInflater inflater,
            @Nullable ViewGroup container,
            @Nullable Bundle savedInstanceState
    ) {
        binding = FragmentDashboardBinding.inflate(inflater, container, false);
        return binding.getRoot();
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        MainActivity host = (MainActivity) requireActivity();
        mgr = ((PhoneKeyApplication) host.getApplication()).getConnectionManager();

        binding.tvAppVersion.setText(DeviceUtils.getFormattedAppVersion(requireContext()) + " • Nuranova Solutions");

        binding.btnDashAuthenticatePc.setOnClickListener(v -> {
            PairedComputer target = selectedComputerCache;
            if (target != null && target.isLocallyPinned() && target.isOnline() && target.isEnabled() && !target.isRevoked()) {
                mgr.selectComputer(target.getDeviceId());
                host.navigateToTab("auth");
                mgr.requestAuthenticationForSelectedComputer(ProtocolConstants.PURPOSE_WORKSTATION_UNLOCK);
            } else {
                host.navigateToTab("computers");
            }
        });

        binding.btnQuickConnect.setOnClickListener(v -> {
            PhoneKeyConnectionManager.ConnectionSnapshot snap = mgr.getCurrentConnectionSnapshot();
            if (snap.webSocketAuthenticated) {
                host.navigateToTab("connections");
            } else if (snap.state == ConnectionState.SESSION_EXPIRED) {
                mgr.beginSessionReauthentication();
            } else if (!snap.deviceRegistered && !snap.serverBaseUrl.isEmpty()) {
                mgr.beginDeviceRegistration();
            } else if (snap.serverBaseUrl.isEmpty()) {
                host.navigateToTab("settings");
            } else {
                mgr.connect();
            }
        });

        binding.btnQuickPair.setOnClickListener(v -> host.launchQrPairingScanner());
        binding.btnQuickComputers.setOnClickListener(v -> host.navigateToTab("computers"));
        binding.btnAuthenticate.setOnClickListener(v -> host.runLocalBiometricSelfTest());

        mgr.getConnectionState().observe(getViewLifecycleOwner(), snap -> {
            renderConnection(snap);
            renderPairedComputerCard(mgr.getPairedComputers().getValue());
        });
        mgr.getPairedComputers().observe(getViewLifecycleOwner(), this::renderPairedComputerCard);
        mgr.getRemoteAuthState().observe(getViewLifecycleOwner(), snap -> {
            if (binding != null) {
                binding.tvDashLastRemoteResult.setText("Remote Auth: " + snap.lastResultSummary);
            }
        });
        host.getLocalBiometricViewModel().getUiState().observe(getViewLifecycleOwner(), this::renderLocalBiometric);
    }

    private void renderConnection(@NonNull PhoneKeyConnectionManager.ConnectionSnapshot snap) {
        if (binding == null) return;
        binding.tvDashServerStatus.setText(snap.serverReachable ? "Online" : snap.state.getDisplayLabel());
        binding.tvDashServerStatus.setTextColor(ContextCompat.getColor(
                requireContext(),
                snap.serverReachable ? R.color.state_success : R.color.electric_blue
        ));

        binding.tvDashRegStatus.setText(snap.deviceRegistered ? "Registered" : "Not Registered");
        binding.tvDashRegStatus.setTextColor(ContextCompat.getColor(
                requireContext(),
                snap.deviceRegistered ? R.color.state_success : R.color.state_warning
        ));

        binding.tvDashWsStatus.setText(snap.webSocketAuthenticated ? "Connected & Authenticated" : snap.state.getDisplayLabel());
        int wsColorRes;
        if (snap.webSocketAuthenticated) {
            wsColorRes = R.color.state_success;
        } else if (snap.state == ConnectionState.CERTIFICATE_TRUST_FAILED
                || snap.state == ConnectionState.AUTHENTICATION_FAILED
                || snap.state == ConnectionState.DEVICE_REVOKED) {
            wsColorRes = R.color.state_error;
        } else {
            wsColorRes = R.color.state_warning;
        }
        binding.tvDashWsStatus.setTextColor(ContextCompat.getColor(requireContext(), wsColorRes));

        binding.tvDashComputerCounts.setText(
                snap.pairedComputerCount + " Paired • " + snap.onlineComputerCount + " Online"
        );
        binding.tvDashConnectionMessage.setText(snap.statusMessage);
        if (snap.webSocketAuthenticated) {
            binding.btnQuickConnect.setText("Connection Details");
        } else if (snap.state == ConnectionState.SESSION_EXPIRED) {
            binding.btnQuickConnect.setText("Reauthenticate");
        } else {
            binding.btnQuickConnect.setText("Connect Server");
        }
    }

    private void renderPairedComputerCard(@Nullable List<PairedComputer> computers) {
        if (binding == null || mgr == null) return;

        PairedComputer target = null;
        if (computers != null && !computers.isEmpty()) {
            String selectedId = mgr.getTrustedComputerStore().getSelectedComputerId();
            if (selectedId != null) {
                for (PairedComputer pc : computers) {
                    if (selectedId.equals(pc.getDeviceId())) {
                        target = pc;
                        break;
                    }
                }
            }
            if (target == null) {
                target = computers.get(0);
            }
        }
        selectedComputerCache = target;

        PhoneKeyConnectionManager.ConnectionSnapshot conn = mgr.getCurrentConnectionSnapshot();
        binding.tvDashPcSecurityStatus.setText("Connection Security: " + mgr.getConnectionSecuritySummary());

        if (target == null) {
            binding.tvDashPcName.setText("No Paired Computer");
            binding.tvDashPcOnlineBadge.setText("Unpaired");
            binding.tvDashPcOnlineBadge.setTextColor(ContextCompat.getColor(requireContext(), R.color.text_secondary));
            binding.tvDashPcSessionState.setText("Windows Session: Unknown");
            binding.tvDashPcSessionState.setTextColor(ContextCompat.getColor(requireContext(), R.color.text_secondary));
            binding.tvDashPcLastComm.setText("Last Communication: Never");
            binding.btnDashAuthenticatePc.setEnabled(false);
            binding.btnDashAuthenticatePc.setAlpha(0.45f);
            return;
        }

        binding.tvDashPcName.setText(target.getDisplayName());
        String onlineBadge = target.isRevoked() ? "Revoked" : (target.isOnline() ? "Online" : "Offline");
        binding.tvDashPcOnlineBadge.setText(onlineBadge);
        binding.tvDashPcOnlineBadge.setTextColor(ContextCompat.getColor(
                requireContext(),
                target.isRevoked() ? R.color.state_error : (target.isOnline() ? R.color.state_success : R.color.text_secondary)
        ));

        WindowsSessionState sessionState = target.isOnline() ? target.getWindowsSessionState() : WindowsSessionState.UNKNOWN;
        binding.tvDashPcSessionState.setText("Windows Session: " + sessionState.getDisplayLabel());
        int sessionColorRes;
        if (sessionState == WindowsSessionState.LOCKED) {
            sessionColorRes = R.color.state_warning;
        } else if (sessionState == WindowsSessionState.UNLOCKED) {
            sessionColorRes = R.color.state_success;
        } else {
            sessionColorRes = R.color.text_secondary;
        }
        binding.tvDashPcSessionState.setTextColor(ContextCompat.getColor(requireContext(), sessionColorRes));

        String lastComm = formatLastCommunication(target, conn);
        binding.tvDashPcLastComm.setText("Last Communication: " + lastComm);

        boolean canAuth = conn.webSocketAuthenticated
                && target.isLocallyPinned()
                && target.isOnline()
                && target.isEnabled()
                && !target.isRevoked();
        binding.btnDashAuthenticatePc.setEnabled(canAuth);
        binding.btnDashAuthenticatePc.setAlpha(canAuth ? 1.0f : 0.45f);
    }

    @NonNull
    private static String formatLastCommunication(
            @NonNull PairedComputer pc,
            @NonNull PhoneKeyConnectionManager.ConnectionSnapshot conn
    ) {
        String iso = pc.getSessionStateUpdatedAtUtc() != null
                ? pc.getSessionStateUpdatedAtUtc()
                : pc.getLastSeenAtUtc();
        if (iso != null && !iso.trim().isEmpty()) {
            try {
                return IsoTimestampParser.formatLocalShort(IsoTimestampParser.parseToEpochMillis(iso));
            } catch (Exception ignored) {
                return iso;
            }
        }
        if (conn.lastSuccessfulConnectionMillis != null) {
            return IsoTimestampParser.formatLocalShort(conn.lastSuccessfulConnectionMillis);
        }
        return "Never";
    }

    private void renderLocalBiometric(@NonNull AuthUiState uiState) {
        if (binding == null) return;
        BiometricAvailability avail = uiState.getAvailability();
        int textRes;
        switch (avail) {
            case AVAILABLE: textRes = R.string.availability_ready; break;
            case NO_HARDWARE: textRes = R.string.availability_no_hardware; break;
            case NONE_ENROLLED: textRes = R.string.availability_none_enrolled; break;
            case SECURITY_UPDATE_REQUIRED: textRes = R.string.availability_security_update; break;
            case HARDWARE_UNAVAILABLE: textRes = R.string.availability_hw_unavailable; break;
            default: textRes = R.string.availability_checking; break;
        }
        binding.tvAvailabilityStatus.setText(textRes);
        binding.btnAuthenticate.setEnabled(uiState.isAuthenticateButtonEnabled());

        switch (uiState.getAuthState()) {
            case AUTHENTICATION_SUCCESSFUL:
                binding.tvDashLocalTestResult.setText(
                        "Local Biometric Self-Test: Verified locally (does NOT authorize Windows)."
                );
                break;
            case FINGERPRINT_NOT_RECOGNIZED:
                binding.tvDashLocalTestResult.setText("Local Biometric Self-Test: Fingerprint not recognized.");
                break;
            case AUTHENTICATION_CANCELLED:
                binding.tvDashLocalTestResult.setText("Local Biometric Self-Test: Cancelled.");
                break;
            case AUTHENTICATION_ERROR:
                binding.tvDashLocalTestResult.setText("Local Biometric Self-Test Error: " + uiState.getErrorMessage());
                break;
            default:
                binding.tvDashLocalTestResult.setText(
                        "Local Biometric Self-Test: " + uiState.getAuthState().name()
                                + " (distinct from remote cryptographic authorization)."
                );
                break;
        }
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        binding = null;
    }
}
