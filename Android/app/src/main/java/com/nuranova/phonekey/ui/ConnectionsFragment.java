package com.nuranova.phonekey.ui;

import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.nuranova.phonekey.PhoneKeyApplication;
import com.nuranova.phonekey.R;
import com.nuranova.phonekey.databinding.FragmentConnectionsBinding;
import com.nuranova.phonekey.model.ConnectionState;
import com.nuranova.phonekey.network.PhoneKeyConnectionManager;
import com.nuranova.phonekey.protocol.IsoTimestampParser;

/**
 * Displays live PhoneKey Internet backend health, database status, protocol version,
 * registration status, WebSocket state, and explicit connection controls.
 */
public final class ConnectionsFragment extends Fragment {

    private FragmentConnectionsBinding binding;

    @Nullable
    @Override
    public View onCreateView(
            @NonNull LayoutInflater inflater,
            @Nullable ViewGroup container,
            @Nullable Bundle savedInstanceState
    ) {
        binding = FragmentConnectionsBinding.inflate(inflater, container, false);
        return binding.getRoot();
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        PhoneKeyConnectionManager mgr = ((PhoneKeyApplication) requireActivity().getApplication()).getConnectionManager();

        binding.btnTestServer.setOnClickListener(v -> mgr.testServerConnection());
        binding.btnRegisterDevice.setOnClickListener(v -> mgr.beginDeviceRegistration());
        binding.btnConnectWs.setOnClickListener(v -> mgr.connect());
        binding.btnDisconnectWs.setOnClickListener(v -> mgr.disconnect());
        binding.btnReauthenticate.setOnClickListener(v -> mgr.beginSessionReauthentication());

        mgr.getConnectionState().observe(getViewLifecycleOwner(), this::render);
    }

    private void render(@NonNull PhoneKeyConnectionManager.ConnectionSnapshot snap) {
        if (binding == null) return;

        binding.tvConnServerAddress.setText(
                "Server: " + (snap.serverBaseUrl.isEmpty() ? "Not Configured (open Settings)" : snap.serverBaseUrl)
        );
        binding.tvConnServerAvailability.setText(
                "Availability: " + (snap.serverReachable ? "Online (Healthy)" : "Offline / Unchecked")
        );

        if (snap.lastHealth != null) {
            binding.tvConnDatabase.setText(
                    "Database: " + snap.lastHealth.getDatabase() + " (" + snap.lastHealth.getDatabaseProvider()
                            + ") • Active WS: " + snap.lastHealth.getActiveWebSocketConnections()
                            + " • Unlock Auth: " + snap.lastHealth.isWindowsUnlockAuthority()
            );
            binding.tvConnProtocol.setText(
                    "Protocol: v" + snap.lastHealth.getProtocolVersion()
                            + (snap.lastHealth.isProtocolCompatible() ? " (Compatible)" : " (INCOMPATIBLE)")
            );
        } else {
            binding.tvConnDatabase.setText("Database: Not Checked");
            binding.tvConnProtocol.setText("Protocol: v1 (Expected)");
        }

        binding.tvConnRegistration.setText(
                "Device Registration: " + (snap.deviceRegistered ? "Registered" : "Not Registered")
        );
        binding.tvConnWsState.setText("WebSocket State: " + snap.state.getDisplayLabel());
        binding.tvConnWsState.setTextColor(ContextCompat.getColor(
                requireContext(),
                snap.webSocketAuthenticated ? R.color.state_success : R.color.electric_blue
        ));

        binding.tvConnSessionExpiry.setText(
                "Session Expiry: " + (snap.sessionExpiresAtUtc != null ? snap.sessionExpiresAtUtc : "No active session")
        );
        binding.tvConnLastSuccess.setText(
                "Last Connected: " + (snap.lastSuccessfulConnectionMillis != null
                        ? IsoTimestampParser.formatLocalShort(snap.lastSuccessfulConnectionMillis)
                        : "Never")
        );
        binding.tvConnStatusBanner.setText(snap.statusMessage);

        if (snap.lastError != null && !snap.lastError.trim().isEmpty()) {
            binding.tvConnErrorBanner.setText(snap.lastError);
            binding.tvConnErrorBanner.setVisibility(View.VISIBLE);
        } else {
            binding.tvConnErrorBanner.setVisibility(View.GONE);
        }

        binding.btnConnectWs.setEnabled(!snap.webSocketAuthenticated);
        binding.btnDisconnectWs.setEnabled(snap.webSocketAuthenticated || snap.state == ConnectionState.RECONNECTING);
        binding.btnReauthenticate.setEnabled(snap.deviceRegistered && snap.state != ConnectionState.DEVICE_REVOKED);
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        binding = null;
    }
}
