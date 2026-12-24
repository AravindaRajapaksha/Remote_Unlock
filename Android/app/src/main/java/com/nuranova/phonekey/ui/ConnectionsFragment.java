package com.nuranova.phonekey.ui;

import android.app.AlertDialog;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;

import com.nuranova.phonekey.MainActivity;
import com.nuranova.phonekey.PhoneKeyApplication;
import com.nuranova.phonekey.R;
import com.nuranova.phonekey.databinding.FragmentConnectionsBinding;
import com.nuranova.phonekey.model.AppSettings;
import com.nuranova.phonekey.model.ConnectionState;
import com.nuranova.phonekey.model.DiscoveredLocalServer;
import com.nuranova.phonekey.model.TrustedLocalServerIdentity;
import com.nuranova.phonekey.network.PhoneKeyConnectionManager;
import com.nuranova.phonekey.protocol.IsoTimestampParser;

import java.util.List;

/**
 * Displays live PhoneKey backend health, active connection mode (USB Development / Local Wi-Fi /
 * Public Internet), local Wi-Fi server discovery + QR certificate trust enrollment, and controls.
 */
public final class ConnectionsFragment extends Fragment {

    private FragmentConnectionsBinding binding;
    private PhoneKeyConnectionManager mgr;
    private boolean updatingAutoConnectSwitch = false;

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

        MainActivity host = (MainActivity) requireActivity();
        mgr = ((PhoneKeyApplication) host.getApplication()).getConnectionManager();

        binding.swConnAutoConnect.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (!updatingAutoConnectSwitch) {
                mgr.setAutoConnectEnabled(isChecked);
            }
        });
        binding.btnTestServer.setOnClickListener(v -> mgr.testServerConnection());
        binding.btnRegisterDevice.setOnClickListener(v -> mgr.beginDeviceRegistration());
        binding.btnConnectWs.setOnClickListener(v -> mgr.connect());
        binding.btnDisconnectWs.setOnClickListener(v -> mgr.disconnect());
        binding.btnReauthenticate.setOnClickListener(v -> mgr.beginSessionReauthentication());
        binding.btnScanLocalWifiQr.setOnClickListener(v -> host.launchQrPairingScanner());
        binding.btnDiscoverLocalPcs.setOnClickListener(v -> mgr.discoverLocalWifiServers());

        mgr.getConnectionState().observe(getViewLifecycleOwner(), this::render);
        mgr.getDiscoveryStatus().observe(getViewLifecycleOwner(), msg -> {
            if (binding != null && msg != null) {
                binding.tvDiscoveryStatus.setText(msg);
            }
        });
        mgr.getDiscoveredLocalServers().observe(getViewLifecycleOwner(), this::renderDiscoveredServers);
    }

    private void render(@NonNull PhoneKeyConnectionManager.ConnectionSnapshot snap) {
        if (binding == null) return;

        AppSettings settings = mgr.getSettingsRepository().load();
        binding.tvConnProfileBadge.setText("Mode: " + settings.getConnectionProfile().getDisplayLabel());

        TrustedLocalServerIdentity pinned = mgr.getTrustedLocalServerStore().load();
        if (pinned != null) {
            binding.tvLocalWifiPinnedStatus.setText(
                    "Pinned Local Server: " + pinned.getDisplayName() + " (" + pinned.getServerId() + ")\n"
                            + "Address: " + pinned.getLastKnownBaseUrl() + "\n"
                            + "SPKI Pin: " + pinned.getSpkiPinSha256()
            );
        } else {
            binding.tvLocalWifiPinnedStatus.setText(
                    "Pinned Local Server: Not Enrolled — Scan the Local Wi-Fi QR code on Windows."
            );
        }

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
        binding.tvConnWsState.setText("Connection Status: " + snap.state.getDisplayLabel());
        int wsColorRes;
        if (snap.webSocketAuthenticated) {
            wsColorRes = R.color.state_success;
        } else if (snap.state == ConnectionState.CERTIFICATE_TRUST_FAILED
                || snap.state == ConnectionState.AUTHENTICATION_FAILED
                || snap.state == ConnectionState.DEVICE_REVOKED
                || snap.state == ConnectionState.CONNECTION_ERROR) {
            wsColorRes = R.color.state_error;
        } else if (snap.state == ConnectionState.WAITING_FOR_NETWORK
                || snap.state == ConnectionState.RECONNECTING
                || snap.state == ConnectionState.DISCOVERING_SERVER
                || snap.state == ConnectionState.SESSION_EXPIRED
                || snap.state == ConnectionState.MANUALLY_DISCONNECTED) {
            wsColorRes = R.color.state_warning;
        } else {
            wsColorRes = R.color.electric_blue;
        }
        binding.tvConnWsState.setTextColor(ContextCompat.getColor(requireContext(), wsColorRes));
        binding.tvConnReconnectStatus.setText("Reconnection: " + snap.reconnectionStatus);

        updatingAutoConnectSwitch = true;
        binding.swConnAutoConnect.setChecked(snap.autoConnectEnabled);
        updatingAutoConnectSwitch = false;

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
            binding.tvConnErrorBanner.setText("Last Error: " + snap.lastError);
            binding.tvConnErrorBanner.setVisibility(View.VISIBLE);
        } else {
            binding.tvConnErrorBanner.setVisibility(View.GONE);
        }

        binding.btnConnectWs.setEnabled(!snap.webSocketAuthenticated && snap.state != ConnectionState.NOT_CONFIGURED);
        binding.btnDisconnectWs.setEnabled(
                snap.webSocketAuthenticated
                        || snap.state == ConnectionState.RECONNECTING
                        || snap.state == ConnectionState.WAITING_FOR_NETWORK
                        || snap.state == ConnectionState.CONNECTING
                        || snap.state == ConnectionState.AUTHENTICATING
                        || snap.state == ConnectionState.DISCOVERING_SERVER
        );
        binding.btnReauthenticate.setEnabled(snap.deviceRegistered && snap.state != ConnectionState.DEVICE_REVOKED);
    }

    private void renderDiscoveredServers(@Nullable List<DiscoveredLocalServer> servers) {
        if (binding == null) return;
        binding.layoutDiscoveredServers.removeAllViews();
        if (servers == null || servers.isEmpty()) {
            return;
        }

        MainActivity host = (MainActivity) requireActivity();
        for (DiscoveredLocalServer s : servers) {
            LinearLayout card = new LinearLayout(requireContext());
            card.setOrientation(LinearLayout.VERTICAL);
            card.setBackgroundResource(R.drawable.bg_card_inset);
            int pad = (int) (12 * getResources().getDisplayMetrics().density);
            card.setPadding(pad, pad, pad, pad);
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.WRAP_CONTENT
            );
            lp.topMargin = (int) (8 * getResources().getDisplayMetrics().density);
            card.setLayoutParams(lp);

            TextView title = new TextView(requireContext());
            title.setText(s.getComputerName() + " (" + s.getDiscoverySource() + ")");
            title.setTextColor(ContextCompat.getColor(requireContext(), R.color.text_primary));
            title.setTextSize(13.5f);

            TextView subtitle = new TextView(requireContext());
            String trustLine = s.isTrustedPinned()
                    ? (s.isIpChangedFromPinned()
                    ? "PINNED SERVER · NEW LAN IP DETECTED (Tap to update IP safely)"
                    : "PINNED & TRUSTED · Tap to connect")
                    : "UNTRUSTED DISCOVERY HINT · Scan Local Wi-Fi QR on Windows to enroll trust";
            subtitle.setText(s.getHttpsBaseUrl() + "  •  " + s.getServerId() + "\n" + trustLine);
            subtitle.setTextColor(ContextCompat.getColor(
                    requireContext(),
                    s.isTrustedPinned() ? R.color.state_success : R.color.state_warning
            ));
            subtitle.setTextSize(11.5f);

            card.addView(title);
            card.addView(subtitle);
            card.setOnClickListener(v -> {
                if (s.isTrustedPinned()) {
                    if (s.isIpChangedFromPinned()) {
                        new AlertDialog.Builder(requireContext())
                                .setTitle("Update Local IP for Pinned Server?")
                                .setMessage("Your pinned PhoneKey PC '" + s.getComputerName() + "' (" + s.getServerId()
                                        + ") was discovered at a new private LAN IP:\n\n"
                                        + s.getHttpsBaseUrl()
                                        + "\n\nThe pinned ECDSA P-256 SPKI fingerprint will remain UNCHANGED and strictly verified during TLS handshake.")
                                .setPositiveButton("Update IP & Test", (d, w) -> {
                                    mgr.applyDiscoveredPinnedIpUpdate(s);
                                    Toast.makeText(requireContext(), "Updated LAN IP for pinned server.", Toast.LENGTH_SHORT).show();
                                })
                                .setNegativeButton("Cancel", null)
                                .show();
                    } else {
                        mgr.connect();
                    }
                } else {
                    new AlertDialog.Builder(requireContext())
                            .setTitle("Untrusted Local PC Discovered")
                            .setMessage("Network discovery found '" + s.getComputerName() + "' at " + s.getHttpsBaseUrl()
                                    + ", but discovery broadcasts are unauthenticated and NEVER establish trust.\n\n"
                                    + "Scan the Local Connection QR code displayed on Windows PhoneKey -> Connections to pin its certificate.")
                            .setPositiveButton("Scan Local Wi-Fi QR", (d, w) -> host.launchQrPairingScanner())
                            .setNegativeButton("Cancel", null)
                            .show();
                }
            });

            binding.layoutDiscoveredServers.addView(card);
        }
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        binding = null;
    }
}
