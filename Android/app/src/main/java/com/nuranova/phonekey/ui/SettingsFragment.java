package com.nuranova.phonekey.ui;

import android.app.AlertDialog;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.fragment.app.Fragment;

import com.nuranova.phonekey.BuildConfig;
import com.nuranova.phonekey.PhoneKeyApplication;
import com.nuranova.phonekey.R;
import com.nuranova.phonekey.databinding.FragmentSettingsBinding;
import com.nuranova.phonekey.model.AppSettings;
import com.nuranova.phonekey.model.ConnectionProfile;
import com.nuranova.phonekey.model.TrustedLocalServerIdentity;
import com.nuranova.phonekey.network.PhoneKeyConnectionManager;
import com.nuranova.phonekey.protocol.ServerUrlPolicy;
import com.nuranova.phonekey.security.AndroidKeystoreKeyManager;
import com.nuranova.phonekey.security.DeviceIdentityManager;
import com.nuranova.phonekey.utils.DeviceUtils;

/**
 * Settings screen managing backend HTTPS URL, debug-only ADB loopback toggle, owner key,
 * reconnection/timeout/notification preferences, Keystore diagnostics, and explicit key reset.
 */
public final class SettingsFragment extends Fragment {

    private FragmentSettingsBinding binding;
    private PhoneKeyConnectionManager mgr;

    @Nullable
    @Override
    public View onCreateView(
            @NonNull LayoutInflater inflater,
            @Nullable ViewGroup container,
            @Nullable Bundle savedInstanceState
    ) {
        binding = FragmentSettingsBinding.inflate(inflater, container, false);
        return binding.getRoot();
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        mgr = ((PhoneKeyApplication) requireActivity().getApplication()).getConnectionManager();
        loadCurrentSettings();
        renderSecurityDiagnostics();

        binding.layoutDebugLoopback.setVisibility(BuildConfig.DEBUG ? View.VISIBLE : View.GONE);
        binding.rbProfileUsb.setVisibility(BuildConfig.DEBUG ? View.VISIBLE : View.GONE);
        binding.rgConnectionProfile.setOnCheckedChangeListener((group, checkedId) -> {
            if (checkedId != R.id.rbProfileUsb) {
                binding.swDebugLoopbackHttp.setChecked(false);
            }
            updatePolicyPreview();
        });
        binding.btnFillAdbLoopback.setOnClickListener(v -> {
            if (BuildConfig.DEBUG) {
                binding.rbProfileUsb.setChecked(true);
                binding.swDebugLoopbackHttp.setChecked(true);
                binding.etServerUrl.setText("http://127.0.0.1:8443");
                updatePolicyPreview();
            }
        });
        binding.btnClearPinnedLocal.setOnClickListener(v -> confirmClearPinnedLocal());

        binding.btnSaveSettings.setOnClickListener(v -> attemptSaveSettings());
        binding.btnResetKeys.setOnClickListener(v -> confirmKeyReset());
    }

    private void loadCurrentSettings() {
        AppSettings s = mgr.getSettingsRepository().load();
        switch (s.getConnectionProfile()) {
            case LOCAL_WIFI:
                binding.rbProfileLocalWifi.setChecked(true);
                break;
            case USB_DEVELOPMENT:
                if (BuildConfig.DEBUG) {
                    binding.rbProfileUsb.setChecked(true);
                } else {
                    binding.rbProfilePublicInternet.setChecked(true);
                }
                break;
            case PUBLIC_INTERNET:
            default:
                binding.rbProfilePublicInternet.setChecked(true);
                break;
        }
        binding.etServerUrl.setText(s.getServerBaseUrl());
        binding.etOwnerKey.setText(s.getOwnerKey());
        binding.etTimeoutSec.setText(String.valueOf(s.getConnectionTimeoutSeconds()));
        binding.swAutoConnect.setChecked(s.isAutoConnectEnabled());
        binding.swAutoReconnect.setChecked(s.isAutoReconnectEnabled());
        binding.swNotifications.setChecked(s.isNotificationsEnabled());
        binding.swForegroundRelay.setChecked(s.isForegroundRelayServiceEnabled());
        binding.swDebugLoopbackHttp.setChecked(BuildConfig.DEBUG && s.isAllowDebugLoopbackHttp());
        renderPinnedLocalServerSummary();
        updatePolicyPreview();
    }

    @NonNull
    private ConnectionProfile getSelectedConnectionProfile() {
        int id = binding.rgConnectionProfile.getCheckedRadioButtonId();
        if (id == R.id.rbProfileLocalWifi) {
            return ConnectionProfile.LOCAL_WIFI;
        }
        if (id == R.id.rbProfileUsb && BuildConfig.DEBUG) {
            return ConnectionProfile.USB_DEVELOPMENT;
        }
        return ConnectionProfile.PUBLIC_INTERNET;
    }

    private void renderPinnedLocalServerSummary() {
        if (binding == null) return;
        TrustedLocalServerIdentity pinned = mgr.getTrustedLocalServerStore().load();
        if (pinned != null) {
            binding.tvPinnedLocalSummary.setText(
                    "Pinned Local Server: " + pinned.getDisplayName() + " (" + pinned.getServerId() + ")\n"
                            + "Last LAN URL: " + pinned.getLastKnownBaseUrl() + "\n"
                            + "SPKI Pin: " + pinned.getSpkiPinSha256()
            );
            binding.btnClearPinnedLocal.setEnabled(true);
            binding.btnClearPinnedLocal.setAlpha(1.0f);
        } else {
            binding.tvPinnedLocalSummary.setText(
                    "Pinned Local Server: None (Scan Local Wi-Fi QR on Connections tab to enroll)"
            );
            binding.btnClearPinnedLocal.setEnabled(false);
            binding.btnClearPinnedLocal.setAlpha(0.45f);
        }
    }

    private void confirmClearPinnedLocal() {
        new AlertDialog.Builder(requireContext())
                .setTitle("Clear Pinned Local Server Certificate?")
                .setMessage("Remove the enrolled Local Wi-Fi server certificate pin?\n\n"
                        + "You will need to scan the Local Wi-Fi QR code again before connecting in Local Wi-Fi Mode.")
                .setPositiveButton("Clear Pin", (d, w) -> {
                    mgr.clearTrustedLocalServer(() -> {
                        if (isAdded()) {
                            requireActivity().runOnUiThread(() -> {
                                if (binding == null) return;
                                renderPinnedLocalServerSummary();
                                Toast.makeText(requireContext(), "Pinned Local Wi-Fi certificate cleared.", Toast.LENGTH_SHORT).show();
                            });
                        }
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void attemptSaveSettings() {
        String rawUrl = binding.etServerUrl.getText().toString().trim();
        String ownerKey = binding.etOwnerKey.getText().toString().trim();
        boolean autoConnect = binding.swAutoConnect.isChecked();
        boolean autoReconnect = binding.swAutoReconnect.isChecked();
        boolean notifications = binding.swNotifications.isChecked();
        boolean foregroundRelay = binding.swForegroundRelay.isChecked();
        ConnectionProfile selectedProfile = getSelectedConnectionProfile();
        boolean debugLoopback = BuildConfig.DEBUG
                && selectedProfile == ConnectionProfile.USB_DEVELOPMENT
                && binding.swDebugLoopbackHttp.isChecked();
        String enrollmentToken = binding.etEnrollmentToken.getText().toString().trim();

        int timeoutSec = 15;
        try {
            timeoutSec = Integer.parseInt(binding.etTimeoutSec.getText().toString().trim());
        } catch (NumberFormatException ignored) {
            timeoutSec = 15;
        }

        if (!rawUrl.isEmpty()) {
            ServerUrlPolicy.ValidationResult vr = ServerUrlPolicy.validateAndResolve(
                    rawUrl, BuildConfig.DEBUG, debugLoopback, selectedProfile
            );
            if (!vr.isValid()) {
                binding.tvSettingsPolicyHint.setText("Policy Blocked: " + vr.getErrorMessage());
                Toast.makeText(requireContext(), vr.getErrorMessage(), Toast.LENGTH_LONG).show();
                return;
            }
        }

        AppSettings current = mgr.getSettingsRepository().load();
        AppSettings next = new AppSettings(
                rawUrl, ownerKey, current.getOwnerDisplayName(),
                autoReconnect, timeoutSec, notifications, debugLoopback, foregroundRelay, selectedProfile, autoConnect
        );

        // Require explicit confirmation when changing a previously registered server address
        String prevRegServer = mgr.getIdentityManager().getRegisteredServerUrl();
        String normalizedPrev = prevRegServer != null ? prevRegServer.trim().replaceAll("/+$", "") : "";
        String normalizedNext = next.getServerBaseUrl().trim().replaceAll("/+$", "");
        boolean serverChanged = !normalizedPrev.isEmpty() && !normalizedPrev.equalsIgnoreCase(normalizedNext);
        if (serverChanged) {
            new AlertDialog.Builder(requireContext())
                    .setTitle("Confirm Server Migration")
                    .setMessage("Changing the trusted PhoneKey server from:\n" + normalizedPrev
                            + "\n\nto:\n" + normalizedNext
                            + "\n\n• Existing Android Keystore ECDSA P-256 keys and locally pinned computers will be PRESERVED.\n"
                            + "• Previous server session tokens will be cleared immediately (never transferred).\n"
                            + "• Re-registration and QR pairing on the new server will be required.\n\nContinue?")
                    .setPositiveButton("Migrate Server", (d, w) -> persistSettings(next, true, enrollmentToken))
                    .setNegativeButton("Cancel", null)
                    .show();
            return;
        }

        persistSettings(next, false, enrollmentToken);
    }

    private void persistSettings(
            @NonNull AppSettings next,
            boolean serverChanged,
            @NonNull String enrollmentToken
    ) {
        if (!enrollmentToken.isEmpty()) {
            mgr.setPendingEnrollmentToken(enrollmentToken);
            binding.etEnrollmentToken.setText("");
        }
        mgr.applyServerConfigurationChange(next, serverChanged);
        updatePolicyPreview();
        renderSecurityDiagnostics();
        Toast.makeText(
                requireContext(),
                serverChanged ? "Server migration prepared. Re-register to connect." : "Settings saved.",
                Toast.LENGTH_SHORT
        ).show();
    }

    private void confirmKeyReset() {
        new AlertDialog.Builder(requireContext())
                .setTitle("Reset Device Identity & Keystore Keys?")
                .setMessage("WARNING: This permanently deletes your Android Keystore ECDSA P-256 keys, clears your encrypted session, and removes locally pinned computers.\n\n"
                        + "You will need to re-register this phone and re-pair your Windows computer via QR code.")
                .setPositiveButton("Reset Keys", (d, w) -> {
                    mgr.resetDeviceIdentityAndKeys(() -> {
                        if (isAdded()) {
                            requireActivity().runOnUiThread(() -> {
                                if (binding == null) return;
                                renderSecurityDiagnostics();
                                Toast.makeText(requireContext(), "Device identity & Keystore keys reset.", Toast.LENGTH_LONG).show();
                            });
                        }
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void updatePolicyPreview() {
        if (binding == null) return;
        String rawUrl = binding.etServerUrl.getText().toString().trim();
        ConnectionProfile profile = getSelectedConnectionProfile();
        boolean debugLoopback = BuildConfig.DEBUG
                && profile == ConnectionProfile.USB_DEVELOPMENT
                && binding.swDebugLoopbackHttp.isChecked();
        ServerUrlPolicy.ValidationResult vr = ServerUrlPolicy.validateAndResolve(
                rawUrl, BuildConfig.DEBUG, debugLoopback, profile
        );
        if (vr.isValid() && vr.getEndpoints() != null) {
            ServerUrlPolicy.ResolvedEndpoints ep = vr.getEndpoints();
            String prefix;
            if (profile == ConnectionProfile.LOCAL_WIFI) {
                prefix = "Local Wi-Fi Pinned TLS: ";
            } else if (ep.isEncryptedTls()) {
                prefix = "Public TLS Enforced: ";
            } else {
                prefix = "DEBUG ADB Loopback: ";
            }
            binding.tvSettingsPolicyHint.setText(prefix + ep.getApiBaseUrl() + " | " + ep.getWebSocketUrl());
        } else {
            binding.tvSettingsPolicyHint.setText("Policy Notice: " + vr.getErrorMessage());
        }
    }

    private void renderSecurityDiagnostics() {
        if (binding == null) return;
        DeviceIdentityManager idm = mgr.getIdentityManager();
        AndroidKeystoreKeyManager km = idm.getKeyManager();

        String authFp = "Not Generated Yet";
        String idFp = "Not Generated Yet";
        try {
            if (km.hasSigningKey(AndroidKeystoreKeyManager.ALIAS_BIOMETRIC_AUTH)) {
                authFp = km.getPublicKeyFingerprint(AndroidKeystoreKeyManager.ALIAS_BIOMETRIC_AUTH);
            }
            if (km.hasSigningKey(AndroidKeystoreKeyManager.ALIAS_DEVICE_IDENTITY)) {
                idFp = km.getPublicKeyFingerprint(AndroidKeystoreKeyManager.ALIAS_DEVICE_IDENTITY);
            }
        } catch (Exception ignored) {
            // Leave fallback label
        }

        String text =
                "App Version        : " + DeviceUtils.getFormattedAppVersion(requireContext()) + "\n"
                        + "Build Mode         : " + (BuildConfig.DEBUG ? "DEBUG (ADB loopback opt-in available)" : "RELEASE (Strict HTTPS/WSS only)") + "\n"
                        + "Device Model       : " + DeviceUtils.getDeviceDisplayName() + "\n"
                        + "Android OS         : " + DeviceUtils.getAndroidVersionDisplay() + "\n"
                        + "Android Device ID  : " + idm.getOrCreateDeviceId() + "\n"
                        + "Registered Server  : " + (idm.getRegisteredServerUrl() != null ? idm.getRegisteredServerUrl() : "Not Registered") + "\n"
                        + "Biometric Key Level: " + km.getVerifiedSecurityLevelDescription(AndroidKeystoreKeyManager.ALIAS_BIOMETRIC_AUTH) + "\n"
                        + "Biometric Key FP   : " + authFp + "\n"
                        + "Identity Key Level : " + km.getVerifiedSecurityLevelDescription(AndroidKeystoreKeyManager.ALIAS_DEVICE_IDENTITY) + "\n"
                        + "Identity Key FP    : " + idFp + "\n"
                        + "Windows Unlock     : Not Implemented (windowsUnlockAuthority=false)";

        binding.tvSecurityDiagnostics.setText(text);
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        binding = null;
    }
}
