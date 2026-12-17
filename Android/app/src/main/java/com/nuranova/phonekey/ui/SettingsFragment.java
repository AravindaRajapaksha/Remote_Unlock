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
import com.nuranova.phonekey.databinding.FragmentSettingsBinding;
import com.nuranova.phonekey.model.AppSettings;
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
        binding.btnFillAdbLoopback.setOnClickListener(v -> {
            if (BuildConfig.DEBUG) {
                binding.swDebugLoopbackHttp.setChecked(true);
                binding.etServerUrl.setText("http://127.0.0.1:8443");
                updatePolicyPreview();
            }
        });

        binding.btnSaveSettings.setOnClickListener(v -> attemptSaveSettings());
        binding.btnResetKeys.setOnClickListener(v -> confirmKeyReset());
    }

    private void loadCurrentSettings() {
        AppSettings s = mgr.getSettingsRepository().load();
        binding.etServerUrl.setText(s.getServerBaseUrl());
        binding.etOwnerKey.setText(s.getOwnerKey());
        binding.etTimeoutSec.setText(String.valueOf(s.getConnectionTimeoutSeconds()));
        binding.swAutoReconnect.setChecked(s.isAutoReconnectEnabled());
        binding.swNotifications.setChecked(s.isNotificationsEnabled());
        binding.swDebugLoopbackHttp.setChecked(BuildConfig.DEBUG && s.isAllowDebugLoopbackHttp());
        updatePolicyPreview();
    }

    private void attemptSaveSettings() {
        String rawUrl = binding.etServerUrl.getText().toString().trim();
        String ownerKey = binding.etOwnerKey.getText().toString().trim();
        boolean autoReconnect = binding.swAutoReconnect.isChecked();
        boolean notifications = binding.swNotifications.isChecked();
        boolean debugLoopback = BuildConfig.DEBUG && binding.swDebugLoopbackHttp.isChecked();

        int timeoutSec = 15;
        try {
            timeoutSec = Integer.parseInt(binding.etTimeoutSec.getText().toString().trim());
        } catch (NumberFormatException ignored) {
            timeoutSec = 15;
        }

        if (!rawUrl.isEmpty()) {
            ServerUrlPolicy.ValidationResult vr =
                    ServerUrlPolicy.validateAndResolve(rawUrl, BuildConfig.DEBUG, debugLoopback);
            if (!vr.isValid()) {
                binding.tvSettingsPolicyHint.setText("Policy Blocked: " + vr.getErrorMessage());
                Toast.makeText(requireContext(), vr.getErrorMessage(), Toast.LENGTH_LONG).show();
                return;
            }
        }

        AppSettings current = mgr.getSettingsRepository().load();
        AppSettings next = new AppSettings(
                rawUrl, ownerKey, current.getOwnerDisplayName(),
                autoReconnect, timeoutSec, notifications, debugLoopback
        );

        // Require explicit confirmation when changing a previously registered server address
        String prevRegServer = mgr.getIdentityManager().getRegisteredServerUrl();
        if (prevRegServer != null && !prevRegServer.isEmpty()
                && !prevRegServer.equalsIgnoreCase(next.getServerBaseUrl())) {
            new AlertDialog.Builder(requireContext())
                    .setTitle("Confirm Server Address Change")
                    .setMessage("Changing the PhoneKey server from:\n" + prevRegServer
                            + "\n\nto:\n" + next.getServerBaseUrl()
                            + "\n\nwill disconnect the current session and require registering with the new server. Continue?")
                    .setPositiveButton("Change Server", (d, w) -> persistSettings(next))
                    .setNegativeButton("Cancel", null)
                    .show();
            return;
        }

        persistSettings(next);
    }

    private void persistSettings(@NonNull AppSettings next) {
        mgr.getSettingsRepository().save(next);
        updatePolicyPreview();
        renderSecurityDiagnostics();
        Toast.makeText(requireContext(), "Settings saved.", Toast.LENGTH_SHORT).show();
        mgr.testServerConnection();
    }

    private void confirmKeyReset() {
        new AlertDialog.Builder(requireContext())
                .setTitle("Reset Device Identity & Keystore Keys?")
                .setMessage("WARNING: This permanently deletes your Android Keystore ECDSA P-256 keys, clears your encrypted session, and removes locally pinned computers.\n\n"
                        + "You will need to re-register this phone and re-pair your Windows computer via QR code.")
                .setPositiveButton("Reset Keys", (d, w) -> {
                    mgr.resetDeviceIdentityAndKeys();
                    renderSecurityDiagnostics();
                    Toast.makeText(requireContext(), "Device identity & Keystore keys reset.", Toast.LENGTH_LONG).show();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void updatePolicyPreview() {
        if (binding == null) return;
        String rawUrl = binding.etServerUrl.getText().toString().trim();
        boolean debugLoopback = BuildConfig.DEBUG && binding.swDebugLoopbackHttp.isChecked();
        ServerUrlPolicy.ValidationResult vr =
                ServerUrlPolicy.validateAndResolve(rawUrl, BuildConfig.DEBUG, debugLoopback);
        if (vr.isValid() && vr.getEndpoints() != null) {
            ServerUrlPolicy.ResolvedEndpoints ep = vr.getEndpoints();
            binding.tvSettingsPolicyHint.setText(
                    (ep.isEncryptedTls() ? "TLS Enforced: " : "DEBUG ADB Loopback: ")
                            + ep.getApiBaseUrl() + " | " + ep.getWebSocketUrl()
            );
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
