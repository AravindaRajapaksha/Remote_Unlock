package com.nuranova.phonekey;

import android.Manifest;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.widget.Toast;

import androidx.activity.EdgeToEdge;
import androidx.activity.SystemBarStyle;
import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;
import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.biometric.BiometricPrompt;
import androidx.core.content.ContextCompat;
import androidx.core.graphics.Insets;
import androidx.core.view.GravityCompat;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.fragment.app.Fragment;
import androidx.lifecycle.ViewModelProvider;

import com.nuranova.phonekey.auth.BiometricAuthCallback;
import com.nuranova.phonekey.auth.BiometricAuthManager;
import com.nuranova.phonekey.auth.BiometricAuthResult;
import com.nuranova.phonekey.auth.BiometricAvailability;
import com.nuranova.phonekey.databinding.ActivityMainBinding;
import com.nuranova.phonekey.model.LocalWifiQrData;
import com.nuranova.phonekey.model.PairingQrData;
import com.nuranova.phonekey.model.TrustedLocalServerIdentity;
import com.nuranova.phonekey.network.PhoneKeyConnectionManager;
import com.nuranova.phonekey.notifications.PhoneKeyNotificationHelper;
import com.nuranova.phonekey.protocol.LocalWifiQrParser;
import com.nuranova.phonekey.protocol.PairingQrParser;
import com.nuranova.phonekey.security.KeystoreOperationException;
import com.nuranova.phonekey.ui.ActivityFragment;
import com.nuranova.phonekey.ui.AuthenticationFragment;
import com.nuranova.phonekey.ui.ComputersFragment;
import com.nuranova.phonekey.ui.ConnectionsFragment;
import com.nuranova.phonekey.ui.DashboardFragment;
import com.nuranova.phonekey.ui.MainViewModel;
import com.nuranova.phonekey.ui.QrScannerActivity;
import com.nuranova.phonekey.ui.SettingsFragment;

/**
 * Primary navigation host for PhoneKey Phase 05 (Android Internet Integration).
 *
 * <p>Coordinates:
 * <ul>
 *     <li>6-destination mobile navigation (Dashboard, Computers, Connections, Authentication,
 *         Activity, Settings) via BottomNavigationView + Navigation Drawer + Top Bar.</li>
 *     <li>Preserved Phase 01 local Class 3 biometric verification ({@link MainViewModel}).</li>
 *     <li>Foreground {@link BiometricPrompt.CryptoObject} cryptographic signing bound to the
 *         Android Keystore ECDSA P-256 biometric key (never falls back to unprotected signing).</li>
 *     <li>QR-code pairing scanner launcher with explicit user confirmation of Windows identity
 *         and SHA-256 public-key fingerprint before submitting a pairing claim.</li>
 * </ul>
 */
public class MainActivity extends AppCompatActivity implements BiometricAuthCallback {

    private static final String STATE_CURRENT_TAB = "phonekey_current_tab";

    private ActivityMainBinding binding;
    private MainViewModel localBiometricViewModel;
    private BiometricAuthManager biometricAuthManager;
    private PhoneKeyConnectionManager connectionManager;

    @Nullable
    private PhoneKeyConnectionManager.PendingBiometricSignRequest activeSignRequest = null;
    private String currentTabKey = "dashboard";

    private final ActivityResultLauncher<Intent> qrScannerLauncher =
            registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
                if (result.getResultCode() != RESULT_OK || result.getData() == null) {
                    return;
                }
                String rawPayload = result.getData().getStringExtra(QrScannerActivity.EXTRA_QR_PAYLOAD);
                if (rawPayload != null) {
                    handleScannedPairingQr(rawPayload);
                }
            });

    private final ActivityResultLauncher<String> notificationPermissionLauncher =
            registerForActivityResult(new ActivityResultContracts.RequestPermission(), granted -> {
                if (!granted) {
                    Toast.makeText(
                            this,
                            "Notification permission denied. Background authentication challenge alerts will not appear until enabled in Android Settings.",
                            Toast.LENGTH_LONG
                    ).show();
                }
            });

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

        localBiometricViewModel = new ViewModelProvider(this).get(MainViewModel.class);
        biometricAuthManager = new BiometricAuthManager(this, this);
        connectionManager = ((PhoneKeyApplication) getApplication()).getConnectionManager();

        setupNavigation();
        observeConnectionAndCryptoRequests();
        requestNotificationPermissionIfNeeded();

        if (savedInstanceState == null) {
            String target = getIntent() != null
                    ? getIntent().getStringExtra(PhoneKeyNotificationHelper.EXTRA_NAVIGATE_TAB)
                    : null;
            navigateToTab(target != null ? target : "dashboard");
        } else {
            currentTabKey = savedInstanceState.getString(STATE_CURRENT_TAB, "dashboard");
            activeSignRequest = connectionManager.getPendingBiometricSignRequest().getValue();
            syncNavigationChromeForTab(currentTabKey);
        }
    }

    @Override
    protected void onSaveInstanceState(@NonNull Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putString(STATE_CURRENT_TAB, currentTabKey);
    }

    @Override
    protected void onNewIntent(@NonNull Intent intent) {
        super.onNewIntent(intent);
        String target = intent.getStringExtra(PhoneKeyNotificationHelper.EXTRA_NAVIGATE_TAB);
        if (target != null) {
            navigateToTab(target);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        connectionManager.setAppInForeground(true);
        if (!biometricAuthManager.isAuthenticating()) {
            biometricAuthManager.checkBiometricAvailability();
        }
    }

    @Override
    protected void onPause() {
        super.onPause();
        connectionManager.setAppInForeground(false);
    }

    @NonNull
    public MainViewModel getLocalBiometricViewModel() {
        return localBiometricViewModel;
    }

    /**
     * Runs the preserved Phase 01 local biometric self-test (explicitly separate from remote signing).
     */
    public void runLocalBiometricSelfTest() {
        activeSignRequest = null;
        biometricAuthManager.authenticate();
    }

    public void launchQrPairingScanner() {
        Intent intent = new Intent(this, QrScannerActivity.class);
        qrScannerLauncher.launch(intent);
    }

    private void requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return;
        }
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED) {
            return;
        }
        if (connectionManager.getSettingsRepository().load().isNotificationsEnabled()) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS);
        }
    }

    public void navigateToTab(@NonNull String tabKey) {
        currentTabKey = tabKey;
        Fragment target;
        int bottomNavId = -1;
        int drawerId;
        String barTitle;

        switch (tabKey) {
            case "computers":
                target = new ComputersFragment();
                bottomNavId = R.id.nav_computers;
                drawerId = R.id.drawer_computers;
                barTitle = "Computers";
                break;
            case "connections":
                target = new ConnectionsFragment();
                bottomNavId = R.id.nav_connections;
                drawerId = R.id.drawer_connections;
                barTitle = "Connections";
                break;
            case "auth":
                target = new AuthenticationFragment();
                bottomNavId = R.id.nav_auth;
                drawerId = R.id.drawer_auth;
                barTitle = "Authentication";
                break;
            case "activity":
                target = new ActivityFragment();
                bottomNavId = R.id.nav_activity;
                drawerId = R.id.drawer_activity;
                barTitle = "Activity History";
                break;
            case "settings":
                target = new SettingsFragment();
                drawerId = R.id.drawer_settings;
                barTitle = "Settings";
                break;
            case "dashboard":
            default:
                target = new DashboardFragment();
                bottomNavId = R.id.nav_dashboard;
                drawerId = R.id.drawer_dashboard;
                barTitle = getString(R.string.app_name);
                break;
        }

        binding.tvTopBarTitle.setText(barTitle);
        binding.navigationView.setCheckedItem(drawerId);
        if (bottomNavId != -1 && binding.bottomNavigation.getSelectedItemId() != bottomNavId) {
            binding.bottomNavigation.setSelectedItemId(bottomNavId);
        }

        getSupportFragmentManager()
                .beginTransaction()
                .replace(R.id.fragmentContainer, target)
                .commit();
    }

    private void syncNavigationChromeForTab(@NonNull String tabKey) {
        int bottomNavId = -1;
        int drawerId;
        String barTitle;
        switch (tabKey) {
            case "computers":
                bottomNavId = R.id.nav_computers;
                drawerId = R.id.drawer_computers;
                barTitle = "Computers";
                break;
            case "connections":
                bottomNavId = R.id.nav_connections;
                drawerId = R.id.drawer_connections;
                barTitle = "Connections";
                break;
            case "auth":
                bottomNavId = R.id.nav_auth;
                drawerId = R.id.drawer_auth;
                barTitle = "Authentication";
                break;
            case "activity":
                bottomNavId = R.id.nav_activity;
                drawerId = R.id.drawer_activity;
                barTitle = "Activity History";
                break;
            case "settings":
                drawerId = R.id.drawer_settings;
                barTitle = "Settings";
                break;
            case "dashboard":
            default:
                bottomNavId = R.id.nav_dashboard;
                drawerId = R.id.drawer_dashboard;
                barTitle = getString(R.string.app_name);
                break;
        }
        binding.tvTopBarTitle.setText(barTitle);
        binding.navigationView.setCheckedItem(drawerId);
        if (bottomNavId != -1 && binding.bottomNavigation.getSelectedItemId() != bottomNavId) {
            binding.bottomNavigation.setSelectedItemId(bottomNavId);
        }
    }

    private void setupNavigation() {
        binding.btnOpenDrawer.setOnClickListener(v -> binding.drawerLayout.openDrawer(GravityCompat.START));
        binding.btnTopSettings.setOnClickListener(v -> navigateToTab("settings"));

        binding.bottomNavigation.setOnItemSelectedListener(item -> {
            int id = item.getItemId();
            if (id == R.id.nav_dashboard && !"dashboard".equals(currentTabKey)) {
                navigateToTab("dashboard");
            } else if (id == R.id.nav_computers && !"computers".equals(currentTabKey)) {
                navigateToTab("computers");
            } else if (id == R.id.nav_connections && !"connections".equals(currentTabKey)) {
                navigateToTab("connections");
            } else if (id == R.id.nav_auth && !"auth".equals(currentTabKey)) {
                navigateToTab("auth");
            } else if (id == R.id.nav_activity && !"activity".equals(currentTabKey)) {
                navigateToTab("activity");
            }
            return true;
        });

        binding.navigationView.setNavigationItemSelectedListener(item -> {
            binding.drawerLayout.closeDrawer(GravityCompat.START);
            int id = item.getItemId();
            if (id == R.id.drawer_dashboard) navigateToTab("dashboard");
            else if (id == R.id.drawer_computers) navigateToTab("computers");
            else if (id == R.id.drawer_connections) navigateToTab("connections");
            else if (id == R.id.drawer_auth) navigateToTab("auth");
            else if (id == R.id.drawer_activity) navigateToTab("activity");
            else if (id == R.id.drawer_settings) navigateToTab("settings");
            return true;
        });
    }

    private void observeConnectionAndCryptoRequests() {
        connectionManager.getConnectionState().observe(this, snap ->
                binding.tvTopBarStatus.setText(snap.state.getDisplayLabel() + " • " + snap.onlineComputerCount + " Online")
        );

        connectionManager.getPendingBiometricSignRequest().observe(this, request -> {
            if (request == null) {
                // If Windows cancelled or the challenge expired while BiometricPrompt was open, dismiss it cleanly
                if (activeSignRequest != null && biometricAuthManager.isAuthenticating()) {
                    activeSignRequest = null;
                    biometricAuthManager.cancelAuthentication();
                }
                return;
            }
            if (biometricAuthManager.isAuthenticating()) {
                return;
            }
            if (System.currentTimeMillis() >= request.expiresAtUtcMillis) {
                connectionManager.onBiometricPromptError(request, "Cryptographic request expired before biometric prompt.");
                return;
            }

            if (request.operationType == PhoneKeyConnectionManager.PendingBiometricSignRequest.OperationType.AUTH_CHALLENGE
                    && !"auth".equals(currentTabKey)) {
                navigateToTab("auth");
            }

            try {
                // Strictly prepare Android Keystore CryptoObject (zero unprotected fallback!)
                BiometricPrompt.CryptoObject cryptoObject =
                        connectionManager.getCryptoProvider().prepareCryptoObject();

                activeSignRequest = request;
                biometricAuthManager.authenticateWithCryptoObject(
                        cryptoObject,
                        request.promptTitle,
                        request.promptSubtitle,
                        request.promptDescription
                );
            } catch (KeystoreOperationException e) {
                activeSignRequest = null;
                String msg = e.getMessage() != null ? e.getMessage() : "Android Keystore biometric key unavailable.";
                connectionManager.onBiometricPromptError(request, msg);
                Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
            }
        });
    }

    private void handleScannedPairingQr(@NonNull String rawQrPayload) {
        if (LocalWifiQrParser.isLocalWifiQrPayload(rawQrPayload)) {
            handleScannedLocalWifiTrustQr(rawQrPayload);
            return;
        }
        try {
            PairingQrData qr = PairingQrParser.parseAndValidate(rawQrPayload, System.currentTimeMillis());

            // Explicit user confirmation of computer identity & key fingerprint (never auto-trust!)
            new AlertDialog.Builder(this)
                    .setTitle("Confirm Computer Pairing")
                    .setMessage("Do you want to request pairing with this Windows computer?\n\n"
                            + "Computer Name:\n" + qr.getWindowsDisplayName() + "\n\n"
                            + "Windows Device ID:\n" + qr.getWindowsDeviceId() + "\n\n"
                            + "Windows Public Key SHA-256:\n" + qr.getWindowsPublicKeyFingerprint() + "\n\n"
                            + "Verify this fingerprint matches your Windows PhoneKey app before continuing.")
                    .setPositiveButton("Confirm & Pair", (d, w) -> {
                        navigateToTab("computers");
                        connectionManager.beginPairingClaim(qr);
                    })
                    .setNegativeButton("Reject", (d, w) ->
                            Toast.makeText(this, "Pairing request rejected.", Toast.LENGTH_SHORT).show()
                    )
                    .show();
        } catch (IllegalArgumentException e) {
            new AlertDialog.Builder(this)
                    .setTitle("Invalid QR Code")
                    .setMessage(e.getMessage())
                    .setPositiveButton("OK", null)
                    .show();
        }
    }

    private void handleScannedLocalWifiTrustQr(@NonNull String rawQrPayload) {
        try {
            LocalWifiQrData qr = LocalWifiQrParser.parseAndValidate(rawQrPayload);
            TrustedLocalServerIdentity existing = connectionManager.getTrustedLocalServerStore().load();
            boolean replacingDifferentServer = existing != null
                    && !existing.getSpkiPinSha256().equalsIgnoreCase(qr.getSpkiPinSha256());

            String title = replacingDifferentServer
                    ? "Replace Pinned Local Wi-Fi Server?"
                    : "Enroll Local Wi-Fi Server Trust";

            StringBuilder msg = new StringBuilder();
            if (replacingDifferentServer) {
                msg.append("WARNING: You already trust a different local server ('")
                        .append(existing.getDisplayName())
                        .append("'). Replacing it requires your explicit approval.\n\n");
            }
            msg.append("Pin this PC's self-hosted Local Wi-Fi HTTPS/WSS certificate and switch to Local Wi-Fi Mode?\n\n")
                    .append("Computer Name:\n").append(qr.getComputerName()).append("\n\n")
                    .append("Server ID:\n").append(qr.getServerId()).append("\n\n")
                    .append("Local HTTPS URL:\n").append(qr.getHttpsBaseUrl()).append("\n\n")
                    .append("Certificate SHA-256:\n").append(qr.getCertFingerprintSha256()).append("\n\n")
                    .append("SPKI Pin SHA-256:\n").append(qr.getSpkiPinSha256()).append("\n\n")
                    .append("Existing Android Keystore biometric keys and paired computers will be PRESERVED.");

            new AlertDialog.Builder(this)
                    .setTitle(title)
                    .setMessage(msg.toString())
                    .setPositiveButton(replacingDifferentServer ? "Replace & Trust" : "Trust & Connect", (d, w) -> {
                        connectionManager.enrollLocalWifiServer(qr, replacingDifferentServer);
                        navigateToTab("connections");
                        Toast.makeText(
                                this,
                                "Local Wi-Fi server certificate pinned. Testing secure LAN HTTPS...",
                                Toast.LENGTH_SHORT
                        ).show();
                    })
                    .setNegativeButton("Reject", (d, w) ->
                            Toast.makeText(this, "Local Wi-Fi server enrollment rejected.", Toast.LENGTH_SHORT).show()
                    )
                    .show();
        } catch (IllegalArgumentException e) {
            new AlertDialog.Builder(this)
                    .setTitle("Invalid Local Wi-Fi QR Code")
                    .setMessage(e.getMessage())
                    .setPositiveButton("OK", null)
                    .show();
        }
    }

    private void applySystemBarInsets() {
        ViewCompat.setOnApplyWindowInsetsListener(binding.rootContent, (view, windowInsets) -> {
            Insets systemBars = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars());
            view.setPadding(systemBars.left, systemBars.top, systemBars.right, systemBars.bottom);
            return windowInsets;
        });
    }

    // -------------------------------------------------------------------------
    // BiometricAuthCallback (Handles BOTH Local Self-Test AND CryptoObject Signing)
    // -------------------------------------------------------------------------

    @Override
    public void onBiometricAvailabilityChecked(@NonNull BiometricAvailability availability) {
        localBiometricViewModel.onBiometricAvailabilityUpdated(availability, false);
    }

    @Override
    public void onAuthenticationStarted() {
        if (activeSignRequest == null) {
            localBiometricViewModel.onAuthenticationStarted();
        }
    }

    @Override
    public void onAuthenticationSucceeded(@NonNull BiometricAuthResult result) {
        PhoneKeyConnectionManager.PendingBiometricSignRequest req = activeSignRequest;
        if (req == null && result.getCryptoObject() != null) {
            req = connectionManager.getPendingBiometricSignRequest().getValue();
        }
        activeSignRequest = null;

        if (req == null) {
            // Preserved Phase 01 Local Biometric Self-Test
            localBiometricViewModel.onAuthenticationSucceeded(result);
            connectionManager.recordLocalBiometricActivity(
                    true,
                    "Local Biometric Self-Test Passed",
                    "Verified strong biometric sensor locally (not a remote Windows authorization)."
            );
            return;
        }

        // Phase 05 Cryptographic Signing strictly via Hardware-Unlocked CryptoObject
        try {
            byte[] derSignature = connectionManager.getCryptoProvider().signChallenge(
                    result.getCryptoObject(),
                    req.canonicalPayloadBytes
            );
            connectionManager.submitBiometricSignedOperation(req, derSignature);
        } catch (KeystoreOperationException e) {
            String msg = e.getMessage() != null ? e.getMessage() : "Cryptographic signing failed.";
            connectionManager.onBiometricPromptError(req, msg);
            Toast.makeText(this, msg, Toast.LENGTH_LONG).show();
        }
    }

    @Override
    public void onAuthenticationFailed(int consecutiveFailureCount) {
        if (activeSignRequest != null) {
            connectionManager.onBiometricPromptFailedAttempt(activeSignRequest);
        } else {
            localBiometricViewModel.onAuthenticationFailed(consecutiveFailureCount);
        }
    }

    @Override
    public void onAuthenticationCancelled(int errorCode, @Nullable CharSequence reason) {
        PhoneKeyConnectionManager.PendingBiometricSignRequest req = activeSignRequest != null
                ? activeSignRequest
                : connectionManager.getPendingBiometricSignRequest().getValue();
        activeSignRequest = null;
        String text = reason != null ? reason.toString() : null;
        if (req != null) {
            connectionManager.onBiometricPromptCancelled(req, text);
        } else {
            localBiometricViewModel.onAuthenticationCancelled(errorCode, text);
        }
    }

    @Override
    public void onAuthenticationError(int errorCode, @NonNull CharSequence errorMessage, boolean isLockout) {
        PhoneKeyConnectionManager.PendingBiometricSignRequest req = activeSignRequest != null
                ? activeSignRequest
                : connectionManager.getPendingBiometricSignRequest().getValue();
        activeSignRequest = null;
        if (req != null) {
            connectionManager.onBiometricPromptError(req, errorMessage.toString());
        } else {
            localBiometricViewModel.onAuthenticationError(errorCode, errorMessage.toString(), isLockout);
        }
    }
}
