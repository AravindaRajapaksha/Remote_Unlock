package com.nuranova.phonekey.network;

import android.content.Context;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import com.nuranova.phonekey.BuildConfig;
import com.nuranova.phonekey.model.ActivityLogItem;
import com.nuranova.phonekey.model.AppSettings;
import com.nuranova.phonekey.model.AuthChallenge;
import com.nuranova.phonekey.model.AuthResponse;
import com.nuranova.phonekey.model.BackendApiException;
import com.nuranova.phonekey.model.ConnectionProfile;
import com.nuranova.phonekey.model.ConnectionState;
import com.nuranova.phonekey.model.DeviceSession;
import com.nuranova.phonekey.model.DiscoveredLocalServer;
import com.nuranova.phonekey.model.LocalWifiQrData;
import com.nuranova.phonekey.model.PairedComputer;
import com.nuranova.phonekey.model.PairingQrData;
import com.nuranova.phonekey.model.RemoteAuthState;
import com.nuranova.phonekey.model.ServerHealthStatus;
import com.nuranova.phonekey.model.TrustedLocalServerIdentity;
import com.nuranova.phonekey.model.WindowsSessionState;
import com.nuranova.phonekey.notifications.PhoneKeyNotificationHelper;
import com.nuranova.phonekey.protocol.Base64Compat;
import com.nuranova.phonekey.protocol.ChallengePayloadCodec;
import com.nuranova.phonekey.protocol.IsoTimestampParser;
import com.nuranova.phonekey.protocol.ProofOfPossessionCodec;
import com.nuranova.phonekey.protocol.ProtocolConstants;
import com.nuranova.phonekey.protocol.ReconnectBackoffPolicy;
import com.nuranova.phonekey.protocol.ServerUrlPolicy;
import com.nuranova.phonekey.security.AndroidBiometricCryptoProvider;
import com.nuranova.phonekey.security.AndroidKeystoreKeyManager;
import com.nuranova.phonekey.security.DeviceIdentityManager;
import com.nuranova.phonekey.security.EncryptedSessionStore;
import com.nuranova.phonekey.storage.ActivityHistoryRepository;
import com.nuranova.phonekey.storage.SettingsRepository;
import com.nuranova.phonekey.storage.TrustedComputerStore;
import com.nuranova.phonekey.storage.TrustedLocalServerStore;
import com.nuranova.phonekey.utils.DeviceUtils;

import java.security.SecureRandom;
import java.security.cert.CertPathValidatorException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import javax.net.SocketFactory;
import javax.net.ssl.SSLException;

/**
 * Centralized background-threaded orchestrator for PhoneKey Android Internet Integration.
 * Owns server health checks, Android Keystore PoP registration, encrypted session lifecycle and
 * proactive rotation, authenticated WebSocket connectivity, bounded exponential reconnection with
 * jitter, QR-code pairing claims, trusted computer tracking, and biometric-authorized challenge signing.
 */
public final class PhoneKeyConnectionManager implements PhoneKeyWebSocketClient.Listener {

    public static final class ConnectionSnapshot {
        public final ConnectionState state;
        public final String serverBaseUrl;
        public final boolean serverReachable;
        public final boolean deviceRegistered;
        public final boolean sessionAuthenticated;
        public final boolean webSocketAuthenticated;
        @Nullable public final ServerHealthStatus lastHealth;
        @Nullable public final String sessionExpiresAtUtc;
        @Nullable public final Long lastSuccessfulConnectionMillis;
        public final String statusMessage;
        @Nullable public final String lastError;
        public final int pairedComputerCount;
        public final int onlineComputerCount;
        public final String reconnectionStatus;
        public final boolean autoConnectEnabled;

        public ConnectionSnapshot(
                @NonNull ConnectionState state,
                @NonNull String serverBaseUrl,
                boolean serverReachable,
                boolean deviceRegistered,
                boolean sessionAuthenticated,
                boolean webSocketAuthenticated,
                @Nullable ServerHealthStatus lastHealth,
                @Nullable String sessionExpiresAtUtc,
                @Nullable Long lastSuccessfulConnectionMillis,
                @NonNull String statusMessage,
                @Nullable String lastError,
                int pairedComputerCount,
                int onlineComputerCount
        ) {
            this(
                    state,
                    serverBaseUrl,
                    serverReachable,
                    deviceRegistered,
                    sessionAuthenticated,
                    webSocketAuthenticated,
                    lastHealth,
                    sessionExpiresAtUtc,
                    lastSuccessfulConnectionMillis,
                    statusMessage,
                    lastError,
                    pairedComputerCount,
                    onlineComputerCount,
                    defaultReconnectionStatus(state, true),
                    true
            );
        }

        public ConnectionSnapshot(
                @NonNull ConnectionState state,
                @NonNull String serverBaseUrl,
                boolean serverReachable,
                boolean deviceRegistered,
                boolean sessionAuthenticated,
                boolean webSocketAuthenticated,
                @Nullable ServerHealthStatus lastHealth,
                @Nullable String sessionExpiresAtUtc,
                @Nullable Long lastSuccessfulConnectionMillis,
                @NonNull String statusMessage,
                @Nullable String lastError,
                int pairedComputerCount,
                int onlineComputerCount,
                @NonNull String reconnectionStatus,
                boolean autoConnectEnabled
        ) {
            this.state = state;
            this.serverBaseUrl = serverBaseUrl;
            this.serverReachable = serverReachable;
            this.deviceRegistered = deviceRegistered;
            this.sessionAuthenticated = sessionAuthenticated;
            this.webSocketAuthenticated = webSocketAuthenticated;
            this.lastHealth = lastHealth;
            this.sessionExpiresAtUtc = sessionExpiresAtUtc;
            this.lastSuccessfulConnectionMillis = lastSuccessfulConnectionMillis;
            this.statusMessage = statusMessage;
            this.lastError = lastError;
            this.pairedComputerCount = pairedComputerCount;
            this.onlineComputerCount = onlineComputerCount;
            this.reconnectionStatus = reconnectionStatus;
            this.autoConnectEnabled = autoConnectEnabled;
        }
    }

    public static final class RemoteAuthSnapshot {
        public final RemoteAuthState state;
        @Nullable public final PairedComputer selectedComputer;
        @Nullable public final AuthChallenge activeChallenge;
        public final long remainingChallengeMillis;
        public final String headline;
        public final String detailMessage;
        public final boolean verified;
        public final String lastResultSummary;

        public RemoteAuthSnapshot(
                @NonNull RemoteAuthState state,
                @Nullable PairedComputer selectedComputer,
                @Nullable AuthChallenge activeChallenge,
                long remainingChallengeMillis,
                @NonNull String headline,
                @NonNull String detailMessage,
                boolean verified,
                @NonNull String lastResultSummary
        ) {
            this.state = state;
            this.selectedComputer = selectedComputer;
            this.activeChallenge = activeChallenge;
            this.remainingChallengeMillis = remainingChallengeMillis;
            this.headline = headline;
            this.detailMessage = detailMessage;
            this.verified = verified;
            this.lastResultSummary = lastResultSummary;
        }
    }

    /**
     * Represents an explicit cryptographic signing operation awaiting foreground
     * {@code BiometricPrompt.CryptoObject} unlock on the user's fingerprint sensor.
     */
    public static final class PendingBiometricSignRequest {
        public enum OperationType {
            DEVICE_REGISTER,
            SESSION_LOGIN,
            PAIRING_CLAIM,
            AUTH_CHALLENGE
        }

        public final String requestId;
        public final OperationType operationType;
        public final String promptTitle;
        public final String promptSubtitle;
        public final String promptDescription;
        public final byte[] canonicalPayloadBytes;
        @Nullable public final AuthChallenge authChallenge;
        @Nullable public final PairingQrData pairingQrData;
        @Nullable public final String registrationTimestampIso;
        @Nullable public final String registrationNonceBase64;
        @Nullable public final String loginNonceId;
        public final long expiresAtUtcMillis;

        public PendingBiometricSignRequest(
                @NonNull String requestId,
                @NonNull OperationType operationType,
                @NonNull String promptTitle,
                @NonNull String promptSubtitle,
                @NonNull String promptDescription,
                @NonNull byte[] canonicalPayloadBytes,
                @Nullable AuthChallenge authChallenge,
                @Nullable PairingQrData pairingQrData,
                @Nullable String registrationTimestampIso,
                @Nullable String registrationNonceBase64,
                @Nullable String loginNonceId,
                long expiresAtUtcMillis
        ) {
            this.requestId = requestId;
            this.operationType = operationType;
            this.promptTitle = promptTitle;
            this.promptSubtitle = promptSubtitle;
            this.promptDescription = promptDescription;
            this.canonicalPayloadBytes = canonicalPayloadBytes;
            this.authChallenge = authChallenge;
            this.pairingQrData = pairingQrData;
            this.registrationTimestampIso = registrationTimestampIso;
            this.registrationNonceBase64 = registrationNonceBase64;
            this.loginNonceId = loginNonceId;
            this.expiresAtUtcMillis = expiresAtUtcMillis;
        }
    }

    @Nullable private final Context appContext;
    private final SettingsRepository settingsRepository;
    private final DeviceIdentityManager identityManager;
    @Nullable private final AndroidKeystoreKeyManager keyManager;
    @Nullable private final AndroidBiometricCryptoProvider cryptoProvider;
    private final EncryptedSessionStore sessionStore;
    private final TrustedComputerStore trustedComputerStore;
    private final TrustedLocalServerStore trustedLocalServerStore;
    private final ActivityHistoryRepository activityHistory;
    private final PhoneKeyNotificationHelper notificationHelper;
    private final NetworkAvailabilityProvider networkMonitor;
    private final LanDiscoveryManager.DiscoveryProvider discoveryProvider;
    private final PhoneKeyApiClient apiClient;
    private final PhoneKeyWebSocketClient wsClient;
    private final ReconnectBackoffPolicy backoffPolicy;
    private final SecureRandom secureRandom = new SecureRandom();

    private final ExecutorService networkExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "PhoneKey-Network");
        t.setDaemon(true);
        return t;
    });
    private final ScheduledExecutorService scheduler = Executors.newScheduledThreadPool(2, r -> {
        Thread t = new Thread(r, "PhoneKey-Scheduler");
        t.setDaemon(true);
        return t;
    });

    private final MutableLiveData<ConnectionSnapshot> connectionLiveData = new MutableLiveData<>();
    private final MutableLiveData<List<PairedComputer>> computersLiveData = new MutableLiveData<>(new ArrayList<>());
    private final MutableLiveData<RemoteAuthSnapshot> remoteAuthLiveData = new MutableLiveData<>();
    private final MutableLiveData<List<ActivityLogItem>> activityLiveData = new MutableLiveData<>(new ArrayList<>());
    private final MutableLiveData<PendingBiometricSignRequest> biometricRequestLiveData = new MutableLiveData<>(null);
    private final MutableLiveData<String> pairingFeedbackLiveData = new MutableLiveData<>(null);
    private final MutableLiveData<List<DiscoveredLocalServer>> discoveredLocalServersLiveData = new MutableLiveData<>(new ArrayList<>());
    private final MutableLiveData<String> discoveryStatusLiveData = new MutableLiveData<>("Tap 'Discover PCs on Wi-Fi' or scan the Local Wi-Fi QR code shown on Windows.");

    private final AtomicInteger reconnectAttempt = new AtomicInteger(0);
    private final AtomicLong attemptGeneration = new AtomicLong(0L);
    private final AtomicBoolean shutdownRequested = new AtomicBoolean(false);
    private final Map<String, PairingQrData> pendingPairingsById = new HashMap<>();
    private final Map<String, WindowsSessionState> latestSessionStateByDeviceId = new HashMap<>();
    private final Map<String, String> latestSessionUpdatedAtByDeviceId = new HashMap<>();

    @Nullable private ScheduledFuture<?> reconnectFuture;
    @Nullable private ScheduledFuture<?> sessionRotationFuture;
    @Nullable private ScheduledFuture<?> challengeTimerFuture;

    private volatile boolean appInForeground = false;
    private volatile boolean userDisconnected = false;
    private volatile boolean sessionReauthPromptCancelledByUser = false;
    @Nullable private volatile String pendingEnrollmentToken = null;
    @Nullable private volatile String activeWifiNetworkId = null;
    @Nullable private volatile String activeDefaultNetworkId = null;
    @Nullable private volatile AuthChallenge activeChallenge = null;
    @Nullable private volatile String lastAuthResultSummary = "No remote authentication completed yet.";

    private volatile ConnectionSnapshot currentSnapshot;
    private volatile RemoteAuthSnapshot currentAuthSnapshot;

    public PhoneKeyConnectionManager(
            @NonNull Context context,
            @NonNull SettingsRepository settingsRepository,
            @NonNull DeviceIdentityManager identityManager,
            @NonNull AndroidKeystoreKeyManager keyManager,
            @NonNull EncryptedSessionStore sessionStore,
            @NonNull TrustedComputerStore trustedComputerStore,
            @NonNull ActivityHistoryRepository activityHistory,
            @NonNull PhoneKeyNotificationHelper notificationHelper
    ) {
        this(
                context,
                settingsRepository,
                identityManager,
                keyManager,
                sessionStore,
                trustedComputerStore,
                new TrustedLocalServerStore(context),
                activityHistory,
                notificationHelper
        );
    }

    public PhoneKeyConnectionManager(
            @NonNull Context context,
            @NonNull SettingsRepository settingsRepository,
            @NonNull DeviceIdentityManager identityManager,
            @NonNull AndroidKeystoreKeyManager keyManager,
            @NonNull EncryptedSessionStore sessionStore,
            @NonNull TrustedComputerStore trustedComputerStore,
            @NonNull TrustedLocalServerStore trustedLocalServerStore,
            @NonNull ActivityHistoryRepository activityHistory,
            @NonNull PhoneKeyNotificationHelper notificationHelper
    ) {
        this(
                context.getApplicationContext(),
                settingsRepository,
                identityManager,
                keyManager,
                sessionStore,
                trustedComputerStore,
                trustedLocalServerStore,
                activityHistory,
                notificationHelper,
                new AndroidNetworkMonitor(context.getApplicationContext()),
                (pinned, timeoutMs) -> LanDiscoveryManager.discoverLocalServers(context.getApplicationContext(), pinned, timeoutMs),
                new ReconnectBackoffPolicy()
        );
    }

    /**
     * Injectable constructor for deterministic JVM regression tests of startup auto-connect,
     * Wi-Fi transitions, offline LANs, backoff, TLS pin rejection, and secure rediscovery.
     */
    PhoneKeyConnectionManager(
            @Nullable Context appContext,
            @NonNull SettingsRepository settingsRepository,
            @NonNull DeviceIdentityManager identityManager,
            @Nullable AndroidKeystoreKeyManager keyManager,
            @NonNull EncryptedSessionStore sessionStore,
            @NonNull TrustedComputerStore trustedComputerStore,
            @NonNull TrustedLocalServerStore trustedLocalServerStore,
            @NonNull ActivityHistoryRepository activityHistory,
            @NonNull PhoneKeyNotificationHelper notificationHelper,
            @NonNull NetworkAvailabilityProvider networkMonitor,
            @NonNull LanDiscoveryManager.DiscoveryProvider discoveryProvider,
            @NonNull ReconnectBackoffPolicy backoffPolicy
    ) {
        this.appContext = appContext;
        this.settingsRepository = settingsRepository;
        this.identityManager = identityManager;
        this.keyManager = keyManager;
        this.cryptoProvider = keyManager != null ? new AndroidBiometricCryptoProvider(keyManager) : null;
        this.sessionStore = sessionStore;
        this.trustedComputerStore = trustedComputerStore;
        this.trustedLocalServerStore = trustedLocalServerStore;
        this.activityHistory = activityHistory;
        this.notificationHelper = notificationHelper;
        this.networkMonitor = networkMonitor;
        this.discoveryProvider = discoveryProvider;
        this.backoffPolicy = backoffPolicy;
        PinnedLocalTlsSupport.LocalTlsConfigProvider tlsProvider = this::resolvePinnedLocalTlsForHost;
        this.apiClient = new PhoneKeyApiClient(tlsProvider);
        this.wsClient = new PhoneKeyWebSocketClient(this, tlsProvider);

        AppSettings initial = settingsRepository.load();
        this.userDisconnected = settingsRepository.isManuallyDisconnected();
        List<PairedComputer> localComputers = trustedComputerStore.getAll();
        boolean reg = identityManager.isRegisteredForServer(initial.getServerBaseUrl());
        DeviceSession savedSession = sessionStore.load();
        boolean hasValidSession = savedSession != null && !savedSession.isExpired(System.currentTimeMillis());

        ConnectionState initState;
        String initStatus;
        if (initial.getServerBaseUrl().isEmpty()) {
            initState = ConnectionState.NOT_CONFIGURED;
            initStatus = "Configure your PhoneKey server address in Settings or scan the Local Wi-Fi QR code.";
        } else if (identityManager.isRevoked()) {
            initState = ConnectionState.DEVICE_REVOKED;
            initStatus = "This Android device has been revoked. Reset keys in Settings to re-enroll.";
        } else if (userDisconnected) {
            initState = ConnectionState.MANUALLY_DISCONNECTED;
            initStatus = "Manually disconnected. Tap Connect or re-enable Auto Connect to resume.";
        } else {
            initState = ConnectionState.DISCONNECTED;
            initStatus = initial.isAutoConnectEnabled() && reg
                    ? "Initializing automatic connection..."
                    : "Ready to connect.";
        }

        currentSnapshot = new ConnectionSnapshot(
                initState,
                initial.getServerBaseUrl(),
                false,
                reg,
                hasValidSession,
                false,
                null,
                savedSession != null ? savedSession.getExpiresAtUtcIso() : null,
                null,
                initStatus,
                null,
                localComputers.size(),
                0,
                defaultReconnectionStatus(initState, initial.isAutoConnectEnabled()),
                initial.isAutoConnectEnabled()
        );
        connectionLiveData.postValue(currentSnapshot);
        computersLiveData.postValue(localComputers);
        activityLiveData.postValue(activityHistory.getAll());

        currentAuthSnapshot = new RemoteAuthSnapshot(
                RemoteAuthState.SERVER_DISCONNECTED,
                resolveSelectedComputer(localComputers),
                null,
                0L,
                "Server Disconnected",
                "Connect to your PhoneKey backend server to authorize a paired Windows computer.",
                false,
                lastAuthResultSummary
        );
        remoteAuthLiveData.postValue(currentAuthSnapshot);
        registerNetworkMonitor();
    }

    /**
     * Stores an optional registration enrollment secret or single-use owner token strictly in memory
     * (never written to SharedPreferences) and clears it immediately after successful registration.
     */
    public void setPendingEnrollmentToken(@Nullable String token) {
        if (token == null || token.trim().isEmpty()) {
            this.pendingEnrollmentToken = null;
        } else {
            this.pendingEnrollmentToken = token.trim();
        }
    }

    /**
     * Applies updated settings safely. When switching to a different trusted PhoneKey server,
     * disconnects the previous WebSocket, clears stale session tokens (never transferring them
     * across servers), clears old server registration metadata, and PRESERVES Android Keystore
     * cryptographic keys and locally pinned computers.
     */
    public void applyServerConfigurationChange(@NonNull AppSettings next, boolean serverChanged) {
        networkExecutor.execute(() -> {
            AppSettings prev = settingsRepository.load();
            if (serverChanged) {
                cancelReconnectTask();
                cancelSessionRotationTask();
                cancelActiveChallenge("Server address changed");

                // Best-effort revoke previous server session before clearing it locally
                DeviceSession oldSession = sessionStore.load();
                ServerUrlPolicy.ValidationResult prevVr = validateSettingsUrl(prev);
                if (oldSession != null && prevVr.isValid() && prevVr.getEndpoints() != null
                        && isSessionValidForServer(oldSession, prevVr.getEndpoints().getNormalizedBaseUrl())) {
                    try {
                        apiClient.revokeCurrentSession(
                                prevVr.getEndpoints().getApiBaseUrl(),
                                oldSession.getSessionToken(),
                                Math.min(prev.getConnectionTimeoutSeconds(), 5)
                        );
                    } catch (Exception ignored) {
                        // Best-effort old-server revocation
                    }
                }

                userDisconnected = true;
                settingsRepository.setManuallyDisconnected(true);
                attemptGeneration.incrementAndGet();
                wsClient.disconnect("Migrating to new PhoneKey server");
                stopRelayServiceIfAvailable();
                identityManager.clearServerRegistrationPreserveKeys();
                settingsRepository.save(next);

                updateConnection(
                        next.getServerBaseUrl().isEmpty() ? ConnectionState.NOT_CONFIGURED : ConnectionState.REGISTRATION_REQUIRED,
                        next.getServerBaseUrl(),
                        false,
                        false,
                        false,
                        false,
                        null,
                        null,
                        null,
                        "Prepared server migration to " + next.getServerBaseUrl()
                                + ". Existing Android Keystore keys preserved; tap Register Device.",
                        null
                );

                recordActivity(
                        ActivityLogItem.Category.INTERNET,
                        ActivityLogItem.Outcome.INFO,
                        "Server Migration Prepared",
                        "Disconnected old server, cleared stale session tokens, and preserved Android Keystore keys for migration to "
                                + next.getServerBaseUrl() + ".",
                        null
                );
            } else {
                settingsRepository.save(next);
                if (next.isAutoConnectEnabled() && !prev.isAutoConnectEnabled()) {
                    userDisconnected = false;
                    settingsRepository.setManuallyDisconnected(false);
                } else if (!next.isAutoConnectEnabled()) {
                    cancelReconnectTask();
                }
                if (next.isForegroundRelayServiceEnabled() && wsClient.isAuthenticated()) {
                    startRelayServiceIfAvailable();
                } else if (!next.isForegroundRelayServiceEnabled()) {
                    stopRelayServiceIfAvailable();
                }
                updateAutoConnectFlagInSnapshot(next.isAutoConnectEnabled());
            }

            if (!serverChanged && next.isAutoConnectEnabled() && !userDisconnected && !wsClient.isAuthenticated()) {
                ensureAutoConnectIfEligibleInternal("Settings updated", false);
            } else {
                testServerConnection();
            }
        });
    }

    /**
     * Called once from {@link com.nuranova.phonekey.PhoneKeyApplication#onCreate()} (and whenever
     * the Android process is recreated) to establish automatic connectivity for trusted, registered
     * configurations unless the user disabled Auto Connect or manually disconnected.
     */
    public void onApplicationStarted() {
        ensureAutoConnectIfEligible("Application started", false);
    }

    /**
     * Persists the user's Auto Connect preference. Turning Auto Connect ON clears any prior manual
     * disconnect suppression and immediately initiates automatic connection when eligible.
     */
    public void setAutoConnectEnabled(boolean enabled) {
        networkExecutor.execute(() -> {
            AppSettings prev = settingsRepository.load();
            AppSettings next = prev.withAutoConnectEnabled(enabled);
            settingsRepository.save(next);
            if (enabled) {
                userDisconnected = false;
                settingsRepository.setManuallyDisconnected(false);
                sessionReauthPromptCancelledByUser = false;
                updateAutoConnectFlagInSnapshot(true);
                recordActivity(
                        ActivityLogItem.Category.INTERNET,
                        ActivityLogItem.Outcome.INFO,
                        "Auto Connect Enabled",
                        "Automatic connection and reconnection enabled.",
                        null
                );
                ensureAutoConnectIfEligibleInternal("Auto Connect enabled", false);
            } else {
                cancelReconnectTask();
                if (currentSnapshot.state == ConnectionState.RECONNECTING
                        || currentSnapshot.state == ConnectionState.WAITING_FOR_NETWORK) {
                    attemptGeneration.incrementAndGet();
                    updateConnection(
                            ConnectionState.DISCONNECTED,
                            currentSnapshot.serverBaseUrl,
                            currentSnapshot.serverReachable,
                            currentSnapshot.deviceRegistered,
                            currentSnapshot.sessionAuthenticated,
                            false,
                            currentSnapshot.lastHealth,
                            currentSnapshot.sessionExpiresAtUtc,
                            currentSnapshot.lastSuccessfulConnectionMillis,
                            "Disconnected (Auto Connect disabled).",
                            currentSnapshot.lastError,
                            "Auto Connect Disabled"
                    );
                } else {
                    updateAutoConnectFlagInSnapshot(false);
                }
                recordActivity(
                        ActivityLogItem.Category.INTERNET,
                        ActivityLogItem.Outcome.INFO,
                        "Auto Connect Disabled",
                        "Automatic startup connection and reconnection disabled by user.",
                        null
                );
            }
        });
    }

    public boolean isManuallyDisconnected() {
        return userDisconnected || settingsRepository.isManuallyDisconnected();
    }

    public void ensureAutoConnectIfEligible(@NonNull String triggerReason, boolean forceImmediate) {
        if (shutdownRequested.get()) {
            return;
        }
        networkExecutor.execute(() -> ensureAutoConnectIfEligibleInternal(triggerReason, forceImmediate));
    }

    public void shutdown() {
        if (!shutdownRequested.compareAndSet(false, true)) {
            return;
        }
        attemptGeneration.incrementAndGet();
        cancelReconnectTask();
        cancelSessionRotationTask();
        cancelChallengeTimerOnly();
        networkMonitor.stop();
        wsClient.shutdown();
        scheduler.shutdownNow();
        networkExecutor.shutdownNow();
    }

    private void registerNetworkMonitor() {
        networkMonitor.start(new NetworkAvailabilityProvider.Listener() {
            @Override
            public void onWifiNetworkAvailable(@Nullable SocketFactory wifiSocketFactory, @NonNull String networkId) {
                if (shutdownRequested.get()) {
                    return;
                }
                String prevId = activeWifiNetworkId;
                activeWifiNetworkId = networkId;
                boolean switchedWifi = prevId != null && !prevId.equals(networkId);
                networkExecutor.execute(() -> handleWifiAvailableInternal(switchedWifi));
            }

            @Override
            public void onWifiNetworkLost(@NonNull String networkId) {
                if (shutdownRequested.get()) {
                    return;
                }
                if (networkId.equals(activeWifiNetworkId)) {
                    activeWifiNetworkId = null;
                }
                networkExecutor.execute(PhoneKeyConnectionManager.this::handleWifiLostInternal);
            }

            @Override
            public void onDefaultNetworkAvailable(@NonNull String networkId) {
                if (shutdownRequested.get()) {
                    return;
                }
                String prevId = activeDefaultNetworkId;
                activeDefaultNetworkId = networkId;
                boolean switchedDefault = prevId != null && !prevId.equals(networkId);
                networkExecutor.execute(() -> handleDefaultNetworkAvailableInternal(switchedDefault));
            }

            @Override
            public void onDefaultNetworkLost(@NonNull String networkId) {
                if (shutdownRequested.get()) {
                    return;
                }
                if (networkId.equals(activeDefaultNetworkId)) {
                    activeDefaultNetworkId = null;
                }
                networkExecutor.execute(PhoneKeyConnectionManager.this::handleDefaultNetworkLostInternal);
            }
        });
    }

    private void handleWifiAvailableInternal(boolean switchedWifi) {
        AppSettings settings = settingsRepository.load();
        if (settings.getConnectionProfile() != ConnectionProfile.LOCAL_WIFI) {
            return;
        }
        if (!canAutoRecoverState(settings)) {
            return;
        }
        if (wsClient.isAuthenticated()) {
            if (switchedWifi) {
                long gen = attemptGeneration.incrementAndGet();
                reconnectAttempt.set(0);
                cancelReconnectTask();
                cancelSessionRotationTask();
                wsClient.abortForNetworkLoss("Wi-Fi network switched");
                recordActivity(
                        ActivityLogItem.Category.INTERNET,
                        ActivityLogItem.Outcome.INFO,
                        "Wi-Fi Network Changed",
                        "Re-establishing encrypted Local Wi-Fi WSS relay on new Wi-Fi network.",
                        null
                );
                connectInternal(gen, true);
            }
            return;
        }
        if (wsClient.isConnected() && !switchedWifi) {
            return; // Connection handshake already in progress on the same Wi-Fi network
        }
        long gen = attemptGeneration.incrementAndGet();
        reconnectAttempt.set(0);
        cancelReconnectTask();
        if (switchedWifi) {
            wsClient.abortForNetworkLoss("Wi-Fi network changed during connect");
        }
        recordActivity(
                ActivityLogItem.Category.INTERNET,
                ActivityLogItem.Outcome.INFO,
                "Wi-Fi Available",
                "Wi-Fi connected — starting automatic Local Wi-Fi connection.",
                null
        );
        connectInternal(gen, currentSnapshot.lastSuccessfulConnectionMillis != null);
    }

    private void handleWifiLostInternal() {
        AppSettings settings = settingsRepository.load();
        if (settings.getConnectionProfile() != ConnectionProfile.LOCAL_WIFI) {
            return;
        }
        if (networkMonitor.isWifiConnected()) {
            return; // Another Wi-Fi interface is already active
        }
        if (userDisconnected
                || identityManager.isRevoked()
                || currentSnapshot.state == ConnectionState.MANUALLY_DISCONNECTED
                || currentSnapshot.state == ConnectionState.CERTIFICATE_TRUST_FAILED
                || currentSnapshot.state == ConnectionState.AUTHENTICATION_FAILED
                || currentSnapshot.state == ConnectionState.NOT_CONFIGURED) {
            return;
        }

        attemptGeneration.incrementAndGet();
        cancelReconnectTask();
        cancelSessionRotationTask();
        boolean hadChallenge = activeChallenge != null;
        if (hadChallenge) {
            cancelActiveChallenge("Wi-Fi connection lost");
            postAuthState(
                    RemoteAuthState.CONNECTION_LOST,
                    currentAuthSnapshot.selectedComputer,
                    null,
                    "Connection Lost",
                    "Wi-Fi disconnected during authentication.",
                    false
            );
        }
        wsClient.abortForNetworkLoss("Wi-Fi disconnected");

        updateConnection(
                ConnectionState.WAITING_FOR_NETWORK,
                currentSnapshot.serverBaseUrl,
                false,
                currentSnapshot.deviceRegistered,
                currentSnapshot.sessionAuthenticated,
                false,
                currentSnapshot.lastHealth,
                currentSnapshot.sessionExpiresAtUtc,
                currentSnapshot.lastSuccessfulConnectionMillis,
                "Wi-Fi disconnected. Waiting for Wi-Fi to reconnect automatically...",
                null,
                "Waiting for Wi-Fi"
        );
        recordActivity(
                ActivityLogItem.Category.INTERNET,
                ActivityLogItem.Outcome.WARNING,
                "Wi-Fi Disconnected",
                "Closed Local Wi-Fi relay cleanly and waiting for Wi-Fi to return.",
                null
        );
        if (!hadChallenge) {
            updateBaselineAuthState(trustedComputerStore.getAll());
        }
    }

    private void handleDefaultNetworkAvailableInternal(boolean switchedNetwork) {
        AppSettings settings = settingsRepository.load();
        if (settings.getConnectionProfile() != ConnectionProfile.PUBLIC_INTERNET) {
            return;
        }
        if (!canAutoRecoverState(settings)) {
            return;
        }
        if (wsClient.isAuthenticated()) {
            if (switchedNetwork) {
                long gen = attemptGeneration.incrementAndGet();
                reconnectAttempt.set(0);
                cancelReconnectTask();
                cancelSessionRotationTask();
                wsClient.abortForNetworkLoss("Network interface switched (Wi-Fi/Mobile Data)");
                recordActivity(
                        ActivityLogItem.Category.INTERNET,
                        ActivityLogItem.Outcome.INFO,
                        "Network Transition Detected",
                        "Network switched (Wi-Fi/Mobile Data) — re-establishing encrypted WSS relay.",
                        null
                );
                connectInternal(gen, true);
            }
            return;
        }
        if (wsClient.isConnected() && !switchedNetwork) {
            return;
        }
        long gen = attemptGeneration.incrementAndGet();
        reconnectAttempt.set(0);
        cancelReconnectTask();
        connectInternal(gen, currentSnapshot.lastSuccessfulConnectionMillis != null);
    }

    private void handleDefaultNetworkLostInternal() {
        AppSettings settings = settingsRepository.load();
        if (settings.getConnectionProfile() != ConnectionProfile.PUBLIC_INTERNET) {
            return;
        }
        if (networkMonitor.isAnyNetworkConnected()) {
            return;
        }
        if (userDisconnected
                || identityManager.isRevoked()
                || currentSnapshot.state == ConnectionState.MANUALLY_DISCONNECTED
                || currentSnapshot.state == ConnectionState.CERTIFICATE_TRUST_FAILED
                || currentSnapshot.state == ConnectionState.AUTHENTICATION_FAILED
                || currentSnapshot.state == ConnectionState.NOT_CONFIGURED) {
            return;
        }

        attemptGeneration.incrementAndGet();
        cancelReconnectTask();
        cancelSessionRotationTask();
        if (activeChallenge != null) {
            cancelActiveChallenge("Network connection lost");
            postAuthState(
                    RemoteAuthState.CONNECTION_LOST,
                    currentAuthSnapshot.selectedComputer,
                    null,
                    "Connection Lost",
                    "Network disconnected during authentication.",
                    false
            );
        }
        wsClient.abortForNetworkLoss("Network disconnected");

        updateConnection(
                ConnectionState.WAITING_FOR_NETWORK,
                currentSnapshot.serverBaseUrl,
                false,
                currentSnapshot.deviceRegistered,
                currentSnapshot.sessionAuthenticated,
                false,
                currentSnapshot.lastHealth,
                currentSnapshot.sessionExpiresAtUtc,
                currentSnapshot.lastSuccessfulConnectionMillis,
                "Network unavailable. Waiting for internet connection to reconnect automatically...",
                null,
                "Waiting for Network"
        );
        updateBaselineAuthState(trustedComputerStore.getAll());
    }

    private boolean canAutoRecoverState(@NonNull AppSettings settings) {
        if (shutdownRequested.get()
                || userDisconnected
                || settingsRepository.isManuallyDisconnected()
                || !settings.isAutoConnectEnabled()
                || identityManager.isRevoked()) {
            return false;
        }
        ConnectionState st = currentSnapshot.state;
        if (st == ConnectionState.DEVICE_REVOKED
                || st == ConnectionState.CERTIFICATE_TRUST_FAILED
                || st == ConnectionState.AUTHENTICATION_FAILED
                || st == ConnectionState.MANUALLY_DISCONNECTED) {
            return false;
        }
        ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
        if (!vr.isValid() || vr.getEndpoints() == null) {
            return false;
        }
        return identityManager.isRegisteredForServer(vr.getEndpoints().getNormalizedBaseUrl());
    }

    private boolean isRequiredNetworkAvailable(
            @NonNull AppSettings settings,
            @NonNull ServerUrlPolicy.ResolvedEndpoints ep
    ) {
        if (settings.getConnectionProfile() == ConnectionProfile.USB_DEVELOPMENT) {
            return true; // ADB reverse loopback operates over USB even with Wi-Fi off
        }
        if (settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI) {
            // Local Wi-Fi Mode only requires Wi-Fi transport (NO public internet required!)
            return networkMonitor.isWifiConnected();
        }
        return networkMonitor.isAnyNetworkConnected();
    }

    private void ensureAutoConnectIfEligibleInternal(@NonNull String triggerReason, boolean forceImmediate) {
        AppSettings settings = settingsRepository.load();
        if (!canAutoRecoverState(settings)) {
            return;
        }
        ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
        if (!vr.isValid() || vr.getEndpoints() == null) {
            return;
        }
        ServerUrlPolicy.ResolvedEndpoints ep = vr.getEndpoints();

        if (wsClient.isAuthenticated()) {
            syncAuthenticatedSnapshotIfStale(ep.getNormalizedBaseUrl());
            return;
        }
        if (wsClient.isConnected() && !forceImmediate) {
            return;
        }
        if (!isRequiredNetworkAvailable(settings, ep)) {
            String waitingLabel = settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI
                    ? "Waiting for Wi-Fi"
                    : "Waiting for Network";
            updateConnection(
                    ConnectionState.WAITING_FOR_NETWORK,
                    ep.getNormalizedBaseUrl(),
                    false,
                    true,
                    currentSnapshot.sessionAuthenticated,
                    false,
                    currentSnapshot.lastHealth,
                    currentSnapshot.sessionExpiresAtUtc,
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI
                            ? "Wi-Fi is unavailable. Will connect automatically when Wi-Fi connects."
                            : "Network unavailable. Will connect automatically when connectivity returns.",
                    null,
                    waitingLabel
            );
            return;
        }

        long gen = attemptGeneration.incrementAndGet();
        reconnectAttempt.set(0);
        cancelReconnectTask();
        if (forceImmediate) {
            wsClient.abortForNetworkLoss(triggerReason);
        }
        connectInternal(gen, currentSnapshot.lastSuccessfulConnectionMillis != null);
    }

    private static boolean isSessionValidForServer(@Nullable DeviceSession session, @NonNull String normalizedServerUrl) {
        if (session == null || session.isExpired(System.currentTimeMillis())) {
            return false;
        }
        String boundUrl = session.getServerUrl();
        return boundUrl != null && boundUrl.equalsIgnoreCase(normalizedServerUrl.trim());
    }

    private static boolean isTlsCertificateError(@Nullable Throwable error) {
        for (Throwable cur = error; cur != null; cur = cur.getCause()) {
            if (cur instanceof SSLException || cur instanceof CertPathValidatorException) {
                return true;
            }
        }
        return false;
    }

    @NonNull public LiveData<ConnectionSnapshot> getConnectionState() { return connectionLiveData; }
    @NonNull public LiveData<List<PairedComputer>> getPairedComputers() { return computersLiveData; }
    @NonNull public LiveData<RemoteAuthSnapshot> getRemoteAuthState() { return remoteAuthLiveData; }
    @NonNull public LiveData<List<ActivityLogItem>> getActivityHistory() { return activityLiveData; }
    @NonNull public LiveData<PendingBiometricSignRequest> getPendingBiometricSignRequest() { return biometricRequestLiveData; }
    @NonNull public LiveData<String> getPairingFeedback() { return pairingFeedbackLiveData; }
    @NonNull public LiveData<List<DiscoveredLocalServer>> getDiscoveredLocalServers() { return discoveredLocalServersLiveData; }
    @NonNull public LiveData<String> getDiscoveryStatus() { return discoveryStatusLiveData; }

    @NonNull public ConnectionSnapshot getCurrentConnectionSnapshot() { return currentSnapshot; }
    @NonNull public RemoteAuthSnapshot getCurrentRemoteAuthSnapshot() { return currentAuthSnapshot; }
    @NonNull public AndroidBiometricCryptoProvider getCryptoProvider() { return cryptoProvider; }
    @NonNull public DeviceIdentityManager getIdentityManager() { return identityManager; }
    @NonNull public SettingsRepository getSettingsRepository() { return settingsRepository; }
    @NonNull public TrustedComputerStore getTrustedComputerStore() { return trustedComputerStore; }
    @NonNull public TrustedLocalServerStore getTrustedLocalServerStore() { return trustedLocalServerStore; }

    /**
     * Returns a truthful, user-facing description of the active transport encryption and trust model.
     */
    @NonNull
    public String getConnectionSecuritySummary() {
        ConnectionSnapshot snap = currentSnapshot;
        AppSettings settings = settingsRepository.load();
        if (!snap.webSocketAuthenticated) {
            if (snap.state == ConnectionState.CERTIFICATE_TRUST_FAILED) {
                return "Blocked (TLS Certificate / SPKI Pin Mismatch)";
            }
            return "Disconnected (" + snap.state.getDisplayLabel() + ")";
        }
        if (settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI) {
            TrustedLocalServerIdentity pinned = trustedLocalServerStore.load();
            return pinned != null
                    ? "Encrypted Local Wi-Fi (HTTPS/WSS · SPKI Pin Verified)"
                    : "Local Wi-Fi (Unpinned)";
        }
        if (settings.getConnectionProfile() == ConnectionProfile.USB_DEVELOPMENT
                && settings.isAllowDebugLoopbackHttp()) {
            return "Debug USB Loopback (ADB Reverse · Dev Only)";
        }
        return "Encrypted Public Internet (HTTPS/WSS · OS CA Validated)";
    }

    /**
     * Resolves a strict pinned local TLS bundle ONLY when Local Wi-Fi Mode is active, the host
     * is a private RFC 1918 LAN or loopback address, and the user has explicitly enrolled a
     * trusted local server certificate. Returns null in Public Internet / USB modes so standard
     * OS CA validation is never altered.
     */
    @Nullable
    private PinnedLocalTlsSupport.PinnedTlsBundle resolvePinnedLocalTlsForHost(@NonNull String host) {
        AppSettings settings = settingsRepository.load();
        if (settings.getConnectionProfile() != ConnectionProfile.LOCAL_WIFI) {
            return null;
        }
        if (!ServerUrlPolicy.isPrivateLanOrLoopbackHost(host)) {
            return null;
        }
        TrustedLocalServerIdentity pinned = trustedLocalServerStore.load();
        if (pinned == null) {
            return null;
        }
        try {
            SocketFactory wifiSocketFactory = networkMonitor.getWifiSocketFactoryForHost(host);
            return PinnedLocalTlsSupport.createPinnedTlsBundle(pinned, wifiSocketFactory);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Explicitly enrolls a scanned Local Wi-Fi QR server certificate trust record, migrates
     * settings to {@link ConnectionProfile#LOCAL_WIFI}, preserves all Android Keystore biometric
     * and identity keys and paired computers, clears stale session tokens, and tests connectivity.
     */
    public void enrollLocalWifiServer(@NonNull LocalWifiQrData qr, boolean explicitReplacementApproved) {
        networkExecutor.execute(() -> {
            TrustedLocalServerIdentity prevPinned = trustedLocalServerStore.load();
            TrustedLocalServerIdentity identity = qr.toTrustedIdentity(System.currentTimeMillis());
            if (explicitReplacementApproved) {
                trustedLocalServerStore.replaceWithExplicitUserApproval(identity);
            } else {
                trustedLocalServerStore.enrollInitialOrSameServer(identity);
            }

            boolean serverIdentityReplaced = explicitReplacementApproved
                    || (prevPinned != null
                    && (!prevPinned.getServerId().equals(identity.getServerId())
                    || !prevPinned.getSpkiPinSha256().equalsIgnoreCase(identity.getSpkiPinSha256())));

            AppSettings prev = settingsRepository.load();
            String effectiveOwnerKey = (qr.getOwnerKey() != null && !qr.getOwnerKey().isEmpty()
                    && "owner_phonekey".equals(prev.getOwnerKey()))
                    ? qr.getOwnerKey()
                    : prev.getOwnerKey();

            AppSettings next = new AppSettings(
                    qr.getHttpsBaseUrl(),
                    effectiveOwnerKey,
                    prev.getOwnerDisplayName(),
                    prev.isAutoReconnectEnabled(),
                    prev.getConnectionTimeoutSeconds(),
                    prev.isNotificationsEnabled(),
                    false,
                    prev.isForegroundRelayServiceEnabled(),
                    ConnectionProfile.LOCAL_WIFI,
                    prev.isAutoConnectEnabled()
            );

            boolean urlChanged = !prev.getServerBaseUrl().equalsIgnoreCase(next.getServerBaseUrl());
            recordActivity(
                    ActivityLogItem.Category.SECURITY,
                    ActivityLogItem.Outcome.SUCCESS,
                    "Local Wi-Fi Server Certificate Pinned",
                    "Explicitly pinned '" + qr.getComputerName() + "' (" + qr.getServerId()
                            + ") at " + qr.getHttpsBaseUrl() + " (SPKI: " + qr.getSpkiPinSha256() + ").",
                    qr.getComputerName()
            );

            applyServerConfigurationChange(
                    next,
                    urlChanged
                            || prev.getConnectionProfile() != ConnectionProfile.LOCAL_WIFI
                            || serverIdentityReplaced
            );
        });
    }

    /**
     * Updates the Local Wi-Fi server address when an already-pinned PC receives a new DHCP LAN IP.
     * Security invariant: NEVER alters the pinned SPKI hash; the TLS handshake still verifies
     * the pinned ECDSA P-256 server identity before sending any session credentials.
     */
    public void applyDiscoveredPinnedIpUpdate(@NonNull DiscoveredLocalServer discovered) {
        if (!discovered.isTrustedPinned()) {
            return;
        }
        networkExecutor.execute(() -> {
            if (!trustedLocalServerStore.updateLastKnownBaseUrlForPinnedServer(
                    discovered.getServerId(), discovered.getHttpsBaseUrl())) {
                return;
            }
            AppSettings prev = settingsRepository.load();
            AppSettings next = new AppSettings(
                    discovered.getHttpsBaseUrl(),
                    prev.getOwnerKey(),
                    prev.getOwnerDisplayName(),
                    prev.isAutoReconnectEnabled(),
                    prev.getConnectionTimeoutSeconds(),
                    prev.isNotificationsEnabled(),
                    false,
                    prev.isForegroundRelayServiceEnabled(),
                    ConnectionProfile.LOCAL_WIFI,
                    prev.isAutoConnectEnabled()
            );
            // Same pinned SPKI server at a new DHCP LAN IP: preserve existing registration & auto-connect!
            settingsRepository.save(next);
            identityManager.updateRegisteredServerUrlForSamePinnedServer(next.getServerBaseUrl());
            userDisconnected = false;
            settingsRepository.setManuallyDisconnected(false);
            sessionReauthPromptCancelledByUser = false;
            cancelReconnectTask();
            cancelSessionRotationTask();
            long gen = attemptGeneration.incrementAndGet();
            wsClient.disconnect("Pinned Local Wi-Fi server moved to new LAN IP");

            recordActivity(
                    ActivityLogItem.Category.INTERNET,
                    ActivityLogItem.Outcome.INFO,
                    "Local Wi-Fi IP Updated (Pinned Server)",
                    "Updated LAN address for pinned server '" + discovered.getComputerName()
                            + "' to " + discovered.getHttpsBaseUrl() + ". Registration and SPKI pin preserved.",
                    discovered.getComputerName()
            );
            connectInternal(gen, true);
        });
    }

    public void clearTrustedLocalServer() {
        clearTrustedLocalServer(null);
    }

    public void clearTrustedLocalServer(@Nullable Runnable onComplete) {
        networkExecutor.execute(() -> {
            try {
                trustedLocalServerStore.clear();
                AppSettings settings = settingsRepository.load();
                if (settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI) {
                    attemptGeneration.incrementAndGet();
                    cancelReconnectTask();
                    cancelSessionRotationTask();
                    wsClient.disconnect("Pinned Local Wi-Fi certificate cleared");
                    stopRelayServiceIfAvailable();
                    updateConnection(
                            ConnectionState.DISCONNECTED,
                            currentSnapshot.serverBaseUrl,
                            false,
                            currentSnapshot.deviceRegistered,
                            currentSnapshot.sessionAuthenticated,
                            false,
                            null,
                            currentSnapshot.sessionExpiresAtUtc,
                            currentSnapshot.lastSuccessfulConnectionMillis,
                            "Pinned Local Wi-Fi certificate cleared. Scan Local Wi-Fi QR on Windows to re-enroll.",
                            null
                    );
                }
                recordActivity(
                        ActivityLogItem.Category.SECURITY,
                        ActivityLogItem.Outcome.WARNING,
                        "Pinned Local Server Cleared",
                        "Removed pinned Local Wi-Fi server certificate trust record.",
                        null
                );
            } finally {
                if (onComplete != null) {
                    onComplete.run();
                }
            }
        });
    }

    public void discoverLocalWifiServers() {
        discoveryStatusLiveData.postValue("Scanning local Wi-Fi network (mDNS + LAN UDP)...");
        networkExecutor.execute(() -> {
            TrustedLocalServerIdentity pinned = trustedLocalServerStore.load();
            List<DiscoveredLocalServer> found = discoveryProvider.discover(pinned, 2500);
            discoveredLocalServersLiveData.postValue(found);
            if (found.isEmpty()) {
                discoveryStatusLiveData.postValue(
                        "No PhoneKey PCs discovered on this Wi-Fi network. Confirm scripts/start-phonekey-wifi.ps1 is running and Windows Firewall allows Private LAN ports 8443/TCP & 45843/UDP, or scan the QR code / enter IP manually."
                );
            } else {
                discoveryStatusLiveData.postValue(
                        "Found " + found.size() + " PhoneKey PC(s) on local Wi-Fi. Discovery is unauthenticated; TLS pin verification is enforced on connect."
                );
            }
        });
    }

    public void setAppInForeground(boolean foreground) {
        this.appInForeground = foreground;
        if (foreground) {
            notificationHelper.cancelAuthNotification();
            notificationHelper.cancelSessionExpiredNotification();
            // If an unexpired challenge arrived while backgrounded, surface biometric prompt now
            AuthChallenge pending = activeChallenge;
            if (pending != null && !pending.isExpired(System.currentTimeMillis())
                    && currentAuthSnapshot.state == RemoteAuthState.FINGERPRINT_REQUIRED
                    && biometricRequestLiveData.getValue() == null) {
                emitChallengeSignRequest(pending);
            }

            networkExecutor.execute(this::recoverConnectionOnForegroundResume);
        }
    }

    private void recoverConnectionOnForegroundResume() {
        if (shutdownRequested.get() || userDisconnected || identityManager.isRevoked()) {
            return;
        }
        AppSettings settings = settingsRepository.load();
        if (currentSnapshot.state == ConnectionState.SESSION_EXPIRED) {
            if (!sessionReauthPromptCancelledByUser && biometricRequestLiveData.getValue() == null) {
                ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
                if (vr.isValid() && vr.getEndpoints() != null
                        && isRequiredNetworkAvailable(settings, vr.getEndpoints())) {
                    beginSessionReauthenticationInternal(settings, vr.getEndpoints());
                }
            }
            return;
        }
        if (wsClient.isAuthenticated()) {
            // Verify liveness quickly after Android Doze / screen-off pause
            long idleMs = System.currentTimeMillis() - wsClient.getLastActivityUtcMillis();
            if (idleMs > 30_000L && !wsClient.sendImmediateHeartbeat()) {
                long gen = attemptGeneration.incrementAndGet();
                reconnectAttempt.set(0);
                cancelReconnectTask();
                wsClient.abortForNetworkLoss("Stale socket detected on foreground resume");
                connectInternal(gen, true);
            }
            return;
        }
        if (canAutoRecoverState(settings)) {
            ConnectionState st = currentSnapshot.state;
            PendingBiometricSignRequest activePrompt = biometricRequestLiveData.getValue();
            if (activePrompt != null && System.currentTimeMillis() >= activePrompt.expiresAtUtcMillis) {
                biometricRequestLiveData.postValue(null);
                activePrompt = null;
            }
            boolean strandedAuth = (st == ConnectionState.AUTHENTICATING || st == ConnectionState.REGISTERING)
                    && activePrompt == null
                    && !wsClient.isAuthenticated();
            if (strandedAuth) {
                ensureAutoConnectIfEligibleInternal("Recovering stale auth state on foreground resume", false);
            } else if (st != ConnectionState.CONNECTING
                    && st != ConnectionState.AUTHENTICATING
                    && st != ConnectionState.REGISTERING
                    && st != ConnectionState.DISCOVERING_SERVER) {
                ensureAutoConnectIfEligibleInternal("App returned to foreground", false);
            }
        }
    }

    public void clearPairingFeedback() {
        pairingFeedbackLiveData.postValue(null);
    }

    public void selectComputer(@NonNull String deviceId) {
        trustedComputerStore.setSelectedComputerId(deviceId);
        List<PairedComputer> list = computersLiveData.getValue();
        updateBaselineAuthState(list != null ? list : trustedComputerStore.getAll());
    }

    public void recordLocalBiometricActivity(boolean success, @NonNull String title, @NonNull String detail) {
        recordActivity(
                ActivityLogItem.Category.BIOMETRIC,
                success ? ActivityLogItem.Outcome.SUCCESS : ActivityLogItem.Outcome.WARNING,
                title,
                detail,
                null
        );
    }

    public void clearActivityHistory() {
        activityHistory.clear();
        activityLiveData.postValue(activityHistory.getAll());
    }

    // -------------------------------------------------------------------------
    // Server Health, Registration, Session Login & WebSocket Connection
    // -------------------------------------------------------------------------

    public void testServerConnection() {
        networkExecutor.execute(() -> {
            AppSettings settings = settingsRepository.load();
            ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
            if (!vr.isValid() || vr.getEndpoints() == null) {
                updateConnection(
                        settings.getServerBaseUrl().isEmpty() ? ConnectionState.NOT_CONFIGURED : ConnectionState.CONNECTION_ERROR,
                        settings.getServerBaseUrl(), false, currentSnapshot.deviceRegistered,
                        currentSnapshot.sessionAuthenticated, currentSnapshot.webSocketAuthenticated,
                        null, currentSnapshot.sessionExpiresAtUtc, currentSnapshot.lastSuccessfulConnectionMillis,
                        vr.getErrorMessage() != null ? vr.getErrorMessage() : "Invalid server URL.",
                        vr.getErrorMessage()
                );
                return;
            }

            ServerUrlPolicy.ResolvedEndpoints ep = vr.getEndpoints();
            try {
                ServerHealthStatus health = apiClient.getHealth(ep.getApiBaseUrl(), settings.getConnectionTimeoutSeconds());
                boolean reg = identityManager.isRegisteredForServer(ep.getNormalizedBaseUrl());

                if (!health.isHealthy()) {
                    String err = "Server degraded (status=" + health.getStatus() + ", db=" + health.getDatabase() + ").";
                    updateConnection(ConnectionState.SERVER_UNAVAILABLE, ep.getNormalizedBaseUrl(), false, reg,
                            currentSnapshot.sessionAuthenticated, currentSnapshot.webSocketAuthenticated,
                            health, currentSnapshot.sessionExpiresAtUtc, currentSnapshot.lastSuccessfulConnectionMillis,
                            err, err);
                    return;
                }

                if (!health.isProtocolCompatible()) {
                    String err = "Incompatible server protocol v" + health.getProtocolVersion()
                            + " (Android requires v" + ProtocolConstants.CURRENT_PROTOCOL_VERSION + ").";
                    updateConnection(ConnectionState.CONNECTION_ERROR, ep.getNormalizedBaseUrl(), true, reg,
                            currentSnapshot.sessionAuthenticated, currentSnapshot.webSocketAuthenticated,
                            health, currentSnapshot.sessionExpiresAtUtc, currentSnapshot.lastSuccessfulConnectionMillis,
                            err, err);
                    return;
                }

                boolean sameConnectedServer = wsClient.isAuthenticated()
                        && currentSnapshot.serverBaseUrl.equalsIgnoreCase(ep.getNormalizedBaseUrl());
                ConnectionState next = sameConnectedServer
                        ? ConnectionState.CONNECTED_AND_AUTHENTICATED
                        : (identityManager.isRevoked() ? ConnectionState.DEVICE_REVOKED : ConnectionState.SERVER_CONNECTED);

                updateConnection(next, ep.getNormalizedBaseUrl(), true, reg,
                        sameConnectedServer && currentSnapshot.sessionAuthenticated, sameConnectedServer,
                        health, sameConnectedServer ? currentSnapshot.sessionExpiresAtUtc : null,
                        currentSnapshot.lastSuccessfulConnectionMillis,
                        "Server online (v" + health.getVersion() + ", DB: " + health.getDatabase()
                                + "/" + health.getDatabaseProvider() + ").",
                        null);

                recordActivity(ActivityLogItem.Category.INTERNET, ActivityLogItem.Outcome.SUCCESS,
                        "Server Health Verified",
                        "Connected to " + ep.getNormalizedBaseUrl() + " (db=" + health.getDatabase()
                                + ", protocol=v" + health.getProtocolVersion() + ").",
                        null);
            } catch (Exception e) {
                boolean tlsError = isTlsCertificateError(e);
                String msg = tlsError
                        ? "TLS certificate validation failed for " + ep.getNormalizedBaseUrl() + ": " + safeMsg(e)
                        : "Server unavailable at " + ep.getNormalizedBaseUrl() + ": " + safeMsg(e);
                if (BuildConfig.DEBUG) {
                    Log.w("PhoneKeyNet", "Health check failed (" + e.getClass().getSimpleName() + "): " + safeMsg(e));
                }
                updateConnection(
                        tlsError
                                ? ConnectionState.CERTIFICATE_TRUST_FAILED
                                : (wsClient.isAuthenticated() ? currentSnapshot.state : ConnectionState.SERVER_UNAVAILABLE),
                        ep.getNormalizedBaseUrl(), false,
                        identityManager.isRegisteredForServer(ep.getNormalizedBaseUrl()),
                        currentSnapshot.sessionAuthenticated, wsClient.isAuthenticated(),
                        null, currentSnapshot.sessionExpiresAtUtc, currentSnapshot.lastSuccessfulConnectionMillis,
                        tlsError
                                ? "TLS certificate or pin validation failed (connection blocked)."
                                : "Unable to reach PhoneKey server.",
                        msg
                );
            }
        });
    }

    /**
     * Initiates legitimate Android device registration using Android Keystore ECDSA P-256
     * Proof-of-Possession verified via foreground BiometricPrompt CryptoObject.
     */
    public void beginDeviceRegistration() {
        networkExecutor.execute(() -> {
            AppSettings settings = settingsRepository.load();
            ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
            if (!vr.isValid() || vr.getEndpoints() == null) {
                updateConnection(ConnectionState.CONNECTION_ERROR, settings.getServerBaseUrl(), false, false,
                        false, false, null, null, currentSnapshot.lastSuccessfulConnectionMillis,
                        vr.getErrorMessage() != null ? vr.getErrorMessage() : "Invalid URL", vr.getErrorMessage());
                return;
            }
            ServerUrlPolicy.ResolvedEndpoints ep = vr.getEndpoints();

            try {
                // 1. Verify server is reachable & protocol-compatible first
                ServerHealthStatus health = apiClient.getHealth(ep.getApiBaseUrl(), settings.getConnectionTimeoutSeconds());
                if (!health.isHealthy() || !health.isProtocolCompatible()) {
                    throw new IllegalStateException("Backend server is unhealthy or protocol incompatible.");
                }

                // 2. Provision BOTH Android Keystore EC P-256 keys (biometric auth + transport identity)
                keyManager.ensureBiometricAuthKeyExists();
                keyManager.ensureDeviceIdentityKeyExists();

                String deviceId = identityManager.getOrCreateDeviceId();
                String fingerprint = keyManager.getPublicKeyFingerprint(AndroidKeystoreKeyManager.ALIAS_BIOMETRIC_AUTH);
                String timestampIso = IsoTimestampParser.formatUtcIso(System.currentTimeMillis());
                byte[] nonceBytes = new byte[ProtocolConstants.MIN_NONCE_BYTES];
                secureRandom.nextBytes(nonceBytes);
                String nonceBase64 = Base64Compat.encode(nonceBytes);

                byte[] popPayload = ProofOfPossessionCodec.encodeRegistrationPayload(
                        settings.getOwnerKey(),
                        deviceId,
                        "ANDROID",
                        fingerprint,
                        timestampIso,
                        nonceBase64
                );

                updateConnection(ConnectionState.REGISTERING, ep.getNormalizedBaseUrl(), true, false,
                        false, false, health, null, currentSnapshot.lastSuccessfulConnectionMillis,
                        "Touch fingerprint sensor to sign Proof-of-Possession registration.", null);

                biometricRequestLiveData.postValue(new PendingBiometricSignRequest(
                        wsClient.generateCorrelationId("reg"),
                        PendingBiometricSignRequest.OperationType.DEVICE_REGISTER,
                        "Register PhoneKey Device",
                        "Proof-of-Possession Key Verification",
                        "Verify your fingerprint to authorize registering " + DeviceUtils.getDeviceDisplayName()
                                + " (" + deviceId + ") with " + ep.getNormalizedBaseUrl() + ".",
                        popPayload,
                        null,
                        null,
                        timestampIso,
                        nonceBase64,
                        null,
                        System.currentTimeMillis() + 120_000L
                ));
            } catch (Exception e) {
                String msg = "Registration preparation failed: " + safeMsg(e);
                updateConnection(ConnectionState.CONNECTION_ERROR, ep.getNormalizedBaseUrl(),
                        currentSnapshot.serverReachable, false, false, false,
                        currentSnapshot.lastHealth, null, currentSnapshot.lastSuccessfulConnectionMillis,
                        msg, msg);
            }
        });
    }

    /**
     * Initiates fresh Proof-of-Possession session authentication (when session expired or missing).
     */
    public void beginSessionReauthentication() {
        sessionReauthPromptCancelledByUser = false;
        networkExecutor.execute(() -> {
            AppSettings settings = settingsRepository.load();
            ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
            if (!vr.isValid() || vr.getEndpoints() == null) {
                return;
            }
            beginSessionReauthenticationInternal(settings, vr.getEndpoints());
        });
    }

    private void beginSessionReauthenticationInternal(
            @NonNull AppSettings settings,
            @NonNull ServerUrlPolicy.ResolvedEndpoints ep
    ) {
        try {
            String deviceId = identityManager.getOrCreateDeviceId();
            updateConnection(ConnectionState.AUTHENTICATING, ep.getNormalizedBaseUrl(), true, true,
                    false, false, currentSnapshot.lastHealth, null, currentSnapshot.lastSuccessfulConnectionMillis,
                    "Requesting session login challenge...", null);

            PhoneKeyApiClient.SessionChallengeResult ch = apiClient.requestSessionLoginChallenge(
                    ep.getApiBaseUrl(),
                    deviceId,
                    settings.getConnectionTimeoutSeconds()
            );

            byte[] popPayload = ProofOfPossessionCodec.encodeSessionLoginPayload(
                    deviceId,
                    ch.nonceId,
                    ch.nonceBase64
            );

            long expMs = IsoTimestampParser.parseToEpochMillis(ch.expiresAtUtc);
            updateConnection(ConnectionState.AUTHENTICATING, ep.getNormalizedBaseUrl(), true, true,
                    currentSnapshot.sessionAuthenticated, wsClient.isAuthenticated(),
                    currentSnapshot.lastHealth, currentSnapshot.sessionExpiresAtUtc,
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    "Touch fingerprint sensor to authenticate session.", null);
            biometricRequestLiveData.postValue(new PendingBiometricSignRequest(
                    wsClient.generateCorrelationId("lgn"),
                    PendingBiometricSignRequest.OperationType.SESSION_LOGIN,
                    "Authenticate PhoneKey Session",
                    "Proof-of-Possession Session Login",
                    "Verify your fingerprint to establish a fresh short-lived backend session.",
                    popPayload,
                    null,
                    null,
                    null,
                    null,
                    ch.nonceId,
                    expMs
            ));
        } catch (BackendApiException apiEx) {
            handleApiAuthError(apiEx, ep.getNormalizedBaseUrl());
        } catch (Exception e) {
            boolean tlsError = isTlsCertificateError(e);
            String msg = "Session login challenge failed: " + safeMsg(e);
            updateConnection(tlsError ? ConnectionState.CERTIFICATE_TRUST_FAILED : ConnectionState.CONNECTION_ERROR,
                    ep.getNormalizedBaseUrl(),
                    !tlsError && currentSnapshot.serverReachable, currentSnapshot.deviceRegistered,
                    false, false, currentSnapshot.lastHealth, null,
                    currentSnapshot.lastSuccessfulConnectionMillis, msg, msg);
        }
    }

    /**
     * Establishes an authenticated WebSocket connection using the stored (or rotated) short-lived
     * session token without requiring fingerprint prompts for routine connections or heartbeats.
     */
    public void connect() {
        userDisconnected = false;
        settingsRepository.setManuallyDisconnected(false);
        sessionReauthPromptCancelledByUser = false;
        long gen = attemptGeneration.incrementAndGet();
        reconnectAttempt.set(0);
        cancelReconnectTask();
        networkExecutor.execute(() -> {
            if (gen != attemptGeneration.get() || shutdownRequested.get()) {
                return;
            }
            if (wsClient.isAuthenticated()) {
                syncAuthenticatedSnapshotIfStale(null);
                return;
            }
            connectInternal(gen, false);
        });
    }

    public void disconnect() {
        userDisconnected = true;
        settingsRepository.setManuallyDisconnected(true);
        attemptGeneration.incrementAndGet();
        cancelReconnectTask();
        cancelSessionRotationTask();
        cancelActiveChallenge("Disconnected by user");
        wsClient.disconnect("Disconnected by Android user");
        stopRelayServiceIfAvailable();

        updateConnection(ConnectionState.MANUALLY_DISCONNECTED, currentSnapshot.serverBaseUrl,
                currentSnapshot.serverReachable, currentSnapshot.deviceRegistered,
                currentSnapshot.sessionAuthenticated, false,
                currentSnapshot.lastHealth, currentSnapshot.sessionExpiresAtUtc,
                currentSnapshot.lastSuccessfulConnectionMillis,
                "Manually disconnected. Automatic reconnection is paused until you tap Connect or re-enable Auto Connect.",
                null,
                "Paused (Manual Disconnect)");

        recordActivity(ActivityLogItem.Category.INTERNET, ActivityLogItem.Outcome.INFO,
                "Manually Disconnected", "User disconnected cleanly; automatic reconnection paused.", null);
        updateBaselineAuthState(trustedComputerStore.getAll());
    }

    private void connectInternal(long gen, boolean isReconnect) {
        if (gen != attemptGeneration.get() || shutdownRequested.get() || userDisconnected) {
            return;
        }
        AppSettings settings = settingsRepository.load();
        ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
        if (!vr.isValid() || vr.getEndpoints() == null) {
            updateConnection(
                    settings.getServerBaseUrl().isEmpty() ? ConnectionState.NOT_CONFIGURED : ConnectionState.CONNECTION_ERROR,
                    settings.getServerBaseUrl(), false, false, false, false, null, null,
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    vr.getErrorMessage() != null ? vr.getErrorMessage() : "Server address not configured.",
                    vr.getErrorMessage()
            );
            return;
        }

        ServerUrlPolicy.ResolvedEndpoints ep = vr.getEndpoints();

        if (identityManager.isRevoked()) {
            stopRelayServiceIfAvailable();
            updateConnection(ConnectionState.DEVICE_REVOKED, ep.getNormalizedBaseUrl(), false, true,
                    false, false, null, null, currentSnapshot.lastSuccessfulConnectionMillis,
                    "This Android device has been revoked. Reset keys in Settings to re-enroll.",
                    "DEVICE_REVOKED");
            return;
        }

        if (!isRequiredNetworkAvailable(settings, ep)) {
            String waitingLabel = settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI
                    ? "Waiting for Wi-Fi"
                    : "Waiting for Network";
            updateConnection(
                    ConnectionState.WAITING_FOR_NETWORK,
                    ep.getNormalizedBaseUrl(),
                    false,
                    identityManager.isRegisteredForServer(ep.getNormalizedBaseUrl()),
                    currentSnapshot.sessionAuthenticated,
                    false,
                    currentSnapshot.lastHealth,
                    currentSnapshot.sessionExpiresAtUtc,
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI
                            ? "Wi-Fi is unavailable. Will connect automatically when Wi-Fi connects."
                            : "Network unavailable. Will connect automatically when connectivity returns.",
                    null,
                    waitingLabel
            );
            return;
        }

        if (wsClient.isAuthenticated()) {
            syncAuthenticatedSnapshotIfStale(ep.getNormalizedBaseUrl());
            return;
        }

        updateConnection(isReconnect ? ConnectionState.RECONNECTING : ConnectionState.CONNECTING,
                ep.getNormalizedBaseUrl(), currentSnapshot.serverReachable,
                identityManager.isRegisteredForServer(ep.getNormalizedBaseUrl()),
                currentSnapshot.sessionAuthenticated, false,
                currentSnapshot.lastHealth, currentSnapshot.sessionExpiresAtUtc,
                currentSnapshot.lastSuccessfulConnectionMillis,
                isReconnect ? "Reconnecting to " + ep.getNormalizedBaseUrl() + "..." : "Connecting to " + ep.getNormalizedBaseUrl() + "...",
                null,
                isReconnect ? "Reconnecting..." : "Connecting...");

        try {
            ServerHealthStatus health;
            try {
                health = apiClient.getHealth(ep.getApiBaseUrl(), settings.getConnectionTimeoutSeconds());
            } catch (Exception firstError) {
                if (gen != attemptGeneration.get() || shutdownRequested.get() || userDisconnected) {
                    return;
                }
                if (isTlsCertificateError(firstError)) {
                    throw firstError;
                }
                // In Local Wi-Fi Mode, attempt secure automatic PC IP rediscovery when configured IP is unreachable
                RediscoveryResult rediscovered = trySecureLocalWifiRediscovery(gen, settings, ep);
                if (rediscovered != null) {
                    ep = rediscovered.endpoints;
                    health = rediscovered.health;
                    settings = settingsRepository.load();
                } else {
                    throw firstError;
                }
            }

            if (gen != attemptGeneration.get() || shutdownRequested.get() || userDisconnected) {
                return;
            }

            if (!health.isHealthy()) {
                String msg = "Backend health degraded (" + health.getStatus() + ").";
                updateConnection(ConnectionState.SERVER_UNAVAILABLE, ep.getNormalizedBaseUrl(), false,
                        identityManager.isRegisteredForServer(ep.getNormalizedBaseUrl()),
                        false, false, health, null, currentSnapshot.lastSuccessfulConnectionMillis, msg, msg);
                if (shouldAutoReconnect(settings)) {
                    scheduleReconnectIfAllowed(gen, msg);
                }
                return;
            }
            if (!health.isProtocolCompatible()) {
                String msg = "Server protocol v" + health.getProtocolVersion() + " is incompatible with Android client v1.";
                updateConnection(ConnectionState.CONNECTION_ERROR, ep.getNormalizedBaseUrl(), true,
                        identityManager.isRegisteredForServer(ep.getNormalizedBaseUrl()),
                        false, false, health, null, currentSnapshot.lastSuccessfulConnectionMillis, msg, msg);
                return;
            }

            if (!identityManager.isRegisteredForServer(ep.getNormalizedBaseUrl())) {
                updateConnection(ConnectionState.REGISTRATION_REQUIRED, ep.getNormalizedBaseUrl(), true, false,
                        false, false, health, null, currentSnapshot.lastSuccessfulConnectionMillis,
                        "Server reachable. Tap 'Register Device' to register this Android smartphone.", null);
                updateBaselineAuthState(trustedComputerStore.getAll());
                return;
            }

            DeviceSession session = sessionStore.load();
            long now = System.currentTimeMillis();
            if (session == null || session.getServerUrl() == null
                    || !session.getServerUrl().equalsIgnoreCase(ep.getNormalizedBaseUrl())
                    || session.isExpired(now)) {
                handleExpiredSessionState(settings, ep, health,
                        session != null
                                ? "Session expired. Fingerprint verification is required to resume automatic connection."
                                : "Session authentication required. Touch fingerprint sensor to establish session.");
                return;
            }

            // Proactive fingerprint-free session rotation when within 8 minutes of expiry
            if (session.shouldRotate(now, 8 * 60_000L)) {
                try {
                    session = apiClient.rotateSession(
                            ep.getApiBaseUrl(),
                            ep.getNormalizedBaseUrl(),
                            session.getSessionToken(),
                            settings.getConnectionTimeoutSeconds()
                    );
                    sessionStore.save(session);
                } catch (BackendApiException rotateEx) {
                    if (rotateEx.getHttpStatusCode() == 401) {
                        sessionStore.clear();
                        handleExpiredSessionState(settings, ep, health,
                                "Session expired during renewal. Fingerprint verification is required to reconnect.");
                        return;
                    }
                    if ("DEVICE_REVOKED".equals(rotateEx.getErrorCode())) {
                        onAuthenticationRejected("DEVICE_REVOKED", rotateEx.getServerMessage());
                        return;
                    }
                    if (rotateEx.getHttpStatusCode() == 404 && "DEVICE_NOT_FOUND".equals(rotateEx.getErrorCode())) {
                        handleDeviceNotFoundOnTrustedServer(ep.getNormalizedBaseUrl(), rotateEx.getServerMessage());
                        return;
                    }
                    if (isPermanentAuthFailureCode(rotateEx.getErrorCode())) {
                        onAuthenticationRejected(rotateEx.getErrorCode(), rotateEx.getServerMessage());
                        return;
                    }
                }
            }

            if (gen != attemptGeneration.get() || shutdownRequested.get() || userDisconnected) {
                return;
            }

            updateConnection(ConnectionState.AUTHENTICATING, ep.getNormalizedBaseUrl(), true, true,
                    true, false, health, session.getExpiresAtUtcIso(),
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    "Opening authenticated WebSocket to " + ep.getWebSocketUrl() + "...",
                    null,
                    "Authenticating...");

            wsClient.connect(ep.getWebSocketUrl(), session.getSessionToken(), settings.getConnectionTimeoutSeconds());
        } catch (Exception e) {
            if (gen != attemptGeneration.get() || shutdownRequested.get() || userDisconnected) {
                return;
            }
            boolean tlsError = isTlsCertificateError(e);
            if (tlsError) {
                cancelReconnectTask();
                stopRelayServiceIfAvailable();
                String msg = "TLS certificate or SPKI pin validation failed for " + ep.getNormalizedBaseUrl() + ": " + safeMsg(e);
                updateConnection(
                        ConnectionState.CERTIFICATE_TRUST_FAILED,
                        ep.getNormalizedBaseUrl(),
                        false,
                        identityManager.isRegisteredForServer(ep.getNormalizedBaseUrl()),
                        currentSnapshot.sessionAuthenticated,
                        false,
                        null,
                        currentSnapshot.sessionExpiresAtUtc,
                        currentSnapshot.lastSuccessfulConnectionMillis,
                        "Certificate trust verification failed. Connection blocked; automatic retry halted.",
                        msg,
                        "Blocked (Certificate Pin Mismatch)"
                );
                recordActivity(
                        ActivityLogItem.Category.SECURITY,
                        ActivityLogItem.Outcome.FAILURE,
                        "Certificate Trust Failed",
                        msg,
                        null
                );
                return;
            }

            if (!isRequiredNetworkAvailable(settings, ep)) {
                updateConnection(
                        ConnectionState.WAITING_FOR_NETWORK,
                        ep.getNormalizedBaseUrl(),
                        false,
                        identityManager.isRegisteredForServer(ep.getNormalizedBaseUrl()),
                        currentSnapshot.sessionAuthenticated,
                        false,
                        null,
                        currentSnapshot.sessionExpiresAtUtc,
                        currentSnapshot.lastSuccessfulConnectionMillis,
                        settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI
                                ? "Wi-Fi disconnected. Waiting for Wi-Fi to reconnect automatically..."
                                : "Network unavailable. Waiting for network to reconnect automatically...",
                        null,
                        settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI
                                ? "Waiting for Wi-Fi"
                                : "Waiting for Network"
                );
                return;
            }

            String msg = "Unable to connect to " + ep.getNormalizedBaseUrl() + ": " + safeMsg(e);
            updateConnection(
                    ConnectionState.SERVER_UNAVAILABLE,
                    ep.getNormalizedBaseUrl(),
                    false,
                    identityManager.isRegisteredForServer(ep.getNormalizedBaseUrl()),
                    currentSnapshot.sessionAuthenticated,
                    false,
                    null,
                    currentSnapshot.sessionExpiresAtUtc,
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    "PhoneKey backend server is unavailable.",
                    msg
            );
            if (shouldAutoReconnect(settings)) {
                scheduleReconnectIfAllowed(gen, msg);
            }
        }
    }

    private static final class RediscoveryResult {
        final ServerUrlPolicy.ResolvedEndpoints endpoints;
        final ServerHealthStatus health;

        RediscoveryResult(@NonNull ServerUrlPolicy.ResolvedEndpoints endpoints, @NonNull ServerHealthStatus health) {
            this.endpoints = endpoints;
            this.health = health;
        }
    }

    /**
     * Securely rediscovers a previously pinned Local Wi-Fi PC after a DHCP IP change.
     *
     * <p>Security invariants:
     * <ul>
     *     <li>Never weakens TLS validation or alters the pinned ECDSA P-256 SPKI hash.</li>
     *     <li>Verifies every discovered candidate over pinned HTTPS ({@code /api/v1/health})
     *         BEFORE updating any persisted server URL or sending session credentials.</li>
     *     <li>Rejects spoofed or untrusted servers with mismatched certificates or server IDs.</li>
     * </ul>
     */
    @Nullable
    private RediscoveryResult trySecureLocalWifiRediscovery(
            long gen,
            @NonNull AppSettings settings,
            @NonNull ServerUrlPolicy.ResolvedEndpoints failedEndpoints
    ) {
        if (settings.getConnectionProfile() != ConnectionProfile.LOCAL_WIFI
                || !networkMonitor.isWifiConnected()) {
            return null;
        }
        TrustedLocalServerIdentity pinned = trustedLocalServerStore.load();
        if (pinned == null) {
            return null;
        }

        updateConnection(
                ConnectionState.DISCOVERING_SERVER,
                failedEndpoints.getNormalizedBaseUrl(),
                false,
                identityManager.isRegisteredForServer(failedEndpoints.getNormalizedBaseUrl()),
                currentSnapshot.sessionAuthenticated,
                false,
                currentSnapshot.lastHealth,
                currentSnapshot.sessionExpiresAtUtc,
                currentSnapshot.lastSuccessfulConnectionMillis,
                "Configured PC address unreachable. Discovering trusted PC '" + pinned.getDisplayName() + "' on Wi-Fi...",
                null,
                "Discovering trusted PC on Wi-Fi..."
        );

        List<DiscoveredLocalServer> discovered = discoveryProvider.discover(pinned, 2500);
        if (gen != attemptGeneration.get() || shutdownRequested.get() || userDisconnected) {
            return null;
        }
        discoveredLocalServersLiveData.postValue(discovered);

        for (DiscoveredLocalServer candidate : discovered) {
            if (!candidate.isTrustedPinned()
                    || !pinned.getServerId().equals(candidate.getServerId())) {
                continue;
            }
            if (candidate.getHttpsBaseUrl().equalsIgnoreCase(failedEndpoints.getNormalizedBaseUrl())) {
                continue;
            }
            ServerUrlPolicy.ValidationResult vr = ServerUrlPolicy.validateAndResolve(
                    candidate.getHttpsBaseUrl(),
                    BuildConfig.DEBUG,
                    false,
                    ConnectionProfile.LOCAL_WIFI
            );
            if (!vr.isValid() || vr.getEndpoints() == null) {
                continue;
            }
            ServerUrlPolicy.ResolvedEndpoints candidateEp = vr.getEndpoints();

            try {
                // Strictly enforces unchanged pinned SPKI via resolvePinnedLocalTlsForHost!
                ServerHealthStatus verifiedHealth = apiClient.getHealth(
                        candidateEp.getApiBaseUrl(),
                        Math.min(settings.getConnectionTimeoutSeconds(), 6)
                );
                if (!verifiedHealth.isHealthy() || !verifiedHealth.isProtocolCompatible()) {
                    continue;
                }
                if (verifiedHealth.getLocalServerId() != null
                        && !pinned.getServerId().equals(verifiedHealth.getLocalServerId())) {
                    recordActivity(
                            ActivityLogItem.Category.SECURITY,
                            ActivityLogItem.Outcome.FAILURE,
                            "Spoofed Discovery Rejected",
                            "Rejected discovered server at " + candidateEp.getNormalizedBaseUrl()
                                    + " due to serverId mismatch.",
                            candidate.getComputerName()
                    );
                    continue;
                }

                // Cryptographic pinned-TLS identity verified! Safely update LAN address without changing pin.
                trustedLocalServerStore.updateLastKnownBaseUrlForPinnedServer(
                        pinned.getServerId(),
                        candidateEp.getNormalizedBaseUrl()
                );
                settingsRepository.save(settings.withServerBaseUrl(candidateEp.getNormalizedBaseUrl()));
                identityManager.updateRegisteredServerUrlForSamePinnedServer(candidateEp.getNormalizedBaseUrl());

                // Preserve existing unexpired session for the exact same verified server across IP change
                DeviceSession existingSession = sessionStore.load();
                if (existingSession != null && !existingSession.isExpired(System.currentTimeMillis())) {
                    sessionStore.save(new DeviceSession(
                            existingSession.getSessionId(),
                            existingSession.getSessionToken(),
                            existingSession.getExpiresAtUtcMillis(),
                            existingSession.getExpiresAtUtcIso(),
                            candidateEp.getNormalizedBaseUrl()
                    ));
                }

                recordActivity(
                        ActivityLogItem.Category.INTERNET,
                        ActivityLogItem.Outcome.SUCCESS,
                        "Trusted PC Rediscovered at New IP",
                        "Verified pinned certificate for '" + pinned.getDisplayName()
                                + "' at " + candidateEp.getNormalizedBaseUrl()
                                + " (SPKI pin unchanged).",
                        pinned.getDisplayName()
                );
                return new RediscoveryResult(candidateEp, verifiedHealth);
            } catch (Exception verifyErr) {
                if (isTlsCertificateError(verifyErr)) {
                    recordActivity(
                            ActivityLogItem.Category.SECURITY,
                            ActivityLogItem.Outcome.FAILURE,
                            "Spoofed Local Server Rejected",
                            "Rejected discovered host " + candidateEp.getNormalizedBaseUrl()
                                    + ": TLS SPKI certificate pin mismatch (" + safeMsg(verifyErr) + ").",
                            candidate.getComputerName()
                    );
                }
            }
        }
        return null;
    }

    private void handleExpiredSessionState(
            @NonNull AppSettings settings,
            @NonNull ServerUrlPolicy.ResolvedEndpoints ep,
            @Nullable ServerHealthStatus health,
            @NonNull String statusMessage
    ) {
        cancelReconnectTask();
        updateConnection(
                ConnectionState.SESSION_EXPIRED,
                ep.getNormalizedBaseUrl(),
                true,
                true,
                false,
                false,
                health != null ? health : currentSnapshot.lastHealth,
                null,
                currentSnapshot.lastSuccessfulConnectionMillis,
                statusMessage,
                null,
                "Action Required (Session Expired)"
        );
        if (appInForeground && !sessionReauthPromptCancelledByUser && biometricRequestLiveData.getValue() == null) {
            beginSessionReauthenticationInternal(settings, ep);
        } else if (!appInForeground && settings.isNotificationsEnabled()) {
            notificationHelper.notifySessionExpired();
        }
    }

    // -------------------------------------------------------------------------
    // QR-Code Pairing Workflow
    // -------------------------------------------------------------------------

    /**
     * Step 1 after user scans QR & explicitly confirms the Windows computer name + fingerprint:
     * validates local pinning rules (blocks silent key substitution) and prepares PoP claim signing.
     */
    public void beginPairingClaim(@NonNull PairingQrData qrData) {
        networkExecutor.execute(() -> {
            if (qrData.isExpired(System.currentTimeMillis())) {
                pairingFeedbackLiveData.postValue("Pairing QR session has expired. Create a fresh QR code on Windows.");
                return;
            }
            AppSettings settings = settingsRepository.load();
            ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
            if (!vr.isValid() || vr.getEndpoints() == null) {
                pairingFeedbackLiveData.postValue("Configure and connect to your PhoneKey server before pairing.");
                return;
            }
            if (!identityManager.isRegisteredForServer(vr.getEndpoints().getNormalizedBaseUrl())) {
                pairingFeedbackLiveData.postValue("Register this Android device with the server before pairing a computer.");
                return;
            }
            DeviceSession session = sessionStore.load();
            if (!isSessionValidForServer(session, vr.getEndpoints().getNormalizedBaseUrl())) {
                pairingFeedbackLiveData.postValue("Active session for the configured server is required before pairing. Connect or Reauthenticate first.");
                return;
            }

            // Security check: refuse silent replacement of an already-pinned Windows computer key
            PairedComputer existing = trustedComputerStore.getById(qrData.getWindowsDeviceId());
            if (existing != null && !existing.getPublicKeyFingerprint().equalsIgnoreCase(qrData.getWindowsPublicKeyFingerprint())) {
                String blocked = "Blocked silent key substitution for '" + existing.getDisplayName()
                        + "'. Remove the existing computer pairing explicitly before re-pairing.";
                recordActivity(ActivityLogItem.Category.SECURITY, ActivityLogItem.Outcome.FAILURE,
                        "Key Substitution Blocked", blocked, existing.getDisplayName());
                pairingFeedbackLiveData.postValue(blocked);
                return;
            }

            try {
                String androidDeviceId = identityManager.getOrCreateDeviceId();
                String androidFp = keyManager.getPublicKeyFingerprint(AndroidKeystoreKeyManager.ALIAS_BIOMETRIC_AUTH);
                byte[] claimPop = ProofOfPossessionCodec.encodePairingClaimPayload(
                        qrData.getPairingId(),
                        qrData.getPairingSecret(),
                        androidDeviceId,
                        qrData.getWindowsDeviceId(),
                        androidFp
                );

                biometricRequestLiveData.postValue(new PendingBiometricSignRequest(
                        wsClient.generateCorrelationId("pair"),
                        PendingBiometricSignRequest.OperationType.PAIRING_CLAIM,
                        "Confirm Computer Pairing",
                        "Pair with " + qrData.getWindowsDisplayName(),
                        "Touch fingerprint sensor to prove key possession and send pairing request to "
                                + qrData.getWindowsDisplayName() + " (" + qrData.getWindowsDeviceId() + ").",
                        claimPop,
                        null,
                        qrData,
                        null,
                        null,
                        null,
                        qrData.getExpiresAtUtcMillis()
                ));
            } catch (Exception e) {
                pairingFeedbackLiveData.postValue("Unable to prepare pairing proof: " + safeMsg(e));
            }
        });
    }

    // -------------------------------------------------------------------------
    // Remote Authentication Request Workflow
    // -------------------------------------------------------------------------

    public void requestAuthenticationForSelectedComputer(@NonNull String purpose) {
        networkExecutor.execute(() -> {
            if (!wsClient.isAuthenticated()) {
                postAuthState(RemoteAuthState.SERVER_DISCONNECTED, currentAuthSnapshot.selectedComputer, null,
                        "Server Disconnected", "Connect to the PhoneKey server before requesting authentication.", false);
                return;
            }

            List<PairedComputer> computers = computersLiveData.getValue();
            PairedComputer target = resolveSelectedComputer(computers != null ? computers : trustedComputerStore.getAll());
            if (target == null) {
                postAuthState(RemoteAuthState.NO_PAIRED_COMPUTER, null, null,
                        "No Paired Computer", "Scan a Windows QR pairing code to pair a computer first.", false);
                return;
            }
            if (!target.isLocallyPinned()) {
                postAuthState(RemoteAuthState.ERROR, target, null,
                        "Untrusted Computer", "This computer is not locally pinned via verified QR pairing.", false);
                return;
            }
            if (!target.isOnline()) {
                postAuthState(RemoteAuthState.COMPUTER_OFFLINE, target, null,
                        "Computer Offline", target.getDisplayName() + " is not currently connected to the relay server.", false);
                return;
            }
            if (!ProtocolConstants.ALLOWED_PRODUCTION_PURPOSES.contains(purpose)) {
                postAuthState(RemoteAuthState.ERROR, target, null,
                        "Unauthorized Purpose", "Authentication purpose '" + purpose + "' is not permitted.", false);
                return;
            }

            cancelActiveChallenge("Starting fresh authentication request");
            postAuthState(RemoteAuthState.REQUESTING_AUTHENTICATION, target, null,
                    "Requesting Authentication",
                    "Requesting a fresh cryptographic challenge from " + target.getDisplayName() + "...",
                    false);

            String corrId = wsClient.generateCorrelationId("areq");
            boolean sent = wsClient.sendAuthSessionRequest(target.getDeviceId(), purpose, corrId);
            if (!sent) {
                postAuthState(RemoteAuthState.CONNECTION_LOST, target, null,
                        "Connection Lost", "Unable to send authentication request over WebSocket.", false);
                return;
            }

            postAuthState(RemoteAuthState.WAITING_FOR_CHALLENGE, target, null,
                    "Waiting for Challenge",
                    "Waiting for " + target.getDisplayName() + " to generate a fresh single-use challenge...",
                    false);

            recordActivity(ActivityLogItem.Category.AUTHENTICATION, ActivityLogItem.Outcome.INFO,
                    "Authentication Requested",
                    "Requested " + purpose + " challenge from " + target.getDisplayName() + ".",
                    target.getDisplayName());
        });
    }

    public void cancelActiveAuthentication() {
        networkExecutor.execute(() -> {
            AuthChallenge ch = activeChallenge;
            cancelActiveChallenge("Cancelled by Android user");
            if (ch != null && wsClient.isAuthenticated()) {
                wsClient.sendAuthCancel(ch.getAuthSessionId(), "Cancelled by user on Android", ch.getCorrelationId());
            }
            postAuthState(RemoteAuthState.AUTHENTICATION_CANCELLED, currentAuthSnapshot.selectedComputer, null,
                    "Authentication Cancelled", "Pending authentication request was cancelled.", false);
            recordActivity(ActivityLogItem.Category.AUTHENTICATION, ActivityLogItem.Outcome.WARNING,
                    "Fingerprint Authentication Cancelled", "User cancelled pending authentication.",
                    currentAuthSnapshot.selectedComputer != null ? currentAuthSnapshot.selectedComputer.getDisplayName() : null);
        });
    }

    // -------------------------------------------------------------------------
    // Completion / Cancellation Callbacks from Foreground BiometricPrompt
    // -------------------------------------------------------------------------

    /**
     * Called by foreground UI ONLY after {@code BiometricPrompt} unlocked the Android Keystore
     * {@code CryptoObject} and signed {@code request.canonicalPayloadBytes} into ASN.1 DER bytes.
     */
    public void submitBiometricSignedOperation(
            @NonNull PendingBiometricSignRequest request,
            @NonNull byte[] derSignatureBytes
    ) {
        biometricRequestLiveData.postValue(null);
        networkExecutor.execute(() -> {
            if (System.currentTimeMillis() >= request.expiresAtUtcMillis) {
                if (request.operationType == PendingBiometricSignRequest.OperationType.AUTH_CHALLENGE) {
                    handleChallengeExpired();
                } else if (request.operationType == PendingBiometricSignRequest.OperationType.SESSION_LOGIN) {
                    AppSettings s = settingsRepository.load();
                    ServerUrlPolicy.ValidationResult vrExp = validateSettingsUrl(s);
                    String baseUrl = vrExp.isValid() && vrExp.getEndpoints() != null
                            ? vrExp.getEndpoints().getNormalizedBaseUrl()
                            : currentSnapshot.serverBaseUrl;
                    updateConnection(
                            ConnectionState.SESSION_EXPIRED,
                            baseUrl,
                            currentSnapshot.serverReachable,
                            identityManager.isRegisteredForServer(baseUrl),
                            false,
                            false,
                            currentSnapshot.lastHealth,
                            null,
                            currentSnapshot.lastSuccessfulConnectionMillis,
                            "Session login challenge expired before fingerprint submission. Requesting a fresh challenge...",
                            null,
                            "Action Required (Session Expired)"
                    );
                    if (appInForeground
                            && !sessionReauthPromptCancelledByUser
                            && vrExp.isValid()
                            && vrExp.getEndpoints() != null
                            && isRequiredNetworkAvailable(s, vrExp.getEndpoints())) {
                        beginSessionReauthenticationInternal(s, vrExp.getEndpoints());
                    }
                } else if (request.operationType == PendingBiometricSignRequest.OperationType.DEVICE_REGISTER) {
                    updateConnection(
                            ConnectionState.REGISTRATION_REQUIRED,
                            currentSnapshot.serverBaseUrl,
                            currentSnapshot.serverReachable,
                            false,
                            false,
                            false,
                            currentSnapshot.lastHealth,
                            null,
                            currentSnapshot.lastSuccessfulConnectionMillis,
                            "Registration challenge expired before submission. Tap Register Device to retry.",
                            null,
                            "Action Required (Registration Required)"
                    );
                } else {
                    pairingFeedbackLiveData.postValue("Operation expired before submission.");
                }
                return;
            }

            String signatureBase64 = Base64Compat.encode(derSignatureBytes);
            AppSettings settings = settingsRepository.load();
            ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
            if (!vr.isValid() || vr.getEndpoints() == null) {
                return;
            }
            ServerUrlPolicy.ResolvedEndpoints ep = vr.getEndpoints();

            switch (request.operationType) {
                case DEVICE_REGISTER:
                    completeRegistrationOnServer(settings, ep, request, signatureBase64);
                    break;
                case SESSION_LOGIN:
                    completeSessionLoginOnServer(settings, ep, request, signatureBase64);
                    break;
                case PAIRING_CLAIM:
                    completePairingClaimOnServer(settings, ep, request, signatureBase64);
                    break;
                case AUTH_CHALLENGE:
                    completeAuthChallengeResponse(request, signatureBase64);
                    break;
            }
        });
    }

    public void onBiometricPromptFailedAttempt(@NonNull PendingBiometricSignRequest request) {
        if (request.operationType == PendingBiometricSignRequest.OperationType.AUTH_CHALLENGE) {
            postAuthState(RemoteAuthState.FINGERPRINT_REJECTED, currentAuthSnapshot.selectedComputer, activeChallenge,
                    "Fingerprint Rejected", "Fingerprint was not recognized. Try again on the sensor.", false);
        }
    }

    public void onBiometricPromptCancelled(@NonNull PendingBiometricSignRequest request, @Nullable String reason) {
        biometricRequestLiveData.postValue(null);
        if (request.operationType == PendingBiometricSignRequest.OperationType.AUTH_CHALLENGE) {
            cancelActiveAuthentication();
        } else if (request.operationType == PendingBiometricSignRequest.OperationType.PAIRING_CLAIM) {
            pairingFeedbackLiveData.postValue("Pairing cancelled before fingerprint authorization.");
        } else {
            if (request.operationType == PendingBiometricSignRequest.OperationType.SESSION_LOGIN) {
                DeviceSession existingSession = sessionStore.load();
                if (wsClient.isAuthenticated()
                        && isSessionValidForServer(existingSession, currentSnapshot.serverBaseUrl)) {
                    syncAuthenticatedSnapshotIfStale(currentSnapshot.serverBaseUrl);
                    return;
                }
                sessionReauthPromptCancelledByUser = true;
            } else if (request.operationType == PendingBiometricSignRequest.OperationType.DEVICE_REGISTER) {
                sessionReauthPromptCancelledByUser = true;
            }
            updateConnection(
                    identityManager.isRegisteredForServer(currentSnapshot.serverBaseUrl)
                            ? ConnectionState.SESSION_EXPIRED
                            : ConnectionState.REGISTRATION_REQUIRED,
                    currentSnapshot.serverBaseUrl,
                    currentSnapshot.serverReachable,
                    currentSnapshot.deviceRegistered,
                    currentSnapshot.sessionAuthenticated,
                    wsClient.isAuthenticated(),
                    currentSnapshot.lastHealth,
                    currentSnapshot.sessionExpiresAtUtc,
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    "Fingerprint verification cancelled" + (reason != null ? ": " + reason : "."),
                    null
            );
        }
    }

    public void onBiometricPromptError(@NonNull PendingBiometricSignRequest request, @NonNull String message) {
        biometricRequestLiveData.postValue(null);
        if (request.operationType == PendingBiometricSignRequest.OperationType.AUTH_CHALLENGE) {
            AuthChallenge ch = activeChallenge;
            cancelActiveChallenge(message);
            if (ch != null && wsClient.isAuthenticated()) {
                wsClient.sendAuthCancel(ch.getAuthSessionId(), message, ch.getCorrelationId());
            }
            postAuthState(RemoteAuthState.ERROR, currentAuthSnapshot.selectedComputer, null,
                    "Biometric Error", message, false);
        } else {
            pairingFeedbackLiveData.postValue("Biometric error: " + message);
            updateConnection(ConnectionState.CONNECTION_ERROR, currentSnapshot.serverBaseUrl,
                    currentSnapshot.serverReachable, currentSnapshot.deviceRegistered,
                    currentSnapshot.sessionAuthenticated, wsClient.isAuthenticated(),
                    currentSnapshot.lastHealth, currentSnapshot.sessionExpiresAtUtc,
                    currentSnapshot.lastSuccessfulConnectionMillis, message, message);
        }
    }

    // -------------------------------------------------------------------------
    // Paired Computer Management (List, Rename, Revoke)
    // -------------------------------------------------------------------------

    public void refreshComputersFromServer() {
        networkExecutor.execute(() -> {
            AppSettings settings = settingsRepository.load();
            ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
            DeviceSession session = sessionStore.load();
            if (!vr.isValid() || vr.getEndpoints() == null
                    || !isSessionValidForServer(session, vr.getEndpoints().getNormalizedBaseUrl())) {
                computersLiveData.postValue(trustedComputerStore.getAll());
                return;
            }

            try {
                List<PhoneKeyApiClient.ServerDeviceRecord> remoteDevices = apiClient.listDevices(
                        vr.getEndpoints().getApiBaseUrl(),
                        session.getSessionToken(),
                        settings.getConnectionTimeoutSeconds()
                );
                mergeAndPublishComputers(remoteDevices);
            } catch (BackendApiException apiEx) {
                handleApiAuthError(apiEx, vr.getEndpoints().getNormalizedBaseUrl());
            } catch (Exception ignored) {
                computersLiveData.postValue(trustedComputerStore.getAll());
            }
        });
    }

    public void renamePairedComputer(@NonNull String deviceId, @NonNull String newName) {
        networkExecutor.execute(() -> {
            String trimmed = newName.trim();
            if (trimmed.isEmpty()) {
                return;
            }
            trustedComputerStore.updateDisplayName(deviceId, trimmed);
            AppSettings settings = settingsRepository.load();
            ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
            DeviceSession session = sessionStore.load();
            if (vr.isValid() && vr.getEndpoints() != null
                    && isSessionValidForServer(session, vr.getEndpoints().getNormalizedBaseUrl())) {
                try {
                    apiClient.renameDevice(
                            vr.getEndpoints().getApiBaseUrl(),
                            session.getSessionToken(),
                            deviceId,
                            trimmed,
                            settings.getConnectionTimeoutSeconds()
                    );
                } catch (Exception ignored) {
                    // Local update persisted; server sync retries on refresh
                }
            }
            refreshComputersFromServer();
        });
    }

    public void removeOrRevokeComputer(@NonNull String deviceId, boolean revokeOnServer) {
        networkExecutor.execute(() -> {
            PairedComputer existing = trustedComputerStore.getById(deviceId);
            String name = existing != null ? existing.getDisplayName() : deviceId;
            if (revokeOnServer) {
                AppSettings settings = settingsRepository.load();
                ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
                DeviceSession session = sessionStore.load();
                if (vr.isValid() && vr.getEndpoints() != null && session != null && !session.isExpired(System.currentTimeMillis())) {
                    try {
                        apiClient.revokeDevice(
                                vr.getEndpoints().getApiBaseUrl(),
                                session.getSessionToken(),
                                deviceId,
                                "Revoked from PhoneKey Android app",
                                settings.getConnectionTimeoutSeconds()
                        );
                    } catch (Exception ignored) {
                        // Proceed with local removal
                    }
                }
            }
            trustedComputerStore.remove(deviceId);
            recordActivity(ActivityLogItem.Category.PAIRING, ActivityLogItem.Outcome.WARNING,
                    "Computer Removed", "Removed paired computer '" + name + "' (" + deviceId + ").", name);
            List<PairedComputer> updated = trustedComputerStore.getAll();
            computersLiveData.postValue(updated);
            updateBaselineAuthState(updated);
            refreshComputersFromServer();
        });
    }

    public void resetDeviceIdentityAndKeys() {
        resetDeviceIdentityAndKeys(null);
    }

    public void resetDeviceIdentityAndKeys(@Nullable Runnable onComplete) {
        networkExecutor.execute(() -> {
            try {
                disconnect();
                identityManager.resetIdentityAndKeys();
                trustedComputerStore.clearAll();
                computersLiveData.postValue(new ArrayList<>());
                recordActivity(ActivityLogItem.Category.SECURITY, ActivityLogItem.Outcome.WARNING,
                        "Device Identity & Keys Reset",
                        "Deleted Android Keystore keys, cleared encrypted session, and generated a new device ID. Re-registration and pairing are required.",
                        null);
                updateConnection(ConnectionState.REGISTRATION_REQUIRED, currentSnapshot.serverBaseUrl,
                        currentSnapshot.serverReachable, false, false, false,
                        currentSnapshot.lastHealth, null, null,
                        "Device identity & keys reset. Register device again to connect.", null);
                updateBaselineAuthState(new ArrayList<>());
            } finally {
                if (onComplete != null) {
                    onComplete.run();
                }
            }
        });
    }

    // -------------------------------------------------------------------------
    // Internal Server Call Completions
    // -------------------------------------------------------------------------

    private void completeRegistrationOnServer(
            @NonNull AppSettings settings,
            @NonNull ServerUrlPolicy.ResolvedEndpoints ep,
            @NonNull PendingBiometricSignRequest req,
            @NonNull String signatureBase64
    ) {
        try {
            String deviceId = identityManager.getOrCreateDeviceId();
            String spkiBase64 = keyManager.getPublicKeySpkiBase64(AndroidKeystoreKeyManager.ALIAS_BIOMETRIC_AUTH);

            PhoneKeyApiClient.RegistrationResult res = apiClient.registerAndroidDevice(
                    ep.getApiBaseUrl(),
                    ep.getNormalizedBaseUrl(),
                    settings.getOwnerKey(),
                    settings.getOwnerDisplayName(),
                    deviceId,
                    DeviceUtils.getDeviceDisplayName(),
                    spkiBase64,
                    req.registrationTimestampIso != null ? req.registrationTimestampIso : IsoTimestampParser.formatUtcIso(System.currentTimeMillis()),
                    req.registrationNonceBase64 != null ? req.registrationNonceBase64 : "",
                    signatureBase64,
                    settings.getConnectionTimeoutSeconds(),
                    pendingEnrollmentToken
            );

            // Clear memory-only enrollment token immediately after successful registration
            pendingEnrollmentToken = null;

            identityManager.markRegistered(ep.getNormalizedBaseUrl(), settings.getOwnerKey(), res.registeredAtUtc);
            sessionStore.save(res.session);

            recordActivity(ActivityLogItem.Category.INTERNET, ActivityLogItem.Outcome.SUCCESS,
                    "Device Registered",
                    "Registered Android device '" + DeviceUtils.getDeviceDisplayName() + "' (" + deviceId + ") with ECDSA P-256 PoP.",
                    null);

            updateConnection(ConnectionState.SERVER_CONNECTED, ep.getNormalizedBaseUrl(), true, true,
                    true, false, currentSnapshot.lastHealth, res.session.getExpiresAtUtcIso(),
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    "Device registered. Connecting authenticated WebSocket...", null);

            userDisconnected = false;
            settingsRepository.setManuallyDisconnected(false);
            sessionReauthPromptCancelledByUser = false;
            long nextGen = attemptGeneration.incrementAndGet();
            connectInternal(nextGen, false);
        } catch (BackendApiException apiEx) {
            if (apiEx.getHttpStatusCode() == 409
                    && ("DEVICE_ALREADY_EXISTS".equals(apiEx.getErrorCode())
                    || "DUPLICATE_PUBLIC_KEY".equals(apiEx.getErrorCode()))) {
                identityManager.markRegistered(ep.getNormalizedBaseUrl(), settings.getOwnerKey(),
                        IsoTimestampParser.formatUtcIso(System.currentTimeMillis()));
                beginSessionReauthentication();
                return;
            }
            handleApiAuthError(apiEx, ep.getNormalizedBaseUrl());
        } catch (Exception e) {
            String msg = "Device registration failed: " + safeMsg(e);
            updateConnection(ConnectionState.CONNECTION_ERROR, ep.getNormalizedBaseUrl(),
                    currentSnapshot.serverReachable, false, false, false,
                    currentSnapshot.lastHealth, null, currentSnapshot.lastSuccessfulConnectionMillis, msg, msg);
        }
    }

    private void completeSessionLoginOnServer(
            @NonNull AppSettings settings,
            @NonNull ServerUrlPolicy.ResolvedEndpoints ep,
            @NonNull PendingBiometricSignRequest req,
            @NonNull String signatureBase64
    ) {
        try {
            DeviceSession session = apiClient.verifySessionLogin(
                    ep.getApiBaseUrl(),
                    ep.getNormalizedBaseUrl(),
                    identityManager.getOrCreateDeviceId(),
                    req.loginNonceId != null ? req.loginNonceId : "",
                    signatureBase64,
                    settings.getConnectionTimeoutSeconds()
            );
            sessionStore.save(session);
            userDisconnected = false;
            settingsRepository.setManuallyDisconnected(false);
            sessionReauthPromptCancelledByUser = false;
            recordActivity(ActivityLogItem.Category.INTERNET, ActivityLogItem.Outcome.SUCCESS,
                    "Session Authenticated", "Established fresh short-lived device session via PoP.", null);
            if (wsClient.isAuthenticated()) {
                if (wsClient.sendSessionRefresh(session.getSessionToken())) {
                    String deviceId = identityManager.getOrCreateDeviceId();
                    long now = System.currentTimeMillis();
                    updateConnection(ConnectionState.CONNECTED_AND_AUTHENTICATED, ep.getNormalizedBaseUrl(),
                            true, true, true, true, currentSnapshot.lastHealth,
                            session.getExpiresAtUtcIso(), now,
                            "Connected and authenticated (" + deviceId + ").",
                            null,
                            "Connected");
                    startSessionRotationLoop();
                    refreshComputersFromServer();
                    return;
                }
                wsClient.disconnect("Re-establishing WebSocket with refreshed session");
            }
            long nextGen = attemptGeneration.incrementAndGet();
            connectInternal(nextGen, false);
        } catch (BackendApiException apiEx) {
            handleApiAuthError(apiEx, ep.getNormalizedBaseUrl());
        } catch (Exception e) {
            String msg = "Session authentication failed: " + safeMsg(e);
            updateConnection(ConnectionState.CONNECTION_ERROR, ep.getNormalizedBaseUrl(),
                    currentSnapshot.serverReachable, true, false, false,
                    currentSnapshot.lastHealth, null, currentSnapshot.lastSuccessfulConnectionMillis, msg, msg);
        }
    }

    private void completePairingClaimOnServer(
            @NonNull AppSettings settings,
            @NonNull ServerUrlPolicy.ResolvedEndpoints ep,
            @NonNull PendingBiometricSignRequest req,
            @NonNull String signatureBase64
    ) {
        PairingQrData qr = req.pairingQrData;
        DeviceSession session = sessionStore.load();
        if (qr == null || !isSessionValidForServer(session, ep.getNormalizedBaseUrl())) {
            pairingFeedbackLiveData.postValue("Active session for the configured server is missing.");
            return;
        }
        try {
            PhoneKeyApiClient.PairingClaimResult res = apiClient.claimPairingSession(
                    ep.getApiBaseUrl(),
                    session.getSessionToken(),
                    qr.getPairingId(),
                    qr.getPairingSecret(),
                    signatureBase64,
                    settings.getConnectionTimeoutSeconds()
            );

            if (!res.windowsPublicKeyFingerprint.equalsIgnoreCase(qr.getWindowsPublicKeyFingerprint())) {
                pairingFeedbackLiveData.postValue("SECURITY ALERT: Server returned a mismatched Windows key fingerprint. Pairing aborted.");
                return;
            }

            synchronized (pendingPairingsById) {
                pendingPairingsById.put(qr.getPairingId(), qr);
            }
            pairingFeedbackLiveData.postValue(
                    "Pairing claim sent to " + qr.getWindowsDisplayName()
                            + ". Approve this smartphone on your Windows PhoneKey app to complete pairing."
            );
            recordActivity(ActivityLogItem.Category.PAIRING, ActivityLogItem.Outcome.INFO,
                    "Pairing Claim Submitted",
                    "Submitted PoP pairing claim for Windows computer '" + qr.getWindowsDisplayName()
                            + "'. Awaiting explicit Windows approval.",
                    qr.getWindowsDisplayName());
        } catch (BackendApiException apiEx) {
            pairingFeedbackLiveData.postValue("Pairing rejected: " + apiEx.getServerMessage());
        } catch (Exception e) {
            pairingFeedbackLiveData.postValue("Pairing request failed: " + safeMsg(e));
        }
    }

    private void completeAuthChallengeResponse(
            @NonNull PendingBiometricSignRequest req,
            @NonNull String signatureBase64
    ) {
        AuthChallenge ch = req.authChallenge;
        if (ch == null || activeChallenge == null || !ch.getChallengeId().equals(activeChallenge.getChallengeId())) {
            postAuthState(RemoteAuthState.CHALLENGE_EXPIRED, currentAuthSnapshot.selectedComputer, null,
                    "Challenge Expired", "Authentication challenge is no longer active.", false);
            return;
        }
        if (ch.isExpired(System.currentTimeMillis())) {
            handleChallengeExpired();
            return;
        }

        postAuthState(RemoteAuthState.SENDING_RESPONSE, currentAuthSnapshot.selectedComputer, ch,
                "Sending Response", "Transmitting biometric-signed ECDSA P-256 response to Windows...", false);

        AuthResponse response = new AuthResponse(
                ProtocolConstants.CURRENT_PROTOCOL_VERSION,
                ch.getChallengeId(),
                identityManager.getOrCreateDeviceId(),
                ProtocolConstants.SUPPORTED_SIGNATURE_ALGORITHM,
                signatureBase64,
                IsoTimestampParser.formatUtcIso(System.currentTimeMillis())
        );

        boolean sent = wsClient.sendAuthResponse(ch.getAuthSessionId(), response, ch.getCorrelationId());
        if (!sent) {
            cancelActiveChallenge("WebSocket disconnected while sending response");
            postAuthState(RemoteAuthState.CONNECTION_LOST, currentAuthSnapshot.selectedComputer, null,
                    "Connection Lost", "WebSocket disconnected before signed response could be delivered.", false);
            return;
        }

        postAuthState(RemoteAuthState.WAITING_FOR_WINDOWS_VERIFICATION, currentAuthSnapshot.selectedComputer, ch,
                "Waiting for Windows Verification",
                "Signed response sent. Waiting for Windows to independently verify the ECDSA P-256 signature...",
                false);

        recordActivity(ActivityLogItem.Category.AUTHENTICATION, ActivityLogItem.Outcome.INFO,
                "Signed Response Transmitted",
                "Transmitted biometric-backed ECDSA P-256 signature for challenge " + ch.getChallengeId() + ".",
                currentAuthSnapshot.selectedComputer != null ? currentAuthSnapshot.selectedComputer.getDisplayName() : null);
    }

    // -------------------------------------------------------------------------
    // PhoneKeyWebSocketClient.Listener Implementation
    // -------------------------------------------------------------------------

    @Override
    public void onAuthenticated(
            @NonNull String deviceId,
            @NonNull String displayName,
            @NonNull List<String> pairedDeviceIds,
            @NonNull List<String> onlinePairedDeviceIds
    ) {
        reconnectAttempt.set(0);
        cancelReconnectTask();
        sessionReauthPromptCancelledByUser = false;
        notificationHelper.cancelSessionExpiredNotification();
        long now = System.currentTimeMillis();

        DeviceSession session = sessionStore.load();
        updateConnection(ConnectionState.CONNECTED_AND_AUTHENTICATED, currentSnapshot.serverBaseUrl,
                true, true, true, true, currentSnapshot.lastHealth,
                session != null ? session.getExpiresAtUtcIso() : currentSnapshot.sessionExpiresAtUtc,
                now, "Connected and authenticated as " + displayName + " (" + deviceId + ").",
                null,
                "Connected");

        recordActivity(ActivityLogItem.Category.INTERNET, ActivityLogItem.Outcome.SUCCESS,
                "Server Connected",
                "Authenticated WebSocket established (" + pairedDeviceIds.size() + " paired, "
                        + onlinePairedDeviceIds.size() + " online).",
                null);

        startSessionRotationLoop();
        if (settingsRepository.load().isForegroundRelayServiceEnabled()) {
            startRelayServiceIfAvailable();
        }
        refreshComputersFromServer();
    }

    @Override
    public void onAuthenticationRejected(@NonNull String errorCode, @NonNull String message) {
        cancelReconnectTask();
        cancelSessionRotationTask();
        if ("DEVICE_REVOKED".equals(errorCode)) {
            stopRelayServiceIfAvailable();
            identityManager.markRevoked();
            updateConnection(ConnectionState.DEVICE_REVOKED, currentSnapshot.serverBaseUrl,
                    true, true, false, false, currentSnapshot.lastHealth, null,
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    "This Android device was revoked on the server.", message,
                    "Blocked (Device Revoked)");
            return;
        }

        if ("DEVICE_NOT_FOUND".equals(errorCode)) {
            handleDeviceNotFoundOnTrustedServer(currentSnapshot.serverBaseUrl, message);
            return;
        }

        if ("INVALID_OR_EXPIRED_SESSION".equals(errorCode)) {
            sessionStore.clear();
            AppSettings settings = settingsRepository.load();
            ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
            if (vr.isValid() && vr.getEndpoints() != null) {
                handleExpiredSessionState(settings, vr.getEndpoints(), currentSnapshot.lastHealth,
                        "Session expired. Fingerprint verification is required to resume automatic connection.");
            } else {
                updateConnection(ConnectionState.SESSION_EXPIRED, currentSnapshot.serverBaseUrl,
                        true, true, false, false, currentSnapshot.lastHealth, null,
                        currentSnapshot.lastSuccessfulConnectionMillis,
                        "Session expired. Tap 'Reauthenticate' to sign in again.", message,
                        "Action Required (Session Expired)");
            }
            return;
        }

        stopRelayServiceIfAvailable();
        updateConnection(ConnectionState.AUTHENTICATION_FAILED, currentSnapshot.serverBaseUrl,
                true, currentSnapshot.deviceRegistered, false, false, currentSnapshot.lastHealth, null,
                currentSnapshot.lastSuccessfulConnectionMillis,
                "Authentication failed (" + errorCode + "): " + message + " Automatic retry halted.",
                errorCode + ": " + message,
                "Blocked (Authentication Failed)");
    }

    @Override
    public void onTlsHandshakeFailed(@NonNull String reason) {
        cancelReconnectTask();
        cancelSessionRotationTask();
        stopRelayServiceIfAvailable();
        if (activeChallenge != null) {
            cancelActiveChallenge("TLS certificate verification failed");
            postAuthState(RemoteAuthState.CONNECTION_LOST, currentAuthSnapshot.selectedComputer, null,
                    "Certificate Verification Failed", reason, false);
        }
        updateConnection(
                ConnectionState.CERTIFICATE_TRUST_FAILED,
                currentSnapshot.serverBaseUrl,
                false,
                currentSnapshot.deviceRegistered,
                currentSnapshot.sessionAuthenticated,
                false,
                null,
                currentSnapshot.sessionExpiresAtUtc,
                currentSnapshot.lastSuccessfulConnectionMillis,
                "TLS certificate or SPKI pin verification failed. Automatic retry halted.",
                reason,
                "Blocked (Certificate Pin Mismatch)"
        );
        recordActivity(ActivityLogItem.Category.SECURITY, ActivityLogItem.Outcome.FAILURE,
                "Certificate Trust Failed", reason, null);
    }

    @Override
    public void onDeviceStatusUpdate(
            @NonNull String deviceId,
            @Nullable String deviceType,
            @Nullable String displayName,
            boolean online,
            boolean revoked,
            @Nullable String lastSeenAtUtc
    ) {
        if (!online || revoked) {
            synchronized (latestSessionStateByDeviceId) {
                latestSessionStateByDeviceId.put(deviceId, WindowsSessionState.UNKNOWN);
                latestSessionUpdatedAtByDeviceId.remove(deviceId);
            }
        }
        List<PairedComputer> current = computersLiveData.getValue();
        List<PairedComputer> updated = new ArrayList<>(current != null ? current : trustedComputerStore.getAll());
        boolean changed = false;
        for (int i = 0; i < updated.size(); i++) {
            PairedComputer pc = updated.get(i);
            if (pc.getDeviceId().equals(deviceId)) {
                updated.set(i, revoked ? pc.withRevoked() : pc.withOnline(online, lastSeenAtUtc));
                changed = true;
                break;
            }
        }
        if (changed) {
            computersLiveData.postValue(updated);
            updateConnectionCounts(updated);
            updateBaselineAuthState(updated);
        }
    }

    @Override
    public void onWindowsSessionStateUpdate(
            @NonNull String deviceId,
            @NonNull String sessionStateWire,
            @Nullable String observedAtUtc
    ) {
        WindowsSessionState parsedState = WindowsSessionState.fromWire(sessionStateWire);
        String ts = observedAtUtc != null && !observedAtUtc.trim().isEmpty()
                ? observedAtUtc.trim()
                : IsoTimestampParser.formatUtcIso(System.currentTimeMillis());

        WindowsSessionState prev;
        synchronized (latestSessionStateByDeviceId) {
            prev = latestSessionStateByDeviceId.put(deviceId, parsedState);
            latestSessionUpdatedAtByDeviceId.put(deviceId, ts);
        }

        List<PairedComputer> current = computersLiveData.getValue();
        List<PairedComputer> updated = new ArrayList<>(current != null ? current : trustedComputerStore.getAll());
        String matchedName = null;
        boolean changed = false;
        for (int i = 0; i < updated.size(); i++) {
            PairedComputer pc = updated.get(i);
            if (pc.getDeviceId().equals(deviceId)) {
                PairedComputer nextPc = pc.withWindowsSessionState(parsedState, ts);
                if (!nextPc.isOnline() && parsedState != WindowsSessionState.UNKNOWN) {
                    nextPc = nextPc.withOnline(true, ts).withWindowsSessionState(parsedState, ts);
                }
                updated.set(i, nextPc);
                matchedName = pc.getDisplayName();
                changed = true;
                break;
            }
        }

        if (changed) {
            computersLiveData.postValue(updated);
            updateConnectionCounts(updated);
            updateBaselineAuthState(updated);
            if (prev != parsedState && matchedName != null) {
                recordActivity(
                        ActivityLogItem.Category.INTERNET,
                        ActivityLogItem.Outcome.INFO,
                        "Windows Session " + parsedState.getDisplayLabel(),
                        matchedName + " reported Windows session state: " + parsedState.getDisplayLabel() + ".",
                        matchedName
                );
            }
        }
    }

    @Override
    public void onPairingNotification(
            @NonNull String event,
            @NonNull String pairingId,
            @NonNull String windowsDeviceId,
            @Nullable String windowsPublicKeyFingerprint,
            @Nullable String androidDeviceId
    ) {
        if ("PAIRING_CONFIRMED".equals(event)) {
            PairingQrData pendingQr;
            synchronized (pendingPairingsById) {
                pendingQr = pendingPairingsById.remove(pairingId);
            }
            if (pendingQr != null) {
                if (windowsPublicKeyFingerprint != null
                        && !windowsPublicKeyFingerprint.equalsIgnoreCase(pendingQr.getWindowsPublicKeyFingerprint())) {
                    pairingFeedbackLiveData.postValue("SECURITY ERROR: Confirmed Windows key fingerprint did not match QR code!");
                    return;
                }
                try {
                    PairedComputer pinned = new PairedComputer(
                            pendingQr.getWindowsDeviceId(),
                            pendingQr.getWindowsDisplayName(),
                            pendingQr.getWindowsPublicKeyFingerprint(),
                            true,
                            false,
                            true,
                            true,
                            IsoTimestampParser.formatUtcIso(System.currentTimeMillis()),
                            IsoTimestampParser.formatUtcIso(System.currentTimeMillis())
                    );
                    trustedComputerStore.pinApprovedComputer(pinned);
                    trustedComputerStore.setSelectedComputerId(pinned.getDeviceId());
                    recordActivity(ActivityLogItem.Category.PAIRING, ActivityLogItem.Outcome.SUCCESS,
                            "Computer Paired",
                            "Windows approved pairing with '" + pinned.getDisplayName() + "' (" + pinned.getDeviceId() + "). Public key pinned locally.",
                            pinned.getDisplayName());
                    pairingFeedbackLiveData.postValue("Paired successfully with " + pinned.getDisplayName() + "!");
                    refreshComputersFromServer();
                } catch (SecurityException secEx) {
                    pairingFeedbackLiveData.postValue(secEx.getMessage());
                }
            }
        } else if ("PAIRING_CANCELLED".equals(event)) {
            synchronized (pendingPairingsById) {
                pendingPairingsById.remove(pairingId);
            }
            pairingFeedbackLiveData.postValue("Pairing session was rejected or cancelled on Windows.");
        }
    }

    @Override
    public void onAuthChallengeReceived(@NonNull AuthChallenge challenge) {
        String myDeviceId = identityManager.getOrCreateDeviceId();
        if (!myDeviceId.equals(challenge.getSmartphoneDeviceId())) {
            wsClient.sendAuthCancel(challenge.getAuthSessionId(), "Challenge target device mismatch", challenge.getCorrelationId());
            return;
        }
        if (!ProtocolConstants.ALLOWED_PRODUCTION_PURPOSES.contains(challenge.getPurpose())) {
            wsClient.sendAuthCancel(challenge.getAuthSessionId(), "Unauthorized authentication purpose", challenge.getCorrelationId());
            return;
        }
        PairedComputer trusted = trustedComputerStore.getById(challenge.getLaptopDeviceId());
        if (trusted == null || !trusted.isLocallyPinned() || !trusted.isEnabled() || trusted.isRevoked()) {
            wsClient.sendAuthCancel(challenge.getAuthSessionId(), "Issuing computer is not locally pinned, enabled, and trusted", challenge.getCorrelationId());
            recordActivity(ActivityLogItem.Category.SECURITY, ActivityLogItem.Outcome.FAILURE,
                    "Untrusted Challenge Rejected",
                    "Rejected AUTH_CHALLENGE from untrusted/disabled Windows device '" + challenge.getLaptopDeviceId() + "'.",
                    null);
            return;
        }
        long nowMs = System.currentTimeMillis();
        if (challenge.isExpired(nowMs)) {
            postAuthState(RemoteAuthState.CHALLENGE_EXPIRED, trusted, null,
                    "Challenge Expired", "Received challenge had already expired.", false);
            return;
        }
        AuthChallenge existing = activeChallenge;
        if (existing != null && !existing.isExpired(nowMs)
                && !existing.getChallengeId().equals(challenge.getChallengeId())) {
            wsClient.sendAuthCancel(challenge.getAuthSessionId(),
                    "Another authentication challenge is already active on this smartphone.",
                    challenge.getCorrelationId());
            return;
        }

        PairedComputer liveComputer = resolveLivePairedComputer(challenge.getLaptopDeviceId(), trusted);
        trustedComputerStore.setSelectedComputerId(trusted.getDeviceId());
        activeChallenge = challenge;
        startChallengeCountdownTimer(challenge, liveComputer);

        postAuthState(RemoteAuthState.FINGERPRINT_REQUIRED, liveComputer, challenge,
                "Fingerprint Required",
                liveComputer.getDisplayName() + " issued a fresh challenge (" + challenge.getPurpose() + "). Authenticate with your fingerprint to sign.",
                false);

        if (appInForeground) {
            emitChallengeSignRequest(challenge);
        } else if (settingsRepository.load().isNotificationsEnabled()) {
            // Respect Android background restrictions: show user-visible notification instead of background prompt
            notificationHelper.notifyIncomingChallenge(trusted.getDisplayName(), challenge.getPurpose());
        }
    }

    @Override
    public void onAuthVerificationResult(
            @NonNull String authSessionId,
            boolean verified,
            @NonNull String status,
            @NonNull String message
    ) {
        AuthChallenge currentActive = activeChallenge;
        if (currentActive != null
                && !currentActive.getAuthSessionId().equals(authSessionId)) {
            return;
        }
        cancelChallengeTimerOnly();
        activeChallenge = null;
        PairedComputer prevPc = currentAuthSnapshot.selectedComputer;
        PairedComputer pc = prevPc != null
                ? resolveLivePairedComputer(prevPc.getDeviceId(), prevPc)
                : resolveSelectedComputer(computersLiveData.getValue() != null
                        ? computersLiveData.getValue()
                        : trustedComputerStore.getAll());
        String pcName = pc != null ? pc.getDisplayName() : "Windows";

        if (verified) {
            String authoritativeMessage = (message != null && !message.trim().isEmpty())
                    ? message.trim()
                    : ProtocolConstants.VERIFIED_STATUS_HEADLINE;
            lastAuthResultSummary = authoritativeMessage;
            postAuthState(RemoteAuthState.AUTHORIZATION_VERIFIED, pc, null,
                    ProtocolConstants.VERIFIED_STATUS_HEADLINE,
                    authoritativeMessage + "\n(" + pcName + ": " + status + ")",
                    true);
            recordActivity(ActivityLogItem.Category.AUTHENTICATION, ActivityLogItem.Outcome.SUCCESS,
                    "Authorization Verified",
                    pcName + ": " + authoritativeMessage,
                    pcName);
        } else {
            lastAuthResultSummary = "Rejected (" + status + "): " + message;
            postAuthState(RemoteAuthState.AUTHORIZATION_REJECTED, pc, null,
                    "Authorization Rejected",
                    pcName + " rejected authentication (" + status + "): " + message,
                    false);
            recordActivity(ActivityLogItem.Category.SECURITY, ActivityLogItem.Outcome.FAILURE,
                    "Authorization Rejected",
                    pcName + " rejected signature (" + status + "): " + message,
                    pcName);
        }
    }

    @Override
    public void onAuthCancelled(@NonNull String authSessionId, @Nullable String reason) {
        AuthChallenge currentActive = activeChallenge;
        if (currentActive != null
                && !currentActive.getAuthSessionId().equals(authSessionId)) {
            return;
        }
        cancelActiveChallenge(reason != null ? reason : "Cancelled by Windows");
        PairedComputer prevPc = currentAuthSnapshot.selectedComputer;
        PairedComputer pc = prevPc != null ? resolveLivePairedComputer(prevPc.getDeviceId(), prevPc) : null;
        postAuthState(RemoteAuthState.AUTHENTICATION_CANCELLED, pc, null,
                "Authentication Cancelled", reason != null ? reason : "Cancelled by Windows.", false);
    }

    @Override
    public void onAuthExpired(@NonNull String authSessionId, @Nullable String message) {
        AuthChallenge currentActive = activeChallenge;
        if (currentActive != null
                && !currentActive.getAuthSessionId().equals(authSessionId)) {
            return;
        }
        handleChallengeExpired();
    }

    @Override
    public void onServerError(@NonNull String code, @NonNull String message, @Nullable String authSessionId) {
        if ("DEVICE_REVOKED".equals(code)) {
            onAuthenticationRejected(code, message);
            return;
        }
        if (authSessionId != null || "TARGET_DEVICE_OFFLINE".equals(code) || "DEVICES_NOT_PAIRED".equals(code)) {
            cancelActiveChallenge(message);
            postAuthState(
                    "TARGET_DEVICE_OFFLINE".equals(code) ? RemoteAuthState.COMPUTER_OFFLINE : RemoteAuthState.ERROR,
                    currentAuthSnapshot.selectedComputer, null,
                    code, message, false
            );
        }
        recordActivity(ActivityLogItem.Category.INTERNET, ActivityLogItem.Outcome.WARNING,
                "Server Notice (" + code + ")", message, null);
    }

    @Override
    public void onDisconnected(boolean intentional, @NonNull String reason) {
        cancelSessionRotationTask();
        if (activeChallenge != null) {
            cancelActiveChallenge("Connection lost");
            postAuthState(RemoteAuthState.CONNECTION_LOST, currentAuthSnapshot.selectedComputer, null,
                    "Connection Lost", "WebSocket disconnected during authentication: " + reason, false);
        } else {
            updateBaselineAuthState(trustedComputerStore.getAll());
        }

        ConnectionState st = currentSnapshot.state;
        if (intentional || userDisconnected || shutdownRequested.get()
                || st == ConnectionState.MANUALLY_DISCONNECTED
                || st == ConnectionState.WAITING_FOR_NETWORK
                || st == ConnectionState.DEVICE_REVOKED
                || st == ConnectionState.SESSION_EXPIRED
                || st == ConnectionState.CERTIFICATE_TRUST_FAILED
                || st == ConnectionState.AUTHENTICATION_FAILED) {
            return;
        }

        AppSettings settings = settingsRepository.load();
        ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
        if (vr.isValid() && vr.getEndpoints() != null && !isRequiredNetworkAvailable(settings, vr.getEndpoints())) {
            updateConnection(
                    ConnectionState.WAITING_FOR_NETWORK,
                    currentSnapshot.serverBaseUrl,
                    false,
                    currentSnapshot.deviceRegistered,
                    currentSnapshot.sessionAuthenticated,
                    false,
                    currentSnapshot.lastHealth,
                    currentSnapshot.sessionExpiresAtUtc,
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI
                            ? "Wi-Fi unavailable. Waiting for Wi-Fi to reconnect automatically..."
                            : "Network unavailable. Waiting for network to reconnect automatically...",
                    null,
                    settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI
                            ? "Waiting for Wi-Fi"
                            : "Waiting for Network"
            );
            return;
        }

        recordActivity(ActivityLogItem.Category.INTERNET, ActivityLogItem.Outcome.WARNING,
                "Connection Lost", reason, null);
        scheduleReconnectIfAllowed(attemptGeneration.get(), reason);
    }

    // -------------------------------------------------------------------------
    // Helpers (Timers, Reconnect, Merge, State Publishing)
    // -------------------------------------------------------------------------

    private void emitChallengeSignRequest(@NonNull AuthChallenge challenge) {
        PairedComputer trusted = trustedComputerStore.getById(challenge.getLaptopDeviceId());
        String pcName = trusted != null ? trusted.getDisplayName() : challenge.getLaptopDeviceId();
        WindowsSessionState sessionState;
        synchronized (latestSessionStateByDeviceId) {
            sessionState = latestSessionStateByDeviceId.get(challenge.getLaptopDeviceId());
        }
        String sessionSuffix = sessionState != null && sessionState != WindowsSessionState.UNKNOWN
                ? " • Windows: " + sessionState.getDisplayLabel()
                : "";
        byte[] canonicalBytes = ChallengePayloadCodec.encodeCanonicalSignableBytes(challenge);

        biometricRequestLiveData.postValue(new PendingBiometricSignRequest(
                challenge.getChallengeId(),
                PendingBiometricSignRequest.OperationType.AUTH_CHALLENGE,
                "Authenticate " + pcName,
                "Purpose: " + challenge.getPurpose() + sessionSuffix,
                "Verify your fingerprint to sign the fresh single-use cryptographic challenge from "
                        + pcName + ". Windows remains locked after verification.",
                canonicalBytes,
                challenge,
                null,
                null,
                null,
                null,
                challenge.getExpiresAtUtcMillis()
        ));
    }

    private void startChallengeCountdownTimer(@NonNull AuthChallenge challenge, @NonNull PairedComputer computer) {
        cancelChallengeTimerOnly();
        challengeTimerFuture = scheduler.scheduleAtFixedRate(() -> {
            AuthChallenge cur = activeChallenge;
            if (cur == null || !cur.getChallengeId().equals(challenge.getChallengeId())) {
                cancelChallengeTimerOnly();
                return;
            }
            long rem = cur.getRemainingMillis(System.currentTimeMillis());
            if (rem <= 0L) {
                handleChallengeExpired();
                return;
            }
            RemoteAuthSnapshot snap = currentAuthSnapshot;
            currentAuthSnapshot = new RemoteAuthSnapshot(
                    snap.state, computer, cur, rem, snap.headline, snap.detailMessage, snap.verified, lastAuthResultSummary
            );
            remoteAuthLiveData.postValue(currentAuthSnapshot);
        }, 0L, 1L, TimeUnit.SECONDS);
    }

    private void handleChallengeExpired() {
        cancelChallengeTimerOnly();
        activeChallenge = null;
        biometricRequestLiveData.postValue(null);
        PairedComputer prevPc = currentAuthSnapshot.selectedComputer;
        PairedComputer pc = prevPc != null ? resolveLivePairedComputer(prevPc.getDeviceId(), prevPc) : null;
        postAuthState(RemoteAuthState.CHALLENGE_EXPIRED, pc, null,
                "Challenge Expired", "The cryptographic challenge expired before completion. Request a new challenge.", false);
    }

    private void cancelActiveChallenge(@NonNull String reason) {
        cancelChallengeTimerOnly();
        activeChallenge = null;
        biometricRequestLiveData.postValue(null);
    }

    private void cancelChallengeTimerOnly() {
        if (challengeTimerFuture != null) {
            challengeTimerFuture.cancel(false);
            challengeTimerFuture = null;
        }
    }

    private void startSessionRotationLoop() {
        cancelSessionRotationTask();
        sessionRotationFuture = scheduler.scheduleWithFixedDelay(() -> {
            if (!wsClient.isAuthenticated()) {
                return;
            }
            DeviceSession cur = sessionStore.load();
            if (cur == null) {
                return;
            }
            if (!cur.shouldRotate(System.currentTimeMillis(), 10 * 60_000L)) {
                return;
            }
            AppSettings settings = settingsRepository.load();
            ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
            if (!vr.isValid() || vr.getEndpoints() == null) {
                return;
            }
            if (!isSessionValidForServer(cur, vr.getEndpoints().getNormalizedBaseUrl())) {
                return;
            }
            try {
                DeviceSession rotated = apiClient.rotateSession(
                        vr.getEndpoints().getApiBaseUrl(),
                        vr.getEndpoints().getNormalizedBaseUrl(),
                        cur.getSessionToken(),
                        settings.getConnectionTimeoutSeconds()
                );
                sessionStore.save(rotated);
                wsClient.sendSessionRefresh(rotated.getSessionToken());
                String deviceId = identityManager.getOrCreateDeviceId();
                boolean stillAuth = wsClient.isAuthenticated();
                updateConnection(
                        stillAuth ? ConnectionState.CONNECTED_AND_AUTHENTICATED : currentSnapshot.state,
                        currentSnapshot.serverBaseUrl, true, true,
                        true, stillAuth, currentSnapshot.lastHealth,
                        rotated.getExpiresAtUtcIso(), currentSnapshot.lastSuccessfulConnectionMillis,
                        stillAuth
                                ? "Connected and authenticated (" + deviceId + ")."
                                : currentSnapshot.statusMessage,
                        null,
                        stillAuth ? "Connected" : currentSnapshot.reconnectionStatus);
            } catch (BackendApiException apiEx) {
                if (apiEx.getHttpStatusCode() == 401) {
                    sessionStore.clear();
                    wsClient.disconnect("Session expired");
                    handleExpiredSessionState(settings, vr.getEndpoints(), currentSnapshot.lastHealth,
                            "Session expired during renewal. Fingerprint verification is required.");
                } else if ("DEVICE_REVOKED".equals(apiEx.getErrorCode())) {
                    onAuthenticationRejected("DEVICE_REVOKED", apiEx.getServerMessage());
                    wsClient.disconnect("Device revoked");
                }
            } catch (Exception ignored) {
                // Transient network error: retry on next cycle or reconnect
            }
        }, 2, 2, TimeUnit.MINUTES);
    }

    private void syncAuthenticatedSnapshotIfStale(@Nullable String resolvedServerUrl) {
        if (!wsClient.isAuthenticated()) {
            return;
        }
        ConnectionSnapshot s = currentSnapshot;
        if (s.state == ConnectionState.CONNECTED_AND_AUTHENTICATED
                && s.webSocketAuthenticated
                && s.sessionAuthenticated) {
            return;
        }
        DeviceSession session = sessionStore.load();
        String serverUrl = resolvedServerUrl != null && !resolvedServerUrl.isEmpty()
                ? resolvedServerUrl
                : s.serverBaseUrl;
        String deviceId = identityManager.getOrCreateDeviceId();
        Long lastOk = s.lastSuccessfulConnectionMillis != null
                ? s.lastSuccessfulConnectionMillis
                : System.currentTimeMillis();
        updateConnection(
                ConnectionState.CONNECTED_AND_AUTHENTICATED,
                serverUrl,
                true,
                true,
                true,
                true,
                s.lastHealth,
                session != null ? session.getExpiresAtUtcIso() : s.sessionExpiresAtUtc,
                lastOk,
                "Connected and authenticated (" + deviceId + ").",
                null,
                "Connected"
        );
    }

    private void cancelSessionRotationTask() {
        if (sessionRotationFuture != null) {
            sessionRotationFuture.cancel(false);
            sessionRotationFuture = null;
        }
    }

    private boolean shouldAutoReconnect(@NonNull AppSettings settings) {
        return !shutdownRequested.get()
                && !userDisconnected
                && !settingsRepository.isManuallyDisconnected()
                && settings.isAutoConnectEnabled()
                && settings.isAutoReconnectEnabled()
                && !identityManager.isRevoked();
    }

    private static boolean isPermanentAuthFailureCode(@Nullable String errorCode) {
        if (errorCode == null) {
            return false;
        }
        return "DEVICE_REVOKED".equals(errorCode)
                || "DEVICE_DISABLED".equals(errorCode)
                || "INVALID_POP_SIGNATURE".equals(errorCode)
                || "INVALID_CREDENTIALS".equals(errorCode)
                || "UNAUTHORIZED_DEVICE".equals(errorCode);
    }

    private void scheduleReconnectIfAllowed(long expectedGen, @NonNull String reason) {
        AppSettings settings = settingsRepository.load();
        if (expectedGen != attemptGeneration.get() || shutdownRequested.get()) {
            return;
        }
        if (!shouldAutoReconnect(settings)) {
            ConnectionState nextState = userDisconnected
                    ? ConnectionState.MANUALLY_DISCONNECTED
                    : ConnectionState.DISCONNECTED;
            updateConnection(nextState, currentSnapshot.serverBaseUrl,
                    false, currentSnapshot.deviceRegistered, currentSnapshot.sessionAuthenticated, false,
                    currentSnapshot.lastHealth, currentSnapshot.sessionExpiresAtUtc,
                    currentSnapshot.lastSuccessfulConnectionMillis,
                    userDisconnected
                            ? "Manually disconnected."
                            : "Disconnected (automatic reconnection disabled).",
                    reason,
                    userDisconnected ? "Paused (Manual Disconnect)" : "Auto Connect Disabled");
            return;
        }

        int attempt = reconnectAttempt.incrementAndGet();
        long delayMs = backoffPolicy.computeDelayMillis(attempt);
        String delayLabel = delayMs >= 1_000L
                ? ((delayMs + 500L) / 1_000L) + "s"
                : delayMs + "ms";
        String reconnectLabel = "Attempt " + attempt + " — retrying in " + delayLabel;

        updateConnection(ConnectionState.RECONNECTING, currentSnapshot.serverBaseUrl,
                false, currentSnapshot.deviceRegistered, currentSnapshot.sessionAuthenticated, false,
                currentSnapshot.lastHealth, currentSnapshot.sessionExpiresAtUtc,
                currentSnapshot.lastSuccessfulConnectionMillis,
                "Connection lost. Reconnecting in " + delayLabel + " (attempt " + attempt + ")...",
                reason,
                reconnectLabel);

        cancelReconnectTask();
        reconnectFuture = scheduler.schedule(() -> networkExecutor.execute(() -> {
            if (expectedGen != attemptGeneration.get() || shutdownRequested.get() || userDisconnected) {
                return;
            }
            connectInternal(expectedGen, true);
        }), delayMs, TimeUnit.MILLISECONDS);
    }

    private void cancelReconnectTask() {
        if (reconnectFuture != null) {
            reconnectFuture.cancel(false);
            reconnectFuture = null;
        }
    }

    private void mergeAndPublishComputers(@NonNull List<PhoneKeyApiClient.ServerDeviceRecord> remoteDevices) {
        String myId = identityManager.getOrCreateDeviceId();
        Set<String> serverPairedIds = new HashSet<>();
        Map<String, PhoneKeyApiClient.ServerDeviceRecord> windowsById = new HashMap<>();

        for (PhoneKeyApiClient.ServerDeviceRecord r : remoteDevices) {
            if (myId.equals(r.deviceId)) {
                serverPairedIds.addAll(r.pairedWithDeviceIds);
            } else if ("WINDOWS".equalsIgnoreCase(r.deviceType)) {
                windowsById.put(r.deviceId, r);
            }
        }

        List<PairedComputer> localPinned = trustedComputerStore.getAll();
        List<PairedComputer> merged = new ArrayList<>();
        Set<String> seenIds = new HashSet<>();

        for (PairedComputer local : localPinned) {
            seenIds.add(local.getDeviceId());
            PhoneKeyApiClient.ServerDeviceRecord r = windowsById.get(local.getDeviceId());
            if (r != null) {
                boolean keyMatches = local.getPublicKeyFingerprint().equalsIgnoreCase(r.publicKeyFingerprint);
                boolean isOnline = r.isOnline && keyMatches && !r.isRevoked && serverPairedIds.contains(local.getDeviceId());
                WindowsSessionState sessionState = WindowsSessionState.UNKNOWN;
                String sessionUpdatedAt = null;
                if (isOnline) {
                    WindowsSessionState fromRest = WindowsSessionState.fromWire(r.windowsSessionState);
                    synchronized (latestSessionStateByDeviceId) {
                        WindowsSessionState fromWs = latestSessionStateByDeviceId.get(local.getDeviceId());
                        if (fromRest != WindowsSessionState.UNKNOWN) {
                            sessionState = fromRest;
                            sessionUpdatedAt = r.windowsSessionStateUpdatedAtUtc;
                            latestSessionStateByDeviceId.put(local.getDeviceId(), fromRest);
                            if (sessionUpdatedAt != null) {
                                latestSessionUpdatedAtByDeviceId.put(local.getDeviceId(), sessionUpdatedAt);
                            }
                        } else if (fromWs != null) {
                            sessionState = fromWs;
                            sessionUpdatedAt = latestSessionUpdatedAtByDeviceId.get(local.getDeviceId());
                        }
                    }
                }
                merged.add(new PairedComputer(
                        local.getDeviceId(),
                        r.displayName,
                        local.getPublicKeyFingerprint(),
                        r.isEnabled && keyMatches,
                        r.isRevoked || !keyMatches,
                        isOnline,
                        true,
                        r.lastSeenAtUtc,
                        local.getPairedAtUtc(),
                        sessionState,
                        sessionUpdatedAt
                ));
            } else {
                merged.add(local.withOnline(false, local.getLastSeenAtUtc()));
            }
        }

        // Surface server-paired Windows computers not yet pinned locally (marked unpinned, never auto-trusted!)
        for (String pairedId : serverPairedIds) {
            if (!seenIds.contains(pairedId) && windowsById.containsKey(pairedId)) {
                PhoneKeyApiClient.ServerDeviceRecord r = windowsById.get(pairedId);
                if (r != null && !r.isRevoked) {
                    merged.add(new PairedComputer(
                            r.deviceId, r.displayName, r.publicKeyFingerprint, r.isEnabled,
                            false, r.isOnline, false, r.lastSeenAtUtc, r.registeredAtUtc
                    ));
                }
            }
        }

        computersLiveData.postValue(merged);
        updateConnectionCounts(merged);
        updateBaselineAuthState(merged);
    }

    private void updateConnectionCounts(@NonNull List<PairedComputer> computers) {
        int paired = 0;
        int online = 0;
        for (PairedComputer pc : computers) {
            if (!pc.isRevoked()) {
                paired++;
                if (pc.isOnline()) {
                    online++;
                }
            }
        }
        ConnectionSnapshot s = currentSnapshot;
        currentSnapshot = new ConnectionSnapshot(
                s.state, s.serverBaseUrl, s.serverReachable, s.deviceRegistered,
                s.sessionAuthenticated, s.webSocketAuthenticated, s.lastHealth,
                s.sessionExpiresAtUtc, s.lastSuccessfulConnectionMillis, s.statusMessage,
                s.lastError, paired, online, s.reconnectionStatus, s.autoConnectEnabled
        );
        connectionLiveData.postValue(currentSnapshot);
    }

    private void updateAutoConnectFlagInSnapshot(boolean autoConnectEnabled) {
        ConnectionSnapshot s = currentSnapshot;
        currentSnapshot = new ConnectionSnapshot(
                s.state, s.serverBaseUrl, s.serverReachable, s.deviceRegistered,
                s.sessionAuthenticated, s.webSocketAuthenticated, s.lastHealth,
                s.sessionExpiresAtUtc, s.lastSuccessfulConnectionMillis, s.statusMessage,
                s.lastError, s.pairedComputerCount, s.onlineComputerCount,
                defaultReconnectionStatus(s.state, autoConnectEnabled), autoConnectEnabled
        );
        connectionLiveData.postValue(currentSnapshot);
    }

    private void updateBaselineAuthState(@NonNull List<PairedComputer> computers) {
        if (activeChallenge != null) {
            return;
        }
        PairedComputer selected = resolveSelectedComputer(computers);
        // Preserve recent terminal outcome headlines (e.g. AUTHORIZATION_VERIFIED / AUTHENTICATION_CANCELLED)
        // while keeping the selected computer's live online + Windows session state freshly synchronized
        // so the Authentication tab reflects LOCKED/UNLOCKED immediately and keeps Authenticate PC enabled.
        RemoteAuthState curState = currentAuthSnapshot.state;
        boolean isTerminalOutcome = curState == RemoteAuthState.AUTHORIZATION_VERIFIED
                || curState == RemoteAuthState.AUTHORIZATION_REJECTED
                || curState == RemoteAuthState.AUTHENTICATION_CANCELLED
                || curState == RemoteAuthState.CHALLENGE_EXPIRED
                || curState == RemoteAuthState.FINGERPRINT_REJECTED;
        if (isTerminalOutcome && wsClient.isAuthenticated() && selected != null) {
            postAuthState(
                    curState,
                    selected,
                    null,
                    currentAuthSnapshot.headline,
                    currentAuthSnapshot.detailMessage,
                    currentAuthSnapshot.verified
            );
            return;
        }
        if (!wsClient.isAuthenticated()) {
            postAuthState(
                    currentSnapshot.deviceRegistered ? RemoteAuthState.SERVER_DISCONNECTED : RemoteAuthState.DEVICE_NOT_REGISTERED,
                    selected, null,
                    currentSnapshot.deviceRegistered ? "Server Disconnected" : "Device Not Registered",
                    "Connect to the PhoneKey server to request cryptographic authentication.",
                    false
            );
        } else if (selected == null) {
            postAuthState(RemoteAuthState.NO_PAIRED_COMPUTER, null, null,
                    "No Paired Computer", "Scan a Windows QR pairing code from the Computers tab.", false);
        } else if (!selected.isOnline()) {
            postAuthState(RemoteAuthState.COMPUTER_OFFLINE, selected, null,
                    "Computer Offline", selected.getDisplayName() + " is currently offline.", false);
        } else {
            postAuthState(RemoteAuthState.IDLE, selected, null,
                    "Ready to Authorize", selected.getDisplayName() + " is online and ready for fingerprint-backed verification.", false);
        }
    }

    @NonNull
    private PairedComputer resolveLivePairedComputer(
            @NonNull String deviceId,
            @NonNull PairedComputer fallbackTrusted
    ) {
        List<PairedComputer> liveList = computersLiveData.getValue();
        if (liveList != null) {
            for (PairedComputer pc : liveList) {
                if (pc.getDeviceId().equals(deviceId)) {
                    return pc;
                }
            }
        }
        WindowsSessionState cachedState;
        String cachedTs;
        synchronized (latestSessionStateByDeviceId) {
            cachedState = latestSessionStateByDeviceId.get(deviceId);
            cachedTs = latestSessionUpdatedAtByDeviceId.get(deviceId);
        }
        PairedComputer onlineCopy = fallbackTrusted.isOnline()
                ? fallbackTrusted
                : fallbackTrusted.withOnline(true, IsoTimestampParser.formatUtcIso(System.currentTimeMillis()));
        if (cachedState != null && cachedState != WindowsSessionState.UNKNOWN) {
            return onlineCopy.withWindowsSessionState(cachedState, cachedTs);
        }
        return onlineCopy;
    }

    @Nullable
    private PairedComputer resolveSelectedComputer(@NonNull List<PairedComputer> list) {
        String selectedId = trustedComputerStore.getSelectedComputerId();
        if (selectedId != null) {
            for (PairedComputer pc : list) {
                if (pc.getDeviceId().equals(selectedId)) {
                    return pc;
                }
            }
        }
        return list.isEmpty() ? null : list.get(0);
    }

    /**
     * Handles HTTP 404 DEVICE_NOT_FOUND from an explicitly trusted (TLS-verified / SPKI-pinned)
     * backend whose database was replaced on the same URL. Clears stale local server-registration
     * metadata and expired sessions while PRESERVING Android Keystore cryptographic keys, the
     * persistent Android device ID, and locally pinned computer records, then transitions cleanly
     * to REGISTRATION_REQUIRED (and initiates foreground biometric PoP registration when eligible).
     * Never bypasses BiometricPrompt, never fabricates DeviceLink pairings, and never handles
     * DEVICE_REVOKED or DEVICE_DISABLED.
     */
    private void handleDeviceNotFoundOnTrustedServer(@NonNull String serverUrl, @Nullable String serverMessage) {
        cancelReconnectTask();
        cancelSessionRotationTask();
        stopRelayServiceIfAvailable();
        identityManager.clearServerRegistrationPreserveKeys();

        String statusMsg = "Server no longer has this device registered (backend replaced). "
                + "Existing Android Keystore keys preserved — verify your fingerprint to re-register.";
        updateConnection(
                ConnectionState.REGISTRATION_REQUIRED,
                serverUrl,
                true,
                false,
                false,
                false,
                currentSnapshot.lastHealth,
                null,
                currentSnapshot.lastSuccessfulConnectionMillis,
                statusMsg,
                null,
                "Action Required (Registration Required)"
        );

        recordActivity(
                ActivityLogItem.Category.INTERNET,
                ActivityLogItem.Outcome.WARNING,
                "Device Re-Registration Required",
                "Trusted server at " + serverUrl + " reported DEVICE_NOT_FOUND"
                        + (serverMessage != null && !serverMessage.isEmpty() ? " (" + serverMessage + ")" : "")
                        + ". Cleared stale registration flag while preserving Android Keystore keys and paired computers.",
                null
        );
        updateBaselineAuthState(trustedComputerStore.getAll());

        if (appInForeground
                && !sessionReauthPromptCancelledByUser
                && biometricRequestLiveData.getValue() == null
                && keyManager != null) {
            beginDeviceRegistration();
        }
    }

    private void handleApiAuthError(@NonNull BackendApiException apiEx, @NonNull String serverUrl) {
        if ("DEVICE_REVOKED".equals(apiEx.getErrorCode())) {
            cancelReconnectTask();
            stopRelayServiceIfAvailable();
            identityManager.markRevoked();
            updateConnection(ConnectionState.DEVICE_REVOKED, serverUrl, true, true, false, false,
                    currentSnapshot.lastHealth, null, currentSnapshot.lastSuccessfulConnectionMillis,
                    "This Android device was revoked on the server.", apiEx.getServerMessage(),
                    "Blocked (Device Revoked)");
        } else if (apiEx.getHttpStatusCode() == 404 && "DEVICE_NOT_FOUND".equals(apiEx.getErrorCode())) {
            handleDeviceNotFoundOnTrustedServer(serverUrl, apiEx.getServerMessage());
        } else if (apiEx.getHttpStatusCode() == 401) {
            sessionStore.clear();
            AppSettings settings = settingsRepository.load();
            ServerUrlPolicy.ValidationResult vr = validateSettingsUrl(settings);
            if (vr.isValid() && vr.getEndpoints() != null) {
                handleExpiredSessionState(settings, vr.getEndpoints(), currentSnapshot.lastHealth,
                        "Session expired. Fingerprint verification is required to establish a fresh session.");
            } else {
                updateConnection(ConnectionState.SESSION_EXPIRED, serverUrl, true, true, false, false,
                        currentSnapshot.lastHealth, null, currentSnapshot.lastSuccessfulConnectionMillis,
                        "Session expired. Tap 'Reauthenticate' to establish a fresh session.", apiEx.getServerMessage(),
                        "Action Required (Session Expired)");
            }
        } else if (isPermanentAuthFailureCode(apiEx.getErrorCode())) {
            cancelReconnectTask();
            stopRelayServiceIfAvailable();
            updateConnection(ConnectionState.AUTHENTICATION_FAILED, serverUrl, true, currentSnapshot.deviceRegistered,
                    false, false, currentSnapshot.lastHealth, null, currentSnapshot.lastSuccessfulConnectionMillis,
                    apiEx.getServerMessage(), apiEx.getMessage(),
                    "Blocked (Authentication Failed)");
        } else {
            updateConnection(ConnectionState.CONNECTION_ERROR, serverUrl, true, currentSnapshot.deviceRegistered,
                    currentSnapshot.sessionAuthenticated, wsClient.isAuthenticated(), currentSnapshot.lastHealth,
                    currentSnapshot.sessionExpiresAtUtc, currentSnapshot.lastSuccessfulConnectionMillis,
                    apiEx.getServerMessage(), apiEx.getMessage());
        }
    }

    private ServerUrlPolicy.ValidationResult validateSettingsUrl(@NonNull AppSettings settings) {
        ServerUrlPolicy.ValidationResult vr = ServerUrlPolicy.validateAndResolve(
                settings.getServerBaseUrl(),
                BuildConfig.DEBUG,
                settings.isAllowDebugLoopbackHttp(),
                settings.getConnectionProfile()
        );
        if (!vr.isValid()) {
            return vr;
        }
        if (settings.getConnectionProfile() == ConnectionProfile.LOCAL_WIFI
                && trustedLocalServerStore.load() == null) {
            return ServerUrlPolicy.ValidationResult.fail(
                    "Local Wi-Fi Mode requires explicit server certificate enrollment. Scan the Local Wi-Fi QR code shown on Windows first."
            );
        }
        return vr;
    }

    private void updateConnection(
            @NonNull ConnectionState state,
            @NonNull String serverBaseUrl,
            boolean serverReachable,
            boolean deviceRegistered,
            boolean sessionAuthenticated,
            boolean webSocketAuthenticated,
            @Nullable ServerHealthStatus lastHealth,
            @Nullable String sessionExpiresAtUtc,
            @Nullable Long lastSuccessfulConnectionMillis,
            @NonNull String statusMessage,
            @Nullable String lastError
    ) {
        boolean autoConnect = settingsRepository.load().isAutoConnectEnabled();
        updateConnection(
                state, serverBaseUrl, serverReachable, deviceRegistered, sessionAuthenticated,
                webSocketAuthenticated, lastHealth, sessionExpiresAtUtc, lastSuccessfulConnectionMillis,
                statusMessage, lastError, defaultReconnectionStatus(state, autoConnect)
        );
    }

    private void updateConnection(
            @NonNull ConnectionState state,
            @NonNull String serverBaseUrl,
            boolean serverReachable,
            boolean deviceRegistered,
            boolean sessionAuthenticated,
            boolean webSocketAuthenticated,
            @Nullable ServerHealthStatus lastHealth,
            @Nullable String sessionExpiresAtUtc,
            @Nullable Long lastSuccessfulConnectionMillis,
            @NonNull String statusMessage,
            @Nullable String lastError,
            @NonNull String reconnectionStatus
    ) {
        boolean autoConnect = settingsRepository.load().isAutoConnectEnabled();
        currentSnapshot = new ConnectionSnapshot(
                state, serverBaseUrl, serverReachable, deviceRegistered, sessionAuthenticated,
                webSocketAuthenticated, lastHealth, sessionExpiresAtUtc, lastSuccessfulConnectionMillis,
                statusMessage, lastError, currentSnapshot.pairedComputerCount, currentSnapshot.onlineComputerCount,
                reconnectionStatus, autoConnect
        );
        connectionLiveData.postValue(currentSnapshot);
    }

    @NonNull
    private static String defaultReconnectionStatus(@NonNull ConnectionState state, boolean autoConnectEnabled) {
        switch (state) {
            case CONNECTED_AND_AUTHENTICATED:
                return "Connected";
            case WAITING_FOR_NETWORK:
                return "Waiting for Network";
            case DISCOVERING_SERVER:
                return "Discovering trusted PC on Wi-Fi...";
            case CONNECTING:
                return "Connecting...";
            case AUTHENTICATING:
                return "Authenticating...";
            case RECONNECTING:
                return "Reconnecting...";
            case MANUALLY_DISCONNECTED:
                return "Paused (Manual Disconnect)";
            case CERTIFICATE_TRUST_FAILED:
                return "Blocked (Certificate Pin Mismatch)";
            case AUTHENTICATION_FAILED:
                return "Blocked (Authentication Failed)";
            case DEVICE_REVOKED:
                return "Blocked (Device Revoked)";
            case SESSION_EXPIRED:
                return "Action Required (Session Expired)";
            default:
                return autoConnectEnabled ? "Idle (Auto Connect Enabled)" : "Auto Connect Disabled";
        }
    }

    private void startRelayServiceIfAvailable() {
        if (appContext != null) {
            PhoneKeyRelayService.startIfPermitted(appContext);
        }
    }

    private void stopRelayServiceIfAvailable() {
        if (appContext != null) {
            PhoneKeyRelayService.stop(appContext);
        }
    }

    private void postAuthState(
            @NonNull RemoteAuthState state,
            @Nullable PairedComputer selected,
            @Nullable AuthChallenge challenge,
            @NonNull String headline,
            @NonNull String detail,
            boolean verified
    ) {
        long rem = challenge != null ? challenge.getRemainingMillis(System.currentTimeMillis()) : 0L;
        currentAuthSnapshot = new RemoteAuthSnapshot(
                state, selected, challenge, rem, headline, detail, verified, lastAuthResultSummary
        );
        remoteAuthLiveData.postValue(currentAuthSnapshot);
    }

    private void recordActivity(
            @NonNull ActivityLogItem.Category category,
            @NonNull ActivityLogItem.Outcome outcome,
            @NonNull String title,
            @NonNull String description,
            @Nullable String computerName
    ) {
        activityHistory.record(category, outcome, title, description, computerName);
        activityLiveData.postValue(activityHistory.getAll());
    }

    @NonNull
    private static String safeMsg(@NonNull Throwable t) {
        return t.getMessage() != null && !t.getMessage().trim().isEmpty()
                ? t.getMessage().trim()
                : t.getClass().getSimpleName();
    }
}
