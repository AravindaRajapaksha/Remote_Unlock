package com.nuranova.phonekey.network;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.arch.core.executor.testing.InstantTaskExecutorRule;

import com.nuranova.phonekey.model.AppSettings;
import com.nuranova.phonekey.model.ConnectionProfile;
import com.nuranova.phonekey.model.ConnectionState;
import com.nuranova.phonekey.model.DeviceSession;
import com.nuranova.phonekey.model.PairedComputer;
import com.nuranova.phonekey.model.RemoteAuthState;
import com.nuranova.phonekey.model.TrustedLocalServerIdentity;
import com.nuranova.phonekey.model.WindowsSessionState;
import com.nuranova.phonekey.notifications.PhoneKeyNotificationHelper;
import com.nuranova.phonekey.protocol.Base64Compat;
import com.nuranova.phonekey.protocol.IsoTimestampParser;
import com.nuranova.phonekey.protocol.ProtocolConstants;
import com.nuranova.phonekey.protocol.ReconnectBackoffPolicy;
import com.nuranova.phonekey.security.DeviceIdentityManager;
import com.nuranova.phonekey.security.EncryptedSessionStore;
import com.nuranova.phonekey.storage.ActivityHistoryRepository;
import com.nuranova.phonekey.storage.SettingsRepository;
import com.nuranova.phonekey.storage.TrustedComputerStore;
import com.nuranova.phonekey.storage.TrustedLocalServerStore;

import org.json.JSONObject;
import org.junit.After;
import org.junit.Rule;
import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import javax.net.SocketFactory;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocketFactory;

import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okhttp3.mockwebserver.Dispatcher;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

/**
 * Phase 08B Android automated regression tests verifying Windows session-state updates
 * (Locked / Unlocked / Disconnected), phone-initiated "Authenticate PC" challenge-response
 * with locked-Windows result rendering, cancellation, and backend restart recovery.
 */
public final class Phase08BLockedWindowsAuthTest {

    @Rule
    public final InstantTaskExecutorRule instantExecutorRule = new InstantTaskExecutorRule();

    private static final String WIN_FP =
            "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";

    private final List<PhoneKeyConnectionManager> managers = new ArrayList<>();
    private final List<MockWebServer> servers = new ArrayList<>();

    @After
    public void tearDown() {
        for (PhoneKeyConnectionManager m : managers) {
            try { m.shutdown(); } catch (Exception ignored) {}
        }
        managers.clear();
        for (MockWebServer s : servers) {
            try { s.shutdown(); } catch (Exception ignored) {}
        }
        servers.clear();
    }

    @Test
    public void receivesLiveWindowsSessionStatesAndCompletesPhoneInitiatedLockedAuth() throws Exception {
        TlsFixture tls = createTlsFixture();
        AtomicReference<String> serverSessionState = new AtomicReference<>("LOCKED");
        AtomicBoolean authRequestSeen = new AtomicBoolean(false);
        AtomicBoolean signedResponseSeen = new AtomicBoolean(false);
        CopyOnWriteArrayList<WebSocket> sockets = new CopyOnWriteArrayList<>();

        MockWebServer server = startRelayServer(tls, serverSessionState, authRequestSeen, signedResponseSeen, sockets);
        String baseUrl = "https://127.0.0.1:" + server.getPort();
        PhoneKeyConnectionManager mgr = createManager(baseUrl, tls, true);
        mgr.setAppInForeground(true);
        mgr.onApplicationStarted();

        boolean connected1 = waitUntil(5000, () -> mgr.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED);
        assertTrue("Expected connected WSS but was " + mgr.getCurrentConnectionSnapshot().state
                + " msg=" + mgr.getCurrentConnectionSnapshot().statusMessage
                + " err=" + mgr.getCurrentConnectionSnapshot().lastError, connected1);

        // 1. Live Windows session state updates to LOCKED
        assertTrue("Expected paired computer to reflect WindowsSessionState.LOCKED",
                waitUntil(5000, () -> {
                    List<PairedComputer> pcs = mgr.getPairedComputers().getValue();
                    return pcs != null && !pcs.isEmpty()
                            && pcs.get(0).isOnline()
                            && pcs.get(0).getWindowsSessionState() == WindowsSessionState.LOCKED;
                }));
        assertTrue(mgr.getConnectionSecuritySummary().contains("SPKI Pin Verified"));

        // 2. Press "Authenticate PC" -> sends AUTH_SESSION_REQUEST -> receives AUTH_CHALLENGE -> emits BiometricPrompt request
        mgr.requestAuthenticationForSelectedComputer(ProtocolConstants.PURPOSE_WORKSTATION_UNLOCK);

        assertTrue("Expected AUTH_SESSION_REQUEST sent to backend", waitUntil(4000, authRequestSeen::get));
        assertTrue("Expected pending biometric signing request for locked PC",
                waitUntil(4000, () -> mgr.getPendingBiometricSignRequest().getValue() != null
                        && mgr.getPendingBiometricSignRequest().getValue().operationType
                        == PhoneKeyConnectionManager.PendingBiometricSignRequest.OperationType.AUTH_CHALLENGE));

        PhoneKeyConnectionManager.PendingBiometricSignRequest signReq = mgr.getPendingBiometricSignRequest().getValue();
        assertNotNull(signReq);
        assertTrue(signReq.promptTitle.contains("LENOVO-V14"));
        assertTrue(signReq.promptSubtitle.contains("WORKSTATION_UNLOCK"));
        assertTrue(signReq.promptSubtitle.contains("Locked"));

        // 3. Submit signed response -> Windows verifies and returns locked result -> Android displays exact locked result (never claims unlock!)
        mgr.submitBiometricSignedOperation(signReq, new byte[]{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01});

        assertTrue("Expected signed AUTH_RESPONSE sent", waitUntil(4000, signedResponseSeen::get));
        assertTrue("Expected AUTHORIZATION_VERIFIED with locked notice",
                waitUntil(5000, () -> mgr.getCurrentRemoteAuthSnapshot().state == RemoteAuthState.AUTHORIZATION_VERIFIED));
        assertTrue(mgr.getCurrentRemoteAuthSnapshot().verified);
        assertTrue(mgr.getCurrentRemoteAuthSnapshot().detailMessage.contains(
                "PhoneKey authorization verified — Windows remains locked."));
        assertFalse(mgr.getCurrentRemoteAuthSnapshot().detailMessage.toLowerCase(Locale.US).contains("windows unlocked"));

        // Regression check: Authentication screen selectedComputer must stay live (Online & LOCKED, never Offline/Unknown)
        assertNotNull(mgr.getCurrentRemoteAuthSnapshot().selectedComputer);
        assertTrue("Selected computer must remain Online after verification",
                mgr.getCurrentRemoteAuthSnapshot().selectedComputer.isOnline());
        assertEquals("Selected computer must preserve live LOCKED Windows session state after verification",
                WindowsSessionState.LOCKED,
                mgr.getCurrentRemoteAuthSnapshot().selectedComputer.getWindowsSessionState());

        // Subsequent Windows UNLOCKED session update must refresh selectedComputer without clearing AUTHORIZATION_VERIFIED
        mgr.onWindowsSessionStateUpdate("win_08b_01", "UNLOCKED", IsoTimestampParser.formatUtcIso(System.currentTimeMillis()));
        assertTrue("Expected selectedComputer session state updated to UNLOCKED while preserving verified state",
                waitUntil(3000, () -> mgr.getCurrentRemoteAuthSnapshot().state == RemoteAuthState.AUTHORIZATION_VERIFIED
                        && mgr.getCurrentRemoteAuthSnapshot().selectedComputer != null
                        && mgr.getCurrentRemoteAuthSnapshot().selectedComputer.getWindowsSessionState() == WindowsSessionState.UNLOCKED));
    }

    @Test
    public void rejectsUnpairedComputerAndHandlesCancellationAndBackendRestartSessionRecovery() throws Exception {
        TlsFixture tls = createTlsFixture();
        AtomicReference<String> serverSessionState = new AtomicReference<>("LOCKED");
        AtomicBoolean authRequestSeen = new AtomicBoolean(false);
        AtomicBoolean signedResponseSeen = new AtomicBoolean(false);
        CopyOnWriteArrayList<WebSocket> sockets = new CopyOnWriteArrayList<>();

        MockWebServer server = startRelayServer(tls, serverSessionState, authRequestSeen, signedResponseSeen, sockets);
        String baseUrl = "https://127.0.0.1:" + server.getPort();

        // 1. Unpaired phone (no pinned computers) MUST NOT send AUTH_SESSION_REQUEST
        PhoneKeyConnectionManager unpairedMgr = createManager(baseUrl, tls, false);
        unpairedMgr.onApplicationStarted();
        boolean connected2 = waitUntil(5000, () -> unpairedMgr.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED);
        assertTrue("Expected unpaired connected WSS but was " + unpairedMgr.getCurrentConnectionSnapshot().state
                + " msg=" + unpairedMgr.getCurrentConnectionSnapshot().statusMessage
                + " err=" + unpairedMgr.getCurrentConnectionSnapshot().lastError, connected2);
        unpairedMgr.requestAuthenticationForSelectedComputer(ProtocolConstants.PURPOSE_WORKSTATION_UNLOCK);
        assertTrue("Expected unpinned/unpaired computer to be rejected fail-closed",
                waitUntil(3000, () -> {
                    RemoteAuthState st = unpairedMgr.getCurrentRemoteAuthSnapshot().state;
                    return st == RemoteAuthState.ERROR || st == RemoteAuthState.NO_PAIRED_COMPUTER;
                }));
        assertFalse(authRequestSeen.get());
        unpairedMgr.shutdown();

        // 2. Paired phone: cancel during BiometricPrompt AND recover session state after backend restart
        PhoneKeyConnectionManager mgr = createManager(baseUrl, tls, true);
        mgr.setAppInForeground(true);
        mgr.onApplicationStarted();
        assertTrue(waitUntil(5000, () -> mgr.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));
        assertTrue(waitUntil(5000, () -> {
            List<PairedComputer> pcs = mgr.getPairedComputers().getValue();
            return pcs != null && !pcs.isEmpty() && pcs.get(0).getWindowsSessionState() == WindowsSessionState.LOCKED;
        }));

        // Initiate and cancel
        mgr.requestAuthenticationForSelectedComputer(ProtocolConstants.PURPOSE_WORKSTATION_UNLOCK);
        assertTrue(waitUntil(4000, () -> mgr.getPendingBiometricSignRequest().getValue() != null));
        mgr.onBiometricPromptCancelled(mgr.getPendingBiometricSignRequest().getValue(), "User cancelled");
        assertTrue(waitUntil(4000, () -> mgr.getCurrentRemoteAuthSnapshot().state == RemoteAuthState.AUTHENTICATION_CANCELLED));

        // Simulate backend restart while Windows transitions to UNLOCKED
        serverSessionState.set("UNLOCKED");
        for (WebSocket ws : new ArrayList<>(sockets)) {
            ws.close(1001, "Server restart");
        }
        sockets.clear();

        assertTrue("Expected automatic reconnect and updated UNLOCKED session state after backend restart",
                waitUntil(6000, () -> {
                    List<PairedComputer> pcs = mgr.getPairedComputers().getValue();
                    return mgr.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED
                            && pcs != null && !pcs.isEmpty()
                            && pcs.get(0).getWindowsSessionState() == WindowsSessionState.UNLOCKED;
                }));
    }

    @Test
    public void reauthenticatingSessionWhileWebSocketConnectedRestoresConnectedStateAndRefreshesInBand() throws Exception {
        TlsFixture tls = createTlsFixture();
        AtomicReference<String> serverSessionState = new AtomicReference<>("UNLOCKED");
        AtomicBoolean authRequestSeen = new AtomicBoolean(false);
        AtomicBoolean signedResponseSeen = new AtomicBoolean(false);
        AtomicBoolean sessionRefreshSeen = new AtomicBoolean(false);
        CopyOnWriteArrayList<WebSocket> sockets = new CopyOnWriteArrayList<>();

        MockWebServer server = startRelayServer(tls, serverSessionState, authRequestSeen, signedResponseSeen, sessionRefreshSeen, sockets);
        String baseUrl = "https://127.0.0.1:" + server.getPort();

        PhoneKeyConnectionManager mgr = createManager(baseUrl, tls, true);
        mgr.setAppInForeground(true);
        mgr.onApplicationStarted();

        assertTrue("Expected initial connected WSS",
                waitUntil(5000, () -> mgr.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));

        // 1. Trigger manual Reauthenticate Session (PoP) while WebSocket is ALREADY connected, then cancel -> MUST restore CONNECTED_AND_AUTHENTICATED
        mgr.beginSessionReauthentication();
        assertTrue("Expected SESSION_LOGIN biometric prompt",
                waitUntil(4000, () -> mgr.getPendingBiometricSignRequest().getValue() != null
                        && mgr.getPendingBiometricSignRequest().getValue().operationType
                        == PhoneKeyConnectionManager.PendingBiometricSignRequest.OperationType.SESSION_LOGIN));
        assertFalse("Status should not stay stuck on 'Requesting session login challenge...'",
                mgr.getCurrentConnectionSnapshot().statusMessage.contains("Requesting session login challenge"));

        mgr.onBiometricPromptCancelled(mgr.getPendingBiometricSignRequest().getValue(), "User cancelled");
        assertTrue("Cancelling reauth while WS & session are still valid must restore CONNECTED_AND_AUTHENTICATED",
                waitUntil(3000, () -> mgr.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));

        // 2. Trigger Reauthenticate Session (PoP) again and complete biometric signature -> MUST send SESSION_REFRESH and restore CONNECTED_AND_AUTHENTICATED
        String previousExpiry = mgr.getCurrentConnectionSnapshot().sessionExpiresAtUtc;
        mgr.beginSessionReauthentication();
        assertTrue("Expected second SESSION_LOGIN biometric prompt",
                waitUntil(4000, () -> mgr.getPendingBiometricSignRequest().getValue() != null
                        && mgr.getPendingBiometricSignRequest().getValue().operationType
                        == PhoneKeyConnectionManager.PendingBiometricSignRequest.OperationType.SESSION_LOGIN));

        mgr.submitBiometricSignedOperation(
                mgr.getPendingBiometricSignRequest().getValue(),
                new byte[]{0x30, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03}
        );

        assertTrue("Expected in-band WS SESSION_REFRESH after PoP session reauthentication",
                waitUntil(4000, sessionRefreshSeen::get));
        assertTrue("Expected state restored to CONNECTED_AND_AUTHENTICATED (not stuck on Authenticating)",
                waitUntil(4000, () -> mgr.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED
                        && mgr.getCurrentConnectionSnapshot().webSocketAuthenticated
                        && !mgr.getCurrentConnectionSnapshot().statusMessage.contains("Requesting session login challenge")
                        && mgr.getCurrentConnectionSnapshot().sessionExpiresAtUtc != null
                        && !mgr.getCurrentConnectionSnapshot().sessionExpiresAtUtc.equals(previousExpiry)));
    }

    private PhoneKeyConnectionManager createManager(String baseUrl, TlsFixture tls, boolean pinComputer) {
        AppSettings settings = new AppSettings(
                baseUrl, "owner_08b", "Owner", true, 5, true, false, false, ConnectionProfile.LOCAL_WIFI, true
        );
        SettingsRepository settingsRepo = new SettingsRepository(settings);
        EncryptedSessionStore sessionStore = new EncryptedSessionStore();
        long exp = System.currentTimeMillis() + 12 * 60_000L;
        sessionStore.save(new DeviceSession("sess_08b", "pks_valid_08b_token_1234567890", exp, IsoTimestampParser.formatUtcIso(exp), baseUrl));

        DeviceIdentityManager idMgr = new DeviceIdentityManager("and_08b_01", baseUrl, "owner_08b", false, sessionStore);
        TrustedComputerStore compStore = new TrustedComputerStore();
        if (pinComputer) {
            compStore.pinApprovedComputer(new PairedComputer(
                    "win_08b_01", "LENOVO-V14", WIN_FP, true, false, true, true,
                    IsoTimestampParser.formatUtcIso(System.currentTimeMillis()),
                    IsoTimestampParser.formatUtcIso(System.currentTimeMillis())
            ));
        }
        TrustedLocalServerStore localStore = new TrustedLocalServerStore();
        localStore.enrollInitialOrSameServer(new TrustedLocalServerIdentity(
                "srv_08b", "LENOVO-V14", tls.certFp, tls.spkiPin, baseUrl, null, System.currentTimeMillis(), "owner_08b"
        ));

        NetworkAvailabilityProvider fakeNet = new NetworkAvailabilityProvider() {
            @Override public boolean isWifiConnected() { return true; }
            @Override public boolean isAnyNetworkConnected() { return true; }
            @Nullable @Override public SocketFactory getActiveWifiSocketFactory() { return null; }
            @Override public void start(@NonNull Listener listener) {}
            @Override public void stop() {}
        };

        PhoneKeyConnectionManager mgr = new PhoneKeyConnectionManager(
                null,
                settingsRepo,
                idMgr,
                null,
                sessionStore,
                compStore,
                localStore,
                new ActivityHistoryRepository(),
                new PhoneKeyNotificationHelper(),
                fakeNet,
                (pinned, timeoutMs) -> Collections.emptyList(),
                new ReconnectBackoffPolicy(250L, 600L, 0.0)
        );
        managers.add(mgr);
        return mgr;
    }

    private MockWebServer startRelayServer(
            TlsFixture tls,
            AtomicReference<String> winSessionState,
            AtomicBoolean authRequestSeen,
            AtomicBoolean signedResponseSeen,
            CopyOnWriteArrayList<WebSocket> sockets
    ) throws Exception {
        return startRelayServer(tls, winSessionState, authRequestSeen, signedResponseSeen, new AtomicBoolean(false), sockets);
    }

    private MockWebServer startRelayServer(
            TlsFixture tls,
            AtomicReference<String> winSessionState,
            AtomicBoolean authRequestSeen,
            AtomicBoolean signedResponseSeen,
            AtomicBoolean sessionRefreshSeen,
            CopyOnWriteArrayList<WebSocket> sockets
    ) throws Exception {
        MockWebServer server = new MockWebServer();
        server.useHttps(buildServerSslSocketFactory(tls.keyPair, tls.cert), false);
        server.setDispatcher(new Dispatcher() {
            @NonNull
            @Override
            public MockResponse dispatch(@NonNull RecordedRequest request) {
                String path = request.getPath() != null ? request.getPath() : "";
                String nowIso = IsoTimestampParser.formatUtcIso(System.currentTimeMillis());
                if (path.startsWith("/api/v1/health")) {
                    return new MockResponse().setResponseCode(200).setBody(
                            "{\"status\":\"ok\",\"service\":\"phonekey-server\",\"version\":\"1.0.0\","
                                    + "\"protocolVersion\":1,\"database\":\"connected\",\"databaseProvider\":\"sqlite\","
                                    + "\"activeWebSocketConnections\":2,\"localServerId\":\"srv_08b\","
                                    + "\"windowsUnlockAuthority\":false,\"timestampUtc\":\"" + nowIso + "\"}"
                    );
                }
                if (path.startsWith("/api/v1/auth/session/challenge")) {
                    String expIso = IsoTimestampParser.formatUtcIso(System.currentTimeMillis() + 60_000L);
                    return new MockResponse().setResponseCode(200).setBody(
                            "{\"nonceId\":\"lgn_08b_refresh\",\"nonceBase64\":\""
                                    + Base64Compat.encode(new byte[32])
                                    + "\",\"expiresAtUtc\":\"" + expIso + "\"}"
                    );
                }
                if (path.startsWith("/api/v1/auth/session/verify")) {
                    String newExpIso = IsoTimestampParser.formatUtcIso(System.currentTimeMillis() + 20 * 60_000L);
                    return new MockResponse().setResponseCode(200).setBody(
                            "{\"sessionId\":\"sess_08b_refreshed\",\"sessionToken\":\"pks_refreshed_08b_token_9876543210\","
                                    + "\"expiresAtUtc\":\"" + newExpIso + "\"}"
                    );
                }
                if (path.startsWith("/api/v1/devices")) {
                    return new MockResponse().setResponseCode(200).setBody(
                            "{\"devices\":["
                                    + "{\"deviceId\":\"and_08b_01\",\"displayName\":\"Galaxy S21 FE\",\"deviceType\":\"ANDROID\","
                                    + "\"publicKeyFingerprint\":\"" + WIN_FP + "\",\"isEnabled\":true,\"isRevoked\":false,"
                                    + "\"isOnline\":true,\"lastSeenAtUtc\":\"" + nowIso + "\",\"registeredAtUtc\":\"" + nowIso + "\","
                                    + "\"pairedWithDeviceIds\":[\"win_08b_01\"]},"
                                    + "{\"deviceId\":\"win_08b_01\",\"displayName\":\"LENOVO-V14\",\"deviceType\":\"WINDOWS\","
                                    + "\"publicKeyFingerprint\":\"" + WIN_FP + "\",\"isEnabled\":true,\"isRevoked\":false,"
                                    + "\"isOnline\":true,\"windowsSessionState\":\"" + winSessionState.get() + "\","
                                    + "\"windowsSessionStateUpdatedAtUtc\":\"" + nowIso + "\","
                                    + "\"lastSeenAtUtc\":\"" + nowIso + "\",\"registeredAtUtc\":\"" + nowIso + "\","
                                    + "\"pairedWithDeviceIds\":[\"and_08b_01\"]}"
                                    + "]}"
                    );
                }
                if (path.startsWith("/ws")) {
                    return new MockResponse().withWebSocketUpgrade(new WebSocketListener() {
                        @Override
                        public void onOpen(@NonNull WebSocket webSocket, @NonNull Response response) {
                            sockets.add(webSocket);
                            webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"con_08b_1\",\"type\":\"DEVICE_CONNECT\","
                                    + "\"timestampUtc\":\"" + nowIso + "\","
                                    + "\"payload\":{\"serverVersion\":\"1.0.0\",\"protocolVersion\":1,\"heartbeatIntervalMs\":25000}}");
                        }

                        @Override
                        public void onMessage(@NonNull WebSocket webSocket, @NonNull String text) {
                            try {
                                JSONObject env = new JSONObject(text);
                                String type = env.optString("type", "");
                                String corr = env.optString("correlationId", "corr_08b_1");
                                String ts = IsoTimestampParser.formatUtcIso(System.currentTimeMillis());
                                if (ProtocolConstants.WS_DEVICE_AUTH.equals(type)) {
                                    webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"" + corr + "\",\"type\":\"DEVICE_AUTH_ACK\","
                                            + "\"timestampUtc\":\"" + ts + "\","
                                            + "\"payload\":{\"deviceId\":\"and_08b_01\",\"deviceType\":\"ANDROID\",\"displayName\":\"Galaxy S21 FE\","
                                            + "\"pairedDeviceIds\":[\"win_08b_01\"],\"onlinePairedDeviceIds\":[\"win_08b_01\"]}}");
                                    webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"wss_1\",\"type\":\"WINDOWS_SESSION_STATE\","
                                            + "\"timestampUtc\":\"" + ts + "\","
                                            + "\"payload\":{\"deviceId\":\"win_08b_01\",\"displayName\":\"LENOVO-V14\","
                                            + "\"sessionState\":\"" + winSessionState.get() + "\",\"observedAtUtc\":\"" + ts + "\"}}");
                                } else if (ProtocolConstants.WS_AUTH_SESSION_REQUEST.equals(type)) {
                                    authRequestSeen.set(true);
                                    String expIso = IsoTimestampParser.formatUtcIso(System.currentTimeMillis() + 60_000L);
                                    webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"" + corr + "\",\"type\":\"AUTH_CHALLENGE\","
                                            + "\"timestampUtc\":\"" + ts + "\","
                                            + "\"payload\":{\"authSessionId\":\"auth_08b_1\",\"challenge\":{"
                                            + "\"protocolVersion\":1,\"challengeId\":\"chl_08b_1\","
                                            + "\"nonceBase64\":\"" + Base64Compat.encode(new byte[32]) + "\","
                                            + "\"laptopDeviceId\":\"win_08b_01\",\"smartphoneDeviceId\":\"and_08b_01\","
                                            + "\"purpose\":\"WORKSTATION_UNLOCK\","
                                            + "\"issuedAtUtc\":\"" + ts + "\",\"expiresAtUtc\":\"" + expIso + "\"}}}");
                                } else if (ProtocolConstants.WS_SESSION_REFRESH.equals(type)) {
                                    sessionRefreshSeen.set(true);
                                    webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"" + corr + "\",\"type\":\"SESSION_REFRESH_ACK\","
                                            + "\"timestampUtc\":\"" + ts + "\",\"payload\":{\"ok\":true}}");
                                } else if (ProtocolConstants.WS_AUTH_RESPONSE.equals(type)) {
                                    signedResponseSeen.set(true);
                                    webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"" + corr + "\",\"type\":\"AUTH_VERIFICATION_RESULT\","
                                            + "\"timestampUtc\":\"" + ts + "\","
                                            + "\"payload\":{\"authSessionId\":\"auth_08b_1\",\"verified\":true,\"status\":\"Verified\","
                                            + "\"message\":\"PhoneKey authorization verified — Windows remains locked.\"}}");
                                }
                            } catch (Exception ignored) {
                            }
                        }

                        @Override
                        public void onClosed(@NonNull WebSocket webSocket, int code, @NonNull String reason) {
                            sockets.remove(webSocket);
                        }
                    });
                }
                return new MockResponse().setResponseCode(404);
            }
        });
        server.start(InetAddress.getByName("127.0.0.1"), 0);
        servers.add(server);
        return server;
    }

    private static boolean waitUntil(long timeoutMs, BooleanSupplier cond) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (cond.getAsBoolean()) return true;
            Thread.sleep(25);
        }
        return cond.getAsBoolean();
    }

    private static final class TlsFixture {
        final KeyPair keyPair;
        final X509Certificate cert;
        final String certFp;
        final String spkiPin;
        TlsFixture(KeyPair kp, X509Certificate cert, String fp, String spki) {
            this.keyPair = kp; this.cert = cert; this.certFp = fp; this.spkiPin = spki;
        }
    }

    private static TlsFixture createTlsFixture() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        long now = System.currentTimeMillis();
        X509Certificate cert = createSelfSignedEcdsaCert(kp, "PhoneKey-08B", new Date(now - 60_000L), new Date(now + 86_400_000L * 30L));
        return new TlsFixture(kp, cert,
                PinnedLocalTlsSupport.computeCertFingerprintSha256(cert),
                PinnedLocalTlsSupport.computeSpkiPinSha256(cert));
    }

    private static SSLSocketFactory buildServerSslSocketFactory(KeyPair kp, X509Certificate cert) throws Exception {
        KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
        ks.load(null, null);
        ks.setKeyEntry("server", kp.getPrivate(), "changeit".toCharArray(), new Certificate[]{cert});
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, "changeit".toCharArray());
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, new SecureRandom());
        return ctx.getSocketFactory();
    }

    private static X509Certificate createSelfSignedEcdsaCert(KeyPair kp, String cn, Date nb, Date na) throws Exception {
        byte[] serial = new byte[12];
        new SecureRandom().nextBytes(serial);
        serial[0] = (byte) ((serial[0] & 0x7F) | 0x01);
        byte[] sigAlg = derSeq(derOid(new int[]{1, 2, 840, 10045, 4, 3, 2}));
        byte[] dn = derSeq(derSet(derSeq(derOid(new int[]{2, 5, 4, 3}), derTag(0x0C, cn.getBytes(StandardCharsets.UTF_8)))));
        byte[] validity = derSeq(derUtc(nb), derUtc(na));
        byte[] tbs = derSeq(derTag(0xA0, derInt(new byte[]{0x02})), derInt(serial), sigAlg, dn, validity, dn, kp.getPublic().getEncoded());
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(kp.getPrivate());
        s.update(tbs);
        byte[] certDer = derSeq(tbs, sigAlg, derBits(s.sign()));
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(certDer));
    }

    private static byte[] derTag(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int len = content.length;
        if (len < 0x80) {
            out.write(len);
        } else {
            int tmp = len;
            byte[] buf = new byte[4];
            int idx = 4;
            while (tmp > 0) { buf[--idx] = (byte) (tmp & 0xFF); tmp >>>= 8; }
            out.write(0x80 | (4 - idx));
            out.write(buf, idx, 4 - idx);
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }
    private static byte[] derSeq(byte[]... items) { ByteArrayOutputStream o = new ByteArrayOutputStream(); for (byte[] i : items) o.write(i, 0, i.length); return derTag(0x30, o.toByteArray()); }
    private static byte[] derSet(byte[]... items) { ByteArrayOutputStream o = new ByteArrayOutputStream(); for (byte[] i : items) o.write(i, 0, i.length); return derTag(0x31, o.toByteArray()); }
    private static byte[] derInt(byte[] u) { if ((u[0] & 0x80) != 0) { byte[] p = new byte[u.length + 1]; System.arraycopy(u, 0, p, 1, u.length); return derTag(0x02, p); } return derTag(0x02, u); }
    private static byte[] derBits(byte[] b) { byte[] w = new byte[b.length + 1]; System.arraycopy(b, 0, w, 1, b.length); return derTag(0x03, w); }
    private static byte[] derOid(int[] parts) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(parts[0] * 40 + parts[1]);
        for (int i = 2; i < parts.length; i++) {
            int v = parts[i]; byte[] e = new byte[5]; int idx = 5; e[--idx] = (byte) (v & 0x7F); v >>>= 7;
            while (v > 0) { e[--idx] = (byte) ((v & 0x7F) | 0x80); v >>>= 7; }
            o.write(e, idx, 5 - idx);
        }
        return derTag(0x06, o.toByteArray());
    }
    private static byte[] derUtc(Date d) {
        SimpleDateFormat f = new SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return derTag(0x17, f.format(d).getBytes(StandardCharsets.US_ASCII));
    }
}
