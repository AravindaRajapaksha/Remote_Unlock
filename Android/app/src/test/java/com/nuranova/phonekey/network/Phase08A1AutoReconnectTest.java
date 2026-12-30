package com.nuranova.phonekey.network;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.arch.core.executor.testing.InstantTaskExecutorRule;

import com.nuranova.phonekey.model.AppSettings;
import com.nuranova.phonekey.model.ConnectionProfile;
import com.nuranova.phonekey.model.ConnectionState;
import com.nuranova.phonekey.model.DeviceSession;
import com.nuranova.phonekey.model.DiscoveredLocalServer;
import com.nuranova.phonekey.model.LocalWifiQrData;
import com.nuranova.phonekey.model.PairedComputer;
import com.nuranova.phonekey.model.TrustedLocalServerIdentity;
import com.nuranova.phonekey.notifications.PhoneKeyNotificationHelper;
import com.nuranova.phonekey.protocol.Base64Compat;
import com.nuranova.phonekey.protocol.IsoTimestampParser;
import com.nuranova.phonekey.protocol.ProtocolConstants;
import com.nuranova.phonekey.protocol.ReconnectBackoffPolicy;
import com.nuranova.phonekey.security.AndroidKeystoreKeyManager;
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
import org.mockito.Mockito;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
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
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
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
 * Phase 08A.1 comprehensive automated regression suite covering all 13 automatic connection,
 * reconnection, offline LAN, manual disconnect, Auto Connect persistence, TLS pin rejection,
 * expired session recovery, duplicate prevention, and secure PC IP rediscovery scenarios.
 */
public final class Phase08A1AutoReconnectTest {

    @Rule
    public final InstantTaskExecutorRule instantExecutorRule = new InstantTaskExecutorRule();

    private final List<PhoneKeyConnectionManager> managersToClose = new ArrayList<>();
    private final List<MockWebServer> serversToClose = new ArrayList<>();

    @After
    public void tearDown() {
        for (PhoneKeyConnectionManager mgr : managersToClose) {
            try {
                mgr.shutdown();
            } catch (Exception ignored) {
            }
        }
        managersToClose.clear();
        for (MockWebServer srv : serversToClose) {
            try {
                srv.shutdown();
            } catch (Exception ignored) {
            }
        }
        serversToClose.clear();
    }

    // -------------------------------------------------------------------------
    // 1. Application startup auto-connect
    // -------------------------------------------------------------------------
    @Test
    public void test01_applicationStartupAutoConnectsWithoutManualTap() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), net, true, false, false);

        h.manager.onApplicationStarted();

        assertTrue("Expected startup auto-connect to reach CONNECTED_AND_AUTHENTICATED",
                waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));
        assertTrue(h.manager.getCurrentConnectionSnapshot().webSocketAuthenticated);
        assertEquals(1, backend.authenticatedWsCount.get());
        assertNotNull(h.manager.getCurrentConnectionSnapshot().lastSuccessfulConnectionMillis);
    }

    // -------------------------------------------------------------------------
    // 2. Wi-Fi unavailable at startup
    // -------------------------------------------------------------------------
    @Test
    public void test02_wifiUnavailableAtStartupEntersWaitingForNetwork() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(false, false, null);
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), net, true, false, false);

        h.manager.onApplicationStarted();

        assertTrue("Expected WAITING_FOR_NETWORK when Wi-Fi is off at startup",
                waitUntil(3000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.WAITING_FOR_NETWORK));
        Thread.sleep(300);
        assertEquals("Should not hit backend while Wi-Fi is unavailable", 0, backend.healthRequestCount.get());
        assertEquals(ConnectionState.WAITING_FOR_NETWORK, h.manager.getCurrentConnectionSnapshot().state);
    }

    // -------------------------------------------------------------------------
    // 3. Wi-Fi becoming available
    // -------------------------------------------------------------------------
    @Test
    public void test03_wifiBecomingAvailableAutomaticallyConnects() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(false, false, null);
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), net, true, false, false);

        h.manager.onApplicationStarted();
        assertTrue(waitUntil(3000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.WAITING_FOR_NETWORK));

        // Wi-Fi turns on
        net.emitWifiAvailable("wifi_home_1");

        assertTrue("Expected automatic connection once Wi-Fi becomes available",
                waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));
        assertEquals(1, backend.authenticatedWsCount.get());
    }

    // -------------------------------------------------------------------------
    // 4. Network loss and recovery (exact reported Samsung S21 FE Wi-Fi toggle bug)
    // -------------------------------------------------------------------------
    @Test
    public void test04_wifiLossAndRecoveryAutomaticallyRestoresConnection() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), net, true, false, false);

        h.manager.onApplicationStarted();
        assertTrue(waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));
        assertEquals(1, backend.authenticatedWsCount.get());

        // Disable Wi-Fi on phone
        net.emitWifiLost("wifi_initial");
        assertTrue("Expected immediate transition to WAITING_FOR_NETWORK when Wi-Fi drops",
                waitUntil(3000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.WAITING_FOR_NETWORK
                        && !h.manager.getCurrentConnectionSnapshot().webSocketAuthenticated));

        // Re-enable Wi-Fi on phone
        net.emitWifiAvailable("wifi_restored");
        assertTrue("Expected automatic reconnection when Wi-Fi is re-enabled",
                waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED
                        && backend.authenticatedWsCount.get() >= 2));
    }

    // -------------------------------------------------------------------------
    // 5. Backend unavailable at startup
    // -------------------------------------------------------------------------
    @Test
    public void test05_backendUnavailableAtStartupRetriesAndConnectsWhenBackendStarts() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");
        backend.degradedOrDown.set(true);

        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), net, true, false, false);

        h.manager.onApplicationStarted();
        assertTrue("Expected RECONNECTING while backend is unavailable at startup",
                waitUntil(4000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.RECONNECTING));

        // Bring backend online
        backend.degradedOrDown.set(false);

        assertTrue("Expected automatic recovery once backend comes online",
                waitUntil(6000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));
        assertEquals(1, backend.authenticatedWsCount.get());
    }

    // -------------------------------------------------------------------------
    // 6. Backend restart
    // -------------------------------------------------------------------------
    @Test
    public void test06_backendRestartAutomaticallyReconnectsAndReauthenticates() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), net, true, false, false);

        h.manager.onApplicationStarted();
        assertTrue(waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));
        assertEquals(1, backend.authenticatedWsCount.get());

        // Simulate backend restart: mark temporarily down and force-close existing WS
        backend.degradedOrDown.set(true);
        backend.closeAllActiveSockets(1001, "Server restarting");

        assertTrue("Expected RECONNECTING after backend drops socket",
                waitUntil(4000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.RECONNECTING));

        // Backend finishes restarting
        backend.degradedOrDown.set(false);
        assertTrue("Expected automatic reconnection after backend restart",
                waitUntil(6000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED
                        && backend.authenticatedWsCount.get() >= 2));
    }

    // -------------------------------------------------------------------------
    // 7. Expired session recovery (foreground prompt + background notification)
    // -------------------------------------------------------------------------
    @Test
    public void test07_expiredSessionRecoversCleanlyInBackgroundAndForegroundWithoutInfiniteRetryLoop() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), net, true, false, true);

        // Backgrounded startup with expired session -> SESSION_EXPIRED + notification (no retry storm)
        h.manager.setAppInForeground(false);
        h.manager.onApplicationStarted();

        assertTrue("Expected SESSION_EXPIRED when stored session is expired",
                waitUntil(4000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.SESSION_EXPIRED));
        assertTrue("Expected background session-expired notification",
                h.notifications.getSessionExpiredNotificationsPosted() >= 1);
        int healthCountAfterExpiry = backend.healthRequestCount.get();
        Thread.sleep(500);
        assertEquals("Expired session must not spin in an infinite backoff loop",
                healthCountAfterExpiry, backend.healthRequestCount.get());

        // User brings app to foreground -> automatically prepares PoP SESSION_LOGIN biometric request
        h.manager.setAppInForeground(true);
        assertTrue("Expected automatic SESSION_LOGIN biometric prompt when returning to foreground",
                waitUntil(4000, () -> h.manager.getPendingBiometricSignRequest().getValue() != null
                        && h.manager.getPendingBiometricSignRequest().getValue().operationType
                        == PhoneKeyConnectionManager.PendingBiometricSignRequest.OperationType.SESSION_LOGIN));
    }

    // -------------------------------------------------------------------------
    // 8. Duplicate connection prevention
    // -------------------------------------------------------------------------
    @Test
    public void test08_duplicateConnectionTriggersOpenOnlyOneAuthenticatedWebSocket() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), net, true, false, false);

        // Fire rapid concurrent triggers simulating startup + foreground + network callback burst
        h.manager.onApplicationStarted();
        h.manager.setAppInForeground(true);
        h.manager.ensureAutoConnectIfEligible("Duplicate burst 1", false);
        h.manager.ensureAutoConnectIfEligible("Duplicate burst 2", false);
        net.emitWifiAvailable("wifi_initial");

        assertTrue(waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));
        Thread.sleep(400);

        assertEquals("Must open strictly ONE authenticated WebSocket connection", 1, backend.authenticatedWsCount.get());
        assertEquals("Only one active server socket should exist", 1, backend.activeSockets.size());
    }

    // -------------------------------------------------------------------------
    // 9. Manual disconnect behavior
    // -------------------------------------------------------------------------
    @Test
    public void test09_manualDisconnectSuppressesAutoReconnectUntilExplicitReconnect() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), net, true, false, false);

        h.manager.onApplicationStarted();
        assertTrue(waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));

        // User explicitly disconnects
        h.manager.disconnect();
        assertEquals(ConnectionState.MANUALLY_DISCONNECTED, h.manager.getCurrentConnectionSnapshot().state);
        assertTrue(h.settingsRepository.isManuallyDisconnected());

        // Toggle Wi-Fi, resume foreground, and simulate app restart — MUST remain manually disconnected!
        net.emitWifiLost("wifi_initial");
        net.emitWifiAvailable("wifi_after_manual");
        h.manager.setAppInForeground(true);
        h.manager.onApplicationStarted();
        Thread.sleep(500);

        assertEquals(ConnectionState.MANUALLY_DISCONNECTED, h.manager.getCurrentConnectionSnapshot().state);
        assertEquals("No automatic reconnect should occur after manual disconnect", 1, backend.authenticatedWsCount.get());

        // Explicit manual Connect clears suppression and reconnects
        h.manager.connect();
        assertTrue("Expected manual connect to restore authenticated WSS",
                waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED
                        && backend.authenticatedWsCount.get() == 2));
        assertFalse(h.settingsRepository.isManuallyDisconnected());
    }

    // -------------------------------------------------------------------------
    // 10. Persisted Auto Connect preferences
    // -------------------------------------------------------------------------
    @Test
    public void test10_autoConnectPreferencePersistsAndControlsStartupAndWifiBehavior() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);
        // Start with Auto Connect DISABLED
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), net, false, false, false);

        h.manager.onApplicationStarted();
        net.emitWifiAvailable("wifi_new");
        h.manager.setAppInForeground(true);
        Thread.sleep(400);

        assertFalse(h.manager.getCurrentConnectionSnapshot().autoConnectEnabled);
        assertEquals(ConnectionState.DISCONNECTED, h.manager.getCurrentConnectionSnapshot().state);
        assertEquals("No automatic requests when Auto Connect is disabled", 0, backend.healthRequestCount.get());

        // Enable Auto Connect -> persists true & immediately connects
        h.manager.setAutoConnectEnabled(true);
        assertTrue("Expected automatic connection when Auto Connect is enabled",
                waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));
        assertTrue(h.settingsRepository.load().isAutoConnectEnabled());
        assertTrue(h.manager.getCurrentConnectionSnapshot().autoConnectEnabled);
    }

    // -------------------------------------------------------------------------
    // 11. Certificate mismatch rejection (never retries permanently untrusted cert)
    // -------------------------------------------------------------------------
    @Test
    public void test11_certificateMismatchEntersCertificateTrustFailedAndHaltsRetryLoop() throws Exception {
        TlsFixture legitimatePc = createTlsFixture();
        TlsFixture attackerPc = createTlsFixture();
        // Backend serves attacker's certificate, while Android has legitimatePc pinned
        RelayBackendStub spoofedBackend = startLocalWifiBackend(attackerPc, "srv_pc01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);
        TestHarness h = createHarness(
                spoofedBackend.baseUrl,
                legitimatePc.identity("srv_pc01", spoofedBackend.baseUrl),
                net,
                true,
                false,
                false
        );

        h.manager.onApplicationStarted();

        assertTrue("Expected CERTIFICATE_TRUST_FAILED on SPKI mismatch",
                waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CERTIFICATE_TRUST_FAILED));
        assertFalse(h.manager.getCurrentConnectionSnapshot().webSocketAuthenticated);

        // Verify permanent TLS mismatch does NOT spin retrying
        int wsCount = spoofedBackend.authenticatedWsCount.get();
        Thread.sleep(700);
        assertEquals(ConnectionState.CERTIFICATE_TRUST_FAILED, h.manager.getCurrentConnectionSnapshot().state);
        assertEquals("Credentials must never be sent to an untrusted server", 0, wsCount);
    }

    // -------------------------------------------------------------------------
    // 12. Secure server rediscovery when PC changes IP (rejects spoofed, accepts pinned)
    // -------------------------------------------------------------------------
    @Test
    public void test12_secureRediscoveryRejectsSpoofedServerAndConnectsToVerifiedPinnedPcAtNewIp() throws Exception {
        TlsFixture legitimatePc = createTlsFixture();
        TlsFixture attackerPc = createTlsFixture();

        // Pick a guaranteed unreachable closed local port to simulate the PC's old DHCP IP
        int deadOldPort;
        try (ServerSocket ss = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            deadOldPort = ss.getLocalPort();
        }
        String staleOldUrl = "https://127.0.0.1:" + deadOldPort;

        // Start BOTH a spoofed server (wrong cert) and the genuine pinned PC at new ports
        RelayBackendStub spoofedServer = startLocalWifiBackend(attackerPc, "srv_pc01");
        RelayBackendStub genuineNewServer = startLocalWifiBackend(legitimatePc, "srv_pc01");

        String pinPrefix = legitimatePc.spkiPin.replace(":", "").substring(0, 16);
        LanDiscoveryManager.DiscoveryProvider fakeDiscovery = (pinned, timeoutMs) -> Arrays.asList(
                // Spoofed candidate listed FIRST — must be rejected by strict pinned TLS verification!
                new DiscoveredLocalServer(
                        "srv_pc01", "SPOOFED-PC", "127.0.0.1", spoofedServer.port,
                        spoofedServer.baseUrl, pinPrefix, "LAN UDP", true, true
                ),
                // Genuine pinned PC at its new DHCP address — matches unchanged SPKI pin!
                new DiscoveredLocalServer(
                        "srv_pc01", "LENOVO-V14", "127.0.0.1", genuineNewServer.port,
                        genuineNewServer.baseUrl, pinPrefix, "LAN UDP", true, true
                )
        );

        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);
        TestHarness h = createHarness(
                staleOldUrl,
                legitimatePc.identity("srv_pc01", staleOldUrl),
                net,
                true,
                false,
                false,
                fakeDiscovery
        );

        h.manager.onApplicationStarted();

        assertTrue("Expected secure rediscovery to verify pinned PC at new address and authenticate WSS",
                waitUntil(7000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));

        // Verify spoofed server NEVER received credentials, while genuine PC updated URL preserving unchanged SPKI pin
        assertEquals(0, spoofedServer.authenticatedWsCount.get());
        assertEquals(1, genuineNewServer.authenticatedWsCount.get());
        assertEquals(genuineNewServer.baseUrl, h.settingsRepository.load().getServerBaseUrl());
        assertEquals(genuineNewServer.baseUrl, h.trustedLocalServerStore.load().getLastKnownBaseUrl());
        assertEquals(legitimatePc.spkiPin, h.trustedLocalServerStore.load().getSpkiPinSha256());
        assertEquals(genuineNewServer.baseUrl, h.identityManager.getRegisteredServerUrl());
    }

    // -------------------------------------------------------------------------
    // 13. Connection to a local Wi-Fi LAN WITHOUT public internet access
    // -------------------------------------------------------------------------
    @Test
    public void test13_localWifiConnectsOverOfflineLanWithoutPublicInternetUsingWifiSocketFactory() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_pc01");

        AtomicInteger wifiSocketCreationCount = new AtomicInteger(0);
        SocketFactory trackingWifiSocketFactory = new SocketFactory() {
            private final SocketFactory delegate = SocketFactory.getDefault();

            @Override
            public Socket createSocket() throws IOException {
                wifiSocketCreationCount.incrementAndGet();
                return delegate.createSocket();
            }

            @Override
            public Socket createSocket(String host, int port) throws IOException {
                wifiSocketCreationCount.incrementAndGet();
                return delegate.createSocket(host, port);
            }

            @Override
            public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
                wifiSocketCreationCount.incrementAndGet();
                return delegate.createSocket(host, port, localHost, localPort);
            }

            @Override
            public Socket createSocket(InetAddress host, int port) throws IOException {
                wifiSocketCreationCount.incrementAndGet();
                return delegate.createSocket(host, port);
            }

            @Override
            public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
                wifiSocketCreationCount.incrementAndGet();
                return delegate.createSocket(address, port, localAddress, localPort);
            }
        };

        // Wi-Fi is connected (LAN router), but public internet / validated default network is FALSE!
        FakeNetworkMonitor offlineLanNet = new FakeNetworkMonitor(true, false, trackingWifiSocketFactory);
        TestHarness h = createHarness(backend.baseUrl, tls.identity("srv_pc01", backend.baseUrl), offlineLanNet, true, false, false);

        h.manager.onApplicationStarted();

        assertTrue("Local Wi-Fi Mode MUST connect on an offline LAN router without public internet access",
                waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.CONNECTED_AND_AUTHENTICATED));
        assertEquals(1, backend.authenticatedWsCount.get());
        assertTrue("Expected Wi-Fi bound SocketFactory to be invoked for offline LAN transport",
                wifiSocketCreationCount.get() > 0);
    }

    // -------------------------------------------------------------------------
    // 14. Replacing pinned Local Wi-Fi server cert on SAME LAN URL clears stale
    //     registration & session while preserving keys and paired computers
    // -------------------------------------------------------------------------
    @Test
    public void test14_explicitLocalServerReplacementOnSameUrlClearsStaleRegistrationAndPreservesKeysAndPairings() throws Exception {
        TlsFixture oldTls = createTlsFixture();
        TlsFixture newTls = createTlsFixture();
        RelayBackendStub replacementBackend = startLocalWifiBackend(newTls, "srv_replacement_01");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);

        // Device was previously registered on oldTls at the EXACT SAME URL
        TestHarness h = createHarness(
                replacementBackend.baseUrl,
                oldTls.identity("srv_old_01", replacementBackend.baseUrl),
                net,
                true,
                false,
                true
        );
        h.trustedComputerStore.pinApprovedComputer(new PairedComputer(
                "win_existing_01",
                "RUSALA_SM02",
                "DD:B1:5B:2E:31:32:5C:EC:EE:E2:19:70:9F:D6:D5:E6:B7:03:2A:EF:72:E1:C8:00:C8:36:5C:BC:73:53:3F:3B",
                true, false, false, true, null, "2026-12-27T08:35:16Z"
        ));

        assertTrue(h.identityManager.isRegisteredForServer(replacementBackend.baseUrl));
        assertNotNull(h.sessionStore.load());

        // User scans replacement Local Wi-Fi QR on the SAME IP/port and approves replacement
        LocalWifiQrData replacementQr = new LocalWifiQrData(
                1,
                "srv_replacement_01",
                "RUSALA_SM02",
                "127.0.0.1",
                replacementBackend.port,
                replacementBackend.baseUrl,
                newTls.certFp,
                newTls.spkiPin,
                "2027-12-29T00:00:00Z",
                "owner_test"
        );
        h.manager.enrollLocalWifiServer(replacementQr, true);

        assertTrue("Expected stale registration to be cleared on explicit server replacement at same URL",
                waitUntil(5000, () -> !h.identityManager.isRegisteredForServer(replacementBackend.baseUrl)));
        assertNull("Stale session token must be cleared on server replacement", h.sessionStore.load());
        assertEquals("and_test0001", h.identityManager.getOrCreateDeviceId());
        assertEquals("srv_replacement_01", h.trustedLocalServerStore.load().getServerId());
        assertEquals(newTls.spkiPin, h.trustedLocalServerStore.load().getSpkiPinSha256());
        assertEquals("Preserved paired computer records must remain intact", 1, h.trustedComputerStore.getAll().size());
    }

    // -------------------------------------------------------------------------
    // 15. HTTP 404 DEVICE_NOT_FOUND from trusted replacement backend recovers to
    //     REGISTRATION_REQUIRED + foreground BiometricPrompt PoP registration
    // -------------------------------------------------------------------------
    @Test
    public void test15_deviceNotFoundOnTrustedReplacementBackendTransitionsToPoPRegistrationPreservingKeys() throws Exception {
        TlsFixture newTls = createTlsFixture();
        RelayBackendStub replacementBackend = startLocalWifiBackend(newTls, "srv_replacement_02");
        replacementBackend.challengeOverrideStatus.set(404);
        replacementBackend.challengeOverrideCode.set("DEVICE_NOT_FOUND");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);

        AndroidKeystoreKeyManager mockKeyManager = Mockito.mock(AndroidKeystoreKeyManager.class);
        Mockito.when(mockKeyManager.getPublicKeyFingerprint(Mockito.anyString()))
                .thenReturn("2E:89:16:AC:67:A5:85:06:24:13:40:6E:B2:05:11:A5:7E:C5:B1:60:BC:A4:00:EF:00:93:23:C3:89:78:CF:9A");
        Mockito.when(mockKeyManager.getPublicKeySpkiBase64(Mockito.anyString()))
                .thenReturn("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestSpkiPlaceholder");

        TestHarness h = createHarness(
                replacementBackend.baseUrl,
                newTls.identity("srv_replacement_02", replacementBackend.baseUrl),
                net,
                true,
                false,
                true,
                (pinned, timeoutMs) -> Collections.emptyList(),
                mockKeyManager
        );
        h.trustedComputerStore.pinApprovedComputer(new PairedComputer(
                "win_existing_01",
                "RUSALA_SM02",
                "DD:B1:5B:2E:31:32:5C:EC:EE:E2:19:70:9F:D6:D5:E6:B7:03:2A:EF:72:E1:C8:00:C8:36:5C:BC:73:53:3F:3B",
                true, false, false, true, null, "2026-12-27T08:35:16Z"
        ));

        h.manager.setAppInForeground(true);
        h.manager.connect();

        assertTrue("Expected DEVICE_NOT_FOUND on trusted server to prompt foreground BiometricPrompt DEVICE_REGISTER",
                waitUntil(5000, () -> {
                    PhoneKeyConnectionManager.PendingBiometricSignRequest req = h.manager.getPendingBiometricSignRequest().getValue();
                    return req != null && req.operationType == PhoneKeyConnectionManager.PendingBiometricSignRequest.OperationType.DEVICE_REGISTER;
                }));

        assertFalse("Stale server registration flag must be cleared", h.identityManager.isRegisteredForServer(replacementBackend.baseUrl));
        assertNull("Stale expired session must be cleared", h.sessionStore.load());
        assertEquals("Persistent Android device ID must be preserved", "and_test0001", h.identityManager.getOrCreateDeviceId());
        assertEquals("Preserved paired computer records must remain intact", 1, h.trustedComputerStore.getAll().size());
        assertTrue("Must NOT enter permanent AUTHENTICATION_FAILED on DEVICE_NOT_FOUND",
                h.manager.getCurrentConnectionSnapshot().state != ConnectionState.AUTHENTICATION_FAILED);

        // Cancelling the PoP registration biometric prompt must stay cleanly in REGISTRATION_REQUIRED
        PhoneKeyConnectionManager.PendingBiometricSignRequest regReq = h.manager.getPendingBiometricSignRequest().getValue();
        assertNotNull(regReq);
        h.manager.onBiometricPromptCancelled(regReq, "User cancelled");
        assertTrue("Expected REGISTRATION_REQUIRED after cancelling PoP registration prompt",
                waitUntil(3000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.REGISTRATION_REQUIRED));
    }

    // -------------------------------------------------------------------------
    // 16. HTTP 403 DEVICE_DISABLED still fails closed as AUTHENTICATION_FAILED
    // -------------------------------------------------------------------------
    @Test
    public void test16_deviceDisabledStillFailsClosedAsPermanentAuthenticationFailure() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_disabled_01");
        backend.challengeOverrideStatus.set(403);
        backend.challengeOverrideCode.set("DEVICE_DISABLED");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);

        TestHarness h = createHarness(
                backend.baseUrl,
                tls.identity("srv_disabled_01", backend.baseUrl),
                net,
                true,
                false,
                true
        );

        h.manager.setAppInForeground(true);
        h.manager.connect();

        assertTrue("Expected DEVICE_DISABLED to fail closed as AUTHENTICATION_FAILED",
                waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.AUTHENTICATION_FAILED));
        assertTrue("DEVICE_DISABLED must NOT silently clear registration state",
                h.identityManager.isRegisteredForServer(backend.baseUrl));
        assertNull("DEVICE_DISABLED must NOT prompt biometric re-registration",
                h.manager.getPendingBiometricSignRequest().getValue());
    }

    // -------------------------------------------------------------------------
    // 17. Expired SESSION_LOGIN biometric prompt exits AUTHENTICATING cleanly
    //     and refreshes a new login challenge instead of stranding offline
    // -------------------------------------------------------------------------
    @Test
    public void test17_expiredSessionLoginPromptRecoversInsteadOfStrandingInAuthenticating() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_exp_login");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);

        TestHarness h = createHarness(
                backend.baseUrl,
                tls.identity("srv_exp_login", backend.baseUrl),
                net,
                true,
                false,
                true
        );
        h.manager.setAppInForeground(true);
        h.manager.connect();

        assertTrue("Expected initial SESSION_LOGIN biometric prompt",
                waitUntil(5000, () -> {
                    PhoneKeyConnectionManager.PendingBiometricSignRequest req = h.manager.getPendingBiometricSignRequest().getValue();
                    return req != null && req.operationType == PhoneKeyConnectionManager.PendingBiometricSignRequest.OperationType.SESSION_LOGIN;
                }));

        // Simulate submitting an already-expired SESSION_LOGIN prompt (e.g. user waited >60s)
        PhoneKeyConnectionManager.PendingBiometricSignRequest expiredReq = new PhoneKeyConnectionManager.PendingBiometricSignRequest(
                "lgn_expired",
                PhoneKeyConnectionManager.PendingBiometricSignRequest.OperationType.SESSION_LOGIN,
                "Authenticate PhoneKey Session",
                "Proof-of-Possession Session Login",
                "Expired test request",
                new byte[]{1, 2, 3},
                null, null, null, null,
                "nonce_old",
                System.currentTimeMillis() - 5_000L
        );
        h.manager.submitBiometricSignedOperation(expiredReq, new byte[]{0x30, 0x06});

        // Must immediately issue a FRESH unexpired SESSION_LOGIN prompt rather than stranding with null prompt!
        assertTrue("Expected fresh unexpired SESSION_LOGIN biometric prompt after expired submission",
                waitUntil(5000, () -> {
                    PhoneKeyConnectionManager.PendingBiometricSignRequest fresh = h.manager.getPendingBiometricSignRequest().getValue();
                    return fresh != null
                            && fresh.operationType == PhoneKeyConnectionManager.PendingBiometricSignRequest.OperationType.SESSION_LOGIN
                            && fresh.expiresAtUtcMillis > System.currentTimeMillis();
                }));
    }

    // -------------------------------------------------------------------------
    // 18. Foreground resume clears expired pending prompt and recovers cleanly
    // -------------------------------------------------------------------------
    @Test
    public void test18_foregroundResumeRecoversFromExpiredPendingSessionPrompt() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_fg_recover");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);

        TestHarness h = createHarness(
                backend.baseUrl,
                tls.identity("srv_fg_recover", backend.baseUrl),
                net,
                true,
                false,
                true
        );
        h.manager.setAppInForeground(true);
        h.manager.connect();

        assertTrue("Expected initial SESSION_LOGIN prompt",
                waitUntil(5000, () -> h.manager.getPendingBiometricSignRequest().getValue() != null));

        // Simulate app going to background, returning after cancelling prompt -> stranded/expired state, then resuming
        PhoneKeyConnectionManager.PendingBiometricSignRequest req = h.manager.getPendingBiometricSignRequest().getValue();
        assertNotNull(req);
        h.manager.setAppInForeground(false);
        h.manager.onBiometricPromptCancelled(req, "Backgrounded");
        assertTrue(waitUntil(3000, () -> h.manager.getCurrentConnectionSnapshot().state == ConnectionState.SESSION_EXPIRED));

        // User taps Connect again on foreground resume -> must request fresh session challenge
        h.manager.setAppInForeground(true);
        h.manager.connect();
        assertTrue("Expected fresh SESSION_LOGIN prompt on reconnect",
                waitUntil(5000, () -> {
                    PhoneKeyConnectionManager.PendingBiometricSignRequest fresh = h.manager.getPendingBiometricSignRequest().getValue();
                    return fresh != null && fresh.operationType == PhoneKeyConnectionManager.PendingBiometricSignRequest.OperationType.SESSION_LOGIN;
                }));
    }

    // -------------------------------------------------------------------------
    // 19. applyDiscoveredPinnedIpUpdate preserves registration & reconnects automatically
    // -------------------------------------------------------------------------
    @Test
    public void test19_applyDiscoveredPinnedIpUpdate_preservesRegistrationAndAutoReconnects() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub newIpBackend = startLocalWifiBackend(tls, "srv_dhcp_pinned");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);

        String oldUrl = "https://127.0.0.1:19443";
        TestHarness h = createHarness(
                oldUrl,
                tls.identity("srv_dhcp_pinned", oldUrl),
                net,
                true,
                false,
                false
        );

        // Bind existing valid session to the same pinned server at new IP so reconnect succeeds
        long exp = System.currentTimeMillis() + 10 * 60_000L;
        h.sessionStore.save(new DeviceSession(
                "sess_dhcp_1",
                "pks_dhcp_preserved_token_123456",
                exp,
                IsoTimestampParser.formatUtcIso(exp),
                newIpBackend.baseUrl
        ));

        DiscoveredLocalServer moved = new DiscoveredLocalServer(
                "srv_dhcp_pinned",
                "RUSALA_SM02",
                "127.0.0.1",
                newIpBackend.port,
                newIpBackend.baseUrl,
                tls.spkiPin.substring(0, 23),
                "UDP",
                true,
                true
        );
        h.manager.applyDiscoveredPinnedIpUpdate(moved);

        assertTrue("Registration MUST be preserved for the new DHCP URL of the same pinned server",
                waitUntil(5000, () -> h.identityManager.isRegisteredForServer(newIpBackend.baseUrl)));
        assertFalse("Manual disconnect flag MUST remain false after pinned IP update",
                h.settingsRepository.isManuallyDisconnected());
        assertTrue("Client MUST reconnect automatically to the new pinned LAN IP",
                waitUntil(5000, () -> h.manager.getCurrentConnectionSnapshot().webSocketAuthenticated));
    }

    // -------------------------------------------------------------------------
    // 20. Stale authSessionId terminal events MUST NOT cancel a newer active challenge
    // -------------------------------------------------------------------------
    @Test
    public void test20_staleAuthSessionEvents_doNotCancelActiveChallenge() throws Exception {
        TlsFixture tls = createTlsFixture();
        RelayBackendStub backend = startLocalWifiBackend(tls, "srv_auth_match");
        FakeNetworkMonitor net = new FakeNetworkMonitor(true, true, null);

        TestHarness h = createHarness(
                backend.baseUrl,
                tls.identity("srv_auth_match", backend.baseUrl),
                net,
                true,
                false,
                false
        );
        h.trustedComputerStore.pinApprovedComputer(new com.nuranova.phonekey.model.PairedComputer(
                "win_pc_01",
                "RUSALA_SM02",
                "AA:BB:CC:DD",
                true,
                false,
                true,
                true,
                IsoTimestampParser.formatUtcIso(System.currentTimeMillis()),
                IsoTimestampParser.formatUtcIso(System.currentTimeMillis())
        ));
        h.manager.setAppInForeground(false);

        long now = System.currentTimeMillis();
        com.nuranova.phonekey.model.AuthChallenge active = new com.nuranova.phonekey.model.AuthChallenge(
                "auth_active_999",
                "corr_active_999",
                1,
                "chk_active_999",
                Base64Compat.encode(new byte[32]),
                "win_pc_01",
                "and_test0001",
                "WORKSTATION_UNLOCK",
                IsoTimestampParser.formatUtcIso(now),
                now,
                IsoTimestampParser.formatUtcIso(now + 60_000L),
                now + 60_000L
        );
        h.manager.onAuthChallengeReceived(active);
        assertEquals(com.nuranova.phonekey.model.RemoteAuthState.FINGERPRINT_REQUIRED,
                h.manager.getCurrentRemoteAuthSnapshot().state);

        // Stale events for an unrelated older authSessionId MUST be ignored!
        h.manager.onAuthCancelled("auth_stale_111", "Old cancel");
        h.manager.onAuthExpired("auth_stale_111", "Old expiry");
        h.manager.onAuthVerificationResult("auth_stale_111", false, "Expired", "Old failure");

        assertEquals("Active challenge must remain FINGERPRINT_REQUIRED after stale events",
                com.nuranova.phonekey.model.RemoteAuthState.FINGERPRINT_REQUIRED,
                h.manager.getCurrentRemoteAuthSnapshot().state);

        // Matching authSessionId terminates cleanly
        h.manager.onAuthCancelled("auth_active_999", "Cancelled by Windows");
        assertEquals(com.nuranova.phonekey.model.RemoteAuthState.AUTHENTICATION_CANCELLED,
                h.manager.getCurrentRemoteAuthSnapshot().state);
    }

    // -------------------------------------------------------------------------
    // Test Harness & Fake Network / Backend Stubs
    // -------------------------------------------------------------------------

    private static final class TestHarness {
        final SettingsRepository settingsRepository;
        final EncryptedSessionStore sessionStore;
        final DeviceIdentityManager identityManager;
        final TrustedComputerStore trustedComputerStore;
        final TrustedLocalServerStore trustedLocalServerStore;
        final ActivityHistoryRepository activityHistory;
        final PhoneKeyNotificationHelper notifications;
        final PhoneKeyConnectionManager manager;

        TestHarness(
                SettingsRepository settingsRepository,
                EncryptedSessionStore sessionStore,
                DeviceIdentityManager identityManager,
                TrustedComputerStore trustedComputerStore,
                TrustedLocalServerStore trustedLocalServerStore,
                ActivityHistoryRepository activityHistory,
                PhoneKeyNotificationHelper notifications,
                PhoneKeyConnectionManager manager
        ) {
            this.settingsRepository = settingsRepository;
            this.sessionStore = sessionStore;
            this.identityManager = identityManager;
            this.trustedComputerStore = trustedComputerStore;
            this.trustedLocalServerStore = trustedLocalServerStore;
            this.activityHistory = activityHistory;
            this.notifications = notifications;
            this.manager = manager;
        }
    }

    private TestHarness createHarness(
            String serverBaseUrl,
            TrustedLocalServerIdentity pinnedServer,
            NetworkAvailabilityProvider networkMonitor,
            boolean autoConnectEnabled,
            boolean manuallyDisconnected,
            boolean expiredSession
    ) {
        return createHarness(
                serverBaseUrl,
                pinnedServer,
                networkMonitor,
                autoConnectEnabled,
                manuallyDisconnected,
                expiredSession,
                (pinned, timeoutMs) -> Collections.emptyList()
        );
    }

    private TestHarness createHarness(
            String serverBaseUrl,
            TrustedLocalServerIdentity pinnedServer,
            NetworkAvailabilityProvider networkMonitor,
            boolean autoConnectEnabled,
            boolean manuallyDisconnected,
            boolean expiredSession,
            LanDiscoveryManager.DiscoveryProvider discoveryProvider
    ) {
        return createHarness(
                serverBaseUrl,
                pinnedServer,
                networkMonitor,
                autoConnectEnabled,
                manuallyDisconnected,
                expiredSession,
                discoveryProvider,
                null
        );
    }

    private TestHarness createHarness(
            String serverBaseUrl,
            TrustedLocalServerIdentity pinnedServer,
            NetworkAvailabilityProvider networkMonitor,
            boolean autoConnectEnabled,
            boolean manuallyDisconnected,
            boolean expiredSession,
            LanDiscoveryManager.DiscoveryProvider discoveryProvider,
            @Nullable AndroidKeystoreKeyManager keyManager
    ) {
        AppSettings initialSettings = new AppSettings(
                serverBaseUrl,
                "owner_test",
                "Test Owner",
                true,
                5,
                true,
                false,
                false,
                ConnectionProfile.LOCAL_WIFI,
                autoConnectEnabled
        );
        SettingsRepository settingsRepo = new SettingsRepository(initialSettings);
        settingsRepo.setManuallyDisconnected(manuallyDisconnected);

        EncryptedSessionStore sessionStore = new EncryptedSessionStore();
        long now = System.currentTimeMillis();
        long expiryMs = expiredSession ? (now - 60_000L) : (now + 12 * 60_000L);
        sessionStore.save(new DeviceSession(
                "sess_test_1",
                "pks_valid_session_token_1234567890",
                expiryMs,
                IsoTimestampParser.formatUtcIso(expiryMs),
                serverBaseUrl
        ));

        DeviceIdentityManager identityManager = new DeviceIdentityManager(
                "and_test0001",
                serverBaseUrl,
                "owner_test",
                false,
                sessionStore
        );
        TrustedComputerStore computerStore = new TrustedComputerStore();
        TrustedLocalServerStore localServerStore = new TrustedLocalServerStore();
        localServerStore.enrollInitialOrSameServer(pinnedServer);
        ActivityHistoryRepository historyRepo = new ActivityHistoryRepository();
        PhoneKeyNotificationHelper notificationHelper = new PhoneKeyNotificationHelper();

        PhoneKeyConnectionManager manager = new PhoneKeyConnectionManager(
                null,
                settingsRepo,
                identityManager,
                keyManager,
                sessionStore,
                computerStore,
                localServerStore,
                historyRepo,
                notificationHelper,
                networkMonitor,
                discoveryProvider,
                new ReconnectBackoffPolicy(250L, 1_000L, 0.0)
        );
        managersToClose.add(manager);

        return new TestHarness(
                settingsRepo,
                sessionStore,
                identityManager,
                computerStore,
                localServerStore,
                historyRepo,
                notificationHelper,
                manager
        );
    }

    private static final class FakeNetworkMonitor implements NetworkAvailabilityProvider {
        private volatile boolean wifiConnected;
        private volatile boolean anyNetworkConnected;
        @Nullable private final SocketFactory wifiSocketFactory;
        @Nullable private volatile Listener listener;

        FakeNetworkMonitor(boolean wifiConnected, boolean anyNetworkConnected, @Nullable SocketFactory wifiSocketFactory) {
            this.wifiConnected = wifiConnected;
            this.anyNetworkConnected = anyNetworkConnected;
            this.wifiSocketFactory = wifiSocketFactory;
        }

        @Override public boolean isWifiConnected() { return wifiConnected; }
        @Override public boolean isAnyNetworkConnected() { return anyNetworkConnected; }
        @Nullable @Override public SocketFactory getActiveWifiSocketFactory() { return wifiConnected ? wifiSocketFactory : null; }

        @Nullable
        @Override
        public SocketFactory getWifiSocketFactoryForHost(@NonNull String host) {
            // In tests, MockWebServer binds to 127.0.0.1; return tracking factory whenever configured!
            return wifiConnected ? wifiSocketFactory : null;
        }

        @Override public void start(@NonNull Listener listener) { this.listener = listener; }
        @Override public void stop() { this.listener = null; }

        void emitWifiAvailable(@NonNull String netId) {
            this.wifiConnected = true;
            Listener l = this.listener;
            if (l != null) {
                l.onWifiNetworkAvailable(wifiSocketFactory, netId);
            }
        }

        void emitWifiLost(@NonNull String netId) {
            this.wifiConnected = false;
            Listener l = this.listener;
            if (l != null) {
                l.onWifiNetworkLost(netId);
            }
        }
    }

    private static final class RelayBackendStub {
        final MockWebServer server;
        final int port;
        final String baseUrl;
        final AtomicBoolean degradedOrDown;
        final AtomicInteger healthRequestCount;
        final AtomicInteger authenticatedWsCount;
        final CopyOnWriteArrayList<WebSocket> activeSockets;
        final AtomicInteger challengeOverrideStatus = new AtomicInteger(0);
        final java.util.concurrent.atomic.AtomicReference<String> challengeOverrideCode = new java.util.concurrent.atomic.AtomicReference<>(null);

        RelayBackendStub(
                MockWebServer server,
                int port,
                String baseUrl,
                AtomicBoolean degradedOrDown,
                AtomicInteger healthRequestCount,
                AtomicInteger authenticatedWsCount,
                CopyOnWriteArrayList<WebSocket> activeSockets
        ) {
            this.server = server;
            this.port = port;
            this.baseUrl = baseUrl;
            this.degradedOrDown = degradedOrDown;
            this.healthRequestCount = healthRequestCount;
            this.authenticatedWsCount = authenticatedWsCount;
            this.activeSockets = activeSockets;
        }

        void closeAllActiveSockets(int code, String reason) {
            for (WebSocket ws : activeSockets) {
                try {
                    ws.close(code, reason);
                } catch (Exception ignored) {
                }
            }
            activeSockets.clear();
        }
    }

    private RelayBackendStub startLocalWifiBackend(TlsFixture tls, String serverId) throws Exception {
        MockWebServer server = new MockWebServer();
        server.useHttps(buildServerSslSocketFactory(tls.keyPair, tls.cert), false);
        AtomicBoolean degradedOrDown = new AtomicBoolean(false);
        AtomicInteger healthCount = new AtomicInteger(0);
        AtomicInteger wsAuthCount = new AtomicInteger(0);
        CopyOnWriteArrayList<WebSocket> activeSockets = new CopyOnWriteArrayList<>();
        RelayBackendStub[] stubRef = new RelayBackendStub[1];

        server.setDispatcher(new Dispatcher() {
            @NonNull
            @Override
            public MockResponse dispatch(@NonNull RecordedRequest request) {
                String path = request.getPath() != null ? request.getPath() : "";
                if (path.startsWith("/api/v1/health")) {
                    healthCount.incrementAndGet();
                    if (degradedOrDown.get()) {
                        return new MockResponse().setResponseCode(503).setBody(
                                "{\"status\":\"degraded\",\"service\":\"phonekey-server\",\"database\":\"unreachable\",\"windowsUnlockAuthority\":false}"
                        );
                    }
                    return new MockResponse().setResponseCode(200).setBody(
                            "{\"status\":\"ok\",\"service\":\"phonekey-server\",\"version\":\"1.0.0\","
                                    + "\"protocolVersion\":1,\"database\":\"connected\",\"databaseProvider\":\"sqlite\","
                                    + "\"activeWebSocketConnections\":" + activeSockets.size() + ","
                                    + "\"localServerId\":\"" + serverId + "\","
                                    + "\"windowsUnlockAuthority\":false,"
                                    + "\"timestampUtc\":\"" + IsoTimestampParser.formatUtcIso(System.currentTimeMillis()) + "\"}"
                    );
                }
                if (path.startsWith("/api/v1/auth/session/challenge")) {
                    RelayBackendStub stub = stubRef[0];
                    if (stub != null && stub.challengeOverrideStatus.get() > 0) {
                        int status = stub.challengeOverrideStatus.get();
                        String errCode = stub.challengeOverrideCode.get();
                        return new MockResponse().setResponseCode(status).setBody(
                                "{\"error\":{\"code\":\"" + errCode + "\",\"message\":\"Device is not registered.\"}}"
                        );
                    }
                    long exp = System.currentTimeMillis() + 120_000L;
                    return new MockResponse().setResponseCode(200).setBody(
                            "{\"nonceId\":\"nonce_reauth_1\",\"nonceBase64\":\""
                                    + Base64Compat.encode(new byte[32])
                                    + "\",\"expiresAtUtc\":\"" + IsoTimestampParser.formatUtcIso(exp) + "\"}"
                    );
                }
                if (path.startsWith("/api/v1/devices")) {
                    return new MockResponse().setResponseCode(200).setBody("{\"devices\":[]}");
                }
                if (path.startsWith("/ws")) {
                    if (degradedOrDown.get()) {
                        return new MockResponse().setResponseCode(503);
                    }
                    return new MockResponse().withWebSocketUpgrade(new WebSocketListener() {
                        @Override
                        public void onOpen(@NonNull WebSocket webSocket, @NonNull Response response) {
                            activeSockets.add(webSocket);
                            webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"con_1\",\"type\":\"DEVICE_CONNECT\","
                                    + "\"timestampUtc\":\"" + IsoTimestampParser.formatUtcIso(System.currentTimeMillis()) + "\","
                                    + "\"payload\":{\"serverVersion\":\"1.0.0\",\"protocolVersion\":1,\"heartbeatIntervalMs\":25000}}");
                        }

                        @Override
                        public void onMessage(@NonNull WebSocket webSocket, @NonNull String text) {
                            try {
                                JSONObject env = new JSONObject(text);
                                String type = env.optString("type", "");
                                if (ProtocolConstants.WS_DEVICE_AUTH.equals(type)) {
                                    wsAuthCount.incrementAndGet();
                                    webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"ack_1\",\"type\":\"DEVICE_AUTH_ACK\","
                                            + "\"timestampUtc\":\"" + IsoTimestampParser.formatUtcIso(System.currentTimeMillis()) + "\","
                                            + "\"payload\":{\"deviceId\":\"and_test0001\",\"deviceType\":\"ANDROID\",\"displayName\":\"Galaxy S21 FE\","
                                            + "\"pairedDeviceIds\":[],\"onlinePairedDeviceIds\":[]}}");
                                } else if (ProtocolConstants.WS_HEARTBEAT.equals(type)) {
                                    webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"hba_1\",\"type\":\"HEARTBEAT_ACK\","
                                            + "\"timestampUtc\":\"" + IsoTimestampParser.formatUtcIso(System.currentTimeMillis()) + "\","
                                            + "\"payload\":{}}");
                                }
                            } catch (Exception ignored) {
                            }
                        }

                        @Override
                        public void onClosed(@NonNull WebSocket webSocket, int code, @NonNull String reason) {
                            activeSockets.remove(webSocket);
                        }

                        @Override
                        public void onFailure(@NonNull WebSocket webSocket, @NonNull Throwable t, @Nullable Response response) {
                            activeSockets.remove(webSocket);
                        }
                    });
                }
                return new MockResponse().setResponseCode(404);
            }
        });

        server.start(InetAddress.getByName("127.0.0.1"), 0);
        serversToClose.add(server);
        int port = server.getPort();
        String baseUrl = "https://127.0.0.1:" + port;
        RelayBackendStub stub = new RelayBackendStub(server, port, baseUrl, degradedOrDown, healthCount, wsAuthCount, activeSockets);
        stubRef[0] = stub;
        return stub;
    }

    private static boolean waitUntil(long timeoutMs, BooleanSupplier condition) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            if (condition.getAsBoolean()) {
                return true;
            }
            Thread.sleep(25);
        }
        return condition.getAsBoolean();
    }

    // -------------------------------------------------------------------------
    // Pure-Java ECDSA P-256 Self-Signed Cert Helpers (Test Only)
    // -------------------------------------------------------------------------

    private static final class TlsFixture {
        final KeyPair keyPair;
        final X509Certificate cert;
        final String certFp;
        final String spkiPin;

        TlsFixture(KeyPair keyPair, X509Certificate cert, String certFp, String spkiPin) {
            this.keyPair = keyPair;
            this.cert = cert;
            this.certFp = certFp;
            this.spkiPin = spkiPin;
        }

        TrustedLocalServerIdentity identity(String serverId, String baseUrl) {
            return new TrustedLocalServerIdentity(
                    serverId, "LENOVO-V14", certFp, spkiPin, baseUrl, null, System.currentTimeMillis(), "owner_test"
            );
        }
    }

    private static TlsFixture createTlsFixture() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        KeyPair kp = kpg.generateKeyPair();
        long now = System.currentTimeMillis();
        X509Certificate cert = createSelfSignedEcdsaCert(
                kp, "PhoneKey-Local-PC", new Date(now - 60_000L), new Date(now + 86_400_000L * 30L)
        );
        return new TlsFixture(
                kp,
                cert,
                PinnedLocalTlsSupport.computeCertFingerprintSha256(cert),
                PinnedLocalTlsSupport.computeSpkiPinSha256(cert)
        );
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

    private static X509Certificate createSelfSignedEcdsaCert(
            KeyPair kp, String commonName, Date notBefore, Date notAfter
    ) throws Exception {
        byte[] serial = new byte[12];
        new SecureRandom().nextBytes(serial);
        serial[0] = (byte) ((serial[0] & 0x7F) | 0x01);

        byte[] sigAlg = derSequence(derOid(new int[]{1, 2, 840, 10045, 4, 3, 2}));
        byte[] dn = derSequence(derSet(derSequence(
                derOid(new int[]{2, 5, 4, 3}),
                derTag(0x0C, commonName.getBytes(StandardCharsets.UTF_8))
        )));
        byte[] validity = derSequence(derUtcTime(notBefore), derUtcTime(notAfter));
        byte[] spki = kp.getPublic().getEncoded();

        byte[] tbs = derSequence(
                derTag(0xA0, derInteger(new byte[]{0x02})),
                derInteger(serial),
                sigAlg,
                dn,
                validity,
                dn,
                spki
        );

        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(tbs);
        byte[] sigDer = signer.sign();

        byte[] certDer = derSequence(tbs, sigAlg, derBitString(sigDer));
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(certDer));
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
            while (tmp > 0) {
                buf[--idx] = (byte) (tmp & 0xFF);
                tmp >>>= 8;
            }
            int count = 4 - idx;
            out.write(0x80 | count);
            out.write(buf, idx, count);
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }

    private static byte[] derSequence(byte[]... items) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] item : items) out.write(item, 0, item.length);
        return derTag(0x30, out.toByteArray());
    }

    private static byte[] derSet(byte[]... items) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] item : items) out.write(item, 0, item.length);
        return derTag(0x31, out.toByteArray());
    }

    private static byte[] derInteger(byte[] unsigned) {
        if ((unsigned[0] & 0x80) != 0) {
            byte[] padded = new byte[unsigned.length + 1];
            System.arraycopy(unsigned, 0, padded, 1, unsigned.length);
            return derTag(0x02, padded);
        }
        return derTag(0x02, unsigned);
    }

    private static byte[] derBitString(byte[] bytes) {
        byte[] wrapped = new byte[bytes.length + 1];
        wrapped[0] = 0;
        System.arraycopy(bytes, 0, wrapped, 1, bytes.length);
        return derTag(0x03, wrapped);
    }

    private static byte[] derOid(int[] parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(parts[0] * 40 + parts[1]);
        for (int i = 2; i < parts.length; i++) {
            int val = parts[i];
            byte[] enc = new byte[5];
            int idx = 5;
            enc[--idx] = (byte) (val & 0x7F);
            val >>>= 7;
            while (val > 0) {
                enc[--idx] = (byte) ((val & 0x7F) | 0x80);
                val >>>= 7;
            }
            out.write(enc, idx, 5 - idx);
        }
        return derTag(0x06, out.toByteArray());
    }

    private static byte[] derUtcTime(Date date) {
        SimpleDateFormat fmt = new SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US);
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return derTag(0x17, fmt.format(date).getBytes(StandardCharsets.US_ASCII));
    }
}
