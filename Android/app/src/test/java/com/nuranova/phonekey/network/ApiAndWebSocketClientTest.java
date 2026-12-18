package com.nuranova.phonekey.network;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.model.AuthChallenge;
import com.nuranova.phonekey.model.BackendApiException;
import com.nuranova.phonekey.model.DeviceSession;
import com.nuranova.phonekey.model.ServerHealthStatus;
import com.nuranova.phonekey.protocol.Base64Compat;
import com.nuranova.phonekey.protocol.ProtocolConstants;

import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.net.InetAddress;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okhttp3.mockwebserver.SocketPolicy;

/**
 * Integration-style JVM tests exercising real OkHttp REST calls and real OkHttp WebSocket
 * handshakes against {@link MockWebServer}.
 */
public class ApiAndWebSocketClientTest {

    private MockWebServer mockServer;
    private PhoneKeyApiClient apiClient;

    @Before
    public void setUp() throws Exception {
        mockServer = new MockWebServer();
        mockServer.start(InetAddress.getByName("127.0.0.1"), 0);
        apiClient = new PhoneKeyApiClient();
    }

    @After
    public void tearDown() throws Exception {
        mockServer.shutdown();
    }

    @Test
    public void apiClient_healthRegisterRotateAndUnauthorizedErrorHandling() throws Exception {
        String baseUrl = "http://127.0.0.1:" + mockServer.getPort();
        String apiBase = baseUrl + "/api/v1";

        // 1. Health check
        mockServer.enqueue(new MockResponse().setResponseCode(200).setBody(
                "{\"status\":\"ok\",\"service\":\"phonekey-server\",\"version\":\"1.0.0\","
                        + "\"protocolVersion\":1,\"database\":\"connected\",\"databaseProvider\":\"sqlite\","
                        + "\"activeWebSocketConnections\":1,\"windowsUnlockAuthority\":false,"
                        + "\"timestampUtc\":\"2026-12-17T06:00:00.000Z\"}"
        ));
        ServerHealthStatus health = apiClient.getHealth(apiBase, 5);
        assertTrue(health.isHealthy());
        assertEquals(1, health.getActiveWebSocketConnections());

        // 2. Register Android device
        mockServer.enqueue(new MockResponse().setResponseCode(201).setBody(
                "{\"device\":{\"deviceId\":\"and_test_01\",\"registeredAtUtc\":\"2026-12-17T06:00:01.000Z\"},"
                        + "\"session\":{\"sessionId\":\"sess_1\",\"sessionToken\":\"pks_tok_12345678901234567890\","
                        + "\"expiresAtUtc\":\"2026-12-17T07:00:01.000Z\"}}"
        ));
        PhoneKeyApiClient.RegistrationResult reg = apiClient.registerAndroidDevice(
                apiBase, baseUrl, "owner_rusal", "Owner", "and_test_01", "Galaxy S21 FE",
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE", "2026-12-17T06:00:00.000Z",
                Base64Compat.encode(new byte[32]), "MEUCIQ==", 5
        );
        assertEquals("and_test_01", reg.deviceId);
        assertEquals("sess_1", reg.session.getSessionId());
        RecordedRequest regReq = mockServer.takeRequest(); // health
        RecordedRequest regPost = mockServer.takeRequest();
        assertEquals("/api/v1/devices/register", regPost.getPath());
        assertTrue(regPost.getBody().readUtf8().contains("\"deviceType\":\"ANDROID\""));

        // 3. Session rotation sends Bearer header and NEVER places token in URL
        mockServer.enqueue(new MockResponse().setResponseCode(200).setBody(
                "{\"sessionId\":\"sess_2\",\"sessionToken\":\"pks_rotated_1234567890123456\","
                        + "\"expiresAtUtc\":\"2026-12-17T08:00:00.000Z\"}"
        ));
        DeviceSession rotated = apiClient.rotateSession(apiBase, baseUrl, "pks_tok_12345678901234567890", 5);
        assertEquals("sess_2", rotated.getSessionId());
        RecordedRequest rotReq = mockServer.takeRequest();
        assertEquals("Bearer pks_tok_12345678901234567890", rotReq.getHeader("Authorization"));
        assertNull(rotReq.getRequestUrl().query());

        // 4. Structured 401 session expiration error
        mockServer.enqueue(new MockResponse().setResponseCode(401).setBody(
                "{\"error\":{\"code\":\"INVALID_OR_EXPIRED_SESSION\",\"message\":\"Session expired.\"}}"
        ));
        BackendApiException ex = assertThrows(
                BackendApiException.class,
                () -> apiClient.listDevices(apiBase, "pks_expired", 5)
        );
        assertEquals(401, ex.getHttpStatusCode());
        assertEquals("INVALID_OR_EXPIRED_SESSION", ex.getErrorCode());
    }

    @Test
    public void webSocketClient_authenticatesInBand_preventsDuplicates_andReceivesChallenge() throws Exception {
        CountDownLatch authLatch = new CountDownLatch(1);
        CountDownLatch challengeLatch = new CountDownLatch(1);
        CountDownLatch serverClosedLatch = new CountDownLatch(1);
        AtomicReference<AuthChallenge> receivedChallenge = new AtomicReference<>();
        AtomicBoolean authTokenSeenInBand = new AtomicBoolean(false);
        AtomicReference<WebSocket> serverWebSocket = new AtomicReference<>();

        mockServer.enqueue(new MockResponse().withWebSocketUpgrade(new WebSocketListener() {
            @Override
            public void onOpen(@NonNull WebSocket webSocket, @NonNull Response response) {
                serverWebSocket.set(webSocket);
                webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"con_1\",\"type\":\"DEVICE_CONNECT\","
                        + "\"timestampUtc\":\"2026-12-17T06:00:00.000Z\","
                        + "\"payload\":{\"serverVersion\":\"1.0.0\",\"protocolVersion\":1,\"heartbeatIntervalMs\":25000}}");
            }

            @Override
            public void onMessage(@NonNull WebSocket webSocket, @NonNull String text) {
                try {
                    JSONObject msg = new JSONObject(text);
                    if (ProtocolConstants.WS_DEVICE_AUTH.equals(msg.getString("type"))) {
                        String tok = msg.getJSONObject("payload").getString("sessionToken");
                        authTokenSeenInBand.set("pks_live_ws_token_123456789012".equals(tok));
                        webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"ack_1\",\"type\":\"DEVICE_AUTH_ACK\","
                                + "\"timestampUtc\":\"2026-12-17T06:00:01.000Z\","
                                + "\"payload\":{\"deviceId\":\"and_01\",\"deviceType\":\"ANDROID\",\"displayName\":\"Galaxy S21 FE\","
                                + "\"pairedDeviceIds\":[\"win_01\"],\"onlinePairedDeviceIds\":[\"win_01\"]}}");

                        // Push an AUTH_CHALLENGE to Android
                        String nonce = Base64Compat.encode(new byte[32]);
                        webSocket.send("{\"protocolVersion\":1,\"correlationId\":\"chl_corr_1\",\"type\":\"AUTH_CHALLENGE\","
                                + "\"timestampUtc\":\"2026-12-17T06:00:02.000Z\","
                                + "\"payload\":{\"authSessionId\":\"auth_s_1\",\"challenge\":{"
                                + "\"protocolVersion\":1,\"challengeId\":\"chl_99\",\"nonceBase64\":\"" + nonce + "\","
                                + "\"laptopDeviceId\":\"win_01\",\"smartphoneDeviceId\":\"and_01\","
                                + "\"purpose\":\"WORKSTATION_UNLOCK\","
                                + "\"issuedAtUtc\":\"2026-12-17T06:00:02.000Z\","
                                + "\"expiresAtUtc\":\"2026-12-17T06:01:02.000Z\"}}}");
                    }
                } catch (Exception ignored) {
                }
            }

            @Override
            public void onClosing(@NonNull WebSocket webSocket, int code, @NonNull String reason) {
                webSocket.close(code, reason);
            }

            @Override
            public void onClosed(@NonNull WebSocket webSocket, int code, @NonNull String reason) {
                serverClosedLatch.countDown();
            }
        }));

        PhoneKeyWebSocketClient client = new PhoneKeyWebSocketClient(new PhoneKeyWebSocketClient.Listener() {
            @Override
            public void onAuthenticated(@NonNull String deviceId, @NonNull String displayName,
                                        @NonNull List<String> pairedDeviceIds, @NonNull List<String> onlinePairedDeviceIds) {
                authLatch.countDown();
            }
            @Override public void onAuthenticationRejected(@NonNull String errorCode, @NonNull String message) {}
            @Override public void onDeviceStatusUpdate(@NonNull String deviceId, @Nullable String deviceType, @Nullable String displayName, boolean online, boolean revoked, @Nullable String lastSeenAtUtc) {}
            @Override public void onPairingNotification(@NonNull String event, @NonNull String pairingId, @NonNull String windowsDeviceId, @Nullable String windowsPublicKeyFingerprint, @Nullable String androidDeviceId) {}
            @Override public void onAuthChallengeReceived(@NonNull AuthChallenge challenge) {
                receivedChallenge.set(challenge);
                challengeLatch.countDown();
            }
            @Override public void onAuthVerificationResult(@NonNull String authSessionId, boolean verified, @NonNull String status, @NonNull String message) {}
            @Override public void onAuthCancelled(@NonNull String authSessionId, @Nullable String reason) {}
            @Override public void onAuthExpired(@NonNull String authSessionId, @Nullable String message) {}
            @Override public void onServerError(@NonNull String code, @NonNull String message, @Nullable String authSessionId) {}
            @Override public void onDisconnected(boolean intentional, @NonNull String reason) {}
        });

        String wsUrl = "ws://127.0.0.1:" + mockServer.getPort() + "/ws";

        // URL with query credentials MUST be rejected
        assertThrows(IllegalArgumentException.class,
                () -> client.connect(wsUrl + "?token=leak", "pks_live_ws_token_123456789012", 5));

        assertTrue(client.connect(wsUrl, "pks_live_ws_token_123456789012", 5));
        // Duplicate connection prevented while open
        assertFalse(client.connect(wsUrl, "pks_live_ws_token_123456789012", 5));

        assertTrue(authLatch.await(5, TimeUnit.SECONDS));
        assertTrue(authTokenSeenInBand.get());
        assertTrue(client.isAuthenticated());

        assertTrue(challengeLatch.await(5, TimeUnit.SECONDS));
        assertNotNull(receivedChallenge.get());
        assertEquals("chl_99", receivedChallenge.get().getChallengeId());
        assertEquals("win_01", receivedChallenge.get().getLaptopDeviceId());

        client.disconnect("test complete");
        if (serverWebSocket.get() != null) {
            serverWebSocket.get().close(1000, "test complete");
        }
        serverClosedLatch.await(3, TimeUnit.SECONDS);
        client.shutdown();
    }

    @Test
    public void apiClient_usesHttp11ConnectionCloseOnLoopback_andRecoversFromServerClosedSockets() throws Exception {
        // 1. Verify loopback cleartext classification is strictly limited to http:// loopback
        assertTrue(PhoneKeyApiClient.isLoopbackCleartextHttp("http://127.0.0.1:8443/api/v1/health"));
        assertTrue(PhoneKeyApiClient.isLoopbackCleartextHttp("http://localhost:8443/api/v1/health"));
        assertTrue(PhoneKeyApiClient.isLoopbackCleartextHttp("http://[::1]:8443/api/v1/health"));
        assertFalse(PhoneKeyApiClient.isLoopbackCleartextHttp("https://127.0.0.1:8443/api/v1/health"));
        assertFalse(PhoneKeyApiClient.isLoopbackCleartextHttp("https://phonekey.example.com/api/v1/health"));
        assertFalse(PhoneKeyApiClient.isLoopbackCleartextHttp("http://192.168.1.50:8443/api/v1/health"));

        // 2. Verify explicit 127.0.0.1 loopback URL uses HTTP/1.1 + Connection: close cleanly
        String loopbackApiBase = "http://127.0.0.1:" + mockServer.getPort() + "/api/v1";
        String healthJson = "{\"status\":\"ok\",\"service\":\"phonekey-server\",\"version\":\"1.0.0\","
                + "\"protocolVersion\":1,\"database\":\"connected\",\"databaseProvider\":\"sqlite\","
                + "\"activeWebSocketConnections\":2,\"windowsUnlockAuthority\":false,"
                + "\"timestampUtc\":\"2026-12-18T04:15:00.000Z\"}";

        mockServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Connection", "keep-alive")
                .setHeader("Keep-Alive", "timeout=5")
                .setBody(healthJson)
                .setSocketPolicy(SocketPolicy.DISCONNECT_AT_END));
        mockServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Connection", "keep-alive")
                .setHeader("Keep-Alive", "timeout=5")
                .setBody(healthJson));

        ServerHealthStatus first = apiClient.getHealth(loopbackApiBase, 15);
        assertTrue(first.isHealthy());
        assertEquals("sqlite", first.getDatabaseProvider());

        ServerHealthStatus second = apiClient.getHealth(loopbackApiBase, 15);
        assertTrue(second.isHealthy());
        assertEquals(2, second.getActiveWebSocketConnections());

        RecordedRequest req1 = mockServer.takeRequest();
        RecordedRequest req2 = mockServer.takeRequest();
        assertEquals("/api/v1/health", req1.getPath());
        assertEquals("/api/v1/health", req2.getPath());
        assertEquals("close", req1.getHeader("Connection"));
        assertEquals("close", req2.getHeader("Connection"));

        // 3. Verify non-loopback Keep-Alive path ALSO recovers transparently when the server
        //    drops a pooled TCP socket after sending response #1 (SocketPolicy.DISCONNECT_AT_END)
        PhoneKeyApiClient keepAliveTestClient = new PhoneKeyApiClient(new okhttp3.OkHttpClient.Builder()
                .connectionPool(new okhttp3.ConnectionPool(5, 3, java.util.concurrent.TimeUnit.SECONDS))
                .followRedirects(false)
                .followSslRedirects(false)
                .retryOnConnectionFailure(true)
                .build(), false);
        String hostnameApiBase = "http://localhost:" + mockServer.getPort() + "/api/v1";
        mockServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Connection", "keep-alive")
                .setHeader("Keep-Alive", "timeout=5")
                .setBody(healthJson)
                .setSocketPolicy(SocketPolicy.DISCONNECT_AT_END));
        mockServer.enqueue(new MockResponse()
                .setResponseCode(200)
                .setHeader("Connection", "keep-alive")
                .setBody(healthJson));

        assertTrue(keepAliveTestClient.getHealth(hostnameApiBase, 15).isHealthy());
        assertTrue(keepAliveTestClient.getHealth(hostnameApiBase, 15).isHealthy());
    }
}
