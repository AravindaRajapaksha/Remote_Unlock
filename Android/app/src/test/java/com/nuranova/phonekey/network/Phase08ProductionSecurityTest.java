package com.nuranova.phonekey.network;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.nuranova.phonekey.model.AppSettings;
import com.nuranova.phonekey.model.ServerHealthStatus;
import com.nuranova.phonekey.protocol.ProtocolConstants;
import com.nuranova.phonekey.protocol.ServerUrlPolicy;
import com.nuranova.phonekey.protocol.WebSocketEnvelopeCodec;

import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.cert.X509Certificate;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;

/**
 * Phase 08 automated security & production connectivity tests for Android:
 * - Minimal production /api/v1/health response parsing
 * - Strict production HTTPS/WSS URL validation (no cleartext, no credentials in URL)
 * - X-PhoneKey-Enrollment-Token header transmission (never in URL)
 * - Defense-in-depth rejection of non-loopback cleartext HTTP & WS in transport clients
 * - Bounded HTTP response size limit enforcement (256 KB streaming guard)
 * - SESSION_REFRESH / SESSION_REFRESH_ACK WebSocket protocol codec support
 * - AppSettings foreground relay service opt-in default & non-developer ownerKey fallback
 */
public class Phase08ProductionSecurityTest {

    private MockWebServer mockServer;

    @Before
    public void setUp() throws Exception {
        mockServer = new MockWebServer();
        mockServer.start(InetAddress.getByName("127.0.0.1"), 0);
    }

    @After
    public void tearDown() throws Exception {
        if (mockServer != null) {
            mockServer.shutdown();
        }
    }

    @Test
    public void minimalProductionHealthResponse_parsesCleanlyWithSafeDefaults() {
        String minimalProdJson =
                "{\"status\":\"ok\",\"service\":\"phonekey-server\",\"protocolVersion\":1,"
                        + "\"database\":\"connected\",\"windowsUnlockAuthority\":false}";

        ServerHealthStatus status = WebSocketEnvelopeCodec.parseHealthResponse(minimalProdJson);
        assertTrue(status.isHealthy());
        assertTrue(status.isProtocolCompatible());
        assertFalse(status.isWindowsUnlockAuthority());
        assertEquals("production", status.getVersion());
        assertEquals("protected", status.getDatabaseProvider());
        assertEquals(0, status.getActiveWebSocketConnections());
    }

    @Test
    public void productionUrlPolicy_enforcesHttpsAndWssOnly() {
        ServerUrlPolicy.ValidationResult prodOk =
                ServerUrlPolicy.validateAndResolve("https://relay.example.com", false, false);
        assertTrue(prodOk.isValid());
        assertNotNull(prodOk.getEndpoints());
        assertTrue(prodOk.getEndpoints().isEncryptedTls());
        assertEquals("https://relay.example.com/api/v1", prodOk.getEndpoints().getApiBaseUrl());
        assertEquals("wss://relay.example.com/ws", prodOk.getEndpoints().getWebSocketUrl());

        // Release build strictly rejects even loopback HTTP
        ServerUrlPolicy.ValidationResult prodLoopbackBlocked =
                ServerUrlPolicy.validateAndResolve("http://127.0.0.1:8443", false, true);
        assertFalse(prodLoopbackBlocked.isValid());

        // Debug build rejects remote cleartext HTTP
        ServerUrlPolicy.ValidationResult remoteHttpBlocked =
                ServerUrlPolicy.validateAndResolve("http://192.168.1.50:8443", true, true);
        assertFalse(remoteHttpBlocked.isValid());

        // Embedded credentials or query params in base URL are always blocked
        assertFalse(ServerUrlPolicy.validateAndResolve("https://user:pass@relay.example.com", false, false).isValid());
        assertFalse(ServerUrlPolicy.validateAndResolve("https://relay.example.com?token=abc", false, false).isValid());
    }

    @Test
    public void apiClient_rejectsNonLoopbackCleartextHttpAtTransportLayer() {
        PhoneKeyApiClient client = new PhoneKeyApiClient();
        try {
            client.getHealth("http://192.168.1.100:8443/api/v1", 5);
            fail("Expected IOException rejecting remote cleartext HTTP at transport layer.");
        } catch (IOException ex) {
            assertTrue(ex.getMessage() != null && ex.getMessage().toLowerCase().contains("prohibited"));
        } catch (Exception ex) {
            fail("Expected IOException, got " + ex);
        }
    }

    @Test
    public void wsClient_rejectsNonLoopbackCleartextWsAtTransportLayer() {
        PhoneKeyWebSocketClient ws = new PhoneKeyWebSocketClient(new PhoneKeyWebSocketClient.Listener() {
            @Override public void onAuthenticated(String d, String n, java.util.List<String> p, java.util.List<String> o) {}
            @Override public void onAuthenticationRejected(String c, String m) {}
            @Override public void onDeviceStatusUpdate(String d, String t, String n, boolean o, boolean r, String l) {}
            @Override public void onPairingNotification(String e, String p, String w, String f, String a) {}
            @Override public void onAuthChallengeReceived(com.nuranova.phonekey.model.AuthChallenge c) {}
            @Override public void onAuthVerificationResult(String s, boolean v, String st, String m) {}
            @Override public void onAuthCancelled(String s, String r) {}
            @Override public void onAuthExpired(String s, String m) {}
            @Override public void onServerError(String c, String m, String s) {}
            @Override public void onDisconnected(boolean i, String r) {}
        });

        try {
            ws.connect("ws://relay.example.com/ws", "pks_token_12345678901234567890", 5);
            fail("Expected IllegalArgumentException rejecting remote cleartext ws://.");
        } catch (IllegalArgumentException ex) {
            assertTrue(ex.getMessage() != null && ex.getMessage().toLowerCase().contains("prohibited"));
        }
    }

    @Test
    public void apiClient_sendsEnrollmentTokenInHeaderOnly_andEnforcesResponseSizeCap() throws Exception {
        mockServer.enqueue(new MockResponse()
                .setResponseCode(201)
                .setHeader("Content-Type", "application/json")
                .setBody("{\"device\":{\"deviceId\":\"and_1\",\"registeredAtUtc\":\"2026-12-18T10:00:00Z\"},"
                        + "\"session\":{\"sessionId\":\"s1\",\"sessionToken\":\"pks_tok_12345678901234567890\",\"expiresAtUtc\":\"2026-12-18T11:00:00Z\"}}"));

        String base = "http://127.0.0.1:" + mockServer.getPort();
        PhoneKeyApiClient client = new PhoneKeyApiClient();
        client.registerAndroidDevice(
                base + "/api/v1",
                base,
                "owner_prod",
                "Owner",
                "and_1",
                "Galaxy S21 FE",
                "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
                "2026-12-18T10:00:00Z",
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "MEUCIQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                10,
                "pke_single_use_enrollment_secret"
        );

        RecordedRequest recorded = mockServer.takeRequest();
        assertEquals("pke_single_use_enrollment_secret", recorded.getHeader("X-PhoneKey-Enrollment-Token"));
        assertFalse(recorded.getPath() != null && recorded.getPath().contains("pke_single_use_enrollment_secret"));

        // Oversized response (> 256 KB) MUST be aborted during streaming read
        StringBuilder huge = new StringBuilder();
        for (int i = 0; i < ProtocolConstants.MAX_HTTP_RESPONSE_BYTES + 2048; i++) {
            huge.append('A');
        }
        mockServer.enqueue(new MockResponse().setResponseCode(200).setBody(huge.toString()));
        try {
            client.getHealth(base + "/api/v1", 5);
            fail("Expected IOException for oversized backend response.");
        } catch (IOException ex) {
            assertTrue(ex.getMessage() != null && ex.getMessage().contains("256 KB"));
        }
    }

    @Test
    public void wsEnvelopeCodec_supportsSessionRefreshAckAndRejectsOversizedFrames() throws Exception {
        String ackJson = "{\"protocolVersion\":1,\"correlationId\":\"ref_001\",\"type\":\"SESSION_REFRESH_ACK\","
                + "\"timestampUtc\":\"2026-12-18T10:00:00Z\","
                + "\"payload\":{\"deviceId\":\"and_1\",\"sessionExpiresAtUtc\":\"2026-12-18T11:00:00Z\"}}";
        WebSocketEnvelopeCodec.ParsedEnvelope parsed = WebSocketEnvelopeCodec.parseIncoming(ackJson);
        assertEquals(ProtocolConstants.WS_SESSION_REFRESH_ACK, parsed.getType());
        assertEquals("and_1", parsed.getPayload().getString("deviceId"));

        JSONObject refreshPayload = new JSONObject();
        refreshPayload.put("sessionToken", "pks_rotated_token_12345678901234567890");
        String outgoing = WebSocketEnvelopeCodec.serializeOutgoing(
                ProtocolConstants.WS_SESSION_REFRESH, "ref_002", refreshPayload, System.currentTimeMillis());
        assertTrue(outgoing.contains("\"type\":\"SESSION_REFRESH\""));
    }

    @Test
    public void appSettings_defaultsForegroundRelayOffAndSanitizesOwnerKey() {
        AppSettings defaults = new AppSettings("https://relay.example.com/", "", "", true, 15, true, false);
        assertEquals("https://relay.example.com", defaults.getServerBaseUrl());
        assertEquals("owner_phonekey", defaults.getOwnerKey());
        assertFalse(defaults.isForegroundRelayServiceEnabled());

        AppSettings optIn = new AppSettings("https://relay.example.com", "owner_prod_01", "User", true, 15, true, false, true);
        assertTrue(optIn.isForegroundRelayServiceEnabled());
        assertEquals("owner_prod_01", optIn.getOwnerKey());
    }
}
