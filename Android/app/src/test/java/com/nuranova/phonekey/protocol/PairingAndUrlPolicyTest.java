package com.nuranova.phonekey.protocol;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.nuranova.phonekey.model.DeviceSession;
import com.nuranova.phonekey.model.PairingQrData;
import com.nuranova.phonekey.model.ServerHealthStatus;

import org.junit.Test;

/**
 * Tests health parsing, strict HTTPS/WSS URL policy, QR pairing parsing & expiration,
 * WebSocket envelope validation, session expiration/rotation helpers, and reconnection backoff.
 */
public class PairingAndUrlPolicyTest {

    private static final String VALID_FP =
            "DD:B1:5B:2E:31:32:5C:EC:EE:E2:19:70:9F:D6:D5:E6:B7:03:2A:EF:72:E1:C8:00:C8:36:5C:BC:73:53:3F:3B";

    @Test
    public void parseHealthResponse_validAndInvalidCases() {
        String valid = "{"
                + "\"status\":\"ok\","
                + "\"service\":\"phonekey-server\","
                + "\"version\":\"1.0.0\","
                + "\"protocolVersion\":1,"
                + "\"database\":\"connected\","
                + "\"databaseProvider\":\"sqlite\","
                + "\"activeWebSocketConnections\":2,"
                + "\"windowsUnlockAuthority\":false,"
                + "\"timestampUtc\":\"2026-12-17T06:00:00.000Z\""
                + "}";
        ServerHealthStatus h = WebSocketEnvelopeCodec.parseHealthResponse(valid);
        assertTrue(h.isHealthy());
        assertTrue(h.isProtocolCompatible());
        assertEquals(2, h.getActiveWebSocketConnections());
        assertEquals("sqlite", h.getDatabaseProvider());
        assertFalse(h.isWindowsUnlockAuthority());

        assertThrows(IllegalArgumentException.class, () -> WebSocketEnvelopeCodec.parseHealthResponse(""));
        assertThrows(IllegalArgumentException.class, () -> WebSocketEnvelopeCodec.parseHealthResponse("{\"status\":\"ok\",\"service\":\"wrong\",\"database\":\"connected\"}"));
    }

    @Test
    public void serverUrlPolicy_enforcesHttpsInProductionAndAllowsDebugLoopbackOnlyWhenOptedIn() {
        // Production HTTPS works
        ServerUrlPolicy.ValidationResult prodHttps =
                ServerUrlPolicy.validateAndResolve("https://phonekey.example.com:8443", false, false);
        assertTrue(prodHttps.isValid());
        assertNotNull(prodHttps.getEndpoints());
        assertEquals("wss://phonekey.example.com:8443/ws", prodHttps.getEndpoints().getWebSocketUrl());

        // Production rejects even loopback HTTP
        assertFalse(ServerUrlPolicy.validateAndResolve("http://127.0.0.1:8443", false, true).isValid());

        // Debug rejects remote HTTP even with loopback opt-in
        assertFalse(ServerUrlPolicy.validateAndResolve("http://192.168.1.50:8443", true, true).isValid());

        // Debug rejects loopback HTTP when not opted in
        assertFalse(ServerUrlPolicy.validateAndResolve("http://127.0.0.1:8443", true, false).isValid());

        // Debug permits loopback HTTP when explicitly opted in (for adb reverse)
        ServerUrlPolicy.ValidationResult debugLoopback =
                ServerUrlPolicy.validateAndResolve("http://127.0.0.1:8443", true, true);
        assertTrue(debugLoopback.isValid());
        assertEquals("ws://127.0.0.1:8443/ws", debugLoopback.getEndpoints().getWebSocketUrl());

        // Rejects embedded credentials and query params
        assertFalse(ServerUrlPolicy.validateAndResolve("https://user:pass@phonekey.example.com", true, true).isValid());
        assertFalse(ServerUrlPolicy.validateAndResolve("https://phonekey.example.com?token=secret", true, true).isValid());
    }

    @Test
    public void pairingQrParser_parsesValidQr_andRejectsExpiredMalformedOrUnsafeQr() {
        long now = IsoTimestampParser.parseToEpochMillis("2026-12-17T10:00:00.000Z");
        String validQr = "{"
                + "\"protocolVersion\":1,"
                + "\"pairingId\":\"pair_abcdef123456\","
                + "\"pairingSecret\":\"psec_0123456789abcdef0123456789abcdef\","
                + "\"windowsDeviceId\":\"win_a0df4bf20cb4d14a\","
                + "\"windowsDisplayName\":\"RUSALA_SM02\","
                + "\"windowsPublicKeyFingerprint\":\"" + VALID_FP + "\","
                + "\"expiresAtUtc\":\"2026-12-17T10:03:00.000Z\""
                + "}";

        PairingQrData parsed = PairingQrParser.parseAndValidate(validQr, now);
        assertEquals("pair_abcdef123456", parsed.getPairingId());
        assertEquals("win_a0df4bf20cb4d14a", parsed.getWindowsDeviceId());
        assertEquals("RUSALA_SM02", parsed.getWindowsDisplayName());
        assertFalse(parsed.isExpired(now));

        // Expired QR rejected
        assertThrows(IllegalArgumentException.class,
                () -> PairingQrParser.parseAndValidate(validQr, now + 4 * 60_000L));

        // Wrong protocol version rejected
        String badVersion = validQr.replace("\"protocolVersion\":1", "\"protocolVersion\":2");
        assertThrows(IllegalArgumentException.class, () -> PairingQrParser.parseAndValidate(badVersion, now));

        // Malformed JSON rejected
        assertThrows(IllegalArgumentException.class, () -> PairingQrParser.parseAndValidate("not-a-qr", now));

        // Unsafe credential fields rejected
        String unsafeQr = validQr.replace("}", ",\"sessionToken\":\"pks_leak\"}");
        assertThrows(IllegalArgumentException.class, () -> PairingQrParser.parseAndValidate(unsafeQr, now));

        // Bad fingerprint rejected
        String badFp = validQr.replace(VALID_FP, "NOT_A_VALID_FP");
        assertThrows(IllegalArgumentException.class, () -> PairingQrParser.parseAndValidate(badFp, now));
    }

    @Test
    public void webSocketEnvelopeCodec_validatesSizeVersionAndTypes() {
        String valid = "{\"protocolVersion\":1,\"correlationId\":\"con_1234\",\"type\":\"DEVICE_CONNECT\",\"payload\":{\"serverVersion\":\"1.0.0\"}}";
        WebSocketEnvelopeCodec.ParsedEnvelope env = WebSocketEnvelopeCodec.parseIncoming(valid);
        assertEquals(ProtocolConstants.WS_DEVICE_CONNECT, env.getType());

        // Unsupported protocol version
        assertThrows(IllegalArgumentException.class, () -> WebSocketEnvelopeCodec.parseIncoming(
                "{\"protocolVersion\":99,\"correlationId\":\"con_1234\",\"type\":\"DEVICE_CONNECT\",\"payload\":{}}"
        ));

        // Unsupported message type
        assertThrows(IllegalArgumentException.class, () -> WebSocketEnvelopeCodec.parseIncoming(
                "{\"protocolVersion\":1,\"correlationId\":\"con_1234\",\"type\":\"FORCE_UNLOCK\",\"payload\":{}}"
        ));

        // Oversized (> 8192 bytes)
        StringBuilder huge = new StringBuilder(ProtocolConstants.MAX_WS_MESSAGE_BYTES + 100);
        for (int i = 0; i < ProtocolConstants.MAX_WS_MESSAGE_BYTES + 10; i++) {
            huge.append('a');
        }
        assertThrows(IllegalArgumentException.class, () -> WebSocketEnvelopeCodec.parseIncoming(huge.toString()));
    }

    @Test
    public void sessionExpirationRotationAndReconnectBackoff_workWithinSafeBounds() {
        long now = 1_765_950_000_000L;
        DeviceSession fresh = new DeviceSession("s1", "pks_tok", now + 30 * 60_000L, "iso", "https://srv");
        assertFalse(fresh.isExpired(now));
        assertFalse(fresh.shouldRotate(now, 5 * 60_000L));
        assertTrue(fresh.shouldRotate(now + 26 * 60_000L, 5 * 60_000L));
        assertTrue(fresh.isExpired(now + 30 * 60_000L));

        ReconnectBackoffPolicy policy = new ReconnectBackoffPolicy(1_000L, 30_000L, 0.25);
        assertEquals(1_000L, policy.computeDelayMillis(1, 0.5));
        assertEquals(2_000L, policy.computeDelayMillis(2, 0.5));
        assertEquals(4_000L, policy.computeDelayMillis(3, 0.5));
        assertEquals(30_000L, policy.computeDelayMillis(10, 1.0));
        assertTrue(policy.computeDelayMillis(3, 0.0) < 4_000L);
        assertTrue(policy.computeDelayMillis(3, 1.0) > 4_000L);
    }
}
