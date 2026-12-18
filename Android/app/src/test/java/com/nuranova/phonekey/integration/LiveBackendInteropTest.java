package com.nuranova.phonekey.integration;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.model.AuthChallenge;
import com.nuranova.phonekey.model.AuthResponse;
import com.nuranova.phonekey.model.DeviceSession;
import com.nuranova.phonekey.model.PairingQrData;
import com.nuranova.phonekey.model.ServerHealthStatus;
import com.nuranova.phonekey.network.PhoneKeyApiClient;
import com.nuranova.phonekey.network.PhoneKeyWebSocketClient;
import com.nuranova.phonekey.protocol.Base64Compat;
import com.nuranova.phonekey.protocol.ChallengePayloadCodec;
import com.nuranova.phonekey.protocol.IsoTimestampParser;
import com.nuranova.phonekey.protocol.PairingQrParser;
import com.nuranova.phonekey.protocol.ProofOfPossessionCodec;
import com.nuranova.phonekey.protocol.ProtocolConstants;
import com.nuranova.phonekey.protocol.PublicKeyUtils;
import com.nuranova.phonekey.protocol.ServerUrlPolicy;

import org.json.JSONObject;
import org.junit.Assume;
import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Opt-in live cross-platform integration test exercising the ACTUAL compiled Android Java classes
 * ({@link PhoneKeyApiClient}, {@link PhoneKeyWebSocketClient}, {@link PairingQrParser},
 * {@link ProofOfPossessionCodec}, {@link ChallengePayloadCodec}, {@link PublicKeyUtils})
 * against the live PhoneKey SQLite backend and a live Windows {@code PhoneKey.Core} peer.
 *
 * <p>Skipped automatically during normal offline unit tests unless invoked with
 * {@code -Dphonekey.liveTest=true -Dphonekey.handoffFile=<path>}.
 */
public class LiveBackendInteropTest {

    @Test
    public void liveEndToEnd_androidJava_serverSqlite_windowsCore_pairingAndChallengeVerification() throws Exception {
        String liveFlag = System.getProperty("phonekey.liveTest", System.getenv("PHONEKEY_LIVE_TEST"));
        Assume.assumeTrue("Opt-in live integration test skipped.",
                "true".equalsIgnoreCase(liveFlag));

        String handoffPath = System.getProperty("phonekey.handoffFile", System.getenv("PHONEKEY_HANDOFF_FILE"));
        assertNotNull("phonekey.handoffFile / PHONEKEY_HANDOFF_FILE is required", handoffPath);

        String rawHandoff = new String(Files.readAllBytes(Paths.get(handoffPath)), StandardCharsets.UTF_8);
        JSONObject handoff = new JSONObject(rawHandoff);
        String serverBaseUrl = handoff.getString("serverBaseUrl");
        String ownerKey = handoff.getString("ownerKey");
        String windowsDeviceId = handoff.getString("windowsDeviceId");
        String expectedWinFp = handoff.getString("windowsPublicKeyFingerprint");
        String qrPayloadJson = handoff.getString("qrPayloadJson");

        ServerUrlPolicy.ValidationResult urlCheck = ServerUrlPolicy.validateAndResolve(serverBaseUrl, true, true);
        assertTrue(urlCheck.isValid());
        ServerUrlPolicy.ResolvedEndpoints endpoints = urlCheck.getEndpoints();
        assertNotNull(endpoints);

        PhoneKeyApiClient apiClient = new PhoneKeyApiClient();

        // 1. Live /api/v1/health verification
        ServerHealthStatus healthBefore = apiClient.getHealth(endpoints.getApiBaseUrl(), 10);
        assertTrue(healthBefore.isHealthy());
        assertEquals("sqlite", healthBefore.getDatabaseProvider());
        assertFalse(healthBefore.isWindowsUnlockAuthority());
        int wsCountWithWindows = healthBefore.getActiveWebSocketConnections();
        System.out.println("[AND] Health before Android connect: activeWs=" + wsCountWithWindows
                + ", db=" + healthBefore.getDatabaseProvider()
                + ", unlockAuth=" + healthBefore.isWindowsUnlockAuthority());

        // 2. Generate ephemeral Java ECDSA P-256 key pair (simulating Android Keystore key for JVM interop)
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair androidKp = kpg.generateKeyPair();
        byte[] androidSpki = androidKp.getPublic().getEncoded();
        String androidSpkiB64 = Base64Compat.encode(androidSpki);
        String androidFp = PublicKeyUtils.computeSha256Fingerprint(androidSpki);

        byte[] idRand = new byte[6];
        new SecureRandom().nextBytes(idRand);
        StringBuilder sb = new StringBuilder("and_live_");
        for (byte b : idRand) sb.append(String.format("%02x", b & 0xFF));
        String androidDeviceId = sb.toString();

        // 3. Register Android device using real PoP
        String tsIso = IsoTimestampParser.formatUtcIso(System.currentTimeMillis());
        byte[] regNonceBytes = new byte[32];
        new SecureRandom().nextBytes(regNonceBytes);
        String regNonceB64 = Base64Compat.encode(regNonceBytes);
        byte[] regPop = ProofOfPossessionCodec.encodeRegistrationPayload(
                ownerKey, androidDeviceId, "ANDROID", androidFp, tsIso, regNonceB64);
        String regSigB64 = signEcdsaDer(androidKp, regPop);

        PhoneKeyApiClient.RegistrationResult regResult = apiClient.registerAndroidDevice(
                endpoints.getApiBaseUrl(), endpoints.getNormalizedBaseUrl(),
                ownerKey, "Cross-Platform Test Owner", androidDeviceId, "Galaxy S21 FE (Java Interop)",
                androidSpkiB64, tsIso, regNonceB64, regSigB64, 10);
        assertEquals(androidDeviceId, regResult.deviceId);
        System.out.println("[AND] Registered Android device: " + androidDeviceId + " (FP: " + androidFp.substring(0, 23) + "...)");

        // 4. Verify live session rotation (Bearer header only, zero biometric prompt)
        DeviceSession rotated = apiClient.rotateSession(
                endpoints.getApiBaseUrl(), endpoints.getNormalizedBaseUrl(), regResult.session.getSessionToken(), 10);
        assertNotNull(rotated.getSessionToken());
        System.out.println("[AND] Session rotated cleanly: sessionId=" + rotated.getSessionId());

        // 5. Open live authenticated WebSocket via real PhoneKeyWebSocketClient
        CountDownLatch authLatch = new CountDownLatch(1);
        CountDownLatch pairedLatch = new CountDownLatch(1);
        CountDownLatch challengeLatch = new CountDownLatch(1);
        CountDownLatch verifyLatch = new CountDownLatch(1);

        AtomicReference<AuthChallenge> receivedChallenge = new AtomicReference<>();
        AtomicBoolean verifySucceeded = new AtomicBoolean(false);
        AtomicReference<String> verifyStatus = new AtomicReference<>();
        AtomicReference<String> verifyMessage = new AtomicReference<>();

        PhoneKeyWebSocketClient wsClient = new PhoneKeyWebSocketClient(new PhoneKeyWebSocketClient.Listener() {
            @Override
            public void onAuthenticated(@NonNull String deviceId, @NonNull String displayName,
                                        @NonNull List<String> pairedDeviceIds, @NonNull List<String> onlinePairedDeviceIds) {
                System.out.println("[AND] WS Authenticated as " + deviceId);
                authLatch.countDown();
            }

            @Override
            public void onAuthenticationRejected(@NonNull String errorCode, @NonNull String message) {
                System.err.println("[AND] WS Auth rejected: " + errorCode + " - " + message);
            }

            @Override
            public void onDeviceStatusUpdate(@NonNull String deviceId, @Nullable String deviceType,
                                             @Nullable String displayName, boolean online, boolean revoked,
                                             @Nullable String lastSeenAtUtc) {
            }

            @Override
            public void onPairingNotification(@NonNull String event, @NonNull String pairingId,
                                              @NonNull String winId, @Nullable String winFp,
                                              @Nullable String andId) {
                System.out.println("[AND] WS Pairing notification: " + event + " win=" + winId);
                if ("PAIRING_CONFIRMED".equals(event) && windowsDeviceId.equals(winId)) {
                    pairedLatch.countDown();
                }
            }

            @Override
            public void onAuthChallengeReceived(@NonNull AuthChallenge challenge) {
                System.out.println("[AND] WS Received live Windows challenge: " + challenge.getChallengeId());
                receivedChallenge.set(challenge);
                challengeLatch.countDown();
            }

            @Override
            public void onAuthVerificationResult(@NonNull String authSessionId, boolean verified,
                                                 @NonNull String status, @NonNull String message) {
                System.out.println("[AND] WS Verification Result: verified=" + verified + ", status=" + status + ", msg='" + message + "'");
                verifySucceeded.set(verified);
                verifyStatus.set(status);
                verifyMessage.set(message);
                verifyLatch.countDown();
            }

            @Override public void onAuthCancelled(@NonNull String authSessionId, @Nullable String reason) {}
            @Override public void onAuthExpired(@NonNull String authSessionId, @Nullable String message) {}
            @Override public void onServerError(@NonNull String code, @NonNull String message, @Nullable String authSessionId) {
                System.err.println("[AND] WS Server Error: " + code + " - " + message);
            }
            @Override public void onDisconnected(boolean intentional, @NonNull String reason) {}
        });

        try {
            assertTrue(wsClient.connect(endpoints.getWebSocketUrl(), rotated.getSessionToken(), 10));
            assertTrue("Android WebSocket failed to authenticate in time", authLatch.await(10, TimeUnit.SECONDS));

            // 6. Verify simultaneous Windows + Android WebSocket connections on live server health
            ServerHealthStatus healthDuring = apiClient.getHealth(endpoints.getApiBaseUrl(), 10);
            System.out.println("[AND] Health with Windows + Android connected: activeWs=" + healthDuring.getActiveWebSocketConnections());
            assertTrue("Expected activeWebSocketConnections to increment when Android connected",
                    healthDuring.getActiveWebSocketConnections() >= wsCountWithWindows + 1);
            assertTrue("Expected at least 2 simultaneous WebSocket connections (Windows + Android)",
                    healthDuring.getActiveWebSocketConnections() >= 2);

            // 7. Parse real Windows-generated QR code and claim pairing with PoP
            PairingQrData qr = PairingQrParser.parseAndValidate(qrPayloadJson, System.currentTimeMillis());
            assertEquals(windowsDeviceId, qr.getWindowsDeviceId());
            assertEquals(expectedWinFp, qr.getWindowsPublicKeyFingerprint());

            byte[] claimPop = ProofOfPossessionCodec.encodePairingClaimPayload(
                    qr.getPairingId(), qr.getPairingSecret(), androidDeviceId,
                    qr.getWindowsDeviceId(), androidFp);
            String claimSigB64 = signEcdsaDer(androidKp, claimPop);
            apiClient.claimPairingSession(endpoints.getApiBaseUrl(), rotated.getSessionToken(),
                    qr.getPairingId(), qr.getPairingSecret(), claimSigB64, 10);
            System.out.println("[AND] Claimed QR pairing session " + qr.getPairingId() + "; waiting for Windows approval...");

            // 8. Wait for Windows explicit approval -> PAIRING_CONFIRMED
            assertTrue("Timed out waiting for PAIRING_CONFIRMED from Windows",
                    pairedLatch.await(20, TimeUnit.SECONDS));
            System.out.println("[AND] Received PAIRING_CONFIRMED from Windows!");

            // 9. Either wait directly for Windows-initiated AUTH_CHALLENGE (Phase 06) or request from Android
            boolean windowsInitiated = handoff.optBoolean("windowsInitiated", false);
            if (!windowsInitiated) {
                assertTrue(wsClient.sendAuthSessionRequest(
                        windowsDeviceId, ProtocolConstants.PURPOSE_WORKSTATION_UNLOCK, "req_live_interop_1"));
            } else {
                System.out.println("[AND] Waiting directly for Windows-initiated AUTH_CHALLENGE (Phase 06 flow)...");
            }
            assertTrue("Timed out waiting for live Windows AUTH_CHALLENGE",
                    challengeLatch.await(20, TimeUnit.SECONDS));

            AuthChallenge ch = receivedChallenge.get();
            assertNotNull(ch);
            assertEquals(windowsDeviceId, ch.getLaptopDeviceId());
            assertEquals(androidDeviceId, ch.getSmartphoneDeviceId());
            assertFalse(ch.isExpired(System.currentTimeMillis()));

            // 10. Sign canonical challenge bytes with Java SHA256withECDSA (RFC 3279 DER) & transmit
            byte[] canonicalBytes = ChallengePayloadCodec.encodeCanonicalSignableBytes(ch);
            String derSigB64 = signEcdsaDer(androidKp, canonicalBytes);
            assertTrue(PublicKeyUtils.isValidDerEcdsaSignatureStructure(Base64Compat.decode(derSigB64)));

            AuthResponse response = new AuthResponse(
                    ProtocolConstants.CURRENT_PROTOCOL_VERSION,
                    ch.getChallengeId(),
                    androidDeviceId,
                    ProtocolConstants.SUPPORTED_SIGNATURE_ALGORITHM,
                    derSigB64,
                    IsoTimestampParser.formatUtcIso(System.currentTimeMillis())
            );
            assertTrue(wsClient.sendAuthResponse(ch.getAuthSessionId(), response, ch.getCorrelationId()));
            System.out.println("[AND] Transmitted Java ECDSA P-256 DER signed AUTH_RESPONSE to Windows.");

            // 11. Wait for Windows independent verification result
            assertTrue("Timed out waiting for Windows AUTH_VERIFICATION_RESULT",
                    verifyLatch.await(20, TimeUnit.SECONDS));
            assertTrue("Expected Windows PhoneKey.Core to verify Android Java ECDSA P-256 DER signature!",
                    verifySucceeded.get());
            assertEquals("VERIFIED", verifyStatus.get());
            assertNotNull(verifyMessage.get());
            assertTrue(verifyMessage.get().contains("Windows unlock integration is not implemented"));
            System.out.println("[AND] END-TO-END LIVE CROSS-PLATFORM VERIFICATION PASSED!");
        } finally {
            wsClient.disconnect("Live test complete");
            wsClient.shutdown();
            Thread.sleep(300);
            ServerHealthStatus healthAfter = apiClient.getHealth(endpoints.getApiBaseUrl(), 10);
            System.out.println("[AND] Health after Android disconnect: activeWs=" + healthAfter.getActiveWebSocketConnections());
        }
    }

    @Test
    public void liveLoopbackHealthAcrossNodeKeepAliveTimeout_andSimultaneousTwoWebSockets() throws Exception {
        String flag = System.getProperty("phonekey.liveKeepAliveTest", System.getenv("PHONEKEY_LIVE_KEEPALIVE_TEST"));
        Assume.assumeTrue("Opt-in live keep-alive test skipped.", "true".equalsIgnoreCase(flag));

        ServerUrlPolicy.ValidationResult vr = ServerUrlPolicy.validateAndResolve("http://127.0.0.1:8443", true, true);
        assertTrue(vr.isValid());
        ServerUrlPolicy.ResolvedEndpoints ep = vr.getEndpoints();
        assertNotNull(ep);

        PhoneKeyApiClient apiClient = new PhoneKeyApiClient();

        // 1. Initial health check
        ServerHealthStatus h1 = apiClient.getHealth(ep.getApiBaseUrl(), 15);
        assertTrue(h1.isHealthy());
        assertEquals("connected", h1.getDatabase());
        assertEquals("sqlite", h1.getDatabaseProvider());
        assertFalse(h1.isWindowsUnlockAuthority());
        int baselineWs = h1.getActiveWebSocketConnections();
        System.out.println("[LIVE-KA] Health #1 OK: db=" + h1.getDatabase() + "/" + h1.getDatabaseProvider()
                + ", activeWs=" + baselineWs);

        // 2. Wait 6.5s (> Node.js 5s Keep-Alive timeout) and verify health #2 does NOT hit unexpected end of stream
        Thread.sleep(6_500L);
        ServerHealthStatus h2 = apiClient.getHealth(ep.getApiBaseUrl(), 15);
        assertTrue(h2.isHealthy());
        assertEquals("connected", h2.getDatabase());
        System.out.println("[LIVE-KA] Health #2 after 6.5s keep-alive window OK: activeWs=" + h2.getActiveWebSocketConnections());

        // 3. Register temporary Android device and establish authenticated WebSocket
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        byte[] spki = kp.getPublic().getEncoded();
        String spkiB64 = Base64Compat.encode(spki);
        String fp = PublicKeyUtils.computeSha256Fingerprint(spki);

        byte[] rand = new byte[6];
        new SecureRandom().nextBytes(rand);
        StringBuilder suffix = new StringBuilder();
        for (byte b : rand) suffix.append(String.format("%02x", b & 0xFF));
        String ownerKey = "owner_live_ka_" + suffix;
        String deviceId = "and_ka_" + suffix;

        String tsIso = IsoTimestampParser.formatUtcIso(System.currentTimeMillis());
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        String nonceB64 = Base64Compat.encode(nonce);
        byte[] pop = ProofOfPossessionCodec.encodeRegistrationPayload(ownerKey, deviceId, "ANDROID", fp, tsIso, nonceB64);
        String sigB64 = signEcdsaDer(kp, pop);

        PhoneKeyApiClient.RegistrationResult reg = apiClient.registerAndroidDevice(
                ep.getApiBaseUrl(), ep.getNormalizedBaseUrl(),
                ownerKey, "Keep-Alive Verification Owner", deviceId, "Galaxy S21 FE (Verify)",
                spkiB64, tsIso, nonceB64, sigB64, 15);
        assertEquals(deviceId, reg.deviceId);

        CountDownLatch authLatch = new CountDownLatch(1);
        PhoneKeyWebSocketClient ws = new PhoneKeyWebSocketClient(new PhoneKeyWebSocketClient.Listener() {
            @Override public void onAuthenticated(@NonNull String id, @NonNull String name, @NonNull List<String> paired, @NonNull List<String> online) { authLatch.countDown(); }
            @Override public void onAuthenticationRejected(@NonNull String code, @NonNull String message) {}
            @Override public void onDeviceStatusUpdate(@NonNull String id, @Nullable String type, @Nullable String name, boolean online, boolean revoked, @Nullable String lastSeen) {}
            @Override public void onPairingNotification(@NonNull String ev, @NonNull String pid, @NonNull String winId, @Nullable String winFp, @Nullable String andId) {}
            @Override public void onAuthChallengeReceived(@NonNull AuthChallenge ch) {}
            @Override public void onAuthVerificationResult(@NonNull String sid, boolean v, @NonNull String st, @NonNull String msg) {}
            @Override public void onAuthCancelled(@NonNull String sid, @Nullable String reason) {}
            @Override public void onAuthExpired(@NonNull String sid, @Nullable String msg) {}
            @Override public void onServerError(@NonNull String code, @NonNull String msg, @Nullable String sid) {}
            @Override public void onDisconnected(boolean intentional, @NonNull String reason) {}
        });

        try {
            assertTrue(ws.connect(ep.getWebSocketUrl(), reg.session.getSessionToken(), 15));
            assertTrue("WebSocket failed to authenticate", authLatch.await(10, TimeUnit.SECONDS));

            ServerHealthStatus hDuring = apiClient.getHealth(ep.getApiBaseUrl(), 15);
            System.out.println("[LIVE-KA] Health while Windows + Android connected: activeWs=" + hDuring.getActiveWebSocketConnections());
            assertEquals(baselineWs + 1, hDuring.getActiveWebSocketConnections());
        } finally {
            try {
                apiClient.revokeDevice(ep.getApiBaseUrl(), reg.session.getSessionToken(), deviceId, "Verification cleanup", 10);
            } catch (Exception ignored) {
            }
            ws.disconnect("Test complete");
            ws.shutdown();
            Thread.sleep(300);
            ServerHealthStatus hAfter = apiClient.getHealth(ep.getApiBaseUrl(), 15);
            System.out.println("[LIVE-KA] Health after cleanup: activeWs=" + hAfter.getActiveWebSocketConnections());
        }
    }

    private static String signEcdsaDer(KeyPair kp, byte[] data) throws Exception {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(kp.getPrivate());
        sig.update(data);
        return Base64Compat.encode(sig.sign());
    }
}
