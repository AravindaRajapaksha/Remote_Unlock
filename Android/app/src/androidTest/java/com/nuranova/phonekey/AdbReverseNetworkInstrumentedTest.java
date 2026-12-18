package com.nuranova.phonekey;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.nuranova.phonekey.model.AuthChallenge;
import com.nuranova.phonekey.model.ServerHealthStatus;
import com.nuranova.phonekey.network.PhoneKeyApiClient;
import com.nuranova.phonekey.network.PhoneKeyWebSocketClient;
import com.nuranova.phonekey.protocol.Base64Compat;
import com.nuranova.phonekey.protocol.IsoTimestampParser;
import com.nuranova.phonekey.protocol.ProofOfPossessionCodec;
import com.nuranova.phonekey.protocol.PublicKeyUtils;
import com.nuranova.phonekey.protocol.ServerUrlPolicy;

import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * On-device instrumented network verification for debug builds connected to the local PhoneKey
 * backend over {@code adb reverse tcp:8443 tcp:8443}.
 *
 * <p>Exercises the real Android ART runtime, real {@code network_security_config.xml}, real
 * OkHttp stack, and real USB {@code UsbFfs} reverse tunnel across Node.js's 5-second Keep-Alive
 * timeout, then verifies device registration and simultaneous Windows + Android WebSockets.
 */
@RunWith(AndroidJUnit4.class)
public class AdbReverseNetworkInstrumentedTest {

    @Test
    public void onDevice_healthCheckAcrossKeepAliveTimeout_registerAndSimultaneousWebSocket() throws Exception {
        Assume.assumeTrue("Runs only on debug builds.", BuildConfig.DEBUG);

        ServerUrlPolicy.ValidationResult vr =
                ServerUrlPolicy.validateAndResolve("http://127.0.0.1:8443", true, true);
        assertTrue(vr.isValid());
        ServerUrlPolicy.ResolvedEndpoints ep = vr.getEndpoints();
        assertNotNull(ep);

        PhoneKeyApiClient apiClient = new PhoneKeyApiClient();

        // 1. First health check over real USB adb reverse
        ServerHealthStatus h1;
        try {
            h1 = apiClient.getHealth(ep.getApiBaseUrl(), 15);
        } catch (Exception e) {
            Assume.assumeNoException("Local ADB-reversed server not reachable on 127.0.0.1:8443", e);
            return;
        }
        assertTrue(h1.isHealthy());
        assertEquals("connected", h1.getDatabase());
        assertEquals("sqlite", h1.getDatabaseProvider());
        assertFalse(h1.isWindowsUnlockAuthority());
        int baselineWs = h1.getActiveWebSocketConnections();

        // 2. Wait 6.5s (> Node.js 5s Keep-Alive timeout) and verify second health check succeeds
        //    without throwing "unexpected end of stream on http://127.0.0.1:8443/..."
        Thread.sleep(6_500L);
        ServerHealthStatus h2 = apiClient.getHealth(ep.getApiBaseUrl(), 15);
        assertTrue(h2.isHealthy());
        assertEquals("connected", h2.getDatabase());
        assertEquals("sqlite", h2.getDatabaseProvider());

        // 3. Third immediate health check to confirm repeated calls stay rock-solid
        ServerHealthStatus h3 = apiClient.getHealth(ep.getApiBaseUrl(), 15);
        assertTrue(h3.isHealthy());

        // 4. Register temporary Android device with real ECDSA P-256 Proof-of-Possession
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        byte[] spki = kp.getPublic().getEncoded();
        String spkiB64 = Base64Compat.encode(spki);
        String fp = PublicKeyUtils.computeSha256Fingerprint(spki);

        byte[] rand = new byte[6];
        new SecureRandom().nextBytes(rand);
        StringBuilder suffix = new StringBuilder();
        for (byte b : rand) {
            suffix.append(String.format("%02x", b & 0xFF));
        }
        String ownerKey = "owner_s21fe_it_" + suffix;
        String deviceId = "and_s21fe_it_" + suffix;

        String tsIso = IsoTimestampParser.formatUtcIso(System.currentTimeMillis());
        byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        String nonceB64 = Base64Compat.encode(nonce);
        byte[] pop = ProofOfPossessionCodec.encodeRegistrationPayload(
                ownerKey, deviceId, "ANDROID", fp, tsIso, nonceB64);

        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(pop);
        String sigB64 = Base64Compat.encode(signer.sign());

        PhoneKeyApiClient.RegistrationResult reg = apiClient.registerAndroidDevice(
                ep.getApiBaseUrl(), ep.getNormalizedBaseUrl(),
                ownerKey, "S21 FE Instrumented Test", deviceId, "Galaxy S21 FE (SM-G990B2)",
                spkiB64, tsIso, nonceB64, sigB64, 15);
        assertEquals(deviceId, reg.deviceId);
        assertNotNull(reg.session.getSessionToken());

        // 5. Open authenticated WebSocket from S21 FE and verify simultaneous WS count increments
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
            assertTrue("Android WebSocket did not authenticate within 10s", authLatch.await(10, TimeUnit.SECONDS));

            ServerHealthStatus hDuring = apiClient.getHealth(ep.getApiBaseUrl(), 15);
            assertTrue(hDuring.isHealthy());
            assertEquals("Expected simultaneous Windows + Android WebSocket connections",
                    baselineWs + 1, hDuring.getActiveWebSocketConnections());
            if (baselineWs >= 1) {
                assertTrue("Expected at least 2 simultaneous WebSocket connections",
                        hDuring.getActiveWebSocketConnections() >= 2);
            }
        } finally {
            try {
                apiClient.revokeDevice(ep.getApiBaseUrl(), reg.session.getSessionToken(),
                        deviceId, "S21 FE instrumented cleanup", 10);
            } catch (Exception ignored) {
            }
            ws.disconnect("Instrumented test complete");
            ws.shutdown();
        }
    }
}
