package com.nuranova.phonekey.network;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.nuranova.phonekey.model.AppSettings;
import com.nuranova.phonekey.model.ConnectionProfile;
import com.nuranova.phonekey.model.DiscoveredLocalServer;
import com.nuranova.phonekey.model.LocalWifiQrData;
import com.nuranova.phonekey.model.ServerHealthStatus;
import com.nuranova.phonekey.model.TrustedLocalServerIdentity;
import com.nuranova.phonekey.protocol.LocalWifiQrParser;
import com.nuranova.phonekey.protocol.ServerUrlPolicy;
import com.nuranova.phonekey.storage.TrustedLocalServerStore;

import org.junit.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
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
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSocketFactory;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;

public final class Phase08ALocalWifiTest {

    private static final String VALID_CERT_FP =
            "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99";
    private static final String VALID_SPKI_PIN =
            "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00";
    private static final String OTHER_SPKI_PIN =
            "FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00";

    @Test
    public void serverUrlPolicyEnforcesAllThreeConnectionProfiles() {
        // Local Wi-Fi accepts private LAN HTTPS
        ServerUrlPolicy.ValidationResult wifiOk = ServerUrlPolicy.validateAndResolve(
                "https://192.168.1.42:8443", false, false, ConnectionProfile.LOCAL_WIFI);
        assertTrue(wifiOk.isValid());
        assertNotNull(wifiOk.getEndpoints());
        assertTrue(wifiOk.getEndpoints().isEncryptedTls());
        assertTrue(wifiOk.getEndpoints().isPrivateLan());
        assertEquals("wss://192.168.1.42:8443/ws", wifiOk.getEndpoints().getWebSocketUrl());

        // Local Wi-Fi REJECTS cleartext HTTP even in DEBUG mode
        assertFalse(ServerUrlPolicy.validateAndResolve(
                "http://192.168.1.42:8443", true, true, ConnectionProfile.LOCAL_WIFI).isValid());
        assertFalse(ServerUrlPolicy.validateAndResolve(
                "http://127.0.0.1:8443", true, true, ConnectionProfile.LOCAL_WIFI).isValid());

        // Local Wi-Fi REJECTS public internet hosts
        assertFalse(ServerUrlPolicy.validateAndResolve(
                "https://relay.example.com:8443", true, false, ConnectionProfile.LOCAL_WIFI).isValid());
        assertFalse(ServerUrlPolicy.validateAndResolve(
                "https://8.8.8.8:8443", true, false, ConnectionProfile.LOCAL_WIFI).isValid());

        // Public Internet REJECTS loopback HTTP even in DEBUG mode
        assertFalse(ServerUrlPolicy.validateAndResolve(
                "http://127.0.0.1:8443", true, true, ConnectionProfile.PUBLIC_INTERNET).isValid());

        // USB Development preserves loopback HTTP in debug mode
        assertTrue(ServerUrlPolicy.validateAndResolve(
                "http://127.0.0.1:8443", true, true, ConnectionProfile.USB_DEVELOPMENT).isValid());

        // AppSettings forces allowDebugLoopbackHttp=false for LOCAL_WIFI and PUBLIC_INTERNET
        AppSettings wifiSettings = new AppSettings(
                "https://192.168.1.42:8443", "owner_test", "User", true, 15, true, true, false, ConnectionProfile.LOCAL_WIFI);
        assertFalse(wifiSettings.isAllowDebugLoopbackHttp());
        assertEquals(ConnectionProfile.LOCAL_WIFI, wifiSettings.getConnectionProfile());
    }

    @Test
    public void localWifiQrParserValidatesAndRejectsMaliciousPayloads() {
        String validJson = "{"
                + "\"type\":\"PHONEKEY_LOCAL_WIFI_V1\","
                + "\"protocolVersion\":1,"
                + "\"serverId\":\"srv_1234abcd\","
                + "\"computerName\":\"LENOVO-V14\","
                + "\"lanIp\":\"192.168.1.42\","
                + "\"port\":8443,"
                + "\"httpsBaseUrl\":\"https://192.168.1.42:8443\","
                + "\"certFingerprintSha256\":\"" + VALID_CERT_FP.toLowerCase(Locale.US) + "\","
                + "\"spkiPinSha256\":\"" + VALID_SPKI_PIN.replace(":", "") + "\","
                + "\"ownerKey\":\"owner_rusal\""
                + "}";

        assertTrue(LocalWifiQrParser.isLocalWifiQrPayload(validJson));
        LocalWifiQrData parsed = LocalWifiQrParser.parseAndValidate(validJson);
        assertEquals("srv_1234abcd", parsed.getServerId());
        assertEquals("LENOVO-V14", parsed.getComputerName());
        assertEquals("192.168.1.42", parsed.getLanIp());
        assertEquals(8443, parsed.getPort());
        assertEquals(VALID_CERT_FP, parsed.getCertFingerprintSha256());
        assertEquals(VALID_SPKI_PIN, parsed.getSpkiPinSha256());
        assertEquals("owner_rusal", parsed.getOwnerKey());

        // Reject cleartext HTTP
        assertParseFails(validJson.replace("https://192.168.1.42:8443", "http://192.168.1.42:8443"));
        // Reject public IP
        assertParseFails(validJson.replace("192.168.1.42", "8.8.8.8"));
        // Reject host mismatch
        assertParseFails(validJson.replace("https://192.168.1.42:8443", "https://192.168.1.99:8443"));
        // Reject unexpected secret field
        assertParseFails(validJson.replace("\"ownerKey\":\"owner_rusal\"", "\"sessionToken\":\"leaked\""));
    }

    @Test
    public void trustedLocalServerStoreBlocksSilentCertReplacementAndSupportsDhcpIpUpdate() {
        TrustedLocalServerStore store = new TrustedLocalServerStore();
        assertNull(store.load());

        TrustedLocalServerIdentity pc1 = new TrustedLocalServerIdentity(
                "srv_pc1", "LENOVO-V14", VALID_CERT_FP, VALID_SPKI_PIN,
                "https://192.168.1.42:8443", null, 1000L, "owner_rusal");
        store.enrollInitialOrSameServer(pc1);
        assertEquals("srv_pc1", store.load().getServerId());

        // Same SPKI pin after DHCP IP change succeeds without throwing
        TrustedLocalServerIdentity pc1Dhcp = new TrustedLocalServerIdentity(
                "srv_pc1", "LENOVO-V14", VALID_CERT_FP, VALID_SPKI_PIN,
                "https://192.168.1.99:8443", null, 2000L, "owner_rusal");
        store.enrollInitialOrSameServer(pc1Dhcp);
        assertEquals("https://192.168.1.99:8443", store.load().getLastKnownBaseUrl());

        // Silent replacement with a DIFFERENT SPKI pin MUST throw SecurityException
        TrustedLocalServerIdentity attackerPc = new TrustedLocalServerIdentity(
                "srv_attacker", "EVIL-PC", VALID_CERT_FP, OTHER_SPKI_PIN,
                "https://192.168.1.50:8443", null, 3000L, "owner_rusal");
        try {
            store.enrollInitialOrSameServer(attackerPc);
            fail("Expected SecurityException on silent local server certificate replacement.");
        } catch (SecurityException expected) {
            assertTrue(expected.getMessage().contains("Silent replacement"));
        }
        assertEquals("srv_pc1", store.load().getServerId());

        // Explicit user approval replaces cleanly
        store.replaceWithExplicitUserApproval(attackerPc);
        assertEquals("srv_attacker", store.load().getServerId());

        // updateLastKnownBaseUrlForPinnedServer rejects mismatched serverId and accepts matching serverId
        assertFalse(store.updateLastKnownBaseUrlForPinnedServer("srv_pc1", "https://192.168.1.77:8443"));
        assertTrue(store.updateLastKnownBaseUrlForPinnedServer("srv_attacker", "https://192.168.1.77:8443"));
        assertEquals("https://192.168.1.77:8443", store.load().getLastKnownBaseUrl());
        assertEquals(OTHER_SPKI_PIN, store.load().getSpkiPinSha256());
    }

    @Test
    public void lanDiscoveryParserAcceptsValidLanHintsAndRejectsSpoofedPackets() {
        TrustedLocalServerIdentity pinned = new TrustedLocalServerIdentity(
                "srv_home01", "LENOVO-V14", VALID_CERT_FP, VALID_SPKI_PIN,
                "https://192.168.1.42:8443", null, 1000L, "owner_rusal");

        // 1. Pinned server discovered at new DHCP IP 192.168.1.88
        String validReply = "{"
                + "\"type\":\"PHONEKEY_DISCOVER_RESPONSE_V1\","
                + "\"protocolVersion\":1,"
                + "\"serverId\":\"srv_home01\","
                + "\"computerName\":\"LENOVO-V14\","
                + "\"lanIp\":\"192.168.1.88\","
                + "\"port\":8443,"
                + "\"tls\":true,"
                + "\"spkiPinPrefix\":\"1122334455667788\""
                + "}";
        DiscoveredLocalServer found = LanDiscoveryManager.parseDiscoveryResponse(validReply, "192.168.1.88", pinned);
        assertNotNull(found);
        assertTrue(found.isTrustedPinned());
        assertTrue(found.isIpChangedFromPinned());
        assertEquals("https://192.168.1.88:8443", found.getHttpsBaseUrl());

        // 2. Spoofed serverId with wrong SPKI prefix is marked untrusted
        String spoofedPrefix = validReply.replace("1122334455667788", "DEADBEEFCAFEBABE");
        DiscoveredLocalServer untrusted = LanDiscoveryManager.parseDiscoveryResponse(spoofedPrefix, "192.168.1.88", pinned);
        assertNotNull(untrusted);
        assertFalse(untrusted.isTrustedPinned());

        // 3. Spoofed packet redirecting Android to a DIFFERENT IP than the UDP sender MUST be rejected
        assertNull(LanDiscoveryManager.parseDiscoveryResponse(validReply, "192.168.1.200", pinned));

        // 4. Spoofed packet advertising a public IP MUST be rejected
        String publicIpReply = validReply.replace("192.168.1.88", "203.0.113.5");
        assertNull(LanDiscoveryManager.parseDiscoveryResponse(publicIpReply, "203.0.113.5", pinned));

        // 5. Cleartext advertisement (tls=false) MUST be rejected
        assertNull(LanDiscoveryManager.parseDiscoveryResponse(
                validReply.replace("\"tls\":true", "\"tls\":false"), "192.168.1.88", pinned));
    }

    @Test
    public void liveLocalHttpsHandshakeAcceptsPinnedServerAndSurvivesDhcpResignAndRejectsSpoofedAndExpired()
            throws Exception {
        KeyPair serverKp = generateP256KeyPair();
        KeyPair attackerKp = generateP256KeyPair();

        long now = System.currentTimeMillis();
        X509Certificate originalCert = createSelfSignedEcdsaCert(
                serverKp, "PhoneKey-PC", new Date(now - 60_000L), new Date(now + 86_400_000L * 30L));
        // Re-signed leaf certificate (new serial) using SAME ECDSA P-256 server keypair (DHCP IP change)
        X509Certificate dhcpResignedCert = createSelfSignedEcdsaCert(
                serverKp, "PhoneKey-PC-DHCP", new Date(now - 60_000L), new Date(now + 86_400_000L * 30L));
        // Expired certificate with SAME ECDSA P-256 keypair
        X509Certificate expiredCert = createSelfSignedEcdsaCert(
                serverKp, "PhoneKey-PC-Expired", new Date(now - 86_400_000L * 10L), new Date(now - 86_400_000L));
        // Spoofed attacker server with DIFFERENT ECDSA P-256 keypair
        X509Certificate attackerCert = createSelfSignedEcdsaCert(
                attackerKp, "PhoneKey-PC", new Date(now - 60_000L), new Date(now + 86_400_000L * 30L));

        String originalSpkiPin = PinnedLocalTlsSupport.computeSpkiPinSha256(originalCert);
        String originalCertFp = PinnedLocalTlsSupport.computeCertFingerprintSha256(originalCert);
        TrustedLocalServerIdentity pinnedTrust = new TrustedLocalServerIdentity(
                "srv_live", "LENOVO-V14", originalCertFp, originalSpkiPin,
                "https://127.0.0.1:8443", null, now, "owner_rusal");

        PinnedLocalTlsSupport.PinnedTlsBundle validBundle = PinnedLocalTlsSupport.createPinnedTlsBundle(pinnedTrust);
        String healthJson = "{\"status\":\"ok\",\"service\":\"phonekey-server\",\"version\":\"1.0.0\","
                + "\"protocolVersion\":1,\"database\":\"connected\",\"databaseProvider\":\"sqlite\","
                + "\"activeWebSocketConnections\":1,\"windowsUnlockAuthority\":false}";

        // 1. Live HTTPS handshake with pinned original cert SUCCEEDS
        try (MockWebServer server = new MockWebServer()) {
            server.useHttps(buildServerSslSocketFactory(serverKp, originalCert), false);
            server.enqueue(new MockResponse().setResponseCode(200).setBody(healthJson));
            server.start();

            String apiBase = "https://127.0.0.1:" + server.getPort() + "/api/v1";
            PhoneKeyApiClient pinnedClient = new PhoneKeyApiClient(host -> validBundle);
            ServerHealthStatus status = pinnedClient.getHealth(apiBase, 10);
            assertTrue(status.isHealthy());
            assertFalse(status.isWindowsUnlockAuthority());

            // 2. Unpinned client (standard OS CA only) MUST reject self-signed cert
            PhoneKeyApiClient unpinnedClient = new PhoneKeyApiClient();
            try {
                unpinnedClient.getHealth(apiBase, 10);
                fail("Unpinned Android client MUST reject self-signed local certificate.");
            } catch (SSLException expected) {
                assertNotNull(expected);
            }
        }

        // 3. DHCP IP re-signed cert (different cert fingerprint, IDENTICAL SPKI) STILL SUCCEEDS!
        try (MockWebServer dhcpServer = new MockWebServer()) {
            dhcpServer.useHttps(buildServerSslSocketFactory(serverKp, dhcpResignedCert), false);
            dhcpServer.enqueue(new MockResponse().setResponseCode(200).setBody(healthJson));
            dhcpServer.start();

            String apiBase = "https://127.0.0.1:" + dhcpServer.getPort() + "/api/v1";
            PhoneKeyApiClient pinnedClient = new PhoneKeyApiClient(host -> validBundle);
            ServerHealthStatus status = pinnedClient.getHealth(apiBase, 10);
            assertTrue(status.isHealthy());
        }

        // 4. Spoofed attacker server (different ECDSA keypair) MUST BE REJECTED!
        try (MockWebServer attackerServer = new MockWebServer()) {
            attackerServer.useHttps(buildServerSslSocketFactory(attackerKp, attackerCert), false);
            attackerServer.enqueue(new MockResponse().setResponseCode(200).setBody(healthJson));
            attackerServer.start();

            String apiBase = "https://127.0.0.1:" + attackerServer.getPort() + "/api/v1";
            PhoneKeyApiClient pinnedClient = new PhoneKeyApiClient(host -> validBundle);
            try {
                pinnedClient.getHealth(apiBase, 10);
                fail("Pinned Local Wi-Fi client MUST reject spoofed server with mismatched SPKI.");
            } catch (SSLException expected) {
                assertNotNull(expected);
            }
        }

        // 5. Expired self-signed cert MUST BE REJECTED even when SPKI matches!
        try (MockWebServer expiredServer = new MockWebServer()) {
            expiredServer.useHttps(buildServerSslSocketFactory(serverKp, expiredCert), false);
            expiredServer.enqueue(new MockResponse().setResponseCode(200).setBody(healthJson));
            expiredServer.start();

            String apiBase = "https://127.0.0.1:" + expiredServer.getPort() + "/api/v1";
            PhoneKeyApiClient pinnedClient = new PhoneKeyApiClient(host -> validBundle);
            try {
                pinnedClient.getHealth(apiBase, 10);
                fail("Pinned Local Wi-Fi client MUST reject expired certificate.");
            } catch (SSLException expected) {
                assertNotNull(expected);
            }
        }

        // 6. Pinned HostnameVerifier MUST reject public hosts
        assertFalse(validBundle.hostnameVerifier.verify("8.8.8.8", null));
        assertFalse(validBundle.hostnameVerifier.verify("relay.example.com", null));
    }

    private static void assertParseFails(String json) {
        try {
            LocalWifiQrParser.parseAndValidate(json);
            fail("Expected LocalWifiQrParser to reject invalid payload: " + json);
        } catch (IllegalArgumentException expected) {
            assertNotNull(expected.getMessage());
        }
    }

    // -------------------------------------------------------------------------
    // Pure-Java ECDSA P-256 Self-Signed X.509 v3 Certificate Generator (Test Only)
    // -------------------------------------------------------------------------

    private static KeyPair generateP256KeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
        return kpg.generateKeyPair();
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
                derTag(0xA0, derInteger(new byte[]{0x02})), // v3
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
            ByteArrayOutputStream lenBytes = new ByteArrayOutputStream();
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
            lenBytes.reset();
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
