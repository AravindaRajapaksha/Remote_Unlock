package com.nuranova.phonekey.protocol;

import com.nuranova.phonekey.model.ConnectionProfile;
import com.nuranova.phonekey.storage.ActivityHistoryRepository;

import org.junit.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Security & protocol hardening regression tests (H2, M7, and secret redaction).
 */
public class Step4HardeningRegressionTest {

    private static final String VALID_SHA256 =
            "89:9C:DF:D6:B1:D0:C2:A0:FB:0C:87:5A:48:B4:FA:3A:48:32:28:37:4C:D3:F3:53:D8:D9:DA:5C:02:7D:CF:3A";

    @Test
    public void serverUrlPolicy_rejectsPublicDomainsStartingWithFcOrFd_andCompressedNonUlaIpv6() {
        // Public domains starting with fc/fd MUST NEVER bypass Local Wi-Fi private-LAN check!
        assertFalse(ServerUrlPolicy.isPrivateLanHost("fc.attacker.com"));
        assertFalse(ServerUrlPolicy.isPrivateLanHost("fd.example.org"));
        assertFalse(ServerUrlPolicy.isPrivateLanHost("fe80.attacker.com"));
        assertFalse(ServerUrlPolicy.isPrivateLanHost("fc::1"));
        assertFalse(ServerUrlPolicy.isPrivateLanHost("fd::1"));
        assertFalse(ServerUrlPolicy.isPrivateLanHost("fec0::1"));

        ServerUrlPolicy.ValidationResult bypassAttempt = ServerUrlPolicy.validateAndResolve(
                "https://fc.attacker.com:8443", false, false, ConnectionProfile.LOCAL_WIFI
        );
        assertFalse(bypassAttempt.isValid());

        // Genuine private RFC 1918 IPv4 and IPv6 ULA / link-local MUST pass
        assertTrue(ServerUrlPolicy.isPrivateLanHost("192.168.10.82"));
        assertTrue(ServerUrlPolicy.isPrivateLanHost("10.0.0.5"));
        assertTrue(ServerUrlPolicy.isPrivateLanHost("172.16.4.2"));
        assertTrue(ServerUrlPolicy.isPrivateLanHost("fc00::1"));
        assertTrue(ServerUrlPolicy.isPrivateLanHost("fd12:3456:789a::1"));
        assertTrue(ServerUrlPolicy.isPrivateLanHost("fe80::1%wlan0"));
        assertTrue(ServerUrlPolicy.isPrivateLanHost("febf::1"));
    }

    @Test
    public void localWifiQrParser_rejectsPortMismatchAndPathSmuggling() {
        String portMismatchJson = "{"
                + "\"type\":\"PHONEKEY_LOCAL_WIFI_V1\","
                + "\"protocolVersion\":1,"
                + "\"serverId\":\"srv_12345678\","
                + "\"computerName\":\"RUSALA_SM02\","
                + "\"lanIp\":\"192.168.10.82\","
                + "\"port\":8443,"
                + "\"httpsBaseUrl\":\"https://192.168.10.82:9443\","
                + "\"certFingerprintSha256\":\"" + VALID_SHA256 + "\","
                + "\"spkiPinSha256\":\"" + VALID_SHA256 + "\""
                + "}";
        assertThrows(IllegalArgumentException.class,
                () -> LocalWifiQrParser.parseAndValidate(portMismatchJson));

        String pathSmugglingJson = "{"
                + "\"type\":\"PHONEKEY_LOCAL_WIFI_V1\","
                + "\"protocolVersion\":1,"
                + "\"serverId\":\"srv_12345678\","
                + "\"computerName\":\"RUSALA_SM02\","
                + "\"lanIp\":\"192.168.10.82\","
                + "\"port\":8443,"
                + "\"httpsBaseUrl\":\"https://192.168.10.82:8443/evil/prefix\","
                + "\"certFingerprintSha256\":\"" + VALID_SHA256 + "\","
                + "\"spkiPinSha256\":\"" + VALID_SHA256 + "\""
                + "}";
        assertThrows(IllegalArgumentException.class,
                () -> LocalWifiQrParser.parseAndValidate(pathSmugglingJson));
    }

    @Test
    public void activityHistoryRepository_sanitizesAllTokenTypes() {
        String raw = "Failed auth Bearer abc.def.ghi pke_secret1234567890 pkd_diag1234567890 "
                + "pks_sess1234567890 psec_pair1234567890 X-PhoneKey-Enrollment-Token: mytoken123";
        String sanitized = ActivityHistoryRepository.sanitizeNoSecrets(raw);
        assertFalse(sanitized.contains("abc.def.ghi"));
        assertFalse(sanitized.contains("pke_secret1234567890"));
        assertFalse(sanitized.contains("pkd_diag1234567890"));
        assertFalse(sanitized.contains("pks_sess1234567890"));
        assertFalse(sanitized.contains("psec_pair1234567890"));
        assertFalse(sanitized.contains("mytoken123"));
    }

    @Test
    public void publicKeyUtils_acceptsGenuineSecp256r1Key() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();
        assertNotNull(PublicKeyUtils.parseAndValidateP256Spki(kp.getPublic().getEncoded()));
    }
}
