package com.nuranova.phonekey.network;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.model.TrustedLocalServerIdentity;
import com.nuranova.phonekey.protocol.ServerUrlPolicy;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Locale;

import javax.net.SocketFactory;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Strict pinned-certificate TLS verification for Self-Hosted Local Wi-Fi Mode.
 *
 * <p>Security guarantees:
 * <ul>
 *     <li>NEVER installs a trust-all TrustManager or disables hostname verification.</li>
 *     <li>ONLY activates for explicitly enrolled private RFC 1918 LAN / loopback hosts in Local Wi-Fi Mode.</li>
 *     <li>Enforces certificate validity dates ({@code checkValidity()}), EC public key type,
 *         and constant-time SHA-256 SPKI pin verification (surviving DHCP LAN IP re-signing when
 *         the PC retains its persistent ECDSA P-256 server key).</li>
 *     <li>Public Internet Mode NEVER calls this class and strictly uses Android OS CA validation.</li>
 * </ul>
 */
public final class PinnedLocalTlsSupport {

    public static final class PinnedTlsBundle {
        public final SSLSocketFactory sslSocketFactory;
        public final X509TrustManager trustManager;
        public final HostnameVerifier hostnameVerifier;
        @Nullable public final SocketFactory tcpSocketFactory;

        public PinnedTlsBundle(
                @NonNull SSLSocketFactory sslSocketFactory,
                @NonNull X509TrustManager trustManager,
                @NonNull HostnameVerifier hostnameVerifier
        ) {
            this(sslSocketFactory, trustManager, hostnameVerifier, null);
        }

        public PinnedTlsBundle(
                @NonNull SSLSocketFactory sslSocketFactory,
                @NonNull X509TrustManager trustManager,
                @NonNull HostnameVerifier hostnameVerifier,
                @Nullable SocketFactory tcpSocketFactory
        ) {
            this.sslSocketFactory = sslSocketFactory;
            this.trustManager = trustManager;
            this.hostnameVerifier = hostnameVerifier;
            this.tcpSocketFactory = tcpSocketFactory;
        }
    }

    public interface LocalTlsConfigProvider {
        @Nullable
        PinnedTlsBundle getPinnedTlsForHost(@NonNull String host);
    }

    private PinnedLocalTlsSupport() {}

    @NonNull
    public static PinnedTlsBundle createPinnedTlsBundle(@NonNull TrustedLocalServerIdentity trusted)
            throws GeneralSecurityException {
        return createPinnedTlsBundle(trusted, null);
    }

    @NonNull
    public static PinnedTlsBundle createPinnedTlsBundle(
            @NonNull TrustedLocalServerIdentity trusted,
            @Nullable SocketFactory tcpSocketFactory
    ) throws GeneralSecurityException {
        byte[] expectedSpkiHash = parseSha256HexBytes(trusted.getSpkiPinSha256());
        byte[] expectedCertHash = parseSha256HexBytes(trusted.getCertFingerprintSha256());
        if (expectedSpkiHash == null && expectedCertHash == null) {
            throw new GeneralSecurityException("Pinned Local Wi-Fi server identity lacks valid SHA-256 pin bytes.");
        }

        X509TrustManager trustManager = new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                throw new CertificateException("Client certificate authentication is not supported by PhoneKey Android.");
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
                verifyPinnedLeafCertificate(chain, expectedSpkiHash, expectedCertHash);
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(null, new TrustManager[]{trustManager}, new SecureRandom());

        HostnameVerifier hostnameVerifier = (hostname, session) ->
                verifyPrivateLanHostAndPinnedPeer(hostname, session, expectedSpkiHash, expectedCertHash);

        return new PinnedTlsBundle(sslContext.getSocketFactory(), trustManager, hostnameVerifier, tcpSocketFactory);
    }

    static void verifyPinnedLeafCertificate(
            @Nullable X509Certificate[] chain,
            @Nullable byte[] expectedSpkiHash,
            @Nullable byte[] expectedCertHash
    ) throws CertificateException {
        if (chain == null || chain.length == 0 || chain[0] == null) {
            throw new CertificateException("Server presented an empty TLS certificate chain.");
        }

        X509Certificate leaf = chain[0];
        // Enforce NotBefore and NotAfter even for pinned self-signed local certificates
        leaf.checkValidity();

        PublicKey pubKey = leaf.getPublicKey();
        if (pubKey == null || !"EC".equalsIgnoreCase(pubKey.getAlgorithm())) {
            throw new CertificateException("Local Wi-Fi server certificate must use an ECDSA P-256 public key.");
        }

        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            byte[] actualSpkiHash = sha256.digest(pubKey.getEncoded());

            if (expectedSpkiHash != null) {
                if (!MessageDigest.isEqual(actualSpkiHash, expectedSpkiHash)) {
                    throw new CertificateException(
                            "Local Wi-Fi server certificate SPKI pin mismatch! Rejecting untrusted or spoofed server."
                    );
                }
                return;
            }

            byte[] actualCertHash = sha256.digest(leaf.getEncoded());
            if (expectedCertHash != null && MessageDigest.isEqual(actualCertHash, expectedCertHash)) {
                return;
            }

            throw new CertificateException("Local Wi-Fi server certificate SHA-256 fingerprint mismatch.");
        } catch (CertificateException ce) {
            throw ce;
        } catch (Exception e) {
            throw new CertificateException("Failed to verify pinned Local Wi-Fi TLS certificate.", e);
        }
    }

    static boolean verifyPrivateLanHostAndPinnedPeer(
            @Nullable String hostname,
            @Nullable SSLSession session,
            @Nullable byte[] expectedSpkiHash,
            @Nullable byte[] expectedCertHash
    ) {
        // Pinned self-signed certificates may NEVER match a public internet domain or public IP
        if (hostname == null || !ServerUrlPolicy.isPrivateLanOrLoopbackHost(hostname) || session == null) {
            return false;
        }
        try {
            Certificate[] peers = session.getPeerCertificates();
            if (peers == null || peers.length == 0 || !(peers[0] instanceof X509Certificate)) {
                return false;
            }
            verifyPinnedLeafCertificate(new X509Certificate[]{(X509Certificate) peers[0]}, expectedSpkiHash, expectedCertHash);
            return true;
        } catch (SSLPeerUnverifiedException | CertificateException e) {
            return false;
        }
    }

    @NonNull
    public static String computeSpkiPinSha256(@NonNull X509Certificate cert) throws GeneralSecurityException {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        return formatColonHex(sha256.digest(cert.getPublicKey().getEncoded()));
    }

    @NonNull
    public static String computeCertFingerprintSha256(@NonNull X509Certificate cert) throws GeneralSecurityException {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        return formatColonHex(sha256.digest(cert.getEncoded()));
    }

    @Nullable
    public static byte[] parseSha256HexBytes(@Nullable String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return null;
        }
        String hex = raw.trim().replace(":", "").replace("-", "").replace(" ", "").toUpperCase(Locale.US);
        if (hex.length() != 64 || !hex.matches("[0-9A-F]{64}")) {
            return null;
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    @NonNull
    private static String formatColonHex(@NonNull byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 3);
        for (int i = 0; i < bytes.length; i++) {
            if (i > 0) sb.append(':');
            sb.append(String.format(Locale.US, "%02X", bytes[i] & 0xFF));
        }
        return sb.toString();
    }
}
