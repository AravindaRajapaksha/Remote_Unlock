package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

/**
 * Parsed non-secret QR payload ({@code PHONEKEY_LOCAL_WIFI_V1}) scanned from the Windows
 * PhoneKey app to explicitly enroll a self-hosted Local Wi-Fi HTTPS/WSS server certificate.
 */
public final class LocalWifiQrData {

    private final int protocolVersion;
    private final String serverId;
    private final String computerName;
    private final String lanIp;
    private final int port;
    private final String httpsBaseUrl;
    private final String certFingerprintSha256;
    private final String spkiPinSha256;
    @Nullable private final String certNotAfterUtc;
    @Nullable private final String ownerKey;

    public LocalWifiQrData(
            int protocolVersion,
            @NonNull String serverId,
            @NonNull String computerName,
            @NonNull String lanIp,
            int port,
            @NonNull String httpsBaseUrl,
            @NonNull String certFingerprintSha256,
            @NonNull String spkiPinSha256,
            @Nullable String certNotAfterUtc,
            @Nullable String ownerKey
    ) {
        this.protocolVersion = protocolVersion;
        this.serverId = serverId;
        this.computerName = computerName;
        this.lanIp = lanIp;
        this.port = port;
        this.httpsBaseUrl = httpsBaseUrl;
        this.certFingerprintSha256 = certFingerprintSha256;
        this.spkiPinSha256 = spkiPinSha256;
        this.certNotAfterUtc = certNotAfterUtc;
        this.ownerKey = ownerKey;
    }

    public int getProtocolVersion() { return protocolVersion; }
    @NonNull public String getServerId() { return serverId; }
    @NonNull public String getComputerName() { return computerName; }
    @NonNull public String getLanIp() { return lanIp; }
    public int getPort() { return port; }
    @NonNull public String getHttpsBaseUrl() { return httpsBaseUrl; }
    @NonNull public String getCertFingerprintSha256() { return certFingerprintSha256; }
    @NonNull public String getSpkiPinSha256() { return spkiPinSha256; }
    @Nullable public String getCertNotAfterUtc() { return certNotAfterUtc; }
    @Nullable public String getOwnerKey() { return ownerKey; }

    @NonNull
    public TrustedLocalServerIdentity toTrustedIdentity(long enrolledAtUtcMillis) {
        return new TrustedLocalServerIdentity(
                serverId,
                computerName,
                certFingerprintSha256,
                spkiPinSha256,
                httpsBaseUrl,
                certNotAfterUtc,
                enrolledAtUtcMillis,
                ownerKey
        );
    }
}
