package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;

/**
 * Validated payload parsed from the short-lived pairing QR code displayed by PhoneKey Windows.
 * Never contains private keys or long-lived session tokens.
 */
public final class PairingQrData {

    private final int protocolVersion;
    private final String pairingId;
    private final String pairingSecret;
    private final String windowsDeviceId;
    private final String windowsDisplayName;
    private final String windowsPublicKeyFingerprint;
    private final String expiresAtUtcIso;
    private final long expiresAtUtcMillis;

    public PairingQrData(
            int protocolVersion,
            @NonNull String pairingId,
            @NonNull String pairingSecret,
            @NonNull String windowsDeviceId,
            @NonNull String windowsDisplayName,
            @NonNull String windowsPublicKeyFingerprint,
            @NonNull String expiresAtUtcIso,
            long expiresAtUtcMillis
    ) {
        this.protocolVersion = protocolVersion;
        this.pairingId = pairingId;
        this.pairingSecret = pairingSecret;
        this.windowsDeviceId = windowsDeviceId;
        this.windowsDisplayName = windowsDisplayName;
        this.windowsPublicKeyFingerprint = windowsPublicKeyFingerprint;
        this.expiresAtUtcIso = expiresAtUtcIso;
        this.expiresAtUtcMillis = expiresAtUtcMillis;
    }

    public int getProtocolVersion() { return protocolVersion; }
    @NonNull public String getPairingId() { return pairingId; }
    @NonNull public String getPairingSecret() { return pairingSecret; }
    @NonNull public String getWindowsDeviceId() { return windowsDeviceId; }
    @NonNull public String getWindowsDisplayName() { return windowsDisplayName; }
    @NonNull public String getWindowsPublicKeyFingerprint() { return windowsPublicKeyFingerprint; }
    @NonNull public String getExpiresAtUtcIso() { return expiresAtUtcIso; }
    public long getExpiresAtUtcMillis() { return expiresAtUtcMillis; }

    public boolean isExpired(long nowUtcMillis) {
        return nowUtcMillis >= expiresAtUtcMillis;
    }
}
