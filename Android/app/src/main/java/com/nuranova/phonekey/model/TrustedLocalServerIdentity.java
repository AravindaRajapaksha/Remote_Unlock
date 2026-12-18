package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

/**
 * Non-secret explicitly enrolled Local Wi-Fi server TLS identity pinned on Android.
 * Survives PC DHCP LAN IP changes by verifying the constant ECDSA P-256 SPKI SHA-256 pin.
 * Never stores private keys, session tokens, or enrollment secrets.
 */
public final class TrustedLocalServerIdentity {

    private final String serverId;
    private final String displayName;
    private final String certFingerprintSha256;
    private final String spkiPinSha256;
    private final String lastKnownBaseUrl;
    @Nullable private final String certNotAfterUtc;
    private final long enrolledAtUtcMillis;
    @Nullable private final String ownerKey;

    public TrustedLocalServerIdentity(
            @NonNull String serverId,
            @NonNull String displayName,
            @NonNull String certFingerprintSha256,
            @NonNull String spkiPinSha256,
            @NonNull String lastKnownBaseUrl,
            @Nullable String certNotAfterUtc,
            long enrolledAtUtcMillis,
            @Nullable String ownerKey
    ) {
        this.serverId = serverId.trim();
        this.displayName = displayName.trim().isEmpty() ? serverId.trim() : displayName.trim();
        this.certFingerprintSha256 = certFingerprintSha256.trim().toUpperCase(java.util.Locale.US);
        this.spkiPinSha256 = spkiPinSha256.trim().toUpperCase(java.util.Locale.US);
        this.lastKnownBaseUrl = lastKnownBaseUrl.trim().replaceAll("/+$", "");
        this.certNotAfterUtc = certNotAfterUtc != null && !certNotAfterUtc.trim().isEmpty()
                ? certNotAfterUtc.trim() : null;
        this.enrolledAtUtcMillis = enrolledAtUtcMillis;
        this.ownerKey = ownerKey != null && !ownerKey.trim().isEmpty() ? ownerKey.trim() : null;
    }

    @NonNull public String getServerId() { return serverId; }
    @NonNull public String getDisplayName() { return displayName; }
    @NonNull public String getCertFingerprintSha256() { return certFingerprintSha256; }
    @NonNull public String getSpkiPinSha256() { return spkiPinSha256; }
    @NonNull public String getLastKnownBaseUrl() { return lastKnownBaseUrl; }
    @Nullable public String getCertNotAfterUtc() { return certNotAfterUtc; }
    public long getEnrolledAtUtcMillis() { return enrolledAtUtcMillis; }
    @Nullable public String getOwnerKey() { return ownerKey; }

    @NonNull
    public TrustedLocalServerIdentity withUpdatedBaseUrl(@NonNull String newHttpsBaseUrl) {
        return new TrustedLocalServerIdentity(
                serverId,
                displayName,
                certFingerprintSha256,
                spkiPinSha256,
                newHttpsBaseUrl,
                certNotAfterUtc,
                enrolledAtUtcMillis,
                ownerKey
        );
    }
}
