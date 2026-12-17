package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

/**
 * Represents a paired Windows computer trusted by this Android device.
 * Public key fingerprint is pinned locally after user-approved pairing so the server cannot
 * silently substitute a different computer identity.
 */
public final class PairedComputer {

    private final String deviceId;
    private final String displayName;
    private final String publicKeyFingerprint;
    private final boolean enabled;
    private final boolean revoked;
    private final boolean online;
    private final boolean locallyPinned;
    @Nullable
    private final String lastSeenAtUtc;
    private final String pairedAtUtc;

    public PairedComputer(
            @NonNull String deviceId,
            @NonNull String displayName,
            @NonNull String publicKeyFingerprint,
            boolean enabled,
            boolean revoked,
            boolean online,
            boolean locallyPinned,
            @Nullable String lastSeenAtUtc,
            @NonNull String pairedAtUtc
    ) {
        this.deviceId = deviceId;
        this.displayName = displayName;
        this.publicKeyFingerprint = publicKeyFingerprint;
        this.enabled = enabled;
        this.revoked = revoked;
        this.online = online;
        this.locallyPinned = locallyPinned;
        this.lastSeenAtUtc = lastSeenAtUtc;
        this.pairedAtUtc = pairedAtUtc;
    }

    @NonNull public String getDeviceId() { return deviceId; }
    @NonNull public String getDisplayName() { return displayName; }
    @NonNull public String getPublicKeyFingerprint() { return publicKeyFingerprint; }
    public boolean isEnabled() { return enabled; }
    public boolean isRevoked() { return revoked; }
    public boolean isOnline() { return online; }
    public boolean isLocallyPinned() { return locallyPinned; }
    @Nullable public String getLastSeenAtUtc() { return lastSeenAtUtc; }
    @NonNull public String getPairedAtUtc() { return pairedAtUtc; }

    public PairedComputer withOnline(boolean nextOnline, @Nullable String nextLastSeen) {
        return new PairedComputer(
                deviceId, displayName, publicKeyFingerprint, enabled, revoked,
                nextOnline, locallyPinned, nextLastSeen != null ? nextLastSeen : lastSeenAtUtc, pairedAtUtc
        );
    }

    public PairedComputer withName(@NonNull String nextName) {
        return new PairedComputer(
                deviceId, nextName, publicKeyFingerprint, enabled, revoked,
                online, locallyPinned, lastSeenAtUtc, pairedAtUtc
        );
    }

    public PairedComputer withRevoked() {
        return new PairedComputer(
                deviceId, displayName, publicKeyFingerprint, false, true,
                false, locallyPinned, lastSeenAtUtc, pairedAtUtc
        );
    }
}
