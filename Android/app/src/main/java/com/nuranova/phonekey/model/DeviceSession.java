package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

/**
 * Short-lived backend device session credential. Never logged or placed in URLs.
 */
public final class DeviceSession {

    private final String sessionId;
    private final String sessionToken;
    private final long expiresAtUtcMillis;
    private final String expiresAtUtcIso;
    @Nullable
    private final String serverUrl;

    public DeviceSession(
            @NonNull String sessionId,
            @NonNull String sessionToken,
            long expiresAtUtcMillis,
            @NonNull String expiresAtUtcIso,
            @Nullable String serverUrl
    ) {
        this.sessionId = sessionId;
        this.sessionToken = sessionToken;
        this.expiresAtUtcMillis = expiresAtUtcMillis;
        this.expiresAtUtcIso = expiresAtUtcIso;
        this.serverUrl = serverUrl;
    }

    @NonNull public String getSessionId() { return sessionId; }
    @NonNull public String getSessionToken() { return sessionToken; }
    public long getExpiresAtUtcMillis() { return expiresAtUtcMillis; }
    @NonNull public String getExpiresAtUtcIso() { return expiresAtUtcIso; }
    @Nullable public String getServerUrl() { return serverUrl; }

    public boolean isExpired(long nowUtcMillis) {
        return nowUtcMillis >= expiresAtUtcMillis;
    }

    public boolean shouldRotate(long nowUtcMillis, long marginMillis) {
        return !isExpired(nowUtcMillis) && (expiresAtUtcMillis - nowUtcMillis) <= marginMillis;
    }
}
