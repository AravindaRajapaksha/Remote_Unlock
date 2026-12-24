package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;

/**
 * Non-sensitive user preferences persisted locally on Android.
 * Production builds never default to cleartext loopback URLs; debug loopback HTTP must be
 * explicitly configured for authorized ADB reverse USB development testing.
 */
public final class AppSettings {

    private final String serverBaseUrl;
    private final String ownerKey;
    private final String ownerDisplayName;
    private final boolean autoReconnectEnabled;
    private final int connectionTimeoutSeconds;
    private final boolean notificationsEnabled;
    private final boolean allowDebugLoopbackHttp;
    private final boolean foregroundRelayServiceEnabled;
    private final ConnectionProfile connectionProfile;
    private final boolean autoConnectEnabled;

    public AppSettings(
            @NonNull String serverBaseUrl,
            @NonNull String ownerKey,
            @NonNull String ownerDisplayName,
            boolean autoReconnectEnabled,
            int connectionTimeoutSeconds,
            boolean notificationsEnabled,
            boolean allowDebugLoopbackHttp
    ) {
        this(
                serverBaseUrl,
                ownerKey,
                ownerDisplayName,
                autoReconnectEnabled,
                connectionTimeoutSeconds,
                notificationsEnabled,
                allowDebugLoopbackHttp,
                false,
                allowDebugLoopbackHttp ? ConnectionProfile.USB_DEVELOPMENT : ConnectionProfile.PUBLIC_INTERNET,
                true
        );
    }

    public AppSettings(
            @NonNull String serverBaseUrl,
            @NonNull String ownerKey,
            @NonNull String ownerDisplayName,
            boolean autoReconnectEnabled,
            int connectionTimeoutSeconds,
            boolean notificationsEnabled,
            boolean allowDebugLoopbackHttp,
            boolean foregroundRelayServiceEnabled
    ) {
        this(
                serverBaseUrl,
                ownerKey,
                ownerDisplayName,
                autoReconnectEnabled,
                connectionTimeoutSeconds,
                notificationsEnabled,
                allowDebugLoopbackHttp,
                foregroundRelayServiceEnabled,
                allowDebugLoopbackHttp ? ConnectionProfile.USB_DEVELOPMENT : ConnectionProfile.PUBLIC_INTERNET,
                true
        );
    }

    public AppSettings(
            @NonNull String serverBaseUrl,
            @NonNull String ownerKey,
            @NonNull String ownerDisplayName,
            boolean autoReconnectEnabled,
            int connectionTimeoutSeconds,
            boolean notificationsEnabled,
            boolean allowDebugLoopbackHttp,
            boolean foregroundRelayServiceEnabled,
            @NonNull ConnectionProfile connectionProfile
    ) {
        this(
                serverBaseUrl,
                ownerKey,
                ownerDisplayName,
                autoReconnectEnabled,
                connectionTimeoutSeconds,
                notificationsEnabled,
                allowDebugLoopbackHttp,
                foregroundRelayServiceEnabled,
                connectionProfile,
                true
        );
    }

    public AppSettings(
            @NonNull String serverBaseUrl,
            @NonNull String ownerKey,
            @NonNull String ownerDisplayName,
            boolean autoReconnectEnabled,
            int connectionTimeoutSeconds,
            boolean notificationsEnabled,
            boolean allowDebugLoopbackHttp,
            boolean foregroundRelayServiceEnabled,
            @NonNull ConnectionProfile connectionProfile,
            boolean autoConnectEnabled
    ) {
        this.serverBaseUrl = serverBaseUrl.trim().replaceAll("/+$", "");
        this.ownerKey = sanitizeSafeId(ownerKey, "owner_phonekey");
        this.ownerDisplayName = ownerDisplayName.trim().isEmpty() ? "PhoneKey User" : ownerDisplayName.trim();
        this.autoReconnectEnabled = autoReconnectEnabled;
        this.connectionTimeoutSeconds = Math.max(5, Math.min(60, connectionTimeoutSeconds));
        this.notificationsEnabled = notificationsEnabled;
        this.connectionProfile = connectionProfile;
        // Local Wi-Fi and Public Internet modes strictly disallow cleartext HTTP
        this.allowDebugLoopbackHttp = (connectionProfile == ConnectionProfile.USB_DEVELOPMENT) && allowDebugLoopbackHttp;
        this.foregroundRelayServiceEnabled = foregroundRelayServiceEnabled;
        this.autoConnectEnabled = autoConnectEnabled;
    }

    @NonNull public String getServerBaseUrl() { return serverBaseUrl; }
    @NonNull public String getOwnerKey() { return ownerKey; }
    @NonNull public String getOwnerDisplayName() { return ownerDisplayName; }
    public boolean isAutoReconnectEnabled() { return autoReconnectEnabled; }
    public int getConnectionTimeoutSeconds() { return connectionTimeoutSeconds; }
    public boolean isNotificationsEnabled() { return notificationsEnabled; }
    public boolean isAllowDebugLoopbackHttp() { return allowDebugLoopbackHttp; }
    public boolean isForegroundRelayServiceEnabled() { return foregroundRelayServiceEnabled; }
    @NonNull public ConnectionProfile getConnectionProfile() { return connectionProfile; }
    public boolean isAutoConnectEnabled() { return autoConnectEnabled; }

    @NonNull
    public AppSettings withAutoConnectEnabled(boolean enabled) {
        return new AppSettings(
                serverBaseUrl, ownerKey, ownerDisplayName, autoReconnectEnabled,
                connectionTimeoutSeconds, notificationsEnabled, allowDebugLoopbackHttp,
                foregroundRelayServiceEnabled, connectionProfile, enabled
        );
    }

    @NonNull
    public AppSettings withServerBaseUrl(@NonNull String newUrl) {
        return new AppSettings(
                newUrl, ownerKey, ownerDisplayName, autoReconnectEnabled,
                connectionTimeoutSeconds, notificationsEnabled, allowDebugLoopbackHttp,
                foregroundRelayServiceEnabled, connectionProfile, autoConnectEnabled
        );
    }

    @NonNull
    public static String sanitizeSafeId(@NonNull String raw, @NonNull String fallback) {
        String trimmed = raw.trim();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < trimmed.length() && sb.length() < 64; i++) {
            char c = trimmed.charAt(i);
            if ((c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '.' || c == '_' || c == ':' || c == '-') {
                sb.append(c);
            }
        }
        return sb.length() >= 3 ? sb.toString() : fallback;
    }
}
