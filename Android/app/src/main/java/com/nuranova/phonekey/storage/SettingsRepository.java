package com.nuranova.phonekey.storage;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.BuildConfig;
import com.nuranova.phonekey.model.AppSettings;
import com.nuranova.phonekey.model.ConnectionProfile;

/**
 * Persists non-sensitive Android application settings.
 * Never hardcodes 127.0.0.1 or developer-specific owner keys as production defaults;
 * production builds force cleartext loopback off. Never stores enrollment secrets or tokens.
 */
public final class SettingsRepository {

    private static final String PREFS_NAME = "phonekey_settings";
    private static final String KEY_SERVER_URL = "server_base_url";
    private static final String KEY_OWNER_KEY = "owner_key";
    private static final String KEY_OWNER_NAME = "owner_display_name";
    private static final String KEY_AUTO_RECONNECT = "auto_reconnect";
    private static final String KEY_TIMEOUT_SEC = "connection_timeout_sec";
    private static final String KEY_NOTIFICATIONS = "notifications_enabled";
    private static final String KEY_DEBUG_LOOPBACK = "allow_debug_loopback_http";
    private static final String KEY_FOREGROUND_RELAY = "foreground_relay_service_enabled";
    private static final String KEY_CONNECTION_PROFILE = "connection_profile";
    private static final String KEY_AUTO_CONNECT = "auto_connect_enabled";
    private static final String KEY_MANUALLY_DISCONNECTED = "manually_disconnected";

    @Nullable private final SharedPreferences prefs;
    @Nullable private AppSettings inMemorySettings;
    private boolean inMemoryManuallyDisconnected;

    public SettingsRepository(@NonNull Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    /** Pure-JVM in-memory constructor for unit tests. */
    public SettingsRepository(@NonNull AppSettings initialSettings) {
        this.prefs = null;
        this.inMemorySettings = initialSettings;
        this.inMemoryManuallyDisconnected = false;
    }

    @NonNull
    public synchronized AppSettings load() {
        if (prefs == null) {
            return inMemorySettings != null
                    ? inMemorySettings
                    : new AppSettings("", "owner_phonekey", "PhoneKey Owner", true, 15, true, false, false, ConnectionProfile.PUBLIC_INTERNET, true);
        }
        String serverUrl = prefs.getString(KEY_SERVER_URL, "");
        String ownerKey = prefs.getString(KEY_OWNER_KEY, "owner_phonekey");
        String ownerName = prefs.getString(KEY_OWNER_NAME, "PhoneKey Owner");
        boolean autoReconnect = prefs.getBoolean(KEY_AUTO_RECONNECT, true);
        int timeoutSec = prefs.getInt(KEY_TIMEOUT_SEC, 15);
        boolean notifications = prefs.getBoolean(KEY_NOTIFICATIONS, true);
        boolean allowDebugLoopback = BuildConfig.DEBUG && prefs.getBoolean(KEY_DEBUG_LOOPBACK, false);
        boolean foregroundRelay = prefs.getBoolean(KEY_FOREGROUND_RELAY, false);
        boolean autoConnect = prefs.getBoolean(KEY_AUTO_CONNECT, true);
        ConnectionProfile inferredFallback = allowDebugLoopback
                ? ConnectionProfile.USB_DEVELOPMENT
                : ConnectionProfile.PUBLIC_INTERNET;
        ConnectionProfile profile = ConnectionProfile.fromWireName(
                prefs.getString(KEY_CONNECTION_PROFILE, null),
                inferredFallback
        );
        if (!BuildConfig.DEBUG && profile == ConnectionProfile.USB_DEVELOPMENT) {
            profile = ConnectionProfile.PUBLIC_INTERNET;
        }

        return new AppSettings(
                serverUrl != null ? serverUrl : "",
                ownerKey != null ? ownerKey : "owner_phonekey",
                ownerName != null ? ownerName : "PhoneKey Owner",
                autoReconnect,
                timeoutSec,
                notifications,
                allowDebugLoopback,
                foregroundRelay,
                profile,
                autoConnect
        );
    }

    public synchronized void save(@NonNull AppSettings settings) {
        if (prefs == null) {
            this.inMemorySettings = settings;
            return;
        }
        ConnectionProfile safeProfile = settings.getConnectionProfile();
        if (!BuildConfig.DEBUG && safeProfile == ConnectionProfile.USB_DEVELOPMENT) {
            safeProfile = ConnectionProfile.PUBLIC_INTERNET;
        }
        boolean safeDebugLoopback = BuildConfig.DEBUG
                && safeProfile == ConnectionProfile.USB_DEVELOPMENT
                && settings.isAllowDebugLoopbackHttp();
        prefs.edit()
                .putString(KEY_SERVER_URL, settings.getServerBaseUrl())
                .putString(KEY_OWNER_KEY, settings.getOwnerKey())
                .putString(KEY_OWNER_NAME, settings.getOwnerDisplayName())
                .putBoolean(KEY_AUTO_RECONNECT, settings.isAutoReconnectEnabled())
                .putInt(KEY_TIMEOUT_SEC, settings.getConnectionTimeoutSeconds())
                .putBoolean(KEY_NOTIFICATIONS, settings.isNotificationsEnabled())
                .putBoolean(KEY_DEBUG_LOOPBACK, safeDebugLoopback)
                .putBoolean(KEY_FOREGROUND_RELAY, settings.isForegroundRelayServiceEnabled())
                .putString(KEY_CONNECTION_PROFILE, safeProfile.getWireName())
                .putBoolean(KEY_AUTO_CONNECT, settings.isAutoConnectEnabled())
                .apply();
    }

    public synchronized boolean isManuallyDisconnected() {
        if (prefs == null) {
            return inMemoryManuallyDisconnected;
        }
        return prefs.getBoolean(KEY_MANUALLY_DISCONNECTED, false);
    }

    public synchronized void setManuallyDisconnected(boolean manuallyDisconnected) {
        if (prefs == null) {
            this.inMemoryManuallyDisconnected = manuallyDisconnected;
            return;
        }
        prefs.edit().putBoolean(KEY_MANUALLY_DISCONNECTED, manuallyDisconnected).apply();
    }
}
