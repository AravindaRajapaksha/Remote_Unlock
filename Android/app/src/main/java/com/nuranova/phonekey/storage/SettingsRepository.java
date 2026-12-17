package com.nuranova.phonekey.storage;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;

import com.nuranova.phonekey.BuildConfig;
import com.nuranova.phonekey.model.AppSettings;

/**
 * Persists non-sensitive Android application settings.
 * Never hardcodes 127.0.0.1 as a production default; production builds force cleartext loopback off.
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

    private final SharedPreferences prefs;

    public SettingsRepository(@NonNull Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    @NonNull
    public synchronized AppSettings load() {
        String serverUrl = prefs.getString(KEY_SERVER_URL, "");
        String ownerKey = prefs.getString(KEY_OWNER_KEY, "owner_rusal");
        String ownerName = prefs.getString(KEY_OWNER_NAME, "PhoneKey Owner");
        boolean autoReconnect = prefs.getBoolean(KEY_AUTO_RECONNECT, true);
        int timeoutSec = prefs.getInt(KEY_TIMEOUT_SEC, 15);
        boolean notifications = prefs.getBoolean(KEY_NOTIFICATIONS, true);
        boolean allowDebugLoopback = BuildConfig.DEBUG && prefs.getBoolean(KEY_DEBUG_LOOPBACK, false);

        return new AppSettings(
                serverUrl != null ? serverUrl : "",
                ownerKey != null ? ownerKey : "owner_rusal",
                ownerName != null ? ownerName : "PhoneKey Owner",
                autoReconnect,
                timeoutSec,
                notifications,
                allowDebugLoopback
        );
    }

    public synchronized void save(@NonNull AppSettings settings) {
        boolean safeDebugLoopback = BuildConfig.DEBUG && settings.isAllowDebugLoopbackHttp();
        prefs.edit()
                .putString(KEY_SERVER_URL, settings.getServerBaseUrl())
                .putString(KEY_OWNER_KEY, settings.getOwnerKey())
                .putString(KEY_OWNER_NAME, settings.getOwnerDisplayName())
                .putBoolean(KEY_AUTO_RECONNECT, settings.isAutoReconnectEnabled())
                .putInt(KEY_TIMEOUT_SEC, settings.getConnectionTimeoutSeconds())
                .putBoolean(KEY_NOTIFICATIONS, settings.isNotificationsEnabled())
                .putBoolean(KEY_DEBUG_LOOPBACK, safeDebugLoopback)
                .apply();
    }
}
