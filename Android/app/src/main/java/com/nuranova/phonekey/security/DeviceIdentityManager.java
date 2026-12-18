package com.nuranova.phonekey.security;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.security.SecureRandom;
import java.util.Locale;

/**
 * Manages persistent non-sensitive Android device identity metadata paired with
 * {@link AndroidKeystoreKeyManager}. Private keys NEVER touch SharedPreferences.
 */
public final class DeviceIdentityManager {

    private static final String PREFS_NAME = "phonekey_device_identity";
    private static final String KEY_DEVICE_ID = "android_device_id";
    private static final String KEY_REGISTERED = "is_registered";
    private static final String KEY_REGISTERED_SERVER = "registered_server_url";
    private static final String KEY_REGISTERED_OWNER = "registered_owner_key";
    private static final String KEY_REGISTERED_AT = "registered_at_utc";
    private static final String KEY_REVOKED = "is_revoked";

    private final SharedPreferences prefs;
    private final AndroidKeystoreKeyManager keyManager;
    private final EncryptedSessionStore sessionStore;

    public DeviceIdentityManager(
            @NonNull Context context,
            @NonNull AndroidKeystoreKeyManager keyManager,
            @NonNull EncryptedSessionStore sessionStore
    ) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        this.keyManager = keyManager;
        this.sessionStore = sessionStore;
    }

    @NonNull
    public synchronized String getOrCreateDeviceId() {
        String existing = prefs.getString(KEY_DEVICE_ID, null);
        if (existing != null && existing.trim().length() >= 8) {
            return existing.trim();
        }
        byte[] bytes = new byte[8];
        new SecureRandom().nextBytes(bytes);
        StringBuilder sb = new StringBuilder("and_");
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        }
        String created = sb.toString();
        prefs.edit().putString(KEY_DEVICE_ID, created).apply();
        return created;
    }

    public synchronized boolean isRegisteredForServer(@Nullable String normalizedServerUrl) {
        if (!prefs.getBoolean(KEY_REGISTERED, false) || isRevoked()) {
            return false;
        }
        String savedUrl = prefs.getString(KEY_REGISTERED_SERVER, null);
        return savedUrl != null && normalizedServerUrl != null
                && savedUrl.equalsIgnoreCase(normalizedServerUrl.trim())
                && keyManager.hasSigningKey(AndroidKeystoreKeyManager.ALIAS_BIOMETRIC_AUTH);
    }

    public synchronized boolean isRegisteredAnyServer() {
        return prefs.getBoolean(KEY_REGISTERED, false) && !isRevoked();
    }

    @Nullable
    public synchronized String getRegisteredServerUrl() {
        return prefs.getString(KEY_REGISTERED_SERVER, null);
    }

    @Nullable
    public synchronized String getRegisteredOwnerKey() {
        return prefs.getString(KEY_REGISTERED_OWNER, null);
    }

    @Nullable
    public synchronized String getRegisteredAtUtc() {
        return prefs.getString(KEY_REGISTERED_AT, null);
    }

    public synchronized boolean isRevoked() {
        return prefs.getBoolean(KEY_REVOKED, false);
    }

    public synchronized void markRegistered(
            @NonNull String normalizedServerUrl,
            @NonNull String ownerKey,
            @NonNull String registeredAtUtc
    ) {
        prefs.edit()
                .putBoolean(KEY_REGISTERED, true)
                .putString(KEY_REGISTERED_SERVER, normalizedServerUrl.trim())
                .putString(KEY_REGISTERED_OWNER, ownerKey.trim())
                .putString(KEY_REGISTERED_AT, registeredAtUtc)
                .putBoolean(KEY_REVOKED, false)
                .apply();
    }

    public synchronized void markRevoked() {
        prefs.edit()
                .putBoolean(KEY_REVOKED, true)
                .apply();
        sessionStore.clear();
    }

    /**
     * Clears previous server registration metadata and encrypted session tokens when migrating to
     * a different PhoneKey relay server, while PRESERVING Android Keystore cryptographic keys
     * and the persistent Android device ID.
     */
    public synchronized void clearServerRegistrationPreserveKeys() {
        sessionStore.clear();
        prefs.edit()
                .putBoolean(KEY_REGISTERED, false)
                .remove(KEY_REGISTERED_SERVER)
                .remove(KEY_REGISTERED_AT)
                .putBoolean(KEY_REVOKED, false)
                .apply();
    }

    /**
     * Permanently deletes Android Keystore keys, clears encrypted sessions, and regenerates a
     * fresh device ID. Requires explicit user confirmation in Settings.
     */
    public synchronized void resetIdentityAndKeys() {
        try {
            keyManager.deleteKey(AndroidKeystoreKeyManager.ALIAS_BIOMETRIC_AUTH);
        } catch (Exception ignored) {
            // Best effort
        }
        try {
            keyManager.deleteKey(AndroidKeystoreKeyManager.ALIAS_DEVICE_IDENTITY);
        } catch (Exception ignored) {
            // Best effort
        }
        sessionStore.clear();
        prefs.edit().clear().apply();
        // Generate new fresh ID immediately so future registration never collides with a revoked ID
        getOrCreateDeviceId();
    }

    @NonNull
    public AndroidKeystoreKeyManager getKeyManager() {
        return keyManager;
    }
}
