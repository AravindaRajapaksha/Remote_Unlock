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

    @Nullable private final SharedPreferences prefs;
    @Nullable private final AndroidKeystoreKeyManager keyManager;
    private final EncryptedSessionStore sessionStore;

    // Pure-JVM in-memory fields used only by the unit-test constructor
    @Nullable private String inMemoryDeviceId;
    private boolean inMemoryRegistered;
    @Nullable private String inMemoryRegisteredServer;
    @Nullable private String inMemoryRegisteredOwner;
    @Nullable private String inMemoryRegisteredAt;
    private boolean inMemoryRevoked;

    public DeviceIdentityManager(
            @NonNull Context context,
            @NonNull AndroidKeystoreKeyManager keyManager,
            @NonNull EncryptedSessionStore sessionStore
    ) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        this.keyManager = keyManager;
        this.sessionStore = sessionStore;
    }

    /** Pure-JVM in-memory constructor for automated unit testing without Android Keystore. */
    public DeviceIdentityManager(
            @NonNull String fixedDeviceId,
            @Nullable String registeredServerUrl,
            @NonNull String ownerKey,
            boolean revoked,
            @NonNull EncryptedSessionStore sessionStore
    ) {
        this.prefs = null;
        this.keyManager = null;
        this.sessionStore = sessionStore;
        this.inMemoryDeviceId = fixedDeviceId;
        this.inMemoryRegistered = registeredServerUrl != null && !registeredServerUrl.trim().isEmpty();
        this.inMemoryRegisteredServer = this.inMemoryRegistered ? registeredServerUrl.trim() : null;
        this.inMemoryRegisteredOwner = ownerKey;
        this.inMemoryRegisteredAt = "2026-01-01T00:00:00Z";
        this.inMemoryRevoked = revoked;
    }

    @NonNull
    public synchronized String getOrCreateDeviceId() {
        if (prefs == null) {
            if (inMemoryDeviceId == null || inMemoryDeviceId.trim().length() < 8) {
                inMemoryDeviceId = "and_test0001";
            }
            return inMemoryDeviceId;
        }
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
        if (prefs == null) {
            return inMemoryRegistered && !inMemoryRevoked
                    && inMemoryRegisteredServer != null && normalizedServerUrl != null
                    && inMemoryRegisteredServer.equalsIgnoreCase(normalizedServerUrl.trim());
        }
        if (!prefs.getBoolean(KEY_REGISTERED, false) || isRevoked()) {
            return false;
        }
        String savedUrl = prefs.getString(KEY_REGISTERED_SERVER, null);
        return savedUrl != null && normalizedServerUrl != null
                && savedUrl.equalsIgnoreCase(normalizedServerUrl.trim())
                && keyManager != null
                && keyManager.hasSigningKey(AndroidKeystoreKeyManager.ALIAS_BIOMETRIC_AUTH);
    }

    public synchronized boolean isRegisteredAnyServer() {
        if (prefs == null) {
            return inMemoryRegistered && !inMemoryRevoked;
        }
        return prefs.getBoolean(KEY_REGISTERED, false) && !isRevoked();
    }

    @Nullable
    public synchronized String getRegisteredServerUrl() {
        if (prefs == null) {
            return inMemoryRegisteredServer;
        }
        return prefs.getString(KEY_REGISTERED_SERVER, null);
    }

    @Nullable
    public synchronized String getRegisteredOwnerKey() {
        if (prefs == null) {
            return inMemoryRegisteredOwner;
        }
        return prefs.getString(KEY_REGISTERED_OWNER, null);
    }

    @Nullable
    public synchronized String getRegisteredAtUtc() {
        if (prefs == null) {
            return inMemoryRegisteredAt;
        }
        return prefs.getString(KEY_REGISTERED_AT, null);
    }

    public synchronized boolean isRevoked() {
        if (prefs == null) {
            return inMemoryRevoked;
        }
        return prefs.getBoolean(KEY_REVOKED, false);
    }

    public synchronized void markRegistered(
            @NonNull String normalizedServerUrl,
            @NonNull String ownerKey,
            @NonNull String registeredAtUtc
    ) {
        if (prefs == null) {
            inMemoryRegistered = true;
            inMemoryRegisteredServer = normalizedServerUrl.trim();
            inMemoryRegisteredOwner = ownerKey.trim();
            inMemoryRegisteredAt = registeredAtUtc;
            inMemoryRevoked = false;
            return;
        }
        prefs.edit()
                .putBoolean(KEY_REGISTERED, true)
                .putString(KEY_REGISTERED_SERVER, normalizedServerUrl.trim())
                .putString(KEY_REGISTERED_OWNER, ownerKey.trim())
                .putString(KEY_REGISTERED_AT, registeredAtUtc)
                .putBoolean(KEY_REVOKED, false)
                .apply();
    }

    /**
     * Updates the persisted server URL ONLY after Local Wi-Fi rediscovery cryptographically
     * verified the exact same pinned ECDSA P-256 server SPKI at a new DHCP LAN IP.
     */
    public synchronized void updateRegisteredServerUrlForSamePinnedServer(@NonNull String newNormalizedServerUrl) {
        if (prefs == null) {
            if (!inMemoryRegistered || inMemoryRevoked) {
                return;
            }
            inMemoryRegisteredServer = newNormalizedServerUrl.trim();
            return;
        }
        if (!prefs.getBoolean(KEY_REGISTERED, false) || isRevoked()) {
            return;
        }
        prefs.edit()
                .putString(KEY_REGISTERED_SERVER, newNormalizedServerUrl.trim())
                .apply();
    }

    public synchronized void markRevoked() {
        if (prefs == null) {
            inMemoryRevoked = true;
            sessionStore.clear();
            return;
        }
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
        if (prefs == null) {
            inMemoryRegistered = false;
            inMemoryRegisteredServer = null;
            inMemoryRegisteredAt = null;
            inMemoryRevoked = false;
            return;
        }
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
        if (keyManager != null) {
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
        }
        sessionStore.clear();
        if (prefs == null) {
            inMemoryRegistered = false;
            inMemoryRegisteredServer = null;
            inMemoryRegisteredOwner = null;
            inMemoryRegisteredAt = null;
            inMemoryRevoked = false;
            inMemoryDeviceId = null;
            getOrCreateDeviceId();
            return;
        }
        prefs.edit().clear().apply();
        // Generate new fresh ID immediately so future registration never collides with a revoked ID
        getOrCreateDeviceId();
    }

    @NonNull
    public AndroidKeystoreKeyManager getKeyManager() {
        return keyManager;
    }
}
