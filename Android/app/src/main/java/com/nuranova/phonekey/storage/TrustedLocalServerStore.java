package com.nuranova.phonekey.storage;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.model.TrustedLocalServerIdentity;

/**
 * Persists the user's explicitly enrolled Local Wi-Fi server TLS pin (public certificate
 * SHA-256 and SPKI SHA-256 only — NEVER private keys or session secrets).
 *
 * <p>Security invariant: Refuses silent replacement of an already-pinned server identity.
 * Replacing a trusted local server requires explicit user confirmation via
 * {@link #replaceWithExplicitUserApproval(TrustedLocalServerIdentity)}.</p>
 */
public final class TrustedLocalServerStore {

    private static final String PREFS_NAME = "phonekey_trusted_local_server";
    private static final String KEY_SERVER_ID = "server_id";
    private static final String KEY_DISPLAY_NAME = "display_name";
    private static final String KEY_CERT_FP = "cert_fp_sha256";
    private static final String KEY_SPKI_PIN = "spki_pin_sha256";
    private static final String KEY_BASE_URL = "last_known_base_url";
    private static final String KEY_NOT_AFTER = "cert_not_after_utc";
    private static final String KEY_ENROLLED_AT = "enrolled_at_utc_ms";
    private static final String KEY_OWNER_KEY = "owner_key";

    @Nullable private final SharedPreferences prefs;
    @Nullable private TrustedLocalServerIdentity inMemoryValue;

    public TrustedLocalServerStore(@NonNull Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    /** Pure-JVM in-memory constructor for unit testing. */
    public TrustedLocalServerStore() {
        this.prefs = null;
    }

    @Nullable
    public synchronized TrustedLocalServerIdentity load() {
        if (prefs == null) {
            return inMemoryValue;
        }
        String serverId = prefs.getString(KEY_SERVER_ID, null);
        String spkiPin = prefs.getString(KEY_SPKI_PIN, null);
        String certFp = prefs.getString(KEY_CERT_FP, null);
        String baseUrl = prefs.getString(KEY_BASE_URL, null);
        if (serverId == null || serverId.trim().isEmpty()
                || spkiPin == null || spkiPin.trim().isEmpty()
                || baseUrl == null || baseUrl.trim().isEmpty()) {
            return null;
        }
        String displayName = prefs.getString(KEY_DISPLAY_NAME, serverId);
        String notAfter = prefs.getString(KEY_NOT_AFTER, null);
        long enrolledAt = prefs.getLong(KEY_ENROLLED_AT, 0L);
        String ownerKey = prefs.getString(KEY_OWNER_KEY, null);
        return new TrustedLocalServerIdentity(
                serverId,
                displayName != null ? displayName : serverId,
                certFp != null ? certFp : "",
                spkiPin,
                baseUrl,
                notAfter,
                enrolledAt,
                ownerKey
        );
    }

    /**
     * Enrolls an initial local server identity, or updates metadata (such as a DHCP IP change)
     * when the ECDSA P-256 SPKI pin is IDENTICAL.
     *
     * @throws SecurityException if an existing trusted local server has a DIFFERENT SPKI pin
     *                           (blocks silent server certificate replacement).
     */
    public synchronized void enrollInitialOrSameServer(@NonNull TrustedLocalServerIdentity next) {
        TrustedLocalServerIdentity existing = load();
        if (existing != null && !existing.getSpkiPinSha256().equalsIgnoreCase(next.getSpkiPinSha256())) {
            throw new SecurityException(
                    "Silent replacement of pinned Local Wi-Fi server certificate is prohibited. "
                            + "Explicit user confirmation is required to replace '"
                            + existing.getDisplayName() + "' (" + existing.getServerId() + ")."
            );
        }
        persist(next);
    }

    /**
     * Replaces an existing pinned Local Wi-Fi server identity ONLY after the user has reviewed
     * the new server's SHA-256 fingerprint and explicitly approved replacement.
     */
    public synchronized void replaceWithExplicitUserApproval(@NonNull TrustedLocalServerIdentity next) {
        persist(next);
    }

    /**
     * Safely updates the stored LAN base URL after a PC DHCP IP change ONLY when {@code serverId}
     * matches the currently pinned server. Never alters the pinned SPKI hash.
     */
    public synchronized boolean updateLastKnownBaseUrlForPinnedServer(
            @NonNull String serverId,
            @NonNull String newHttpsBaseUrl
    ) {
        TrustedLocalServerIdentity existing = load();
        if (existing == null || !existing.getServerId().equals(serverId)) {
            return false;
        }
        persist(existing.withUpdatedBaseUrl(newHttpsBaseUrl));
        return true;
    }

    public synchronized void clear() {
        if (prefs == null) {
            inMemoryValue = null;
            return;
        }
        prefs.edit().clear().apply();
    }

    private void persist(@NonNull TrustedLocalServerIdentity value) {
        if (prefs == null) {
            inMemoryValue = value;
            return;
        }
        prefs.edit()
                .putString(KEY_SERVER_ID, value.getServerId())
                .putString(KEY_DISPLAY_NAME, value.getDisplayName())
                .putString(KEY_CERT_FP, value.getCertFingerprintSha256())
                .putString(KEY_SPKI_PIN, value.getSpkiPinSha256())
                .putString(KEY_BASE_URL, value.getLastKnownBaseUrl())
                .putString(KEY_NOT_AFTER, value.getCertNotAfterUtc())
                .putLong(KEY_ENROLLED_AT, value.getEnrolledAtUtcMillis())
                .putString(KEY_OWNER_KEY, value.getOwnerKey())
                .apply();
    }
}
