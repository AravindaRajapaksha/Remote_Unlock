package com.nuranova.phonekey.storage;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.model.PairedComputer;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/**
 * Local store of user-approved, paired Windows computers and their pinned SHA-256 public-key
 * fingerprints. Refuses silent key substitution if an already-pinned computer device ID presents
 * a different public-key fingerprint.
 */
public final class TrustedComputerStore {

    private static final String PREFS_NAME = "phonekey_trusted_computers";
    private static final String KEY_COMPUTERS_JSON = "computers_json";
    private static final String KEY_SELECTED_ID = "selected_computer_id";

    @Nullable private final SharedPreferences prefs;
    private final List<PairedComputer> inMemoryComputers = new ArrayList<>();
    @Nullable private String inMemorySelectedId;

    public TrustedComputerStore(@NonNull Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    /** Pure-JVM in-memory constructor for automated unit testing. */
    public TrustedComputerStore() {
        this.prefs = null;
    }

    @NonNull
    public synchronized List<PairedComputer> getAll() {
        if (prefs == null) {
            return new ArrayList<>(inMemoryComputers);
        }
        List<PairedComputer> result = new ArrayList<>();
        String raw = prefs.getString(KEY_COMPUTERS_JSON, null);
        if (raw == null || raw.trim().isEmpty()) {
            return result;
        }
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                result.add(new PairedComputer(
                        o.getString("deviceId"),
                        o.getString("displayName"),
                        o.getString("publicKeyFingerprint"),
                        o.optBoolean("enabled", true),
                        o.optBoolean("revoked", false),
                        false,
                        true,
                        o.has("lastSeenAtUtc") && !o.isNull("lastSeenAtUtc") ? o.optString("lastSeenAtUtc") : null,
                        o.optString("pairedAtUtc", "")
                ));
            }
        } catch (Exception ignored) {
            // Fail closed on corrupted store
        }
        return result;
    }

    @Nullable
    public synchronized PairedComputer getById(@NonNull String deviceId) {
        for (PairedComputer pc : getAll()) {
            if (pc.getDeviceId().equals(deviceId)) {
                return pc;
            }
        }
        return null;
    }

    /**
     * Pins an explicitly approved Windows computer locally.
     *
     * @throws SecurityException if the same Windows device ID is already pinned with a DIFFERENT
     *                           public-key fingerprint (blocks silent key substitution).
     */
    public synchronized void pinApprovedComputer(@NonNull PairedComputer computer) {
        List<PairedComputer> list = getAll();
        for (int i = 0; i < list.size(); i++) {
            PairedComputer existing = list.get(i);
            if (existing.getDeviceId().equals(computer.getDeviceId())) {
                if (!existing.getPublicKeyFingerprint().equalsIgnoreCase(computer.getPublicKeyFingerprint())) {
                    throw new SecurityException(
                            "Blocked silent public-key replacement for Windows computer '"
                                    + computer.getDeviceId()
                                    + "'. Remove the existing pairing explicitly before re-pairing."
                    );
                }
                list.set(i, computer);
                persist(list);
                return;
            }
        }
        list.add(computer);
        persist(list);
        if (getSelectedComputerId() == null) {
            setSelectedComputerId(computer.getDeviceId());
        }
    }

    public synchronized void updateDisplayName(@NonNull String deviceId, @NonNull String newName) {
        List<PairedComputer> list = getAll();
        for (int i = 0; i < list.size(); i++) {
            if (list.get(i).getDeviceId().equals(deviceId)) {
                list.set(i, list.get(i).withName(newName));
                persist(list);
                return;
            }
        }
    }

    public synchronized void remove(@NonNull String deviceId) {
        List<PairedComputer> list = getAll();
        List<PairedComputer> kept = new ArrayList<>();
        for (PairedComputer pc : list) {
            if (!pc.getDeviceId().equals(deviceId)) {
                kept.add(pc);
            }
        }
        persist(kept);
        if (deviceId.equals(getSelectedComputerId())) {
            setSelectedComputerId(kept.isEmpty() ? null : kept.get(0).getDeviceId());
        }
    }

    public synchronized void clearAll() {
        if (prefs == null) {
            inMemoryComputers.clear();
            inMemorySelectedId = null;
            return;
        }
        prefs.edit().clear().apply();
    }

    @Nullable
    public synchronized String getSelectedComputerId() {
        if (prefs == null) {
            return inMemorySelectedId;
        }
        return prefs.getString(KEY_SELECTED_ID, null);
    }

    public synchronized void setSelectedComputerId(@Nullable String deviceId) {
        if (prefs == null) {
            inMemorySelectedId = deviceId;
            return;
        }
        prefs.edit().putString(KEY_SELECTED_ID, deviceId).apply();
    }

    private void persist(@NonNull List<PairedComputer> list) {
        if (prefs == null) {
            inMemoryComputers.clear();
            inMemoryComputers.addAll(list);
            return;
        }
        try {
            JSONArray arr = new JSONArray();
            for (PairedComputer pc : list) {
                JSONObject o = new JSONObject();
                o.put("deviceId", pc.getDeviceId());
                o.put("displayName", pc.getDisplayName());
                o.put("publicKeyFingerprint", pc.getPublicKeyFingerprint());
                o.put("enabled", pc.isEnabled());
                o.put("revoked", pc.isRevoked());
                o.put("lastSeenAtUtc", pc.getLastSeenAtUtc());
                o.put("pairedAtUtc", pc.getPairedAtUtc());
                arr.put(o);
            }
            prefs.edit().putString(KEY_COMPUTERS_JSON, arr.toString()).apply();
        } catch (Exception ignored) {
            // Non-fatal
        }
    }
}
