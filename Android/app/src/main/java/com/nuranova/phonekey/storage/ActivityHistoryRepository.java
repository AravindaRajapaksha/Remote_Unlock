package com.nuranova.phonekey.storage;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.model.ActivityLogItem;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Bounded local activity history repository (max 300 non-sensitive records).
 * Never stores fingerprint data, private keys, session tokens, pairing secrets, or passwords.
 */
public final class ActivityHistoryRepository {

    private static final String PREFS_NAME = "phonekey_activity_history";
    private static final String KEY_ITEMS_JSON = "items_json";
    private static final int MAX_ENTRIES = 300;

    @Nullable private final SharedPreferences prefs;
    private final List<ActivityLogItem> inMemoryItems = new ArrayList<>();

    public ActivityHistoryRepository(@NonNull Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    /** Pure-JVM in-memory constructor for automated unit testing. */
    public ActivityHistoryRepository() {
        this.prefs = null;
    }

    @NonNull
    public synchronized List<ActivityLogItem> getAll() {
        if (prefs == null) {
            return new ArrayList<>(inMemoryItems);
        }
        List<ActivityLogItem> items = new ArrayList<>();
        String raw = prefs.getString(KEY_ITEMS_JSON, null);
        if (raw == null || raw.trim().isEmpty()) {
            return items;
        }
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                JSONObject o = arr.getJSONObject(i);
                items.add(new ActivityLogItem(
                        o.optString("id", UUID.randomUUID().toString()),
                        o.optLong("timestampUtcMillis", 0L),
                        ActivityLogItem.Category.valueOf(o.optString("category", "SYSTEM")),
                        ActivityLogItem.Outcome.valueOf(o.optString("outcome", "INFO")),
                        o.optString("title", ""),
                        o.optString("description", ""),
                        o.has("computerName") && !o.isNull("computerName") ? o.optString("computerName") : null
                ));
            }
        } catch (Exception ignored) {
            // Reset cleanly on corrupt storage
        }
        return items;
    }

    @NonNull
    public synchronized ActivityLogItem record(
            @NonNull ActivityLogItem.Category category,
            @NonNull ActivityLogItem.Outcome outcome,
            @NonNull String title,
            @NonNull String description,
            @Nullable String computerName
    ) {
        ActivityLogItem item = new ActivityLogItem(
                UUID.randomUUID().toString(),
                System.currentTimeMillis(),
                category,
                outcome,
                title,
                sanitizeNoSecrets(description),
                computerName
        );
        List<ActivityLogItem> all = getAll();
        all.add(0, item);
        while (all.size() > MAX_ENTRIES) {
            all.remove(all.size() - 1);
        }
        persist(all);
        return item;
    }

    public synchronized void clear() {
        if (prefs == null) {
            inMemoryItems.clear();
            return;
        }
        prefs.edit().remove(KEY_ITEMS_JSON).apply();
    }

    private void persist(@NonNull List<ActivityLogItem> items) {
        if (prefs == null) {
            inMemoryItems.clear();
            inMemoryItems.addAll(items);
            return;
        }
        try {
            JSONArray arr = new JSONArray();
            for (ActivityLogItem item : items) {
                JSONObject o = new JSONObject();
                o.put("id", item.getId());
                o.put("timestampUtcMillis", item.getTimestampUtcMillis());
                o.put("category", item.getCategory().name());
                o.put("outcome", item.getOutcome().name());
                o.put("title", item.getTitle());
                o.put("description", item.getDescription());
                o.put("computerName", item.getComputerName());
                arr.put(o);
            }
            prefs.edit().putString(KEY_ITEMS_JSON, arr.toString()).apply();
        } catch (Exception ignored) {
            // Non-fatal
        }
    }

    @NonNull
    public static String sanitizeNoSecrets(@NonNull String raw) {
        return raw.replaceAll("pks_[A-Za-z0-9_-]+", "[REDACTED_SESSION]")
                .replaceAll("psec_[A-Za-z0-9_-]+", "[REDACTED_PAIRING_SECRET]")
                .replaceAll("pke_[A-Za-z0-9_-]+", "[REDACTED_ENROLLMENT_TOKEN]")
                .replaceAll("pkd_[A-Za-z0-9_-]+", "[REDACTED_DIAG_TOKEN]")
                .replaceAll("(?i)(Bearer\\s+)[A-Za-z0-9._~+/=-]+", "$1[REDACTED]")
                .replaceAll("(?i)(X-PhoneKey-Enrollment-Token\\s*[:=]\\s*)\\S+", "$1[REDACTED]");
    }
}
