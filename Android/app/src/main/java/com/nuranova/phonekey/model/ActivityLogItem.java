package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

/**
 * Non-sensitive audit trail record for Android PhoneKey activity history.
 * Never records fingerprints, private keys, session tokens, pairing secrets, or passwords.
 */
public final class ActivityLogItem {

    public enum Category {
        SYSTEM,
        INTERNET,
        PAIRING,
        AUTHENTICATION,
        SECURITY,
        BIOMETRIC
    }

    public enum Outcome {
        INFO,
        SUCCESS,
        WARNING,
        FAILURE
    }

    private final String id;
    private final long timestampUtcMillis;
    private final Category category;
    private final Outcome outcome;
    private final String title;
    private final String description;
    @Nullable
    private final String computerName;

    public ActivityLogItem(
            @NonNull String id,
            long timestampUtcMillis,
            @NonNull Category category,
            @NonNull Outcome outcome,
            @NonNull String title,
            @NonNull String description,
            @Nullable String computerName
    ) {
        this.id = id;
        this.timestampUtcMillis = timestampUtcMillis;
        this.category = category;
        this.outcome = outcome;
        this.title = title;
        this.description = description;
        this.computerName = computerName;
    }

    @NonNull public String getId() { return id; }
    public long getTimestampUtcMillis() { return timestampUtcMillis; }
    @NonNull public Category getCategory() { return category; }
    @NonNull public Outcome getOutcome() { return outcome; }
    @NonNull public String getTitle() { return title; }
    @NonNull public String getDescription() { return description; }
    @Nullable public String getComputerName() { return computerName; }
}
