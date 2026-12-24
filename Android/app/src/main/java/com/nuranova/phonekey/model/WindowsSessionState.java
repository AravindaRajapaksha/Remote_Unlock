package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.Locale;

/**
 * Authoritative Windows interactive session lock state reported by the paired Windows
 * PhoneKey service over the authenticated WebSocket relay.
 */
public enum WindowsSessionState {
    LOCKED("Locked"),
    UNLOCKED("Unlocked"),
    DISCONNECTED("Disconnected"),
    UNKNOWN("Unknown");

    private final String displayLabel;

    WindowsSessionState(@NonNull String displayLabel) {
        this.displayLabel = displayLabel;
    }

    @NonNull
    public String getDisplayLabel() {
        return displayLabel;
    }

    @NonNull
    public static WindowsSessionState fromWire(@Nullable String wireValue) {
        if (wireValue == null || wireValue.trim().isEmpty()) {
            return UNKNOWN;
        }
        switch (wireValue.trim().toUpperCase(Locale.US)) {
            case "LOCKED":
                return LOCKED;
            case "UNLOCKED":
                return UNLOCKED;
            case "DISCONNECTED":
                return DISCONNECTED;
            default:
                return UNKNOWN;
        }
    }
}
