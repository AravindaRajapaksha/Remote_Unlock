package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.Locale;

/**
 * Explicit PhoneKey network deployment mode (Phase 08A).
 * Controls transport security rules and whether pinned local LAN server certificates are permitted.
 */
public enum ConnectionProfile {
    USB_DEVELOPMENT("usb_development", "USB Development Mode (ADB Loopback)"),
    LOCAL_WIFI("local_wifi", "Local Wi-Fi Mode (Self-Hosted LAN HTTPS/WSS)"),
    PUBLIC_INTERNET("public_internet", "Public Internet Mode (HTTPS/WSS · OS CA)");

    private final String wireName;
    private final String displayLabel;

    ConnectionProfile(@NonNull String wireName, @NonNull String displayLabel) {
        this.wireName = wireName;
        this.displayLabel = displayLabel;
    }

    @NonNull
    public String getWireName() {
        return wireName;
    }

    @NonNull
    public String getDisplayLabel() {
        return displayLabel;
    }

    @NonNull
    public static ConnectionProfile fromWireName(@Nullable String raw, @NonNull ConnectionProfile fallback) {
        if (raw == null || raw.trim().isEmpty()) {
            return fallback;
        }
        String normalized = raw.trim().toLowerCase(Locale.US);
        for (ConnectionProfile p : values()) {
            if (p.wireName.equals(normalized) || p.name().toLowerCase(Locale.US).equals(normalized)) {
                return p;
            }
        }
        return fallback;
    }
}
