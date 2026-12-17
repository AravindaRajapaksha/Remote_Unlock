package com.nuranova.phonekey.protocol;

import androidx.annotation.NonNull;

import java.text.SimpleDateFormat;
import java.util.Calendar;
import java.util.Date;
import java.util.Locale;
import java.util.TimeZone;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * API 23-compatible strict ISO-8601 UTC timestamp parser and formatter.
 * Supports Node.js (".123Z"), .NET ("O" with up to 7 fractional digits + "+00:00" or "Z"),
 * and integer-second ISO-8601 timestamps with explicit timezone offsets.
 */
public final class IsoTimestampParser {

    private static final Pattern ISO_PATTERN = Pattern.compile(
            "^(\\d{4})-(\\d{2})-(\\d{2})T(\\d{2}):(\\d{2}):(\\d{2})(?:\\.(\\d{1,9}))?(Z|[+-]\\d{2}:\\d{2})$"
    );

    private IsoTimestampParser() {}

    public static long parseToEpochMillis(@NonNull String isoTimestamp) {
        String trimmed = isoTimestamp.trim();
        Matcher m = ISO_PATTERN.matcher(trimmed);
        if (!m.matches()) {
            throw new IllegalArgumentException("Invalid ISO-8601 UTC timestamp: " + isoTimestamp);
        }

        int year = Integer.parseInt(m.group(1));
        int month = Integer.parseInt(m.group(2));
        int day = Integer.parseInt(m.group(3));
        int hour = Integer.parseInt(m.group(4));
        int minute = Integer.parseInt(m.group(5));
        int second = Integer.parseInt(m.group(6));

        int millis = 0;
        String frac = m.group(7);
        if (frac != null && !frac.isEmpty()) {
            String padded = frac.length() >= 3
                    ? frac.substring(0, 3)
                    : (frac + "000").substring(0, 3);
            millis = Integer.parseInt(padded);
        }

        Calendar cal = Calendar.getInstance(TimeZone.getTimeZone("UTC"), Locale.US);
        cal.setLenient(false);
        cal.clear();
        cal.set(year, month - 1, day, hour, minute, second);
        cal.set(Calendar.MILLISECOND, millis);
        long epochMs = cal.getTimeInMillis();

        String offsetStr = m.group(8);
        if (offsetStr != null && !offsetStr.equals("Z")) {
            int sign = offsetStr.charAt(0) == '+' ? 1 : -1;
            int offHours = Integer.parseInt(offsetStr.substring(1, 3));
            int offMins = Integer.parseInt(offsetStr.substring(4, 6));
            long offsetMillis = sign * ((offHours * 60L) + offMins) * 60_000L;
            epochMs -= offsetMillis;
        }

        return epochMs;
    }

    @NonNull
    public static String formatUtcIso(long epochMillis) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US);
        sdf.setTimeZone(TimeZone.getTimeZone("UTC"));
        return sdf.format(new Date(epochMillis));
    }

    @NonNull
    public static String formatLocalShort(long epochMillis) {
        SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault());
        return sdf.format(new Date(epochMillis));
    }
}
