package com.nuranova.phonekey.utils;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.biometric.BiometricManager;
import androidx.core.content.pm.PackageInfoCompat;

import com.nuranova.phonekey.BuildConfig;
import com.nuranova.phonekey.R;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

/**
 * Utility helpers for reading non-sensitive device telemetry, application version metadata,
 * timestamp formatting, and building modern biometric enrollment Settings intents.
 */
public final class DeviceUtils {

    private DeviceUtils() {
        // Utility class; prevent instantiation.
    }

    /**
     * Returns a clean manufacturer + model display string without duplicating brand prefixes
     * (for example, {@code "Samsung SM-G990E"}).
     */
    @NonNull
    public static String getDeviceDisplayName() {
        return formatDeviceDisplayName(Build.MANUFACTURER, Build.MODEL);
    }

    /**
     * Pure formatting helper exposed for unit testing across OEM device strings.
     */
    @NonNull
    public static String formatDeviceDisplayName(
            @Nullable String manufacturer,
            @Nullable String model
    ) {
        String cleanManufacturer = manufacturer != null ? manufacturer.trim() : "";
        String cleanModel = model != null ? model.trim() : "";

        if (cleanManufacturer.isEmpty() && cleanModel.isEmpty()) {
            return "Android Device";
        }
        if (cleanManufacturer.isEmpty()) {
            return cleanModel;
        }
        if (cleanModel.isEmpty()) {
            return capitalizeFirstLetter(cleanManufacturer);
        }

        if (cleanModel.toLowerCase(Locale.ROOT)
                .startsWith(cleanManufacturer.toLowerCase(Locale.ROOT))) {
            return capitalizeFirstLetter(cleanModel);
        }

        return capitalizeFirstLetter(cleanManufacturer) + " " + cleanModel;
    }

    /**
     * Returns formatted Android OS release and API level (e.g., {@code "Android 14 (API 34)"}).
     */
    @NonNull
    public static String getAndroidVersionDisplay() {
        String release = Build.VERSION.RELEASE != null ? Build.VERSION.RELEASE : "Unknown";
        return "Android " + release + " (API " + Build.VERSION.SDK_INT + ")";
    }

    /**
     * Returns the Android security patch date string (available on API 23+).
     */
    @NonNull
    public static String getSecurityPatchLevel(@NonNull Context context) {
        String patch = Build.VERSION.SECURITY_PATCH;
        if (patch == null || patch.trim().isEmpty()) {
            return context.getString(R.string.value_not_available);
        }
        return patch.trim();
    }

    /**
     * Returns the formatted application version string (e.g., {@code "PhoneKey v1.0.0 (Build 1)"}).
     */
    @NonNull
    public static String getFormattedAppVersion(@NonNull Context context) {
        String versionName = BuildConfig.VERSION_NAME;
        long versionCode = BuildConfig.VERSION_CODE;

        try {
            PackageInfo packageInfo = getPackageInfoCompat(context);
            if (packageInfo.versionName != null && !packageInfo.versionName.trim().isEmpty()) {
                versionName = packageInfo.versionName;
            }
            versionCode = PackageInfoCompat.getLongVersionCode(packageInfo);
        } catch (PackageManager.NameNotFoundException ignored) {
            // Fall back safely to BuildConfig values.
        }

        return context.getString(R.string.version_format, versionName, versionCode);
    }

    /**
     * Formats an epoch millisecond timestamp in local 24-hour clock format ({@code HH:mm:ss}).
     */
    @NonNull
    public static String formatTimestamp(long epochMillis) {
        SimpleDateFormat formatter = new SimpleDateFormat("HH:mm:ss", Locale.getDefault());
        return formatter.format(new Date(epochMillis));
    }

    /**
     * Builds the recommended Android Settings intent for enrolling a strong biometric fingerprint.
     *
     * <p>Uses {@link Settings#ACTION_BIOMETRIC_ENROLL} on Android 11+ (API 30+), falling back to
     * {@link Settings#ACTION_SECURITY_SETTINGS} on older versions without deprecated APIs.
     */
    @NonNull
    public static Intent buildBiometricEnrollmentIntent() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Intent enrollIntent = new Intent(Settings.ACTION_BIOMETRIC_ENROLL);
            enrollIntent.putExtra(
                    Settings.EXTRA_BIOMETRIC_AUTHENTICATORS_ALLOWED,
                    BiometricManager.Authenticators.BIOMETRIC_STRONG
            );
            return enrollIntent;
        }
        return new Intent(Settings.ACTION_SECURITY_SETTINGS);
    }

    /**
     * Fallback security settings intent used if a device OEM does not resolve
     * {@link Settings#ACTION_BIOMETRIC_ENROLL}.
     */
    @NonNull
    public static Intent buildSecuritySettingsFallbackIntent() {
        return new Intent(Settings.ACTION_SECURITY_SETTINGS);
    }

    @SuppressWarnings("deprecation")
    @NonNull
    private static PackageInfo getPackageInfoCompat(@NonNull Context context)
            throws PackageManager.NameNotFoundException {
        PackageManager pm = context.getPackageManager();
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return pm.getPackageInfo(
                    context.getPackageName(),
                    PackageManager.PackageInfoFlags.of(0)
            );
        }
        return pm.getPackageInfo(context.getPackageName(), 0);
    }

    @NonNull
    private static String capitalizeFirstLetter(@NonNull String value) {
        if (value.isEmpty()) {
            return value;
        }
        return value.substring(0, 1).toUpperCase(Locale.ROOT) + value.substring(1);
    }
}
