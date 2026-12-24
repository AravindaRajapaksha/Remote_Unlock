package com.nuranova.phonekey.notifications;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;
import androidx.core.content.ContextCompat;

import com.nuranova.phonekey.MainActivity;
import com.nuranova.phonekey.R;
import com.nuranova.phonekey.network.PhoneKeyRelayService;

/**
 * Posts user-visible notifications for:
 * 1. High-priority incoming authentication challenges when PhoneKey is not in the foreground so the
 *    user can explicitly open the activity and authenticate with BiometricPrompt (never forcing a
 *    background biometric prompt).
 * 2. Low-priority persistent foreground service status notification when the user explicitly opts in
 *    to keeping the WSS relay connected in the background.
 */
public final class PhoneKeyNotificationHelper {

    public static final String CHANNEL_AUTH_REQUESTS = "phonekey_auth_requests";
    public static final String CHANNEL_RELAY_SERVICE = "phonekey_relay_service";
    public static final String EXTRA_NAVIGATE_TAB = "extra_navigate_tab";
    public static final int NOTIFICATION_ID_AUTH = 5001;
    public static final int NOTIFICATION_ID_RELAY_SERVICE = 5002;
    public static final int NOTIFICATION_ID_SESSION_EXPIRED = 5003;

    @Nullable private final Context appContext;
    private volatile int sessionExpiredNotificationsPosted = 0;
    private volatile int incomingChallengeNotificationsPosted = 0;

    public PhoneKeyNotificationHelper(@NonNull Context context) {
        this.appContext = context.getApplicationContext();
        ensureChannels();
    }

    /** Pure-JVM in-memory constructor for unit testing. */
    public PhoneKeyNotificationHelper() {
        this.appContext = null;
    }

    public int getSessionExpiredNotificationsPosted() {
        return sessionExpiredNotificationsPosted;
    }

    public int getIncomingChallengeNotificationsPosted() {
        return incomingChallengeNotificationsPosted;
    }

    public void ensureChannels() {
        if (appContext == null) {
            return;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationManager nm = appContext.getSystemService(NotificationManager.class);
            if (nm == null) {
                return;
            }

            NotificationChannel authChannel = new NotificationChannel(
                    CHANNEL_AUTH_REQUESTS,
                    "PhoneKey Authentication Requests",
                    NotificationManager.IMPORTANCE_HIGH
            );
            authChannel.setDescription(
                    "Alerts when a paired Windows computer sends a fresh cryptographic challenge for fingerprint approval."
            );
            nm.createNotificationChannel(authChannel);

            NotificationChannel relayChannel = new NotificationChannel(
                    CHANNEL_RELAY_SERVICE,
                    "PhoneKey Background Relay",
                    NotificationManager.IMPORTANCE_LOW
            );
            relayChannel.setDescription(
                    "Persistent status notification while the optional PhoneKey encrypted WSS background relay is active."
            );
            relayChannel.setShowBadge(false);
            nm.createNotificationChannel(relayChannel);
        }
    }

    public boolean hasNotificationPermission() {
        if (appContext == null) {
            return true;
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return true;
        }
        return ContextCompat.checkSelfPermission(appContext, Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED;
    }

    public void notifyIncomingChallenge(@NonNull String computerName, @NonNull String purpose) {
        incomingChallengeNotificationsPosted++;
        if (appContext == null || !hasNotificationPermission()) {
            return;
        }

        Intent intent = new Intent(appContext, MainActivity.class);
        intent.putExtra(EXTRA_NAVIGATE_TAB, "auth");
        intent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);

        int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent pendingIntent = PendingIntent.getActivity(appContext, 0, intent, flags);

        NotificationCompat.Builder builder = new NotificationCompat.Builder(appContext, CHANNEL_AUTH_REQUESTS)
                .setSmallIcon(R.drawable.ic_shield_lock)
                .setContentTitle("PhoneKey Authentication Challenge")
                .setContentText("Tap to verify fingerprint for " + computerName + " (" + purpose + ").")
                .setCategory(NotificationCompat.CATEGORY_MESSAGE)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setAutoCancel(true)
                .setContentIntent(pendingIntent);

        try {
            NotificationManagerCompat.from(appContext).notify(NOTIFICATION_ID_AUTH, builder.build());
        } catch (SecurityException ignored) {
            // Permission revoked concurrently
        }
    }

    @NonNull
    public Notification buildRelayServiceNotification(@NonNull String title, @NonNull String detail) {
        int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);

        Intent openIntent = new Intent(appContext, MainActivity.class);
        openIntent.putExtra(EXTRA_NAVIGATE_TAB, "connections");
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent openPending = PendingIntent.getActivity(appContext, 10, openIntent, flags);

        Intent disconnectIntent = new Intent(appContext, PhoneKeyRelayService.class);
        disconnectIntent.setAction(PhoneKeyRelayService.ACTION_DISCONNECT);
        PendingIntent disconnectPending = PendingIntent.getService(appContext, 11, disconnectIntent, flags);

        return new NotificationCompat.Builder(appContext, CHANNEL_RELAY_SERVICE)
                .setSmallIcon(R.drawable.ic_shield_lock)
                .setContentTitle(title)
                .setContentText(detail)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setPriority(NotificationCompat.PRIORITY_LOW)
                .setCategory(NotificationCompat.CATEGORY_SERVICE)
                .setContentIntent(openPending)
                .addAction(0, "Disconnect", disconnectPending)
                .build();
    }

    public void updateRelayServiceNotification(@NonNull String title, @NonNull String detail) {
        if (appContext == null || !hasNotificationPermission()) {
            return;
        }
        try {
            NotificationManagerCompat.from(appContext)
                    .notify(NOTIFICATION_ID_RELAY_SERVICE, buildRelayServiceNotification(title, detail));
        } catch (SecurityException ignored) {
            // Permission revoked concurrently
        }
    }

    public void notifySessionExpired() {
        sessionExpiredNotificationsPosted++;
        if (appContext == null || !hasNotificationPermission()) {
            return;
        }

        Intent intent = new Intent(appContext, MainActivity.class);
        intent.putExtra(EXTRA_NAVIGATE_TAB, "connections");
        intent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);

        int flags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent pendingIntent = PendingIntent.getActivity(appContext, 12, intent, flags);

        NotificationCompat.Builder builder = new NotificationCompat.Builder(appContext, CHANNEL_AUTH_REQUESTS)
                .setSmallIcon(R.drawable.ic_shield_lock)
                .setContentTitle("PhoneKey Session Expired")
                .setContentText("Tap to verify your fingerprint and resume automatic wireless connection.")
                .setCategory(NotificationCompat.CATEGORY_STATUS)
                .setPriority(NotificationCompat.PRIORITY_DEFAULT)
                .setAutoCancel(true)
                .setContentIntent(pendingIntent);

        try {
            NotificationManagerCompat.from(appContext).notify(NOTIFICATION_ID_SESSION_EXPIRED, builder.build());
        } catch (SecurityException ignored) {
            // Permission revoked concurrently
        }
    }

    public void cancelAuthNotification() {
        if (appContext == null) {
            return;
        }
        NotificationManagerCompat.from(appContext).cancel(NOTIFICATION_ID_AUTH);
    }

    public void cancelSessionExpiredNotification() {
        if (appContext == null) {
            return;
        }
        NotificationManagerCompat.from(appContext).cancel(NOTIFICATION_ID_SESSION_EXPIRED);
    }
}
