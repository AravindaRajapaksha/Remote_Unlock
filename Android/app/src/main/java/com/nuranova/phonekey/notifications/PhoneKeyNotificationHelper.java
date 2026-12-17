package com.nuranova.phonekey.notifications;

import android.Manifest;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.core.app.NotificationCompat;
import androidx.core.app.NotificationManagerCompat;
import androidx.core.content.ContextCompat;

import com.nuranova.phonekey.MainActivity;
import com.nuranova.phonekey.R;

/**
 * Posts user-visible notifications when an authentication challenge arrives while the app is not
 * in the foreground so the user can open PhoneKey and explicitly authenticate with BiometricPrompt.
 * Never forces biometric prompts from a background context.
 */
public final class PhoneKeyNotificationHelper {

    public static final String CHANNEL_AUTH_REQUESTS = "phonekey_auth_requests";
    public static final String EXTRA_NAVIGATE_TAB = "extra_navigate_tab";
    private static final int NOTIFICATION_ID_AUTH = 5001;

    private final Context appContext;

    public PhoneKeyNotificationHelper(@NonNull Context context) {
        this.appContext = context.getApplicationContext();
        ensureChannels();
    }

    public void ensureChannels() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_AUTH_REQUESTS,
                    "PhoneKey Authentication Requests",
                    NotificationManager.IMPORTANCE_HIGH
            );
            channel.setDescription("Alerts when a paired Windows computer sends a fresh cryptographic challenge for fingerprint approval.");
            NotificationManager nm = appContext.getSystemService(NotificationManager.class);
            if (nm != null) {
                nm.createNotificationChannel(channel);
            }
        }
    }

    public void notifyIncomingChallenge(@NonNull String computerName, @NonNull String purpose) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
                && ContextCompat.checkSelfPermission(appContext, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED) {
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
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .setContentIntent(pendingIntent);

        try {
            NotificationManagerCompat.from(appContext).notify(NOTIFICATION_ID_AUTH, builder.build());
        } catch (SecurityException ignored) {
            // Permission revoked concurrently
        }
    }

    public void cancelAuthNotification() {
        NotificationManagerCompat.from(appContext).cancel(NOTIFICATION_ID_AUTH);
    }
}
