package com.nuranova.phonekey.network;

import android.app.Notification;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.lifecycle.Observer;

import com.nuranova.phonekey.PhoneKeyApplication;
import com.nuranova.phonekey.model.ConnectionState;
import com.nuranova.phonekey.notifications.PhoneKeyNotificationHelper;

/**
 * User-visible, Android-compliant Foreground Service ({@code dataSync}) that keeps the encrypted
 * PhoneKey WSS relay connection alive when the user explicitly opts in via Settings.
 *
 * <p>Security &amp; Android Policy Compliance:
 * <ul>
 *     <li>Always displays a transparent, user-visible persistent notification with a Disconnect action.</li>
 *     <li>Never bypasses Android biometric policies or triggers background BiometricPrompt dialogs.</li>
 *     <li>Never uses third-party push relays (no FCM/Play Services dependency).</li>
 *     <li>Gracefully handles Android 15+ {@code dataSync} runtime timeout callbacks without crashing.</li>
 * </ul>
 */
public final class PhoneKeyRelayService extends Service {

    public static final String ACTION_START = "com.nuranova.phonekey.action.START_RELAY";
    public static final String ACTION_DISCONNECT = "com.nuranova.phonekey.action.DISCONNECT_RELAY";

    private PhoneKeyConnectionManager connectionManager;
    private PhoneKeyNotificationHelper notificationHelper;
    private final Observer<PhoneKeyConnectionManager.ConnectionSnapshot> snapshotObserver =
            snapshot -> {
                if (snapshot == null) {
                    return;
                }
                if (snapshot.state == ConnectionState.MANUALLY_DISCONNECTED
                        || snapshot.state == ConnectionState.DEVICE_REVOKED
                        || snapshot.state == ConnectionState.CERTIFICATE_TRUST_FAILED
                        || snapshot.state == ConnectionState.AUTHENTICATION_FAILED
                        || snapshot.state == ConnectionState.NOT_CONFIGURED) {
                    stopSelf();
                    return;
                }
                String title = snapshot.webSocketAuthenticated
                        ? "PhoneKey Relay Active (Encrypted WSS)"
                        : "PhoneKey Relay: " + snapshot.state.getDisplayLabel();
                String detail = snapshot.serverBaseUrl != null && !snapshot.serverBaseUrl.isEmpty()
                        ? snapshot.serverBaseUrl + " • " + snapshot.reconnectionStatus
                        : snapshot.statusMessage;
                notificationHelper.updateRelayServiceNotification(title, detail);
            };

    public static void startIfPermitted(@NonNull Context context) {
        Intent intent = new Intent(context.getApplicationContext(), PhoneKeyRelayService.class);
        intent.setAction(ACTION_START);
        try {
            ContextCompat.startForegroundService(context.getApplicationContext(), intent);
        } catch (Exception ignored) {
            // Android 12+ background FGS start restriction or OEM policy: gracefully remain foreground-only
        }
    }

    public static void stop(@NonNull Context context) {
        Intent intent = new Intent(context.getApplicationContext(), PhoneKeyRelayService.class);
        try {
            context.getApplicationContext().stopService(intent);
        } catch (Exception ignored) {
            // Safe no-op
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        PhoneKeyApplication app = (PhoneKeyApplication) getApplication();
        connectionManager = app.getConnectionManager();
        notificationHelper = new PhoneKeyNotificationHelper(this);
        connectionManager.getConnectionState().observeForever(snapshotObserver);
    }

    @Override
    public int onStartCommand(@Nullable Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        if (ACTION_DISCONNECT.equals(action)) {
            connectionManager.disconnect();
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return START_NOT_STICKY;
        }

        PhoneKeyConnectionManager.ConnectionSnapshot snap = connectionManager.getCurrentConnectionSnapshot();
        String title = snap.webSocketAuthenticated
                ? "PhoneKey Relay Active (Encrypted WSS)"
                : "PhoneKey Relay: " + snap.state.getDisplayLabel();
        String detail = snap.serverBaseUrl != null && !snap.serverBaseUrl.isEmpty()
                ? snap.serverBaseUrl + " • " + snap.reconnectionStatus
                : "Encrypted remote authentication relay";
        Notification notification = notificationHelper.buildRelayServiceNotification(title, detail);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                    PhoneKeyNotificationHelper.NOTIFICATION_ID_RELAY_SERVICE,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            );
        } else {
            startForeground(PhoneKeyNotificationHelper.NOTIFICATION_ID_RELAY_SERVICE, notification);
        }

        connectionManager.ensureAutoConnectIfEligible("Foreground relay service started", false);
        return START_NOT_STICKY;
    }

    @Override
    public void onTimeout(int startId, int fgsType) {
        // Android 15+ enforces a bounded runtime budget for dataSync foreground services (6h/24h window).
        // Stop foreground service cleanly without crashing; user can reconnect from the PhoneKey app.
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf(startId);
    }

    @Override
    public void onDestroy() {
        if (connectionManager != null) {
            connectionManager.getConnectionState().removeObserver(snapshotObserver);
        }
        super.onDestroy();
    }

    @Nullable
    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
