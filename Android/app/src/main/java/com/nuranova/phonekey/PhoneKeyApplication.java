package com.nuranova.phonekey;

import android.app.Application;

import androidx.annotation.NonNull;

import com.nuranova.phonekey.network.PhoneKeyConnectionManager;
import com.nuranova.phonekey.notifications.PhoneKeyNotificationHelper;
import com.nuranova.phonekey.security.AndroidKeystoreKeyManager;
import com.nuranova.phonekey.security.DeviceIdentityManager;
import com.nuranova.phonekey.security.EncryptedSessionStore;
import com.nuranova.phonekey.storage.ActivityHistoryRepository;
import com.nuranova.phonekey.storage.SettingsRepository;
import com.nuranova.phonekey.storage.TrustedComputerStore;
import com.nuranova.phonekey.storage.TrustedLocalServerStore;

/**
 * Application-scoped composition root owning PhoneKey's singletons cleanly across Activity and
 * Fragment lifecycles.
 */
public final class PhoneKeyApplication extends Application {

    private PhoneKeyConnectionManager connectionManager;

    @Override
    public void onCreate() {
        super.onCreate();
        SettingsRepository settingsRepository = new SettingsRepository(this);
        AndroidKeystoreKeyManager keyManager = new AndroidKeystoreKeyManager(this);
        EncryptedSessionStore sessionStore = new EncryptedSessionStore(this);
        DeviceIdentityManager identityManager = new DeviceIdentityManager(this, keyManager, sessionStore);
        TrustedComputerStore trustedComputerStore = new TrustedComputerStore(this);
        TrustedLocalServerStore trustedLocalServerStore = new TrustedLocalServerStore(this);
        ActivityHistoryRepository activityHistory = new ActivityHistoryRepository(this);
        PhoneKeyNotificationHelper notificationHelper = new PhoneKeyNotificationHelper(this);

        this.connectionManager = new PhoneKeyConnectionManager(
                this,
                settingsRepository,
                identityManager,
                keyManager,
                sessionStore,
                trustedComputerStore,
                trustedLocalServerStore,
                activityHistory,
                notificationHelper
        );
        // Trigger automatic startup / process-recreation connection when eligible
        this.connectionManager.onApplicationStarted();
    }

    @NonNull
    public PhoneKeyConnectionManager getConnectionManager() {
        return connectionManager;
    }
}
