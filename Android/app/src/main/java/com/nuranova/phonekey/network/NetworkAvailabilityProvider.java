package com.nuranova.phonekey.network;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.protocol.ServerUrlPolicy;

import javax.net.SocketFactory;

/**
 * Abstraction over Android network availability monitoring so {@link PhoneKeyConnectionManager}
 * handles Wi-Fi networks WITH OR WITHOUT public internet access and can be unit-tested
 * deterministically on the JVM.
 */
public interface NetworkAvailabilityProvider {

    interface Listener {
        void onWifiNetworkAvailable(@Nullable SocketFactory wifiSocketFactory, @NonNull String networkId);

        void onWifiNetworkLost(@NonNull String networkId);

        void onDefaultNetworkAvailable(@NonNull String networkId);

        void onDefaultNetworkLost(@NonNull String networkId);
    }

    boolean isWifiConnected();

    boolean isAnyNetworkConnected();

    @Nullable
    SocketFactory getActiveWifiSocketFactory();

    /**
     * Returns the Wi-Fi bound {@link SocketFactory} for non-loopback LAN hosts so Local Wi-Fi Mode
     * succeeds on offline Wi-Fi routers even when mobile data is active, while keeping loopback
     * hosts on the standard local socket path.
     */
    @Nullable
    default SocketFactory getWifiSocketFactoryForHost(@NonNull String host) {
        return ServerUrlPolicy.isLoopbackHost(host) ? null : getActiveWifiSocketFactory();
    }

    void start(@NonNull Listener listener);

    void stop();
}
