package com.nuranova.phonekey.network;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.LinkedHashMap;
import java.util.Map;

import javax.net.SocketFactory;

/**
 * Production Android {@link ConnectivityManager} monitor supporting BOTH:
 * <ol>
 *     <li>Dedicated Wi-Fi transport tracking ({@code TRANSPORT_WIFI} with
 *         {@code NET_CAPABILITY_INTERNET} and {@code NET_CAPABILITY_VALIDATED} explicitly removed)
 *         so private Local Wi-Fi LANs WITHOUT public internet access are detected and routed
 *         directly via {@link Network#getSocketFactory()}.</li>
 *     <li>Default internet network tracking for Public Internet Mode (Wi-Fi / Mobile Data switching).</li>
 * </ol>
 */
public final class AndroidNetworkMonitor implements NetworkAvailabilityProvider {

    private final Context appContext;
    private final Object lock = new Object();
    private final Map<String, Network> activeWifiNetworks = new LinkedHashMap<>();
    private final Map<String, Network> activeDefaultNetworks = new LinkedHashMap<>();

    @Nullable private Listener listener;
    @Nullable private ConnectivityManager.NetworkCallback wifiCallback;
    @Nullable private ConnectivityManager.NetworkCallback defaultCallback;

    public AndroidNetworkMonitor(@NonNull Context context) {
        this.appContext = context.getApplicationContext();
    }

    @Override
    public boolean isWifiConnected() {
        synchronized (lock) {
            if (!activeWifiNetworks.isEmpty()) {
                return true;
            }
        }
        return queryCurrentWifiNetwork() != null;
    }

    @Override
    public boolean isAnyNetworkConnected() {
        synchronized (lock) {
            if (!activeWifiNetworks.isEmpty() || !activeDefaultNetworks.isEmpty()) {
                return true;
            }
        }
        try {
            ConnectivityManager cm = getConnectivityManager();
            if (cm == null) {
                return true;
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                Network active = cm.getActiveNetwork();
                if (active != null) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(active);
                    if (caps != null && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                            || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                            || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET))) {
                        return true;
                    }
                }
            }
            return queryCurrentWifiNetwork() != null;
        } catch (Exception ignored) {
            return true;
        }
    }

    @Nullable
    @Override
    public SocketFactory getActiveWifiSocketFactory() {
        Network wifi = null;
        synchronized (lock) {
            for (Network n : activeWifiNetworks.values()) {
                wifi = n;
            }
        }
        if (wifi == null) {
            wifi = queryCurrentWifiNetwork();
        }
        if (wifi == null) {
            return null;
        }
        try {
            return wifi.getSocketFactory();
        } catch (Exception ignored) {
            return null;
        }
    }

    @Override
    public void start(@NonNull Listener listener) {
        stop();
        this.listener = listener;

        ConnectivityManager cm = getConnectivityManager();
        if (cm == null) {
            return;
        }

        // Seed existing Wi-Fi network immediately so cold start detects LAN-only Wi-Fi right away
        Network initialWifi = queryCurrentWifiNetwork();
        if (initialWifi != null) {
            synchronized (lock) {
                activeWifiNetworks.put(initialWifi.toString(), initialWifi);
            }
        }

        // 1. Dedicated Wi-Fi callback WITHOUT NET_CAPABILITY_INTERNET / NET_CAPABILITY_VALIDATED
        //    so Wi-Fi LANs without public internet access fire onAvailable/onLost reliably.
        try {
            NetworkRequest.Builder wifiReqBuilder = new NetworkRequest.Builder()
                    .addTransportType(NetworkCapabilities.TRANSPORT_WIFI);
            wifiReqBuilder.removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                wifiReqBuilder.removeCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED);
            }

            ConnectivityManager.NetworkCallback wc = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(@NonNull Network network) {
                    String id = network.toString();
                    synchronized (lock) {
                        activeWifiNetworks.put(id, network);
                    }
                    SocketFactory sf = null;
                    try {
                        sf = network.getSocketFactory();
                    } catch (Exception ignored) {
                        // Fall back to default socket factory if unavailable
                    }
                    Listener l = AndroidNetworkMonitor.this.listener;
                    if (l != null) {
                        l.onWifiNetworkAvailable(sf, id);
                    }
                }

                @Override
                public void onLost(@NonNull Network network) {
                    String id = network.toString();
                    boolean allWifiLost;
                    synchronized (lock) {
                        activeWifiNetworks.remove(id);
                        allWifiLost = activeWifiNetworks.isEmpty();
                    }
                    Listener l = AndroidNetworkMonitor.this.listener;
                    if (l != null && allWifiLost) {
                        l.onWifiNetworkLost(id);
                    }
                }
            };
            cm.registerNetworkCallback(wifiReqBuilder.build(), wc);
            this.wifiCallback = wc;
        } catch (Exception ignored) {
            // Safe fallback on restricted OEM or test environments
        }

        // 2. Default internet network callback for Public Internet Mode (Wi-Fi <-> Mobile Data)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            try {
                ConnectivityManager.NetworkCallback dc = new ConnectivityManager.NetworkCallback() {
                    @Override
                    public void onAvailable(@NonNull Network network) {
                        String id = network.toString();
                        synchronized (lock) {
                            activeDefaultNetworks.put(id, network);
                        }
                        Listener l = AndroidNetworkMonitor.this.listener;
                        if (l != null) {
                            l.onDefaultNetworkAvailable(id);
                        }
                    }

                    @Override
                    public void onLost(@NonNull Network network) {
                        String id = network.toString();
                        boolean allLost;
                        synchronized (lock) {
                            activeDefaultNetworks.remove(id);
                            allLost = activeDefaultNetworks.isEmpty();
                        }
                        Listener l = AndroidNetworkMonitor.this.listener;
                        if (l != null && allLost) {
                            l.onDefaultNetworkLost(id);
                        }
                    }
                };
                cm.registerDefaultNetworkCallback(dc);
                this.defaultCallback = dc;
            } catch (Exception ignored) {
                // Safe fallback
            }
        }
    }

    @Override
    public void stop() {
        ConnectivityManager cm = getConnectivityManager();
        if (cm != null) {
            if (wifiCallback != null) {
                try {
                    cm.unregisterNetworkCallback(wifiCallback);
                } catch (Exception ignored) {
                    // Ignore double-unregister
                }
                wifiCallback = null;
            }
            if (defaultCallback != null) {
                try {
                    cm.unregisterNetworkCallback(defaultCallback);
                } catch (Exception ignored) {
                    // Ignore double-unregister
                }
                defaultCallback = null;
            }
        }
        synchronized (lock) {
            activeWifiNetworks.clear();
            activeDefaultNetworks.clear();
        }
        listener = null;
    }

    @Nullable
    private ConnectivityManager getConnectivityManager() {
        try {
            return (ConnectivityManager) appContext.getSystemService(Context.CONNECTIVITY_SERVICE);
        } catch (Exception ignored) {
            return null;
        }
    }

    @Nullable
    @SuppressWarnings("deprecation")
    private Network queryCurrentWifiNetwork() {
        try {
            ConnectivityManager cm = getConnectivityManager();
            if (cm == null) {
                return null;
            }
            Network[] all = cm.getAllNetworks();
            if (all != null) {
                for (Network n : all) {
                    NetworkCapabilities caps = cm.getNetworkCapabilities(n);
                    if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        return n;
                    }
                }
            }
        } catch (Exception ignored) {
            // Safe fallback
        }
        return null;
    }
}
