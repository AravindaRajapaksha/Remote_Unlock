package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;

/**
 * Unauthenticated local network discovery hint found on the same Wi-Fi LAN.
 * Security invariant: Discovery NEVER establishes trust. Android MUST verify the explicitly
 * pinned server TLS certificate/SPKI before sending session tokens or authentication frames.
 */
public final class DiscoveredLocalServer {

    private final String serverId;
    private final String computerName;
    private final String lanIp;
    private final int port;
    private final String httpsBaseUrl;
    private final String spkiPinPrefix;
    private final String discoverySource;
    private final boolean trustedPinned;
    private final boolean ipChangedFromPinned;

    public DiscoveredLocalServer(
            @NonNull String serverId,
            @NonNull String computerName,
            @NonNull String lanIp,
            int port,
            @NonNull String httpsBaseUrl,
            @NonNull String spkiPinPrefix,
            @NonNull String discoverySource,
            boolean trustedPinned,
            boolean ipChangedFromPinned
    ) {
        this.serverId = serverId;
        this.computerName = computerName;
        this.lanIp = lanIp;
        this.port = port;
        this.httpsBaseUrl = httpsBaseUrl;
        this.spkiPinPrefix = spkiPinPrefix;
        this.discoverySource = discoverySource;
        this.trustedPinned = trustedPinned;
        this.ipChangedFromPinned = ipChangedFromPinned;
    }

    @NonNull public String getServerId() { return serverId; }
    @NonNull public String getComputerName() { return computerName; }
    @NonNull public String getLanIp() { return lanIp; }
    public int getPort() { return port; }
    @NonNull public String getHttpsBaseUrl() { return httpsBaseUrl; }
    @NonNull public String getSpkiPinPrefix() { return spkiPinPrefix; }
    @NonNull public String getDiscoverySource() { return discoverySource; }
    public boolean isTrustedPinned() { return trustedPinned; }
    public boolean isIpChangedFromPinned() { return ipChangedFromPinned; }
}
