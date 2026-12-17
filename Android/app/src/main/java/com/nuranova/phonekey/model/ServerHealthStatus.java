package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;

import com.nuranova.phonekey.protocol.ProtocolConstants;

/**
 * Strongly typed representation of GET /api/v1/health response from the PhoneKey backend.
 */
public final class ServerHealthStatus {

    private final String status;
    private final String service;
    private final String version;
    private final int protocolVersion;
    private final String database;
    private final String databaseProvider;
    private final int activeWebSocketConnections;
    private final boolean windowsUnlockAuthority;
    private final String timestampUtc;

    public ServerHealthStatus(
            @NonNull String status,
            @NonNull String service,
            @NonNull String version,
            int protocolVersion,
            @NonNull String database,
            @NonNull String databaseProvider,
            int activeWebSocketConnections,
            boolean windowsUnlockAuthority,
            @NonNull String timestampUtc
    ) {
        this.status = status;
        this.service = service;
        this.version = version;
        this.protocolVersion = protocolVersion;
        this.database = database;
        this.databaseProvider = databaseProvider;
        this.activeWebSocketConnections = activeWebSocketConnections;
        this.windowsUnlockAuthority = windowsUnlockAuthority;
        this.timestampUtc = timestampUtc;
    }

    @NonNull public String getStatus() { return status; }
    @NonNull public String getService() { return service; }
    @NonNull public String getVersion() { return version; }
    public int getProtocolVersion() { return protocolVersion; }
    @NonNull public String getDatabase() { return database; }
    @NonNull public String getDatabaseProvider() { return databaseProvider; }
    public int getActiveWebSocketConnections() { return activeWebSocketConnections; }
    public boolean isWindowsUnlockAuthority() { return windowsUnlockAuthority; }
    @NonNull public String getTimestampUtc() { return timestampUtc; }

    public boolean isHealthy() {
        return "ok".equalsIgnoreCase(status)
                && "phonekey-server".equalsIgnoreCase(service)
                && "connected".equalsIgnoreCase(database);
    }

    public boolean isProtocolCompatible() {
        return protocolVersion == ProtocolConstants.CURRENT_PROTOCOL_VERSION;
    }
}
