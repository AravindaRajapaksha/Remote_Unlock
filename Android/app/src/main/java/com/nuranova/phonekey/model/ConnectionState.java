package com.nuranova.phonekey.model;

/**
 * Exhaustive internet backend connection states for the PhoneKey Android client.
 * Every state reflects genuine backend communication and authentication outcomes.
 */
public enum ConnectionState {
    NOT_CONFIGURED("Not Configured"),
    DISCONNECTED("Disconnected"),
    MANUALLY_DISCONNECTED("Manually Disconnected"),
    WAITING_FOR_NETWORK("Waiting for Network"),
    DISCOVERING_SERVER("Discovering Server"),
    CONNECTING("Connecting"),
    SERVER_UNAVAILABLE("Server Unavailable"),
    SERVER_CONNECTED("Server Connected"),
    REGISTRATION_REQUIRED("Registration Required"),
    REGISTERING("Registering"),
    AUTHENTICATION_REQUIRED("Authentication Required"),
    AUTHENTICATING("Authenticating"),
    CONNECTED_AND_AUTHENTICATED("Connected and Authenticated"),
    RECONNECTING("Reconnecting"),
    SESSION_EXPIRED("Session Expired"),
    AUTHENTICATION_FAILED("Authentication Failed"),
    CERTIFICATE_TRUST_FAILED("Certificate Trust Failed"),
    DEVICE_REVOKED("Device Revoked"),
    CONNECTION_ERROR("Connection Error");

    private final String displayLabel;

    ConnectionState(String displayLabel) {
        this.displayLabel = displayLabel;
    }

    public String getDisplayLabel() {
        return displayLabel;
    }
}
