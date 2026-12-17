package com.nuranova.phonekey.model;

/**
 * All 19 remote authentication workflow states required for PhoneKey Phase 05.
 */
public enum RemoteAuthState {
    IDLE("Idle"),
    SERVER_DISCONNECTED("Server Disconnected"),
    DEVICE_NOT_REGISTERED("Device Not Registered"),
    NO_PAIRED_COMPUTER("No Paired Computer"),
    COMPUTER_OFFLINE("Computer Offline"),
    REQUESTING_AUTHENTICATION("Requesting Authentication"),
    WAITING_FOR_CHALLENGE("Waiting for Challenge"),
    FINGERPRINT_REQUIRED("Fingerprint Required"),
    AUTHENTICATING("Authenticating"),
    FINGERPRINT_REJECTED("Fingerprint Rejected"),
    AUTHENTICATION_CANCELLED("Authentication Cancelled"),
    SIGNING_CHALLENGE("Signing Challenge"),
    SENDING_RESPONSE("Sending Response"),
    WAITING_FOR_WINDOWS_VERIFICATION("Waiting for Windows Verification"),
    AUTHORIZATION_VERIFIED("Authorization Verified"),
    AUTHORIZATION_REJECTED("Authorization Rejected"),
    CHALLENGE_EXPIRED("Challenge Expired"),
    CONNECTION_LOST("Connection Lost"),
    ERROR("Error");

    private final String displayLabel;

    RemoteAuthState(String displayLabel) {
        this.displayLabel = displayLabel;
    }

    public String getDisplayLabel() {
        return displayLabel;
    }
}
