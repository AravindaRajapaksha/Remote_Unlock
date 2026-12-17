package com.nuranova.phonekey.model;

import androidx.annotation.NonNull;

/**
 * Signed authentication response transmitted by Android to Windows via the PhoneKey relay.
 */
public final class AuthResponse {

    private final int protocolVersion;
    private final String challengeId;
    private final String smartphoneDeviceId;
    private final String signatureAlgorithm;
    private final String signatureBase64;
    private final String respondedAtUtcIso;

    public AuthResponse(
            int protocolVersion,
            @NonNull String challengeId,
            @NonNull String smartphoneDeviceId,
            @NonNull String signatureAlgorithm,
            @NonNull String signatureBase64,
            @NonNull String respondedAtUtcIso
    ) {
        this.protocolVersion = protocolVersion;
        this.challengeId = challengeId;
        this.smartphoneDeviceId = smartphoneDeviceId;
        this.signatureAlgorithm = signatureAlgorithm;
        this.signatureBase64 = signatureBase64;
        this.respondedAtUtcIso = respondedAtUtcIso;
    }

    public int getProtocolVersion() { return protocolVersion; }
    @NonNull public String getChallengeId() { return challengeId; }
    @NonNull public String getSmartphoneDeviceId() { return smartphoneDeviceId; }
    @NonNull public String getSignatureAlgorithm() { return signatureAlgorithm; }
    @NonNull public String getSignatureBase64() { return signatureBase64; }
    @NonNull public String getRespondedAtUtcIso() { return respondedAtUtcIso; }
}
