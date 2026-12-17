package com.nuranova.phonekey.protocol;

import androidx.annotation.NonNull;

import com.nuranova.phonekey.model.PairingQrData;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.regex.Pattern;

/**
 * Strictly validates short-lived QR pairing JSON payloads produced by PhoneKey Windows
 * (sourced from {@code POST /api/v1/pairing/sessions}).
 *
 * <p>Rejects malformed JSON, oversized payloads, unsupported protocol versions, missing/invalid
 * fields, weak pairing secrets, invalid SHA-256 fingerprints, and expired sessions.
 */
public final class PairingQrParser {

    private static final int MAX_QR_PAYLOAD_BYTES = 2048;
    private static final Pattern SAFE_ID_PATTERN = Pattern.compile("^[a-zA-Z0-9._:-]{3,128}$");
    private static final Pattern FINGERPRINT_PATTERN = Pattern.compile("^([0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2}$");

    private PairingQrParser() {}

    @NonNull
    public static PairingQrData parseAndValidate(@NonNull String rawQrContent, long nowUtcMillis) {
        String trimmed = rawQrContent.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("QR code payload was empty.");
        }
        if (trimmed.length() > MAX_QR_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("QR code payload exceeds safe size limit.");
        }

        JSONObject json;
        try {
            json = new JSONObject(trimmed);
        } catch (JSONException e) {
            throw new IllegalArgumentException("QR code is not a valid PhoneKey JSON pairing payload.", e);
        }

        // Security check: refuse QR codes that unexpectedly include private keys or session tokens
        if (json.has("privateKey") || json.has("sessionToken")) {
            throw new IllegalArgumentException("Rejected unsafe QR payload containing prohibited credential fields.");
        }

        int protocolVersion = json.optInt("protocolVersion", -1);
        if (protocolVersion != ProtocolConstants.CURRENT_PROTOCOL_VERSION) {
            throw new IllegalArgumentException("Unsupported pairing QR protocol version: " + protocolVersion);
        }

        String pairingId = requireSafeId(json, "pairingId");
        String pairingSecret = requireNonBlank(json, "pairingSecret", 16, 256);
        String windowsDeviceId = requireSafeId(json, "windowsDeviceId");
        String windowsDisplayName = requireNonBlank(json, "windowsDisplayName", 1, 128);
        String windowsFingerprint = requireNonBlank(json, "windowsPublicKeyFingerprint", 32, 128);
        String expiresAtIso = requireNonBlank(json, "expiresAtUtc", 10, 64);

        if (!FINGERPRINT_PATTERN.matcher(windowsFingerprint).matches()) {
            throw new IllegalArgumentException("QR code contains an invalid Windows public-key SHA-256 fingerprint format.");
        }

        long expiresAtMillis = IsoTimestampParser.parseToEpochMillis(expiresAtIso);
        if (nowUtcMillis >= expiresAtMillis) {
            throw new IllegalArgumentException("Pairing QR session has already expired. Generate a fresh QR code on Windows.");
        }

        return new PairingQrData(
                protocolVersion,
                pairingId,
                pairingSecret,
                windowsDeviceId,
                windowsDisplayName,
                windowsFingerprint.toUpperCase(java.util.Locale.US),
                expiresAtIso,
                expiresAtMillis
        );
    }

    private static String requireSafeId(JSONObject json, String key) {
        String value = json.optString(key, "").trim();
        if (!SAFE_ID_PATTERN.matcher(value).matches()) {
            throw new IllegalArgumentException("Missing or invalid pairing field '" + key + "'.");
        }
        return value;
    }

    private static String requireNonBlank(JSONObject json, String key, int minLen, int maxLen) {
        String value = json.optString(key, "").trim();
        if (value.length() < minLen || value.length() > maxLen) {
            throw new IllegalArgumentException("Missing or out-of-bounds pairing field '" + key + "'.");
        }
        return value;
    }
}
