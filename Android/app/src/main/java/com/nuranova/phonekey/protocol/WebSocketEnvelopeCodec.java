package com.nuranova.phonekey.protocol;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.model.AuthChallenge;
import com.nuranova.phonekey.model.AuthResponse;
import com.nuranova.phonekey.model.ServerHealthStatus;

import org.json.JSONException;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;

/**
 * Fail-closed JSON codec for PhoneKey backend REST health responses and WebSocket envelopes.
 * Enforces {@code protocolVersion == 1}, max 8,192-byte WebSocket message cap, and safe IDs.
 */
public final class WebSocketEnvelopeCodec {

    public static final class ParsedEnvelope {
        private final int protocolVersion;
        private final String correlationId;
        private final String type;
        @Nullable private final String timestampUtc;
        private final JSONObject payload;

        public ParsedEnvelope(
                int protocolVersion,
                @NonNull String correlationId,
                @NonNull String type,
                @Nullable String timestampUtc,
                @NonNull JSONObject payload
        ) {
            this.protocolVersion = protocolVersion;
            this.correlationId = correlationId;
            this.type = type;
            this.timestampUtc = timestampUtc;
            this.payload = payload;
        }

        public int getProtocolVersion() { return protocolVersion; }
        @NonNull public String getCorrelationId() { return correlationId; }
        @NonNull public String getType() { return type; }
        @Nullable public String getTimestampUtc() { return timestampUtc; }
        @NonNull public JSONObject getPayload() { return payload; }
    }

    private WebSocketEnvelopeCodec() {}

    @NonNull
    public static ParsedEnvelope parseIncoming(@NonNull String rawText) {
        if (rawText.isEmpty()) {
            throw new IllegalArgumentException("Incoming WebSocket message was empty.");
        }
        byte[] utf8 = rawText.getBytes(StandardCharsets.UTF_8);
        if (utf8.length > ProtocolConstants.MAX_WS_MESSAGE_BYTES) {
            throw new IllegalArgumentException(
                    "Incoming WebSocket message exceeded maximum size of "
                            + ProtocolConstants.MAX_WS_MESSAGE_BYTES + " bytes."
            );
        }

        JSONObject root;
        try {
            root = new JSONObject(rawText);
        } catch (JSONException e) {
            throw new IllegalArgumentException("Malformed WebSocket JSON envelope.", e);
        }

        if (!root.has("protocolVersion")) {
            throw new IllegalArgumentException("WebSocket envelope missing protocolVersion.");
        }
        int protocolVersion = root.optInt("protocolVersion", -1);
        if (protocolVersion != ProtocolConstants.CURRENT_PROTOCOL_VERSION) {
            throw new IllegalArgumentException("Unsupported WebSocket protocol version: " + protocolVersion);
        }

        String type = root.optString("type", "").trim();
        if (!ProtocolConstants.SUPPORTED_WS_TYPES.contains(type)) {
            throw new IllegalArgumentException("Unsupported WebSocket message type: " + type);
        }

        String correlationId = root.optString("correlationId", "").trim();
        if (correlationId.length() < 3 || correlationId.length() > 128) {
            throw new IllegalArgumentException("WebSocket envelope missing valid correlationId.");
        }

        JSONObject payload = root.optJSONObject("payload");
        if (payload == null) {
            throw new IllegalArgumentException("WebSocket envelope missing JSON object payload.");
        }

        String timestampUtc = root.optString("timestampUtc", null);
        return new ParsedEnvelope(protocolVersion, correlationId, type, timestampUtc, payload);
    }

    @NonNull
    public static String serializeOutgoing(
            @NonNull String type,
            @NonNull String correlationId,
            @NonNull JSONObject payload,
            long nowUtcMillis
    ) {
        try {
            JSONObject envelope = new JSONObject();
            envelope.put("protocolVersion", ProtocolConstants.CURRENT_PROTOCOL_VERSION);
            envelope.put("correlationId", correlationId);
            envelope.put("type", type);
            envelope.put("timestampUtc", IsoTimestampParser.formatUtcIso(nowUtcMillis));
            envelope.put("payload", payload);

            String text = envelope.toString();
            if (text.getBytes(StandardCharsets.UTF_8).length > ProtocolConstants.MAX_WS_MESSAGE_BYTES) {
                throw new IllegalArgumentException("Outgoing WebSocket message exceeded maximum size.");
            }
            return text;
        } catch (JSONException e) {
            throw new IllegalStateException("Failed to serialize outgoing WebSocket envelope.", e);
        }
    }

    @NonNull
    public static AuthChallenge parseAuthChallengePayload(
            @NonNull String correlationId,
            @NonNull JSONObject payload
    ) {
        String authSessionId = payload.optString("authSessionId", "").trim();
        JSONObject ch = payload.optJSONObject("challenge");
        if (authSessionId.isEmpty() || ch == null) {
            throw new IllegalArgumentException("AUTH_CHALLENGE payload missing authSessionId or challenge.");
        }

        int version = ch.optInt("protocolVersion", -1);
        if (version != ProtocolConstants.CURRENT_PROTOCOL_VERSION) {
            throw new IllegalArgumentException("Unsupported challenge protocol version: " + version);
        }

        String challengeId = ch.optString("challengeId", "").trim();
        String nonceBase64 = ch.optString("nonceBase64", "").trim();
        String laptopDeviceId = ch.optString("laptopDeviceId", "").trim();
        String smartphoneDeviceId = ch.optString("smartphoneDeviceId", "").trim();
        String purpose = ch.optString("purpose", "").trim();
        String issuedIso = ch.optString("issuedAtUtc", "").trim();
        String expiresIso = ch.optString("expiresAtUtc", "").trim();

        if (challengeId.isEmpty() || nonceBase64.isEmpty() || laptopDeviceId.isEmpty()
                || smartphoneDeviceId.isEmpty() || purpose.isEmpty()
                || issuedIso.isEmpty() || expiresIso.isEmpty()) {
            throw new IllegalArgumentException("AUTH_CHALLENGE missing required fields.");
        }

        byte[] nonceBytes = Base64Compat.decode(nonceBase64);
        if (nonceBytes.length < ProtocolConstants.MIN_NONCE_BYTES
                || nonceBytes.length > ProtocolConstants.MAX_NONCE_BYTES) {
            throw new IllegalArgumentException("AUTH_CHALLENGE nonce outside safe bounds (32-64 bytes).");
        }

        long issuedMs = IsoTimestampParser.parseToEpochMillis(issuedIso);
        long expiresMs = IsoTimestampParser.parseToEpochMillis(expiresIso);
        if (expiresMs <= issuedMs) {
            throw new IllegalArgumentException("AUTH_CHALLENGE expiresAtUtc must be after issuedAtUtc.");
        }

        return new AuthChallenge(
                authSessionId,
                correlationId,
                version,
                challengeId,
                nonceBase64,
                laptopDeviceId,
                smartphoneDeviceId,
                purpose,
                issuedIso,
                issuedMs,
                expiresIso,
                expiresMs
        );
    }

    @NonNull
    public static JSONObject buildAuthResponsePayload(
            @NonNull String authSessionId,
            @NonNull AuthResponse response
    ) {
        try {
            JSONObject resp = new JSONObject();
            resp.put("protocolVersion", response.getProtocolVersion());
            resp.put("challengeId", response.getChallengeId());
            resp.put("smartphoneDeviceId", response.getSmartphoneDeviceId());
            resp.put("signatureAlgorithm", response.getSignatureAlgorithm());
            resp.put("signatureBase64", response.getSignatureBase64());
            resp.put("respondedAtUtc", response.getRespondedAtUtcIso());

            JSONObject payload = new JSONObject();
            payload.put("authSessionId", authSessionId);
            payload.put("response", resp);
            return payload;
        } catch (JSONException e) {
            throw new IllegalStateException("Failed to build AUTH_RESPONSE JSON payload.", e);
        }
    }

    @NonNull
    public static ServerHealthStatus parseHealthResponse(@NonNull String rawJson) {
        if (rawJson.trim().isEmpty()) {
            throw new IllegalArgumentException("Health response body was empty.");
        }
        try {
            JSONObject json = new JSONObject(rawJson);
            String status = json.optString("status", "").trim();
            String service = json.optString("service", "").trim();
            String version = json.optString("version", "production").trim();
            int protocolVersion = json.optInt("protocolVersion", 0);
            String database = json.optString("database", "").trim();
            String databaseProvider = json.optString("databaseProvider", "protected").trim();
            int activeWs = json.optInt("activeWebSocketConnections", 0);
            boolean unlockAuth = json.optBoolean("windowsUnlockAuthority", false);
            String timestampUtc = json.optString("timestampUtc", "").trim();
            String localServerId = json.has("localServerId") && !json.isNull("localServerId")
                    ? json.optString("localServerId", "").trim()
                    : null;

            if (status.isEmpty() || service.isEmpty() || database.isEmpty()) {
                throw new IllegalArgumentException("Health response missing required status/service/database fields.");
            }
            if (!"phonekey-server".equalsIgnoreCase(service)) {
                throw new IllegalArgumentException("Unexpected backend service identifier: " + service);
            }

            return new ServerHealthStatus(
                    status,
                    service,
                    version,
                    protocolVersion,
                    database,
                    databaseProvider,
                    activeWs,
                    unlockAuth,
                    timestampUtc,
                    localServerId
            );
        } catch (JSONException e) {
            throw new IllegalArgumentException("Malformed backend health JSON response.", e);
        }
    }
}
