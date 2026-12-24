package com.nuranova.phonekey.protocol;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Protocol constants aligned byte-for-byte with:
 * - Server/src/models/protocol.ts
 * - Windows/src/PhoneKey.Core/Protocol/PhoneKeyProtocolConstants.cs
 */
public final class ProtocolConstants {

    private ProtocolConstants() {}

    public static final int CURRENT_PROTOCOL_VERSION = 1;
    public static final String SUPPORTED_PUBLIC_KEY_ALGORITHM = "EC-P256";
    public static final String SUPPORTED_PUBLIC_KEY_FORMAT = "X.509-SPKI-DER";
    public static final String SUPPORTED_SIGNATURE_ALGORITHM = "ECDSA-P256-SHA256-DER";

    public static final String CHALLENGE_DOMAIN_SEPARATOR = "PHONEKEY-AUTH-CHALLENGE-V1";
    public static final String POP_REGISTER_DOMAIN = "PHONEKEY-DEVICE-REGISTER-V1";
    public static final String POP_SESSION_LOGIN_DOMAIN = "PHONEKEY-SESSION-LOGIN-V1";
    public static final String POP_PAIRING_CLAIM_DOMAIN = "PHONEKEY-PAIRING-CLAIM-V1";
    public static final String POP_PAIRING_CONFIRM_DOMAIN = "PHONEKEY-PAIRING-CONFIRM-V1";

    public static final String API_BASE_PATH = "/api/v1";
    public static final String WEBSOCKET_PATH = "/ws";

    public static final int MIN_NONCE_BYTES = 32;
    public static final int MAX_NONCE_BYTES = 64;
    public static final int MAX_SIGNATURE_BYTES = 128;
    public static final int MAX_WS_MESSAGE_BYTES = 8192;
    public static final int MAX_HTTP_RESPONSE_BYTES = 262144;

    public static final String PURPOSE_WORKSTATION_UNLOCK = "WORKSTATION_UNLOCK";
    public static final String PURPOSE_SESSION_VERIFICATION = "SESSION_VERIFICATION";
    public static final String PURPOSE_DEVICE_PAIRING_CONFIRMATION = "DEVICE_PAIRING_CONFIRMATION";
    public static final String PURPOSE_DEVELOPMENT_SIMULATION = "DEVELOPMENT_SIMULATION";

    public static final Set<String> ALLOWED_PRODUCTION_PURPOSES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    PURPOSE_WORKSTATION_UNLOCK,
                    PURPOSE_SESSION_VERIFICATION,
                    PURPOSE_DEVICE_PAIRING_CONFIRMATION
            ))
    );

    // WebSocket message types (matching Server/src/models/protocol.ts)
    public static final String WS_DEVICE_CONNECT = "DEVICE_CONNECT";
    public static final String WS_DEVICE_AUTH = "DEVICE_AUTH";
    public static final String WS_DEVICE_AUTH_ACK = "DEVICE_AUTH_ACK";
    public static final String WS_SESSION_REFRESH = "SESSION_REFRESH";
    public static final String WS_SESSION_REFRESH_ACK = "SESSION_REFRESH_ACK";
    public static final String WS_HEARTBEAT = "HEARTBEAT";
    public static final String WS_HEARTBEAT_ACK = "HEARTBEAT_ACK";
    public static final String WS_DEVICE_STATUS = "DEVICE_STATUS";
    public static final String WS_WINDOWS_SESSION_STATE = "WINDOWS_SESSION_STATE";
    public static final String WS_PAIRING_NOTIFICATION = "PAIRING_NOTIFICATION";
    public static final String WS_AUTH_SESSION_REQUEST = "AUTH_SESSION_REQUEST";
    public static final String WS_AUTH_CHALLENGE = "AUTH_CHALLENGE";
    public static final String WS_AUTH_RESPONSE = "AUTH_RESPONSE";
    public static final String WS_AUTH_VERIFICATION_RESULT = "AUTH_VERIFICATION_RESULT";
    public static final String WS_AUTH_CANCEL = "AUTH_CANCEL";
    public static final String WS_AUTH_EXPIRED = "AUTH_EXPIRED";
    public static final String WS_ERROR = "ERROR";

    public static final Set<String> SUPPORTED_WS_TYPES = Collections.unmodifiableSet(
            new HashSet<>(Arrays.asList(
                    WS_DEVICE_CONNECT,
                    WS_DEVICE_AUTH_ACK,
                    WS_SESSION_REFRESH_ACK,
                    WS_HEARTBEAT_ACK,
                    WS_DEVICE_STATUS,
                    WS_WINDOWS_SESSION_STATE,
                    WS_PAIRING_NOTIFICATION,
                    WS_AUTH_SESSION_REQUEST,
                    WS_AUTH_CHALLENGE,
                    WS_AUTH_RESPONSE,
                    WS_AUTH_VERIFICATION_RESULT,
                    WS_AUTH_CANCEL,
                    WS_AUTH_EXPIRED,
                    WS_ERROR
            ))
    );

    public static final String VERIFIED_STATUS_HEADLINE = "PhoneKey authorization verified — Windows remains locked.";
    public static final String WINDOWS_UNLOCK_NOT_IMPLEMENTED = "Windows unlock integration is not implemented (Windows remains locked).";
}
