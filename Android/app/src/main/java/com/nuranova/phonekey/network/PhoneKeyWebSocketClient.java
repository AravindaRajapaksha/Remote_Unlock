package com.nuranova.phonekey.network;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.BuildConfig;
import com.nuranova.phonekey.model.AuthChallenge;
import com.nuranova.phonekey.model.AuthResponse;
import com.nuranova.phonekey.protocol.IsoTimestampParser;
import com.nuranova.phonekey.protocol.ProtocolConstants;
import com.nuranova.phonekey.protocol.WebSocketEnvelopeCodec;

import org.json.JSONArray;
import org.json.JSONObject;

import java.net.Proxy;
import java.net.URI;
import java.security.SecureRandom;
import java.security.cert.CertPathValidatorException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.net.ssl.SSLException;

import okhttp3.ConnectionPool;
import okhttp3.ConnectionSpec;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;

/**
 * Real-time OkHttp WebSocket client connected to {@code /ws} on the PhoneKey backend.
 *
 * <p>Security guarantees:
 * <ul>
 *     <li>Single-flight guard prevents duplicate concurrent WebSocket connections.</li>
 *     <li>Never passes session tokens in URL query strings; sends in-band {@code DEVICE_AUTH} only after {@code DEVICE_CONNECT}.</li>
 *     <li>Reports authenticated strictly after receiving {@code DEVICE_AUTH_ACK}.</li>
 *     <li>Rejects binary frames, messages exceeding 8,192 bytes, and unsupported protocol versions.</li>
 *     <li>Sends periodic application-level {@code HEARTBEAT} envelopes without touching biometric keys.</li>
 * </ul>
 */
public final class PhoneKeyWebSocketClient {

    public interface Listener {
        void onAuthenticated(
                @NonNull String deviceId,
                @NonNull String displayName,
                @NonNull List<String> pairedDeviceIds,
                @NonNull List<String> onlinePairedDeviceIds
        );

        void onAuthenticationRejected(@NonNull String errorCode, @NonNull String message);

        void onDeviceStatusUpdate(
                @NonNull String deviceId,
                @Nullable String deviceType,
                @Nullable String displayName,
                boolean online,
                boolean revoked,
                @Nullable String lastSeenAtUtc
        );

        default void onWindowsSessionStateUpdate(
                @NonNull String deviceId,
                @NonNull String sessionState,
                @Nullable String observedAtUtc
        ) {}

        void onPairingNotification(
                @NonNull String event,
                @NonNull String pairingId,
                @NonNull String windowsDeviceId,
                @Nullable String windowsPublicKeyFingerprint,
                @Nullable String androidDeviceId
        );

        void onAuthChallengeReceived(@NonNull AuthChallenge challenge);

        void onAuthVerificationResult(
                @NonNull String authSessionId,
                boolean verified,
                @NonNull String status,
                @NonNull String message
        );

        void onAuthCancelled(@NonNull String authSessionId, @Nullable String reason);

        void onAuthExpired(@NonNull String authSessionId, @Nullable String message);

        void onServerError(@NonNull String code, @NonNull String message, @Nullable String authSessionId);

        default void onTlsHandshakeFailed(@NonNull String reason) {}

        void onDisconnected(boolean intentional, @NonNull String reason);
    }

    private final OkHttpClient baseClient;
    private final Listener listener;
    @Nullable private final PinnedLocalTlsSupport.LocalTlsConfigProvider localTlsConfigProvider;
    private final ScheduledExecutorService heartbeatScheduler =
            Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "PhoneKey-WsHeartbeat");
                t.setDaemon(true);
                return t;
            });
    private final SecureRandom secureRandom = new SecureRandom();
    private final Object stateLock = new Object();

    @Nullable private WebSocket activeSocket;
    @Nullable private ScheduledFuture<?> heartbeatTask;
    @Nullable private String pendingSessionToken;
    private final AtomicBoolean connectingOrOpen = new AtomicBoolean(false);
    private volatile boolean authenticated = false;
    private volatile boolean intentionalDisconnect = false;
    private volatile long lastActivityUtcMillis = 0L;
    private volatile long heartbeatIntervalMs = 25_000L;

    public PhoneKeyWebSocketClient(@NonNull Listener listener) {
        this(listener, null);
    }

    public PhoneKeyWebSocketClient(
            @NonNull Listener listener,
            @Nullable PinnedLocalTlsSupport.LocalTlsConfigProvider localTlsConfigProvider
    ) {
        this(new OkHttpClient.Builder()
                // Dedicated zero-idle pool ensures every WebSocket HTTP/1.1 Upgrade opens a
                // fresh TCP socket and never collides with a stale server-closed keep-alive socket.
                .connectionPool(new ConnectionPool(0, 1, TimeUnit.SECONDS))
                .pingInterval(25, TimeUnit.SECONDS)
                .followRedirects(false)
                .followSslRedirects(false)
                .retryOnConnectionFailure(true)
                .build(), listener, localTlsConfigProvider);
    }

    public PhoneKeyWebSocketClient(@NonNull OkHttpClient baseClient, @NonNull Listener listener) {
        this(baseClient, listener, null);
    }

    public PhoneKeyWebSocketClient(
            @NonNull OkHttpClient baseClient,
            @NonNull Listener listener,
            @Nullable PinnedLocalTlsSupport.LocalTlsConfigProvider localTlsConfigProvider
    ) {
        this.baseClient = baseClient;
        this.listener = listener;
        this.localTlsConfigProvider = localTlsConfigProvider;
    }

    public boolean isConnected() {
        synchronized (stateLock) {
            return activeSocket != null && connectingOrOpen.get();
        }
    }

    public boolean isAuthenticated() {
        return authenticated && isConnected();
    }

    public long getLastActivityUtcMillis() {
        return lastActivityUtcMillis;
    }

    /**
     * Initiates a single authenticated WebSocket connection. Prevents duplicate connections.
     */
    public boolean connect(@NonNull String webSocketUrl, @NonNull String sessionToken, int timeoutSeconds) {
        URI uri = URI.create(webSocketUrl);
        if (uri.getRawQuery() != null && !uri.getRawQuery().isEmpty()) {
            throw new IllegalArgumentException("Session credentials or query parameters are prohibited in WebSocket URLs.");
        }

        boolean isWss = "wss".equalsIgnoreCase(uri.getScheme());
        boolean loopbackCleartext = isLoopbackCleartextWs(uri);
        if (!isWss && (!BuildConfig.DEBUG || !loopbackCleartext)) {
            throw new IllegalArgumentException("Unencrypted WebSocket (ws://) is strictly prohibited. Use WSS over TLS.");
        }

        if (!connectingOrOpen.compareAndSet(false, true)) {
            return false; // Duplicate connection prevented
        }

        synchronized (stateLock) {
            intentionalDisconnect = false;
            authenticated = false;
            pendingSessionToken = sessionToken;

            OkHttpClient.Builder builder = baseClient.newBuilder()
                    .connectTimeout(Math.max(5, Math.min(60, timeoutSeconds)), TimeUnit.SECONDS)
                    .readTimeout(0, TimeUnit.MILLISECONDS) // Required for long-lived WebSockets
                    .retryOnConnectionFailure(true);

            if (isWss) {
                builder.connectionSpecs(Collections.singletonList(ConnectionSpec.MODERN_TLS));
                if (localTlsConfigProvider != null && uri.getHost() != null) {
                    PinnedLocalTlsSupport.PinnedTlsBundle pinned = localTlsConfigProvider.getPinnedTlsForHost(uri.getHost());
                    if (pinned != null) {
                        builder.sslSocketFactory(pinned.sslSocketFactory, pinned.trustManager)
                                .hostnameVerifier(pinned.hostnameVerifier)
                                .proxy(Proxy.NO_PROXY);
                        if (pinned.tcpSocketFactory != null) {
                            builder.socketFactory(pinned.tcpSocketFactory);
                        }
                    }
                }
            } else {
                // Debug ADB-reverse loopback WS: force pure HTTP/1.1 Upgrade & bypass device proxy
                builder.connectionSpecs(Collections.singletonList(ConnectionSpec.CLEARTEXT))
                        .protocols(Collections.singletonList(Protocol.HTTP_1_1))
                        .proxy(Proxy.NO_PROXY);
            }

            OkHttpClient client = builder.build();

            Request request = new Request.Builder()
                    .url(webSocketUrl)
                    .header("User-Agent", "PhoneKey-Android/1.0.0")
                    .build();

            activeSocket = client.newWebSocket(request, new InternalWsListener());
            return true;
        }
    }

    private static boolean isLoopbackCleartextWs(@NonNull URI uri) {
        if (!"ws".equalsIgnoreCase(uri.getScheme())) {
            return false;
        }
        String host = uri.getHost();
        if (host == null) {
            return false;
        }
        String cleaned = host.trim().toLowerCase(Locale.US);
        if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
            cleaned = cleaned.substring(1, cleaned.length() - 1);
        }
        return "127.0.0.1".equals(cleaned) || "localhost".equals(cleaned) || "::1".equals(cleaned);
    }

    public boolean sendAuthSessionRequest(
            @NonNull String targetWindowsDeviceId,
            @NonNull String purpose,
            @NonNull String correlationId
    ) {
        if (!isAuthenticated()) {
            return false;
        }
        try {
            JSONObject payload = new JSONObject();
            payload.put("targetWindowsDeviceId", targetWindowsDeviceId);
            payload.put("purpose", purpose);
            payload.put("isSimulated", false);
            return sendEnvelope(ProtocolConstants.WS_AUTH_SESSION_REQUEST, correlationId, payload);
        } catch (Exception e) {
            return false;
        }
    }

    public boolean sendAuthResponse(
            @NonNull String authSessionId,
            @NonNull AuthResponse response,
            @NonNull String correlationId
    ) {
        if (!isAuthenticated()) {
            return false;
        }
        JSONObject payload = WebSocketEnvelopeCodec.buildAuthResponsePayload(authSessionId, response);
        return sendEnvelope(ProtocolConstants.WS_AUTH_RESPONSE, correlationId, payload);
    }

    public boolean sendAuthCancel(
            @NonNull String authSessionId,
            @Nullable String reason,
            @NonNull String correlationId
    ) {
        if (!isAuthenticated()) {
            return false;
        }
        try {
            JSONObject payload = new JSONObject();
            payload.put("authSessionId", authSessionId);
            payload.put("reason", reason != null && !reason.trim().isEmpty() ? reason : "Cancelled on Android");
            return sendEnvelope(ProtocolConstants.WS_AUTH_CANCEL, correlationId, payload);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Updates the authenticated WebSocket's bound session token in-band after REST rotation
     * so long-lived production WSS sessions stay authenticated without dropping.
     */
    public boolean sendSessionRefresh(@NonNull String newSessionToken) {
        if (!isAuthenticated() || newSessionToken.trim().isEmpty()) {
            return false;
        }
        try {
            JSONObject payload = new JSONObject();
            payload.put("sessionToken", newSessionToken.trim());
            return sendEnvelope(ProtocolConstants.WS_SESSION_REFRESH, generateCorrelationId("ref"), payload);
        } catch (Exception e) {
            return false;
        }
    }

    public boolean sendImmediateHeartbeat() {
        if (!isAuthenticated()) {
            return false;
        }
        try {
            JSONObject payload = new JSONObject();
            payload.put("clientTimeUtc", IsoTimestampParser.formatUtcIso(System.currentTimeMillis()));
            return sendEnvelope(ProtocolConstants.WS_HEARTBEAT, generateCorrelationId("hb"), payload);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Immediately aborts a half-open or stale socket when the underlying network interface drops
     * or switches, without emitting an asynchronous {@code onDisconnected} callback that could
     * race with the caller's explicit state transition.
     */
    public void abortForNetworkLoss(@NonNull String reason) {
        WebSocket toCancel;
        synchronized (stateLock) {
            intentionalDisconnect = true;
            authenticated = false;
            pendingSessionToken = null;
            stopHeartbeatLocked();
            toCancel = activeSocket;
            activeSocket = null;
            connectingOrOpen.set(false);
        }
        if (toCancel != null) {
            try {
                toCancel.cancel();
            } catch (Exception ignored) {
                // Best-effort abort
            }
        }
    }

    public void disconnect(@NonNull String reason) {
        WebSocket toClose;
        synchronized (stateLock) {
            intentionalDisconnect = true;
            authenticated = false;
            pendingSessionToken = null;
            stopHeartbeatLocked();
            toClose = activeSocket;
            activeSocket = null;
            connectingOrOpen.set(false);
        }
        if (toClose != null) {
            try {
                toClose.close(1000, reason);
            } catch (Exception ignored) {
                toClose.cancel();
            }
        }
    }

    public void shutdown() {
        disconnect("Application shutting down");
        heartbeatScheduler.shutdownNow();
    }

    @NonNull
    public String generateCorrelationId(@NonNull String prefix) {
        byte[] rnd = new byte[6];
        secureRandom.nextBytes(rnd);
        StringBuilder sb = new StringBuilder(prefix).append('_');
        for (byte b : rnd) {
            sb.append(String.format(Locale.US, "%02x", b & 0xFF));
        }
        return sb.toString();
    }

    private boolean sendEnvelope(@NonNull String type, @NonNull String correlationId, @NonNull JSONObject payload) {
        WebSocket ws;
        synchronized (stateLock) {
            ws = activeSocket;
        }
        if (ws == null) {
            return false;
        }
        String text = WebSocketEnvelopeCodec.serializeOutgoing(type, correlationId, payload, System.currentTimeMillis());
        return ws.send(text);
    }

    private void startHeartbeatLocked() {
        stopHeartbeatLocked();
        long interval = Math.max(10_000L, Math.min(45_000L, heartbeatIntervalMs));
        long staleThresholdMs = Math.max(45_000L, (long) (interval * 2.5));
        heartbeatTask = heartbeatScheduler.scheduleWithFixedDelay(() -> {
            if (!isAuthenticated()) {
                return;
            }
            long lastAct = lastActivityUtcMillis;
            if (lastAct > 0L && (System.currentTimeMillis() - lastAct) > staleThresholdMs) {
                WebSocket stale;
                synchronized (stateLock) {
                    stale = activeSocket;
                }
                if (stale != null) {
                    stale.cancel();
                }
                return;
            }
            try {
                JSONObject payload = new JSONObject();
                payload.put("clientTimeUtc", IsoTimestampParser.formatUtcIso(System.currentTimeMillis()));
                if (!sendEnvelope(ProtocolConstants.WS_HEARTBEAT, generateCorrelationId("hb"), payload)) {
                    WebSocket dead;
                    synchronized (stateLock) {
                        dead = activeSocket;
                    }
                    if (dead != null) {
                        dead.cancel();
                    }
                }
            } catch (Exception ignored) {
                // Socket close callback handles drop
            }
        }, interval, interval, TimeUnit.MILLISECONDS);
    }

    private void stopHeartbeatLocked() {
        if (heartbeatTask != null) {
            heartbeatTask.cancel(false);
            heartbeatTask = null;
        }
    }

    private final class InternalWsListener extends WebSocketListener {

        @Override
        public void onOpen(@NonNull WebSocket webSocket, @NonNull Response response) {
            lastActivityUtcMillis = System.currentTimeMillis();
        }

        @Override
        public void onMessage(@NonNull WebSocket webSocket, @NonNull ByteString bytes) {
            // Binary frames are explicitly unsupported by PhoneKey protocol v1
            listener.onServerError("UNSUPPORTED_FRAME_TYPE", "Rejected unexpected binary WebSocket frame.", null);
            webSocket.close(1003, "Binary frames unsupported");
        }

        @Override
        public void onMessage(@NonNull WebSocket webSocket, @NonNull String text) {
            lastActivityUtcMillis = System.currentTimeMillis();
            WebSocketEnvelopeCodec.ParsedEnvelope env;
            try {
                env = WebSocketEnvelopeCodec.parseIncoming(text);
            } catch (IllegalArgumentException e) {
                listener.onServerError("INVALID_WS_ENVELOPE", e.getMessage() != null ? e.getMessage() : "Invalid envelope", null);
                return;
            }

            try {
                dispatchEnvelope(webSocket, env);
            } catch (Exception e) {
                listener.onServerError("WS_DISPATCH_ERROR", "Failed handling " + env.getType() + ": " + e.getMessage(), null);
            }
        }

        @Override
        public void onClosing(@NonNull WebSocket webSocket, int code, @NonNull String reason) {
            webSocket.close(1000, "Ack closing");
        }

        @Override
        public void onClosed(@NonNull WebSocket webSocket, int code, @NonNull String reason) {
            handleSocketEnded(webSocket, "WebSocket closed (" + code + ": " + reason + ")");
        }

        @Override
        public void onFailure(@NonNull WebSocket webSocket, @NonNull Throwable t, @Nullable Response response) {
            String msg = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
            if (isTlsError(t)) {
                handleSocketEnded(webSocket, "TLS handshake / certificate verification failed: " + msg, true);
            } else {
                handleSocketEnded(webSocket, "WebSocket connection failed: " + msg, false);
            }
        }
    }

    private static boolean isTlsError(@Nullable Throwable error) {
        for (Throwable cur = error; cur != null; cur = cur.getCause()) {
            if (cur instanceof SSLException || cur instanceof CertPathValidatorException) {
                return true;
            }
        }
        return false;
    }

    private void dispatchEnvelope(@NonNull WebSocket webSocket, @NonNull WebSocketEnvelopeCodec.ParsedEnvelope env)
            throws Exception {
        JSONObject p = env.getPayload();
        switch (env.getType()) {
            case ProtocolConstants.WS_DEVICE_CONNECT: {
                long hb = p.optLong("heartbeatIntervalMs", 25_000L);
                heartbeatIntervalMs = Math.max(10_000L, Math.min(45_000L, hb));

                String token;
                synchronized (stateLock) {
                    token = pendingSessionToken;
                }
                if (token == null || token.isEmpty()) {
                    webSocket.close(1008, "No session token");
                    return;
                }
                JSONObject authPayload = new JSONObject();
                authPayload.put("sessionToken", token);
                sendEnvelope(ProtocolConstants.WS_DEVICE_AUTH, generateCorrelationId("auth"), authPayload);
                break;
            }

            case ProtocolConstants.WS_DEVICE_AUTH_ACK: {
                String deviceId = p.getString("deviceId");
                String displayName = p.optString("displayName", deviceId);
                List<String> paired = parseStringArray(p.optJSONArray("pairedDeviceIds"));
                List<String> online = parseStringArray(p.optJSONArray("onlinePairedDeviceIds"));

                synchronized (stateLock) {
                    if (activeSocket != webSocket) {
                        return;
                    }
                    authenticated = true;
                    pendingSessionToken = null;
                    startHeartbeatLocked();
                }
                listener.onAuthenticated(deviceId, displayName, paired, online);
                break;
            }

            case ProtocolConstants.WS_HEARTBEAT_ACK:
            case ProtocolConstants.WS_SESSION_REFRESH_ACK:
                // Activity timestamp already updated
                break;

            case ProtocolConstants.WS_DEVICE_STATUS: {
                String devId = p.getString("deviceId");
                String lastSeen = p.has("lastSeenAtUtc") && !p.isNull("lastSeenAtUtc") ? p.optString("lastSeenAtUtc") : null;
                listener.onDeviceStatusUpdate(
                        devId,
                        p.has("deviceType") ? p.optString("deviceType", null) : null,
                        p.has("displayName") ? p.optString("displayName", null) : null,
                        p.optBoolean("online", false),
                        p.optBoolean("revoked", false),
                        lastSeen
                );
                if (p.has("windowsSessionState") && !p.isNull("windowsSessionState")) {
                    listener.onWindowsSessionStateUpdate(
                            devId,
                            p.optString("windowsSessionState", "UNKNOWN"),
                            lastSeen
                    );
                }
                break;
            }

            case ProtocolConstants.WS_WINDOWS_SESSION_STATE: {
                String devId = p.getString("deviceId");
                String sessionState = p.optString("sessionState", "UNKNOWN");
                String observedAt = p.has("observedAtUtc") && !p.isNull("observedAtUtc")
                        ? p.optString("observedAtUtc")
                        : null;
                listener.onWindowsSessionStateUpdate(devId, sessionState, observedAt);
                break;
            }

            case ProtocolConstants.WS_PAIRING_NOTIFICATION: {
                listener.onPairingNotification(
                        p.getString("event"),
                        p.getString("pairingId"),
                        p.getString("windowsDeviceId"),
                        p.has("windowsPublicKeyFingerprint") ? p.optString("windowsPublicKeyFingerprint", null) : null,
                        p.has("androidDeviceId") ? p.optString("androidDeviceId", null) : null
                );
                break;
            }

            case ProtocolConstants.WS_AUTH_CHALLENGE: {
                AuthChallenge challenge = WebSocketEnvelopeCodec.parseAuthChallengePayload(env.getCorrelationId(), p);
                listener.onAuthChallengeReceived(challenge);
                break;
            }

            case ProtocolConstants.WS_AUTH_VERIFICATION_RESULT: {
                listener.onAuthVerificationResult(
                        p.getString("authSessionId"),
                        p.optBoolean("verified", false),
                        p.optString("status", "UNKNOWN"),
                        p.optString("message", "")
                );
                break;
            }

            case ProtocolConstants.WS_AUTH_CANCEL: {
                listener.onAuthCancelled(
                        p.optString("authSessionId", ""),
                        p.optString("reason", "Cancelled by peer device")
                );
                break;
            }

            case ProtocolConstants.WS_AUTH_EXPIRED: {
                listener.onAuthExpired(
                        p.optString("authSessionId", ""),
                        p.optString("message", "Authentication challenge expired")
                );
                break;
            }

            case ProtocolConstants.WS_ERROR: {
                String code = p.optString("code", "WS_ERROR");
                String msg = p.optString("message", "Server reported WebSocket error.");
                String authSessionId = p.has("authSessionId") && !p.isNull("authSessionId")
                        ? p.optString("authSessionId")
                        : null;
                if (!authenticated) {
                    listener.onAuthenticationRejected(code, msg);
                } else {
                    listener.onServerError(code, msg, authSessionId);
                }
                break;
            }
        }
    }

    private void handleSocketEnded(@NonNull WebSocket socket, @NonNull String reason) {
        handleSocketEnded(socket, reason, false);
    }

    private void handleSocketEnded(@NonNull WebSocket socket, @NonNull String reason, boolean tlsFailure) {
        boolean wasIntentional;
        synchronized (stateLock) {
            if (activeSocket != socket) {
                return;
            }
            wasIntentional = intentionalDisconnect;
            authenticated = false;
            pendingSessionToken = null;
            activeSocket = null;
            stopHeartbeatLocked();
            connectingOrOpen.set(false);
        }
        if (tlsFailure && !wasIntentional) {
            listener.onTlsHandshakeFailed(reason);
        } else {
            listener.onDisconnected(wasIntentional, reason);
        }
    }

    @NonNull
    private static List<String> parseStringArray(@Nullable JSONArray arr) {
        List<String> list = new ArrayList<>();
        if (arr == null) {
            return list;
        }
        for (int i = 0; i < arr.length(); i++) {
            String s = arr.optString(i, null);
            if (s != null) {
                list.add(s);
            }
        }
        return list;
    }
}
