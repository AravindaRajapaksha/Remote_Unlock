package com.nuranova.phonekey.network;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.BuildConfig;
import com.nuranova.phonekey.model.BackendApiException;
import com.nuranova.phonekey.model.DeviceSession;
import com.nuranova.phonekey.model.PairedComputer;
import com.nuranova.phonekey.model.ServerHealthStatus;
import com.nuranova.phonekey.protocol.IsoTimestampParser;
import com.nuranova.phonekey.protocol.ProtocolConstants;
import com.nuranova.phonekey.protocol.WebSocketEnvelopeCodec;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Proxy;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

import okhttp3.ConnectionPool;
import okhttp3.ConnectionSpec;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;

/**
 * Typed OkHttp REST API client matching the exact PhoneKey backend contract under {@code /api/v1}.
 *
 * <p>Security guarantees:
 * <ul>
 *     <li>Uses standard Android OS TLS certificate validation (never installs a trust-all manager).</li>
 *     <li>Sends session tokens strictly in {@code Authorization: Bearer} headers (never in URLs).</li>
 *     <li>Disables automatic redirects so bearer headers can never leak across origins.</li>
 *     <li>Enforces bounded response sizes (256 KB max).</li>
 * </ul>
 */
public final class PhoneKeyApiClient {

    private static final MediaType JSON_MEDIA_TYPE = MediaType.get("application/json; charset=utf-8");

    public static final class SessionChallengeResult {
        public final String nonceId;
        public final String nonceBase64;
        public final String expiresAtUtc;

        public SessionChallengeResult(String nonceId, String nonceBase64, String expiresAtUtc) {
            this.nonceId = nonceId;
            this.nonceBase64 = nonceBase64;
            this.expiresAtUtc = expiresAtUtc;
        }
    }

    public static final class RegistrationResult {
        public final String deviceId;
        public final String registeredAtUtc;
        public final DeviceSession session;

        public RegistrationResult(String deviceId, String registeredAtUtc, DeviceSession session) {
            this.deviceId = deviceId;
            this.registeredAtUtc = registeredAtUtc;
            this.session = session;
        }
    }

    public static final class ServerDeviceRecord {
        public final String deviceId;
        public final String displayName;
        public final String deviceType;
        public final String publicKeyFingerprint;
        public final boolean isEnabled;
        public final boolean isRevoked;
        public final boolean isOnline;
        @Nullable public final String lastSeenAtUtc;
        public final String registeredAtUtc;
        public final List<String> pairedWithDeviceIds;
        @Nullable public final String windowsSessionState;
        @Nullable public final String windowsSessionStateUpdatedAtUtc;

        public ServerDeviceRecord(
                String deviceId,
                String displayName,
                String deviceType,
                String publicKeyFingerprint,
                boolean isEnabled,
                boolean isRevoked,
                boolean isOnline,
                @Nullable String lastSeenAtUtc,
                String registeredAtUtc,
                List<String> pairedWithDeviceIds
        ) {
            this(
                    deviceId, displayName, deviceType, publicKeyFingerprint,
                    isEnabled, isRevoked, isOnline, lastSeenAtUtc, registeredAtUtc,
                    pairedWithDeviceIds, null, null
            );
        }

        public ServerDeviceRecord(
                String deviceId,
                String displayName,
                String deviceType,
                String publicKeyFingerprint,
                boolean isEnabled,
                boolean isRevoked,
                boolean isOnline,
                @Nullable String lastSeenAtUtc,
                String registeredAtUtc,
                List<String> pairedWithDeviceIds,
                @Nullable String windowsSessionState,
                @Nullable String windowsSessionStateUpdatedAtUtc
        ) {
            this.deviceId = deviceId;
            this.displayName = displayName;
            this.deviceType = deviceType;
            this.publicKeyFingerprint = publicKeyFingerprint;
            this.isEnabled = isEnabled;
            this.isRevoked = isRevoked;
            this.isOnline = isOnline;
            this.lastSeenAtUtc = lastSeenAtUtc;
            this.registeredAtUtc = registeredAtUtc;
            this.pairedWithDeviceIds = pairedWithDeviceIds;
            this.windowsSessionState = windowsSessionState;
            this.windowsSessionStateUpdatedAtUtc = windowsSessionStateUpdatedAtUtc;
        }
    }

    public static final class PairingClaimResult {
        public final String pairingId;
        public final String status;
        public final String windowsDeviceId;
        public final String windowsPublicKeyFingerprint;
        public final boolean awaitingWindowsApproval;

        public PairingClaimResult(
                String pairingId,
                String status,
                String windowsDeviceId,
                String windowsPublicKeyFingerprint,
                boolean awaitingWindowsApproval
        ) {
            this.pairingId = pairingId;
            this.status = status;
            this.windowsDeviceId = windowsDeviceId;
            this.windowsPublicKeyFingerprint = windowsPublicKeyFingerprint;
            this.awaitingWindowsApproval = awaitingWindowsApproval;
        }
    }

    private final OkHttpClient baseClient;
    private final boolean enforceTransportTls;
    @Nullable private final PinnedLocalTlsSupport.LocalTlsConfigProvider localTlsConfigProvider;

    public PhoneKeyApiClient() {
        this((PinnedLocalTlsSupport.LocalTlsConfigProvider) null);
    }

    public PhoneKeyApiClient(@Nullable PinnedLocalTlsSupport.LocalTlsConfigProvider localTlsConfigProvider) {
        this(new OkHttpClient.Builder()
                // Short idle keep-alive window (3s < Node.js default 5s Keep-Alive timeout)
                // plus retryOnConnectionFailure(true) so OkHttp transparently recovers if a
                // backend or reverse proxy closes a pooled keep-alive socket before reuse.
                .connectionPool(new ConnectionPool(5, 3, TimeUnit.SECONDS))
                .followRedirects(false)
                .followSslRedirects(false)
                .retryOnConnectionFailure(true)
                .build(), true, localTlsConfigProvider);
    }

    public PhoneKeyApiClient(@NonNull OkHttpClient baseClient) {
        this(baseClient, true, null);
    }

    /** Package-private constructor for local unit tests exercising keep-alive against MockWebServer hostnames. */
    PhoneKeyApiClient(@NonNull OkHttpClient baseClient, boolean enforceTransportTls) {
        this(baseClient, enforceTransportTls, null);
    }

    PhoneKeyApiClient(
            @NonNull OkHttpClient baseClient,
            boolean enforceTransportTls,
            @Nullable PinnedLocalTlsSupport.LocalTlsConfigProvider localTlsConfigProvider
    ) {
        this.baseClient = baseClient;
        this.enforceTransportTls = enforceTransportTls || !BuildConfig.DEBUG;
        this.localTlsConfigProvider = localTlsConfigProvider;
    }

    @NonNull
    public ServerHealthStatus getHealth(@NonNull String apiBaseUrl, int timeoutSeconds)
            throws IOException, BackendApiException {
        HttpResult res = execute("GET", apiBaseUrl + "/health", null, null, timeoutSeconds);
        if (res.statusCode == 503) {
            try {
                return WebSocketEnvelopeCodec.parseHealthResponse(res.body);
            } catch (Exception e) {
                throw new BackendApiException(503, "SERVER_DEGRADED", "Backend reported 503 Service Unavailable.", e);
            }
        }
        ensureSuccess(res);
        return WebSocketEnvelopeCodec.parseHealthResponse(res.body);
    }

    @NonNull
    public RegistrationResult registerAndroidDevice(
            @NonNull String apiBaseUrl,
            @NonNull String normalizedServerUrl,
            @NonNull String ownerKey,
            @Nullable String ownerDisplayName,
            @NonNull String deviceId,
            @NonNull String displayName,
            @NonNull String publicKeySpkiBase64,
            @NonNull String timestampUtcIso,
            @NonNull String nonceBase64,
            @NonNull String proofOfPossessionSignatureBase64,
            int timeoutSeconds
    ) throws IOException, BackendApiException {
        return registerAndroidDevice(
                apiBaseUrl,
                normalizedServerUrl,
                ownerKey,
                ownerDisplayName,
                deviceId,
                displayName,
                publicKeySpkiBase64,
                timestampUtcIso,
                nonceBase64,
                proofOfPossessionSignatureBase64,
                timeoutSeconds,
                null
        );
    }

    @NonNull
    public RegistrationResult registerAndroidDevice(
            @NonNull String apiBaseUrl,
            @NonNull String normalizedServerUrl,
            @NonNull String ownerKey,
            @Nullable String ownerDisplayName,
            @NonNull String deviceId,
            @NonNull String displayName,
            @NonNull String publicKeySpkiBase64,
            @NonNull String timestampUtcIso,
            @NonNull String nonceBase64,
            @NonNull String proofOfPossessionSignatureBase64,
            int timeoutSeconds,
            @Nullable String enrollmentToken
    ) throws IOException, BackendApiException {
        try {
            JSONObject body = new JSONObject();
            body.put("ownerKey", ownerKey);
            if (ownerDisplayName != null && !ownerDisplayName.trim().isEmpty()) {
                body.put("ownerDisplayName", ownerDisplayName.trim());
            }
            body.put("deviceId", deviceId);
            body.put("displayName", displayName);
            body.put("deviceType", "ANDROID");
            body.put("publicKeySpkiBase64", publicKeySpkiBase64);
            body.put("timestampUtc", timestampUtcIso);
            body.put("nonceBase64", nonceBase64);
            body.put("proofOfPossessionSignatureBase64", proofOfPossessionSignatureBase64);

            HttpResult res = execute(
                    "POST",
                    apiBaseUrl + "/devices/register",
                    body.toString(),
                    null,
                    enrollmentToken,
                    timeoutSeconds
            );
            ensureSuccess(res);

            JSONObject json = new JSONObject(res.body);
            JSONObject dev = json.getJSONObject("device");
            JSONObject sess = json.getJSONObject("session");
            return new RegistrationResult(
                    dev.getString("deviceId"),
                    dev.getString("registeredAtUtc"),
                    parseSession(sess, normalizedServerUrl)
            );
        } catch (JSONException e) {
            throw new BackendApiException(500, "INVALID_RESPONSE", "Malformed registration response from server.", e);
        }
    }

    @NonNull
    public SessionChallengeResult requestSessionLoginChallenge(
            @NonNull String apiBaseUrl,
            @NonNull String deviceId,
            int timeoutSeconds
    ) throws IOException, BackendApiException {
        try {
            JSONObject body = new JSONObject();
            body.put("deviceId", deviceId);
            HttpResult res = execute("POST", apiBaseUrl + "/auth/session/challenge", body.toString(), null, timeoutSeconds);
            ensureSuccess(res);

            JSONObject json = new JSONObject(res.body);
            return new SessionChallengeResult(
                    json.getString("nonceId"),
                    json.getString("nonceBase64"),
                    json.getString("expiresAtUtc")
            );
        } catch (JSONException e) {
            throw new BackendApiException(500, "INVALID_RESPONSE", "Malformed session challenge response.", e);
        }
    }

    @NonNull
    public DeviceSession verifySessionLogin(
            @NonNull String apiBaseUrl,
            @NonNull String normalizedServerUrl,
            @NonNull String deviceId,
            @NonNull String nonceId,
            @NonNull String signatureBase64,
            int timeoutSeconds
    ) throws IOException, BackendApiException {
        try {
            JSONObject body = new JSONObject();
            body.put("deviceId", deviceId);
            body.put("nonceId", nonceId);
            body.put("signatureBase64", signatureBase64);

            HttpResult res = execute("POST", apiBaseUrl + "/auth/session/verify", body.toString(), null, timeoutSeconds);
            ensureSuccess(res);
            return parseSession(new JSONObject(res.body), normalizedServerUrl);
        } catch (JSONException e) {
            throw new BackendApiException(500, "INVALID_RESPONSE", "Malformed session verify response.", e);
        }
    }

    @NonNull
    public DeviceSession rotateSession(
            @NonNull String apiBaseUrl,
            @NonNull String normalizedServerUrl,
            @NonNull String bearerToken,
            int timeoutSeconds
    ) throws IOException, BackendApiException {
        try {
            HttpResult res = execute("POST", apiBaseUrl + "/auth/session/rotate", "{}", bearerToken, timeoutSeconds);
            ensureSuccess(res);
            return parseSession(new JSONObject(res.body), normalizedServerUrl);
        } catch (JSONException e) {
            throw new BackendApiException(500, "INVALID_RESPONSE", "Malformed session rotate response.", e);
        }
    }

    public void revokeCurrentSession(
            @NonNull String apiBaseUrl,
            @NonNull String bearerToken,
            int timeoutSeconds
    ) throws IOException, BackendApiException {
        HttpResult res = execute("POST", apiBaseUrl + "/auth/session/revoke", "{}", bearerToken, timeoutSeconds);
        ensureSuccess(res);
    }

    @NonNull
    public List<ServerDeviceRecord> listDevices(
            @NonNull String apiBaseUrl,
            @NonNull String bearerToken,
            int timeoutSeconds
    ) throws IOException, BackendApiException {
        try {
            HttpResult res = execute("GET", apiBaseUrl + "/devices", null, bearerToken, timeoutSeconds);
            ensureSuccess(res);

            JSONObject json = new JSONObject(res.body);
            JSONArray arr = json.optJSONArray("devices");
            List<ServerDeviceRecord> result = new ArrayList<>();
            if (arr == null) {
                return result;
            }
            for (int i = 0; i < arr.length(); i++) {
                JSONObject d = arr.getJSONObject(i);
                List<String> pairedIds = new ArrayList<>();
                JSONArray pArr = d.optJSONArray("pairedWithDeviceIds");
                if (pArr != null) {
                    for (int j = 0; j < pArr.length(); j++) {
                        pairedIds.add(pArr.getString(j));
                    }
                }
                result.add(new ServerDeviceRecord(
                        d.getString("deviceId"),
                        d.getString("displayName"),
                        d.getString("deviceType"),
                        d.getString("publicKeyFingerprint"),
                        d.optBoolean("isEnabled", true),
                        d.optBoolean("isRevoked", false),
                        d.optBoolean("isOnline", false),
                        d.has("lastSeenAtUtc") && !d.isNull("lastSeenAtUtc") ? d.optString("lastSeenAtUtc") : null,
                        d.optString("registeredAtUtc", ""),
                        pairedIds,
                        d.has("windowsSessionState") && !d.isNull("windowsSessionState") ? d.optString("windowsSessionState") : null,
                        d.has("windowsSessionStateUpdatedAtUtc") && !d.isNull("windowsSessionStateUpdatedAtUtc") ? d.optString("windowsSessionStateUpdatedAtUtc") : null
                ));
            }
            return result;
        } catch (JSONException e) {
            throw new BackendApiException(500, "INVALID_RESPONSE", "Malformed device list response.", e);
        }
    }

    public void renameDevice(
            @NonNull String apiBaseUrl,
            @NonNull String bearerToken,
            @NonNull String targetDeviceId,
            @NonNull String newDisplayName,
            int timeoutSeconds
    ) throws IOException, BackendApiException {
        try {
            JSONObject body = new JSONObject();
            body.put("displayName", newDisplayName.trim());
            String encodedId = URLEncoder.encode(targetDeviceId, StandardCharsets.UTF_8.name());
            HttpResult res = execute("PATCH", apiBaseUrl + "/devices/" + encodedId, body.toString(), bearerToken, timeoutSeconds);
            ensureSuccess(res);
        } catch (JSONException e) {
            throw new BackendApiException(500, "INVALID_REQUEST", "Failed to serialize rename request.", e);
        }
    }

    public void revokeDevice(
            @NonNull String apiBaseUrl,
            @NonNull String bearerToken,
            @NonNull String targetDeviceId,
            @Nullable String reason,
            int timeoutSeconds
    ) throws IOException, BackendApiException {
        try {
            JSONObject body = new JSONObject();
            if (reason != null && !reason.trim().isEmpty()) {
                body.put("reason", reason.trim());
            }
            String encodedId = URLEncoder.encode(targetDeviceId, StandardCharsets.UTF_8.name());
            HttpResult res = execute("POST", apiBaseUrl + "/devices/" + encodedId + "/revoke", body.toString(), bearerToken, timeoutSeconds);
            ensureSuccess(res);
        } catch (JSONException e) {
            throw new BackendApiException(500, "INVALID_REQUEST", "Failed to serialize revoke request.", e);
        }
    }

    @NonNull
    public PairingClaimResult claimPairingSession(
            @NonNull String apiBaseUrl,
            @NonNull String bearerToken,
            @NonNull String pairingId,
            @NonNull String pairingSecret,
            @NonNull String proofOfPossessionSignatureBase64,
            int timeoutSeconds
    ) throws IOException, BackendApiException {
        try {
            JSONObject body = new JSONObject();
            body.put("pairingSecret", pairingSecret);
            body.put("proofOfPossessionSignatureBase64", proofOfPossessionSignatureBase64);
            String encodedId = URLEncoder.encode(pairingId, StandardCharsets.UTF_8.name());
            HttpResult res = execute(
                    "POST",
                    apiBaseUrl + "/pairing/sessions/" + encodedId + "/claim",
                    body.toString(),
                    bearerToken,
                    timeoutSeconds
            );
            ensureSuccess(res);

            JSONObject json = new JSONObject(res.body);
            return new PairingClaimResult(
                    json.getString("pairingId"),
                    json.optString("status", "AWAITING_WINDOWS_CONFIRMATION"),
                    json.getString("windowsDeviceId"),
                    json.getString("windowsPublicKeyFingerprint"),
                    json.optBoolean("awaitingWindowsApproval", true)
            );
        } catch (JSONException e) {
            throw new BackendApiException(500, "INVALID_RESPONSE", "Malformed pairing claim response.", e);
        }
    }

    /**
     * Returns {@code true} only for debug-mode cleartext HTTP URLs targeting loopback
     * ({@code 127.0.0.1}, {@code localhost}, {@code ::1}) used with {@code adb reverse}.
     * Always returns {@code false} for {@code https://} and all non-loopback hosts.
     */
    public static boolean isLoopbackCleartextHttp(@NonNull String url) {
        HttpUrl parsed = HttpUrl.parse(url);
        if (parsed == null || !"http".equalsIgnoreCase(parsed.scheme())) {
            return false;
        }
        String host = parsed.host().toLowerCase(Locale.US);
        return "127.0.0.1".equals(host) || "localhost".equals(host) || "::1".equals(host);
    }

    private HttpResult execute(
            @NonNull String method,
            @NonNull String url,
            @Nullable String jsonBody,
            @Nullable String bearerToken,
            int timeoutSeconds
    ) throws IOException {
        return execute(method, url, jsonBody, bearerToken, null, timeoutSeconds);
    }

    private HttpResult execute(
            @NonNull String method,
            @NonNull String url,
            @Nullable String jsonBody,
            @Nullable String bearerToken,
            @Nullable String enrollmentToken,
            int timeoutSeconds
    ) throws IOException {
        HttpUrl parsedUrl = HttpUrl.parse(url);
        if (parsedUrl == null) {
            throw new IOException("Invalid PhoneKey backend URL.");
        }
        boolean isHttps = "https".equalsIgnoreCase(parsedUrl.scheme());
        boolean loopbackCleartext = isLoopbackCleartextHttp(url);

        // Defense-in-depth transport guard: release builds strictly prohibit all cleartext HTTP,
        // and debug builds prohibit cleartext HTTP to any non-loopback host.
        if (!isHttps && (!BuildConfig.DEBUG || (enforceTransportTls && !loopbackCleartext))) {
            throw new IOException("Cleartext HTTP is strictly prohibited. Use HTTPS with valid TLS certificates.");
        }

        int clamped = Math.max(5, Math.min(60, timeoutSeconds));

        OkHttpClient.Builder clientBuilder = baseClient.newBuilder()
                .connectTimeout(clamped, TimeUnit.SECONDS)
                .readTimeout(clamped, TimeUnit.SECONDS)
                .writeTimeout(clamped, TimeUnit.SECONDS)
                .retryOnConnectionFailure(true);

        if (isHttps) {
            // Enforce modern TLS (TLS 1.2 / 1.3) with standard OS certificate and hostname validation
            clientBuilder.connectionSpecs(Collections.singletonList(ConnectionSpec.MODERN_TLS));
            // For explicitly enrolled Local Wi-Fi Mode private LAN hosts ONLY, attach pinned local TLS validator
            if (localTlsConfigProvider != null) {
                PinnedLocalTlsSupport.PinnedTlsBundle pinned = localTlsConfigProvider.getPinnedTlsForHost(parsedUrl.host());
                if (pinned != null) {
                    clientBuilder
                            .sslSocketFactory(pinned.sslSocketFactory, pinned.trustManager)
                            .hostnameVerifier(pinned.hostnameVerifier)
                            .proxy(Proxy.NO_PROXY);
                    if (pinned.tcpSocketFactory != null) {
                        clientBuilder.socketFactory(pinned.tcpSocketFactory);
                    }
                }
            }
        } else {
            clientBuilder.connectionSpecs(Collections.singletonList(ConnectionSpec.CLEARTEXT));
            if (loopbackCleartext) {
                // For debug ADB-reverse loopback HTTP: force pure HTTP/1.1 and bypass any device
                // Wi-Fi proxy so localhost traffic goes directly over the USB reverse tunnel.
                clientBuilder
                        .protocols(Collections.singletonList(Protocol.HTTP_1_1))
                        .proxy(Proxy.NO_PROXY);
            }
        }

        OkHttpClient client = clientBuilder.build();

        Request.Builder rb = new Request.Builder()
                .url(url)
                .header("Accept", "application/json")
                .header("User-Agent", "PhoneKey-Android/1.0.0");

        if (loopbackCleartext) {
            // Close each ADB-reverse loopback REST socket cleanly after reading the response.
            // Prevents USB tunnel (UsbFfs) half-closed keep-alive EOF races when Node.js closes
            // idle sockets after its 5-second Keep-Alive timeout.
            rb.header("Connection", "close");
        }

        if (bearerToken != null && !bearerToken.trim().isEmpty()) {
            rb.header("Authorization", "Bearer " + bearerToken.trim());
        }

        if (enrollmentToken != null && !enrollmentToken.trim().isEmpty()) {
            rb.header("X-PhoneKey-Enrollment-Token", enrollmentToken.trim());
        }

        if ("GET".equals(method)) {
            rb.get();
        } else {
            RequestBody body = RequestBody.create(jsonBody != null ? jsonBody : "{}", JSON_MEDIA_TYPE);
            rb.method(method, body);
        }

        try (Response response = client.newCall(rb.build()).execute()) {
            ResponseBody body = response.body();
            String text = "";
            if (body != null) {
                long declaredLength = body.contentLength();
                if (declaredLength > ProtocolConstants.MAX_HTTP_RESPONSE_BYTES) {
                    throw new IOException("Backend HTTP response exceeded safe 256 KB limit.");
                }
                // Stream-bounded read prevents pre-check OOM if a malicious server omits Content-Length
                try (InputStream is = body.byteStream()) {
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    byte[] chunk = new byte[4096];
                    int total = 0;
                    int read;
                    while ((read = is.read(chunk)) != -1) {
                        total += read;
                        if (total > ProtocolConstants.MAX_HTTP_RESPONSE_BYTES) {
                            throw new IOException("Backend HTTP response exceeded safe 256 KB limit.");
                        }
                        out.write(chunk, 0, read);
                    }
                    text = new String(out.toByteArray(), StandardCharsets.UTF_8);
                }
            }
            return new HttpResult(response.code(), text);
        }
    }

    private static void ensureSuccess(@NonNull HttpResult res) throws BackendApiException {
        if (res.statusCode >= 200 && res.statusCode < 300) {
            return;
        }
        String code = "HTTP_" + res.statusCode;
        String msg = "Server returned HTTP " + res.statusCode + ".";
        if (res.body != null && !res.body.trim().isEmpty()) {
            try {
                JSONObject root = new JSONObject(res.body);
                JSONObject err = root.optJSONObject("error");
                if (err != null) {
                    code = err.optString("code", code);
                    msg = err.optString("message", msg);
                }
            } catch (JSONException ignored) {
                // Keep structured fallback
            }
        }
        throw new BackendApiException(res.statusCode, code, msg, null);
    }

    @NonNull
    private static DeviceSession parseSession(@NonNull JSONObject json, @NonNull String serverUrl)
            throws JSONException {
        String id = json.getString("sessionId");
        String token = json.getString("sessionToken");
        String expIso = json.getString("expiresAtUtc");
        long expMs = IsoTimestampParser.parseToEpochMillis(expIso);
        return new DeviceSession(id, token, expMs, expIso, serverUrl);
    }

    private static final class HttpResult {
        final int statusCode;
        final String body;

        HttpResult(int statusCode, String body) {
            this.statusCode = statusCode;
            this.body = body;
        }
    }
}
