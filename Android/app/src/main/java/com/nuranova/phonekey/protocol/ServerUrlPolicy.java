package com.nuranova.phonekey.protocol;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

/**
 * Enforces strict transport security policy for the Android PhoneKey client:
 * <ul>
 *     <li>Production builds ALWAYS require {@code https://} and {@code wss://} with normal OS TLS validation.</li>
 *     <li>Unencrypted {@code http://} and {@code ws://} are permitted ONLY in debug builds AND ONLY for
 *         explicit loopback addresses ({@code 127.0.0.1}, {@code localhost}) used with
 *         {@code adb reverse tcp:8443 tcp:8443} when opted in.</li>
 *     <li>Never disables TLS certificate validation, never installs a trust-all manager,
 *         and never downgrades HTTPS/WSS automatically.</li>
 * </ul>
 */
public final class ServerUrlPolicy {

    public static final class ResolvedEndpoints {
        private final String normalizedBaseUrl;
        private final String apiBaseUrl;
        private final String webSocketUrl;
        private final boolean encryptedTls;
        private final boolean loopback;

        public ResolvedEndpoints(
                @NonNull String normalizedBaseUrl,
                @NonNull String apiBaseUrl,
                @NonNull String webSocketUrl,
                boolean encryptedTls,
                boolean loopback
        ) {
            this.normalizedBaseUrl = normalizedBaseUrl;
            this.apiBaseUrl = apiBaseUrl;
            this.webSocketUrl = webSocketUrl;
            this.encryptedTls = encryptedTls;
            this.loopback = loopback;
        }

        @NonNull public String getNormalizedBaseUrl() { return normalizedBaseUrl; }
        @NonNull public String getApiBaseUrl() { return apiBaseUrl; }
        @NonNull public String getWebSocketUrl() { return webSocketUrl; }
        public boolean isEncryptedTls() { return encryptedTls; }
        public boolean isLoopback() { return loopback; }
    }

    public static final class ValidationResult {
        @Nullable private final ResolvedEndpoints endpoints;
        @Nullable private final String errorMessage;

        private ValidationResult(@Nullable ResolvedEndpoints endpoints, @Nullable String errorMessage) {
            this.endpoints = endpoints;
            this.errorMessage = errorMessage;
        }

        public static ValidationResult ok(@NonNull ResolvedEndpoints endpoints) {
            return new ValidationResult(endpoints, null);
        }

        public static ValidationResult fail(@NonNull String errorMessage) {
            return new ValidationResult(null, errorMessage);
        }

        public boolean isValid() { return endpoints != null; }
        @Nullable public ResolvedEndpoints getEndpoints() { return endpoints; }
        @Nullable public String getErrorMessage() { return errorMessage; }
    }

    private ServerUrlPolicy() {}

    @NonNull
    public static ValidationResult validateAndResolve(
            @Nullable String rawBaseUrl,
            boolean isDebugBuild,
            boolean allowDebugLoopbackHttp
    ) {
        if (rawBaseUrl == null || rawBaseUrl.trim().isEmpty()) {
            return ValidationResult.fail("Server address is not configured. Enter your HTTPS PhoneKey server URL in Settings.");
        }

        String trimmed = rawBaseUrl.trim().replaceAll("/+$", "");
        URI uri;
        try {
            uri = new URI(trimmed);
        } catch (URISyntaxException e) {
            return ValidationResult.fail("Server address is not a valid URL (example: https://phonekey.example.com).");
        }

        String scheme = uri.getScheme();
        if (scheme == null) {
            return ValidationResult.fail("Server address must include scheme https://.");
        }
        String lowerScheme = scheme.toLowerCase(Locale.US);

        if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isEmpty()) {
            return ValidationResult.fail("Server address must not contain embedded credentials.");
        }
        if ((uri.getRawQuery() != null && !uri.getRawQuery().isEmpty())
                || (uri.getRawFragment() != null && !uri.getRawFragment().isEmpty())) {
            return ValidationResult.fail("Server base URL must not contain query parameters or fragments.");
        }

        String host = uri.getHost();
        if (host == null || host.trim().isEmpty()) {
            return ValidationResult.fail("Server URL must contain a valid hostname.");
        }

        boolean isHttps = "https".equals(lowerScheme);
        boolean isHttp = "http".equals(lowerScheme);
        if (!isHttps && !isHttp) {
            return ValidationResult.fail("Unsupported URL scheme '" + lowerScheme + "'. Use https://.");
        }

        boolean loopback = isLoopbackHost(host);

        if (isHttp) {
            if (!isDebugBuild) {
                return ValidationResult.fail("Production builds require HTTPS/WSS. Unencrypted HTTP is prohibited.");
            }
            if (!loopback) {
                return ValidationResult.fail("Unencrypted HTTP is strictly prohibited for non-loopback host '" + host + "'. Use HTTPS.");
            }
            if (!allowDebugLoopbackHttp) {
                return ValidationResult.fail("Debug loopback HTTP is disabled. Enable it in Settings (requires 'adb reverse tcp:8443 tcp:8443') or use HTTPS.");
            }
        }

        int port = uri.getPort();
        String authority = port > 0 ? (host + ":" + port) : host;
        String normalizedBase = lowerScheme + "://" + authority;
        String apiBase = normalizedBase + ProtocolConstants.API_BASE_PATH;
        String wsScheme = isHttps ? "wss" : "ws";
        String wsUrl = wsScheme + "://" + authority + ProtocolConstants.WEBSOCKET_PATH;

        return ValidationResult.ok(new ResolvedEndpoints(normalizedBase, apiBase, wsUrl, isHttps, loopback));
    }

    public static boolean isLoopbackHost(@NonNull String host) {
        String cleaned = host.trim().toLowerCase(Locale.US);
        if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
            cleaned = cleaned.substring(1, cleaned.length() - 1);
        }
        return "127.0.0.1".equals(cleaned) || "localhost".equals(cleaned) || "::1".equals(cleaned);
    }
}
