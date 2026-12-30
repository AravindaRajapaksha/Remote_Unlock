package com.nuranova.phonekey.protocol;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.nuranova.phonekey.model.ConnectionProfile;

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
        private final boolean privateLan;

        public ResolvedEndpoints(
                @NonNull String normalizedBaseUrl,
                @NonNull String apiBaseUrl,
                @NonNull String webSocketUrl,
                boolean encryptedTls,
                boolean loopback
        ) {
            this(normalizedBaseUrl, apiBaseUrl, webSocketUrl, encryptedTls, loopback, false);
        }

        public ResolvedEndpoints(
                @NonNull String normalizedBaseUrl,
                @NonNull String apiBaseUrl,
                @NonNull String webSocketUrl,
                boolean encryptedTls,
                boolean loopback,
                boolean privateLan
        ) {
            this.normalizedBaseUrl = normalizedBaseUrl;
            this.apiBaseUrl = apiBaseUrl;
            this.webSocketUrl = webSocketUrl;
            this.encryptedTls = encryptedTls;
            this.loopback = loopback;
            this.privateLan = privateLan;
        }

        @NonNull public String getNormalizedBaseUrl() { return normalizedBaseUrl; }
        @NonNull public String getApiBaseUrl() { return apiBaseUrl; }
        @NonNull public String getWebSocketUrl() { return webSocketUrl; }
        public boolean isEncryptedTls() { return encryptedTls; }
        public boolean isLoopback() { return loopback; }
        public boolean isPrivateLan() { return privateLan; }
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
        return validateAndResolve(rawBaseUrl, isDebugBuild, allowDebugLoopbackHttp, null);
    }

    @NonNull
    public static ValidationResult validateAndResolve(
            @Nullable String rawBaseUrl,
            boolean isDebugBuild,
            boolean allowDebugLoopbackHttp,
            @Nullable ConnectionProfile connectionProfile
    ) {
        if (rawBaseUrl == null || rawBaseUrl.trim().isEmpty()) {
            return ValidationResult.fail("Server address is not configured. Enter your HTTPS PhoneKey server URL in Settings or scan the Local Wi-Fi QR code.");
        }

        String trimmed = rawBaseUrl.trim().replaceAll("/+$", "");
        URI uri;
        try {
            uri = new URI(trimmed);
        } catch (URISyntaxException e) {
            return ValidationResult.fail("Server address is not a valid URL (example: https://192.168.1.42:8443 or https://phonekey.example.com).");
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
        boolean privateLan = isPrivateLanHost(host);

        if (connectionProfile == ConnectionProfile.LOCAL_WIFI) {
            if (!isHttps) {
                return ValidationResult.fail("Local Wi-Fi Mode requires HTTPS/WSS with pinned certificate verification. Cleartext HTTP is prohibited.");
            }
            if (!loopback && !privateLan) {
                return ValidationResult.fail("Host '" + host + "' is not a private LAN IP address. Use Public Internet Mode for remote public servers.");
            }
        } else if (connectionProfile == ConnectionProfile.PUBLIC_INTERNET) {
            if (!isHttps) {
                return ValidationResult.fail("Public Internet Mode requires HTTPS/WSS. Unencrypted HTTP is prohibited.");
            }
        }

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

        return ValidationResult.ok(new ResolvedEndpoints(normalizedBase, apiBase, wsUrl, isHttps, loopback, privateLan));
    }

    public static boolean isLoopbackHost(@NonNull String host) {
        String cleaned = host.trim().toLowerCase(Locale.US);
        if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
            cleaned = cleaned.substring(1, cleaned.length() - 1);
        }
        return "127.0.0.1".equals(cleaned) || "localhost".equals(cleaned) || "::1".equals(cleaned);
    }

    public static boolean isPrivateRfc1918Ipv4(@Nullable String host) {
        if (host == null || host.trim().isEmpty()) {
            return false;
        }
        String cleaned = host.trim();
        String[] parts = cleaned.split("\\.");
        if (parts.length != 4) {
            return false;
        }
        int[] octets = new int[4];
        for (int i = 0; i < 4; i++) {
            try {
                int v = Integer.parseInt(parts[i]);
                if (v < 0 || v > 255) return false;
                octets[i] = v;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        if (octets[0] == 10) return true;
        if (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31) return true;
        return octets[0] == 192 && octets[1] == 168;
    }

    public static boolean isPrivateLanHost(@Nullable String host) {
        if (host == null || host.trim().isEmpty()) {
            return false;
        }
        String cleaned = host.trim().toLowerCase(Locale.US);
        if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
            cleaned = cleaned.substring(1, cleaned.length() - 1);
        }
        int zoneIdx = cleaned.indexOf('%');
        if (zoneIdx >= 0) {
            cleaned = cleaned.substring(0, zoneIdx);
        }
        if (cleaned.startsWith("::ffff:")) {
            cleaned = cleaned.substring("::ffff:".length());
        }
        if (isPrivateRfc1918Ipv4(cleaned)) {
            return true;
        }
        // Strictly validate IPv6 literal syntax before matching ULA (fc00::/7) or link-local (fe80::/10)
        // so public domain names like fc.attacker.com or fd.example.com NEVER pass as private LAN hosts.
        if (!isIpv6Literal(cleaned)) {
            return false;
        }
        return cleaned.matches("^f[cd][0-9a-f]{2}:.*") || cleaned.matches("^fe[89ab][0-9a-f]:.*");
    }

    private static boolean isIpv6Literal(@NonNull String value) {
        if (value.isEmpty() || value.indexOf('.') >= 0) {
            return false;
        }
        int colonCount = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == ':') {
                colonCount++;
            } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return colonCount >= 2;
    }

    public static boolean isPrivateLanOrLoopbackHost(@Nullable String host) {
        if (host == null || host.trim().isEmpty()) {
            return false;
        }
        return isLoopbackHost(host) || isPrivateLanHost(host);
    }
}
