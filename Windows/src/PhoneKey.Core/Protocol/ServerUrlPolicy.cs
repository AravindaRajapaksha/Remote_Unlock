using System.Net;

namespace PhoneKey.Core.Protocol;

/// <summary>
/// Resolved and security-validated HTTP/WebSocket endpoints for the PhoneKey backend server.
/// </summary>
public sealed record ResolvedServerEndpoints
{
    public required Uri HttpBaseUri { get; init; }
    public required Uri WebSocketUri { get; init; }
    public required bool IsLoopback { get; init; }
    public required bool IsEncryptedTls { get; init; }
    public string NormalizedBaseUrl => HttpBaseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
}

/// <summary>
/// Enforces transport security policy for PhoneKey server connections:
/// - Production builds and ALL non-loopback hosts MUST use HTTPS and WSS.
/// - Unencrypted HTTP/WS is permitted ONLY for explicit local loopback development
///   (<c>127.0.0.1</c>, <c>localhost</c>, <c>::1</c>) when explicitly opted in.
/// - Never automatically falls back from HTTPS/WSS to HTTP/WS.
/// - Never permits credentials, query strings, or fragments in server base URLs.
/// </summary>
public static class ServerUrlPolicy
{
    public static bool TryValidateAndResolve(
        string? rawBaseUrl,
        bool allowInsecureLoopbackHttp,
        out ResolvedServerEndpoints? endpoints,
        out string error,
        bool requireStrictProductionTls = false)
    {
        endpoints = null;
        error = string.Empty;

        if (string.IsNullOrWhiteSpace(rawBaseUrl))
        {
            error = "Server address is not configured.";
            return false;
        }

        string trimmed = rawBaseUrl.Trim().TrimEnd('/');
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri))
        {
            error = "Server address must be a valid absolute URL (for example, https://phonekey.example.com or http://127.0.0.1:8443).";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            error = "Server address must not embed credentials in the URL.";
            return false;
        }

        if (!string.IsNullOrEmpty(uri.Query) || !string.IsNullOrEmpty(uri.Fragment))
        {
            error = "Server base URL must not contain query parameters or fragments.";
            return false;
        }

        bool isHttps = string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        bool isHttp = string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase);
        if (!isHttps && !isHttp)
        {
            error = $"Unsupported URL scheme '{uri.Scheme}'. Only HTTPS (or HTTP for explicit local loopback development) is permitted.";
            return false;
        }

        bool isLoopback = IsLoopbackHost(uri.Host);

        if (isHttp)
        {
            if (requireStrictProductionTls)
            {
                error = "Unencrypted HTTP is prohibited in production mode. Configure an HTTPS server URL.";
                return false;
            }

            if (!isLoopback)
            {
                error = $"Unencrypted HTTP is strictly prohibited for non-loopback host '{uri.Host}'. Use HTTPS.";
                return false;
            }

            if (!allowInsecureLoopbackHttp)
            {
                error = "Local loopback HTTP is disabled in Settings. Enable local loopback HTTP for development or use HTTPS.";
                return false;
            }
        }

        var httpBuilder = new UriBuilder(uri)
        {
            Path = "/",
            Query = string.Empty,
            Fragment = string.Empty
        };

        var wsBuilder = new UriBuilder(uri)
        {
            Scheme = isHttps ? "wss" : "ws",
            Path = PhoneKeyProtocolConstants.WebSocketPath,
            Query = string.Empty,
            Fragment = string.Empty
        };

        endpoints = new ResolvedServerEndpoints
        {
            HttpBaseUri = httpBuilder.Uri,
            WebSocketUri = wsBuilder.Uri,
            IsLoopback = isLoopback,
            IsEncryptedTls = isHttps
        };
        return true;
    }

    public static bool IsLoopbackHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        string cleaned = host.Trim().Trim('[', ']');
        if (string.Equals(cleaned, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return IPAddress.TryParse(cleaned, out var ip) && IPAddress.IsLoopback(ip);
    }
}
