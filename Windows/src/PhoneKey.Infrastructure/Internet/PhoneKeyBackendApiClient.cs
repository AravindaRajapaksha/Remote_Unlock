using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Typed HTTP REST client aligned with the exact implemented PhoneKey backend endpoints under
/// <c>/api/v1</c>. Uses standard OS TLS certificate validation (never bypassed), strict JSON parsing,
/// and transmits session credentials strictly via <c>Authorization: Bearer</c> headers (never URLs).
/// </summary>
public sealed class PhoneKeyBackendApiClient : IBackendApiClient, IDisposable
{
    private const int MaxResponseBytes = 256 * 1024;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 12
    };

    private readonly HttpClient _httpClient;
    private readonly bool _ownsHttpClient;

    public PhoneKeyBackendApiClient(
        HttpMessageHandler? customHandler = null,
        Func<LocalTlsPinContext>? localTlsContextProvider = null)
    {
        if (customHandler is not null)
        {
            _httpClient = new HttpClient(customHandler, disposeHandler: false);
            _ownsHttpClient = true;
        }
        else
        {
            var sslOptions = new SslClientAuthenticationOptions
            {
                // Strictly enforce TLS 1.2 / 1.3 with standard OS CA & hostname validation (never bypassed)
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.Online
            };

            if (localTlsContextProvider is not null)
            {
                sslOptions.RemoteCertificateValidationCallback = (sender, cert, _, sslPolicyErrors) =>
                {
                    if (sslPolicyErrors == SslPolicyErrors.None)
                    {
                        return true;
                    }

                    string? targetHost = (sender as SslStream)?.TargetHostName;
                    X509Certificate2? cert2 = cert as X509Certificate2;
                    bool createdTemp = false;
                    if (cert2 is null && cert is not null)
                    {
                        cert2 = new X509Certificate2(cert);
                        createdTemp = true;
                    }

                    try
                    {
                        return LocalTlsTrustValidator.ValidateServerCertificate(
                            targetHost,
                            cert2,
                            sslPolicyErrors,
                            localTlsContextProvider());
                    }
                    finally
                    {
                        if (createdTemp)
                        {
                            cert2?.Dispose();
                        }
                    }
                };
            }

            var handler = new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                AllowAutoRedirect = false,
                SslOptions = sslOptions
            };
            _httpClient = new HttpClient(handler, disposeHandler: true);
            _ownsHttpClient = true;
        }

        _httpClient.Timeout = Timeout.InfiniteTimeSpan;
        _httpClient.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("PhoneKey-Windows/1.0.0");
    }

    public async Task<ServerHealthStatus> GetHealthAsync(
        Uri baseUri,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var (status, body) = await SendJsonAsync(
            HttpMethod.Get,
            BuildEndpoint(baseUri, "/health"),
            bodyObject: null,
            bearerToken: null,
            timeout,
            cancellationToken);

        if (status == HttpStatusCode.ServiceUnavailable)
        {
            try
            {
                var degraded = WebSocketEnvelopeParser.ParseHealthResponse(body);
                return degraded;
            }
            catch
            {
                throw new BackendApiException(status, "SERVER_DEGRADED", "Backend reported 503 Service Unavailable.");
            }
        }

        EnsureSuccess(status, body);
        return WebSocketEnvelopeParser.ParseHealthResponse(body);
    }

    public async Task<DeviceRegistrationApiResult> RegisterWindowsDeviceAsync(
        Uri baseUri,
        string ownerKey,
        string? ownerDisplayName,
        string deviceId,
        string displayName,
        string publicKeySpkiBase64,
        string timestampUtcIso,
        string nonceBase64,
        string proofOfPossessionSignatureBase64,
        TimeSpan timeout,
        CancellationToken cancellationToken = default,
        string? enrollmentToken = null)
    {
        var payload = new
        {
            ownerKey,
            ownerDisplayName = string.IsNullOrWhiteSpace(ownerDisplayName) ? null : ownerDisplayName,
            deviceId,
            displayName,
            deviceType = "WINDOWS",
            publicKeySpkiBase64,
            timestampUtc = timestampUtcIso,
            nonceBase64,
            proofOfPossessionSignatureBase64
        };

        var extraHeaders = string.IsNullOrWhiteSpace(enrollmentToken)
            ? null
            : new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["X-PhoneKey-Enrollment-Token"] = enrollmentToken.Trim()
            };

        var (status, body) = await SendJsonAsync(
            HttpMethod.Post,
            BuildEndpoint(baseUri, "/devices/register"),
            payload,
            bearerToken: null,
            timeout,
            cancellationToken,
            extraHeaders);

        EnsureSuccess(status, body);
        var dto = DeserializeStrict<RegisterDeviceResponseDto>(body);
        if (dto.Device is null || dto.Session is null)
        {
            throw new FormatException("Registration response missing device or session payload.");
        }

        return new DeviceRegistrationApiResult
        {
            Device = MapDevice(dto.Device),
            Session = MapSession(dto.Session, baseUri)
        };
    }

    public async Task<SessionLoginChallenge> RequestSessionLoginChallengeAsync(
        Uri baseUri,
        string deviceId,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var (status, body) = await SendJsonAsync(
            HttpMethod.Post,
            BuildEndpoint(baseUri, "/auth/session/challenge"),
            new { deviceId },
            bearerToken: null,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
        var dto = DeserializeStrict<SessionChallengeDto>(body);
        if (string.IsNullOrWhiteSpace(dto.NonceId) || string.IsNullOrWhiteSpace(dto.NonceBase64))
        {
            throw new FormatException("Session login challenge response missing nonceId or nonceBase64.");
        }

        return new SessionLoginChallenge
        {
            NonceId = dto.NonceId,
            NonceBase64 = dto.NonceBase64,
            ExpiresAtUtc = ParseRequiredUtc(dto.ExpiresAtUtc, "expiresAtUtc")
        };
    }

    public async Task<IssuedDeviceSession> VerifySessionLoginAsync(
        Uri baseUri,
        string deviceId,
        string nonceId,
        string signatureBase64,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var (status, body) = await SendJsonAsync(
            HttpMethod.Post,
            BuildEndpoint(baseUri, "/auth/session/verify"),
            new { deviceId, nonceId, signatureBase64 },
            bearerToken: null,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
        var dto = DeserializeStrict<SessionDto>(body);
        return MapSession(dto, baseUri);
    }

    public async Task<IssuedDeviceSession> RotateSessionAsync(
        Uri baseUri,
        string bearerToken,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var (status, body) = await SendJsonAsync(
            HttpMethod.Post,
            BuildEndpoint(baseUri, "/auth/session/rotate"),
            bodyObject: null,
            bearerToken,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
        var dto = DeserializeStrict<SessionDto>(body);
        return MapSession(dto, baseUri);
    }

    public async Task RevokeCurrentSessionAsync(
        Uri baseUri,
        string bearerToken,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var (status, body) = await SendJsonAsync(
            HttpMethod.Post,
            BuildEndpoint(baseUri, "/auth/session/revoke"),
            bodyObject: null,
            bearerToken,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
    }

    public async Task<IReadOnlyList<ServerDeviceSummary>> ListDevicesAsync(
        Uri baseUri,
        string bearerToken,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var (status, body) = await SendJsonAsync(
            HttpMethod.Get,
            BuildEndpoint(baseUri, "/devices"),
            bodyObject: null,
            bearerToken,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
        var dto = DeserializeStrict<DeviceListResponseDto>(body);
        return (dto.Devices ?? new List<DeviceSummaryWireDto>()).Select(MapDevice).ToList();
    }

    public async Task<ServerDeviceSummary> UpdateDeviceAsync(
        Uri baseUri,
        string bearerToken,
        string targetDeviceId,
        string? displayName,
        bool? isEnabled,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var payload = new
        {
            displayName,
            isEnabled
        };

        var (status, body) = await SendJsonAsync(
            HttpMethod.Patch,
            BuildEndpoint(baseUri, $"/devices/{Uri.EscapeDataString(targetDeviceId)}"),
            payload,
            bearerToken,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
        var dto = DeserializeStrict<UpdateDeviceResponseDto>(body);
        if (dto.Device is null)
        {
            throw new FormatException("Device update response missing 'device' object.");
        }
        return MapDevice(dto.Device);
    }

    public async Task<DateTimeOffset> RevokeDeviceAsync(
        Uri baseUri,
        string bearerToken,
        string targetDeviceId,
        string? reason,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var (status, body) = await SendJsonAsync(
            HttpMethod.Post,
            BuildEndpoint(baseUri, $"/devices/{Uri.EscapeDataString(targetDeviceId)}/revoke"),
            string.IsNullOrWhiteSpace(reason) ? new { } : new { reason },
            bearerToken,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
        var dto = DeserializeStrict<RevokeDeviceResponseDto>(body);
        return ParseRequiredUtc(dto.RevokedAtUtc, "revokedAtUtc");
    }

    public async Task<PairingSessionInfo> CreatePairingSessionAsync(
        Uri baseUri,
        string bearerToken,
        int? expiresInSeconds,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        object payload = expiresInSeconds.HasValue
            ? new { expiresInSeconds = Math.Clamp(expiresInSeconds.Value, 30, 600) }
            : new { };

        var (status, body) = await SendJsonAsync(
            HttpMethod.Post,
            BuildEndpoint(baseUri, "/pairing/sessions"),
            payload,
            bearerToken,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
        var dto = DeserializeStrict<CreatePairingResponseDto>(body);
        if (dto.QrPayload is null ||
            string.IsNullOrWhiteSpace(dto.PairingId) ||
            string.IsNullOrWhiteSpace(dto.PairingSecret))
        {
            throw new FormatException("Pairing session creation response missing pairingId, pairingSecret, or qrPayload.");
        }

        var qrPayload = new PairingQrPayload
        {
            ProtocolVersion = dto.QrPayload.ProtocolVersion,
            PairingId = dto.QrPayload.PairingId,
            PairingSecret = dto.QrPayload.PairingSecret,
            WindowsDeviceId = dto.QrPayload.WindowsDeviceId,
            WindowsDisplayName = dto.QrPayload.WindowsDisplayName,
            WindowsPublicKeyFingerprint = dto.QrPayload.WindowsPublicKeyFingerprint,
            ExpiresAtUtc = ParseRequiredUtc(dto.QrPayload.ExpiresAtUtc, "qrPayload.expiresAtUtc")
        };

        // Serialize canonical JSON for QR code encoding (contains zero private keys or long-lived session tokens)
        string qrJson = JsonSerializer.Serialize(dto.QrPayload, JsonOptions);

        return new PairingSessionInfo
        {
            PairingId = dto.PairingId,
            PairingSecret = dto.PairingSecret,
            ExpiresAtUtc = ParseRequiredUtc(dto.ExpiresAtUtc, "expiresAtUtc"),
            QrPayload = qrPayload,
            QrPayloadJson = qrJson,
            Status = "PENDING"
        };
    }

    public async Task<PairingConfirmationResult> ConfirmPairingSessionAsync(
        Uri baseUri,
        string bearerToken,
        string pairingId,
        string androidDeviceId,
        string androidPublicKeyFingerprint,
        string approvalSignatureBase64,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var (status, body) = await SendJsonAsync(
            HttpMethod.Post,
            BuildEndpoint(baseUri, $"/pairing/sessions/{Uri.EscapeDataString(pairingId)}/confirm"),
            new
            {
                androidDeviceId,
                androidPublicKeyFingerprint,
                approvalSignatureBase64
            },
            bearerToken,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
        var dto = DeserializeStrict<ConfirmPairingResponseDto>(body);
        return new PairingConfirmationResult
        {
            PairingId = dto.PairingId,
            LinkId = dto.LinkId,
            WindowsDeviceId = dto.WindowsDeviceId,
            AndroidDeviceId = dto.AndroidDeviceId,
            AndroidPublicKeySpkiBase64 = dto.AndroidPublicKeySpkiBase64,
            AndroidPublicKeyFingerprint = dto.AndroidPublicKeyFingerprint,
            PairedAtUtc = ParseRequiredUtc(dto.PairedAtUtc, "pairedAtUtc")
        };
    }

    public async Task CancelPairingSessionAsync(
        Uri baseUri,
        string bearerToken,
        string pairingId,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var (status, body) = await SendJsonAsync(
            HttpMethod.Post,
            BuildEndpoint(baseUri, $"/pairing/sessions/{Uri.EscapeDataString(pairingId)}/cancel"),
            bodyObject: new { },
            bearerToken,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
    }

    public async Task<RemoteAuthSessionStatus> GetAuthSessionStatusAsync(
        Uri baseUri,
        string bearerToken,
        string authSessionId,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var (status, body) = await SendJsonAsync(
            HttpMethod.Get,
            BuildEndpoint(baseUri, $"/auth-sessions/{Uri.EscapeDataString(authSessionId)}"),
            bodyObject: null,
            bearerToken,
            timeout,
            cancellationToken);

        EnsureSuccess(status, body);
        var dto = DeserializeStrict<AuthSessionStatusWireDto>(body);
        return new RemoteAuthSessionStatus
        {
            AuthSessionId = dto.AuthSessionId,
            WindowsDeviceId = dto.WindowsDeviceId,
            AndroidDeviceId = dto.AndroidDeviceId,
            ProtocolVersion = dto.ProtocolVersion,
            Purpose = dto.Purpose,
            Status = dto.Status,
            ChallengeId = dto.ChallengeId,
            VerificationOutcome = dto.VerificationOutcome,
            VerificationMessage = dto.VerificationMessage,
            ExpiresAtUtc = ParseRequiredUtc(dto.ExpiresAtUtc, "expiresAtUtc"),
            CompletedAtUtc = ParseOptionalUtc(dto.CompletedAtUtc),
            CreatedAtUtc = ParseRequiredUtc(dto.CreatedAtUtc, "createdAtUtc")
        };
    }

    private async Task<(HttpStatusCode Status, string Body)> SendJsonAsync(
        HttpMethod method,
        Uri requestUri,
        object? bodyObject,
        string? bearerToken,
        TimeSpan timeout,
        CancellationToken cancellationToken,
        IReadOnlyDictionary<string, string>? extraHeaders = null)
    {
        using var request = new HttpRequestMessage(method, requestUri);
        if (!string.IsNullOrWhiteSpace(bearerToken))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken);
        }

        if (extraHeaders is not null)
        {
            foreach (var kvp in extraHeaders)
            {
                request.Headers.TryAddWithoutValidation(kvp.Key, kvp.Value);
            }
        }

        if (bodyObject is not null)
        {
            string json = JsonSerializer.Serialize(bodyObject, JsonOptions);
            request.Content = new StringContent(json, Encoding.UTF8, "application/json");
        }

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(timeout);

        using var response = await _httpClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cts.Token);
        if (response.Content.Headers.ContentLength > MaxResponseBytes)
        {
            throw new FormatException($"Backend response exceeded maximum allowed size ({MaxResponseBytes} bytes).");
        }

        await using var stream = await response.Content.ReadAsStreamAsync(cts.Token);
        using var mem = new MemoryStream();
        byte[] buffer = new byte[4096];
        int totalRead = 0;
        int read;
        while ((read = await stream.ReadAsync(buffer, cts.Token)) > 0)
        {
            totalRead += read;
            if (totalRead > MaxResponseBytes)
            {
                throw new FormatException($"Backend response exceeded maximum allowed size ({MaxResponseBytes} bytes).");
            }
            mem.Write(buffer, 0, read);
        }

        string bodyText = Encoding.UTF8.GetString(mem.ToArray());
        return (response.StatusCode, bodyText);
    }

    private static Uri BuildEndpoint(Uri baseUri, string relativeApiPath)
    {
        string normalizedBase = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
        return new Uri($"{normalizedBase}{PhoneKeyProtocolConstants.ApiBasePath}{relativeApiPath}", UriKind.Absolute);
    }

    private static void EnsureSuccess(HttpStatusCode statusCode, string body)
    {
        int code = (int)statusCode;
        if (code is >= 200 and < 300)
        {
            return;
        }

        string errCode = $"HTTP_{code}";
        string errMessage = $"Server returned HTTP {code}.";

        if (!string.IsNullOrWhiteSpace(body))
        {
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.TryGetProperty("error", out var errObj) && errObj.ValueKind == JsonValueKind.Object)
                {
                    if (errObj.TryGetProperty("code", out var cEl) && cEl.ValueKind == JsonValueKind.String)
                    {
                        errCode = cEl.GetString() ?? errCode;
                    }
                    if (errObj.TryGetProperty("message", out var mEl) && mEl.ValueKind == JsonValueKind.String)
                    {
                        errMessage = mEl.GetString() ?? errMessage;
                    }
                }
            }
            catch
            {
                // Keep default structured error code/message
            }
        }

        throw new BackendApiException(statusCode, errCode, errMessage);
    }

    private static T DeserializeStrict<T>(string json) where T : class
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            throw new FormatException($"Expected JSON response for {typeof(T).Name}, but body was empty.");
        }

        T? parsed = JsonSerializer.Deserialize<T>(json, JsonOptions);
        return parsed ?? throw new FormatException($"Failed to deserialize backend response as {typeof(T).Name}.");
    }

    private static DateTimeOffset ParseRequiredUtc(string? raw, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(raw) || !DateTimeOffset.TryParse(raw, out var dto))
        {
            throw new FormatException($"Backend response missing valid ISO-8601 timestamp '{fieldName}'.");
        }
        return dto.ToUniversalTime();
    }

    private static DateTimeOffset? ParseOptionalUtc(string? raw)
        => !string.IsNullOrWhiteSpace(raw) && DateTimeOffset.TryParse(raw, out var dto)
            ? dto.ToUniversalTime()
            : null;

    private static IssuedDeviceSession MapSession(SessionDto dto, Uri baseUri)
    {
        if (string.IsNullOrWhiteSpace(dto.SessionId) || string.IsNullOrWhiteSpace(dto.SessionToken))
        {
            throw new FormatException("Session response missing sessionId or sessionToken.");
        }

        return new IssuedDeviceSession
        {
            SessionId = dto.SessionId,
            SessionToken = dto.SessionToken,
            ExpiresAtUtc = ParseRequiredUtc(dto.ExpiresAtUtc, "expiresAtUtc"),
            ServerUrl = baseUri.GetLeftPart(UriPartial.Authority).TrimEnd('/')
        };
    }

    private static ServerDeviceSummary MapDevice(DeviceSummaryWireDto dto) => new()
    {
        DeviceId = dto.DeviceId,
        DisplayName = dto.DisplayName,
        DeviceType = dto.DeviceType,
        PublicKeyAlgorithm = dto.PublicKeyAlgorithm,
        PublicKeyFormat = dto.PublicKeyFormat,
        PublicKeyFingerprint = dto.PublicKeyFingerprint,
        IsEnabled = dto.IsEnabled,
        IsRevoked = dto.IsRevoked,
        RevokedAtUtc = ParseOptionalUtc(dto.RevokedAtUtc),
        LastSeenAtUtc = ParseOptionalUtc(dto.LastSeenAtUtc),
        RegisteredAtUtc = ParseRequiredUtc(dto.RegisteredAtUtc, "registeredAtUtc"),
        IsOnline = dto.IsOnline,
        PairedWithDeviceIds = dto.PairedWithDeviceIds ?? new List<string>()
    };

    public void Dispose()
    {
        if (_ownsHttpClient)
        {
            _httpClient.Dispose();
        }
    }

    // Internal wire DTOs aligned with Server/src/controllers/apiControllers.ts
    private sealed class RegisterDeviceResponseDto
    {
        public DeviceSummaryWireDto? Device { get; set; }
        public SessionDto? Session { get; set; }
    }

    private sealed class SessionChallengeDto
    {
        public string NonceId { get; set; } = string.Empty;
        public string NonceBase64 { get; set; } = string.Empty;
        public string ExpiresAtUtc { get; set; } = string.Empty;
    }

    private sealed class SessionDto
    {
        public string SessionId { get; set; } = string.Empty;
        public string SessionToken { get; set; } = string.Empty;
        public string ExpiresAtUtc { get; set; } = string.Empty;
    }

    private sealed class DeviceListResponseDto
    {
        public List<DeviceSummaryWireDto>? Devices { get; set; }
    }

    private sealed class UpdateDeviceResponseDto
    {
        public DeviceSummaryWireDto? Device { get; set; }
    }

    private sealed class RevokeDeviceResponseDto
    {
        public string DeviceId { get; set; } = string.Empty;
        public string RevokedAtUtc { get; set; } = string.Empty;
    }

    private sealed class DeviceSummaryWireDto
    {
        public string DeviceId { get; set; } = string.Empty;
        public string DisplayName { get; set; } = string.Empty;
        public string DeviceType { get; set; } = string.Empty;
        public string PublicKeyAlgorithm { get; set; } = string.Empty;
        public string PublicKeyFormat { get; set; } = string.Empty;
        public string PublicKeyFingerprint { get; set; } = string.Empty;
        public bool IsEnabled { get; set; }
        public bool IsRevoked { get; set; }
        public string? RevokedAtUtc { get; set; }
        public string? LastSeenAtUtc { get; set; }
        public string RegisteredAtUtc { get; set; } = string.Empty;
        public bool IsOnline { get; set; }
        public List<string>? PairedWithDeviceIds { get; set; }
    }

    private sealed class CreatePairingResponseDto
    {
        public string PairingId { get; set; } = string.Empty;
        public string PairingSecret { get; set; } = string.Empty;
        public string ExpiresAtUtc { get; set; } = string.Empty;
        public PairingQrPayloadWireDto? QrPayload { get; set; }
    }

    private sealed class PairingQrPayloadWireDto
    {
        public int ProtocolVersion { get; set; }
        public string PairingId { get; set; } = string.Empty;
        public string PairingSecret { get; set; } = string.Empty;
        public string WindowsDeviceId { get; set; } = string.Empty;
        public string WindowsDisplayName { get; set; } = string.Empty;
        public string WindowsPublicKeyFingerprint { get; set; } = string.Empty;
        public string ExpiresAtUtc { get; set; } = string.Empty;
    }

    private sealed class ConfirmPairingResponseDto
    {
        public string PairingId { get; set; } = string.Empty;
        public string LinkId { get; set; } = string.Empty;
        public string WindowsDeviceId { get; set; } = string.Empty;
        public string AndroidDeviceId { get; set; } = string.Empty;
        public string AndroidPublicKeySpkiBase64 { get; set; } = string.Empty;
        public string AndroidPublicKeyFingerprint { get; set; } = string.Empty;
        public string PairedAtUtc { get; set; } = string.Empty;
    }

    private sealed class AuthSessionStatusWireDto
    {
        public string AuthSessionId { get; set; } = string.Empty;
        public string WindowsDeviceId { get; set; } = string.Empty;
        public string AndroidDeviceId { get; set; } = string.Empty;
        public int ProtocolVersion { get; set; }
        public string Purpose { get; set; } = string.Empty;
        public string Status { get; set; } = string.Empty;
        public string? ChallengeId { get; set; }
        public string? VerificationOutcome { get; set; }
        public string? VerificationMessage { get; set; }
        public string ExpiresAtUtc { get; set; } = string.Empty;
        public string? CompletedAtUtc { get; set; }
        public string CreatedAtUtc { get; set; } = string.Empty;
    }
}
