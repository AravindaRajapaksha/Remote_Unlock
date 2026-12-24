using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Models;

namespace PhoneKey.Core.Protocol;

/// <summary>
/// Exact WebSocket message type identifiers aligned with <c>Server/src/models/protocol.ts</c>.
/// </summary>
public static class WsMessageTypes
{
    public const string DeviceConnect = "DEVICE_CONNECT";
    public const string DeviceAuth = "DEVICE_AUTH";
    public const string DeviceAuthAck = "DEVICE_AUTH_ACK";
    public const string SessionRefresh = "SESSION_REFRESH";
    public const string SessionRefreshAck = "SESSION_REFRESH_ACK";
    public const string Heartbeat = "HEARTBEAT";
    public const string HeartbeatAck = "HEARTBEAT_ACK";
    public const string DeviceStatus = "DEVICE_STATUS";
    public const string WindowsSessionState = "WINDOWS_SESSION_STATE";
    public const string PairingNotification = "PAIRING_NOTIFICATION";
    public const string AuthSessionRequest = "AUTH_SESSION_REQUEST";
    public const string AuthChallenge = "AUTH_CHALLENGE";
    public const string AuthResponse = "AUTH_RESPONSE";
    public const string AuthVerificationResult = "AUTH_VERIFICATION_RESULT";
    public const string AuthCancel = "AUTH_CANCEL";
    public const string AuthExpired = "AUTH_EXPIRED";
    public const string Error = "ERROR";

    public static readonly HashSet<string> SupportedServerTypes = new(StringComparer.Ordinal)
    {
        DeviceConnect,
        DeviceAuthAck,
        SessionRefreshAck,
        HeartbeatAck,
        DeviceStatus,
        WindowsSessionState,
        PairingNotification,
        AuthSessionRequest,
        AuthChallenge,
        AuthResponse,
        AuthVerificationResult,
        AuthCancel,
        AuthExpired,
        Error
    };
}

public sealed record WsEnvelopeDto<TPayload>
{
    [JsonPropertyName("protocolVersion")]
    public int ProtocolVersion { get; init; } = PhoneKeyProtocolConstants.CurrentProtocolVersion;

    [JsonPropertyName("correlationId")]
    public required string CorrelationId { get; init; }

    [JsonPropertyName("type")]
    public required string Type { get; init; }

    [JsonPropertyName("timestampUtc")]
    public required string TimestampUtc { get; init; }

    [JsonPropertyName("payload")]
    public required TPayload Payload { get; init; }
}

public sealed record AuthChallengeWireDto
{
    [JsonPropertyName("protocolVersion")]
    public int ProtocolVersion { get; init; }

    [JsonPropertyName("challengeId")]
    public required string ChallengeId { get; init; }

    [JsonPropertyName("nonceBase64")]
    public required string NonceBase64 { get; init; }

    [JsonPropertyName("laptopDeviceId")]
    public required string LaptopDeviceId { get; init; }

    [JsonPropertyName("smartphoneDeviceId")]
    public required string SmartphoneDeviceId { get; init; }

    [JsonPropertyName("purpose")]
    public required string Purpose { get; init; }

    [JsonPropertyName("issuedAtUtc")]
    public required string IssuedAtUtc { get; init; }

    [JsonPropertyName("expiresAtUtc")]
    public required string ExpiresAtUtc { get; init; }

    public static AuthChallengeWireDto FromChallenge(AuthenticationChallenge challenge) => new()
    {
        ProtocolVersion = challenge.ProtocolVersion,
        ChallengeId = challenge.ChallengeId,
        NonceBase64 = challenge.NonceBase64,
        LaptopDeviceId = challenge.LaptopDeviceId,
        SmartphoneDeviceId = challenge.SmartphoneDeviceId,
        Purpose = ChallengePayloadCodec.EncodePurposeToken(challenge.Purpose),
        IssuedAtUtc = challenge.IssuedAtUtc.ToUniversalTime().ToString("O"),
        ExpiresAtUtc = challenge.ExpiresAtUtc.ToUniversalTime().ToString("O")
    };
}

public sealed record AuthResponseWireDto
{
    [JsonPropertyName("protocolVersion")]
    public int ProtocolVersion { get; init; }

    [JsonPropertyName("challengeId")]
    public string ChallengeId { get; init; } = string.Empty;

    [JsonPropertyName("smartphoneDeviceId")]
    public string SmartphoneDeviceId { get; init; } = string.Empty;

    [JsonPropertyName("signatureAlgorithm")]
    public string SignatureAlgorithm { get; init; } = string.Empty;

    [JsonPropertyName("signatureBase64")]
    public string SignatureBase64 { get; init; } = string.Empty;

    [JsonPropertyName("respondedAtUtc")]
    public string? RespondedAtUtc { get; init; }

    public AuthenticationResponse ToCoreResponse() => new()
    {
        ProtocolVersion = (ushort)Math.Clamp(ProtocolVersion, 0, ushort.MaxValue),
        ChallengeId = ChallengeId,
        SmartphoneDeviceId = SmartphoneDeviceId,
        SignatureAlgorithm = SignatureAlgorithm,
        SignatureBase64 = SignatureBase64,
        RespondedAtUtc = DateTimeOffset.TryParse(RespondedAtUtc, out var dto) ? dto.ToUniversalTime() : null
    };
}

public sealed record ParsedWsEnvelope
{
    public required int ProtocolVersion { get; init; }
    public required string CorrelationId { get; init; }
    public required string Type { get; init; }
    public DateTimeOffset? TimestampUtc { get; init; }
    public required JsonElement Payload { get; init; }
}

/// <summary>
/// Strict fail-closed parser for incoming PhoneKey backend WebSocket messages.
/// Enforces max message size, protocol version, known message types, and safe correlation IDs.
/// </summary>
public static class WebSocketEnvelopeParser
{
    public static readonly JsonSerializerOptions WireJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 12
    };

    public static bool TryParse(
        ReadOnlySpan<byte> utf8Bytes,
        out ParsedWsEnvelope? envelope,
        out string errorCode,
        out string errorMessage)
    {
        envelope = null;
        errorCode = string.Empty;
        errorMessage = string.Empty;

        if (utf8Bytes.Length == 0)
        {
            errorCode = "EMPTY_MESSAGE";
            errorMessage = "WebSocket frame was empty.";
            return false;
        }

        if (utf8Bytes.Length > PhoneKeyProtocolConstants.MaxWebSocketMessageBytes)
        {
            errorCode = "MESSAGE_TOO_LARGE";
            errorMessage = $"WebSocket message exceeded maximum allowed size of {PhoneKeyProtocolConstants.MaxWebSocketMessageBytes} bytes.";
            return false;
        }

        try
        {
            using var doc = JsonDocument.Parse(utf8Bytes.ToArray(), new JsonDocumentOptions { MaxDepth = 12 });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                errorCode = "MALFORMED_ENVELOPE";
                errorMessage = "WebSocket envelope must be a JSON object.";
                return false;
            }

            if (!root.TryGetProperty("protocolVersion", out var verEl) ||
                verEl.ValueKind != JsonValueKind.Number ||
                !verEl.TryGetInt32(out int protocolVersion))
            {
                errorCode = "MISSING_PROTOCOL_VERSION";
                errorMessage = "WebSocket envelope is missing a numeric protocolVersion.";
                return false;
            }

            if (protocolVersion != PhoneKeyProtocolConstants.CurrentProtocolVersion)
            {
                errorCode = "UNSUPPORTED_PROTOCOL_VERSION";
                errorMessage = $"Unsupported WebSocket protocol version '{protocolVersion}'. Expected version {PhoneKeyProtocolConstants.CurrentProtocolVersion}.";
                return false;
            }

            if (!root.TryGetProperty("type", out var typeEl) || typeEl.ValueKind != JsonValueKind.String)
            {
                errorCode = "MISSING_MESSAGE_TYPE";
                errorMessage = "WebSocket envelope is missing a string 'type' field.";
                return false;
            }

            string msgType = typeEl.GetString() ?? string.Empty;
            if (!WsMessageTypes.SupportedServerTypes.Contains(msgType))
            {
                errorCode = "UNSUPPORTED_MESSAGE_TYPE";
                errorMessage = $"Unsupported WebSocket message type '{msgType}'.";
                return false;
            }

            if (!root.TryGetProperty("correlationId", out var corrEl) || corrEl.ValueKind != JsonValueKind.String)
            {
                errorCode = "MISSING_CORRELATION_ID";
                errorMessage = "WebSocket envelope is missing correlationId.";
                return false;
            }

            string correlationId = corrEl.GetString()?.Trim() ?? string.Empty;
            if (correlationId.Length < 3 || correlationId.Length > 128)
            {
                errorCode = "INVALID_CORRELATION_ID";
                errorMessage = "WebSocket correlationId is outside safe length bounds.";
                return false;
            }

            if (!root.TryGetProperty("payload", out var payloadEl) || payloadEl.ValueKind != JsonValueKind.Object)
            {
                errorCode = "MISSING_PAYLOAD";
                errorMessage = "WebSocket envelope is missing JSON object 'payload'.";
                return false;
            }

            DateTimeOffset? ts = null;
            if (root.TryGetProperty("timestampUtc", out var tsEl) &&
                tsEl.ValueKind == JsonValueKind.String &&
                DateTimeOffset.TryParse(tsEl.GetString(), out var parsedTs))
            {
                ts = parsedTs.ToUniversalTime();
            }

            envelope = new ParsedWsEnvelope
            {
                ProtocolVersion = protocolVersion,
                CorrelationId = correlationId,
                Type = msgType,
                TimestampUtc = ts,
                Payload = payloadEl.Clone()
            };
            return true;
        }
        catch (JsonException ex)
        {
            errorCode = "MALFORMED_JSON";
            errorMessage = $"WebSocket JSON parse failed: {ex.Message}";
            return false;
        }
    }

    public static byte[] SerializeOutgoing<TPayload>(string type, string correlationId, TPayload payload)
    {
        var envelope = new WsEnvelopeDto<TPayload>
        {
            ProtocolVersion = PhoneKeyProtocolConstants.CurrentProtocolVersion,
            CorrelationId = correlationId,
            Type = type,
            TimestampUtc = DateTimeOffset.UtcNow.ToString("O"),
            Payload = payload
        };

        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(envelope, WireJsonOptions);
        if (bytes.Length > PhoneKeyProtocolConstants.MaxWebSocketMessageBytes)
        {
            throw new InvalidOperationException(
                $"Outgoing WebSocket message '{type}' exceeds maximum allowed size ({PhoneKeyProtocolConstants.MaxWebSocketMessageBytes} bytes).");
        }
        return bytes;
    }

    public static ServerHealthStatus ParseHealthResponse(string json)
    {
        if (string.IsNullOrWhiteSpace(json))
        {
            throw new FormatException("Health response body was empty.");
        }

        using var doc = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 });
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new FormatException("Health response must be a JSON object.");
        }

        string status = GetRequiredString(root, "status");
        string service = GetRequiredString(root, "service");
        string version = GetOptionalString(root, "version") ?? "production";
        int protocolVersion = GetOptionalInt(root, "protocolVersion") ?? 0;
        string database = GetRequiredString(root, "database");
        string databaseProvider = GetOptionalString(root, "databaseProvider") ?? "protected";
        int activeWs = GetOptionalInt(root, "activeWebSocketConnections") ?? 0;
        bool unlockAuthority = root.TryGetProperty("windowsUnlockAuthority", out var ua) && ua.ValueKind == JsonValueKind.True;

        DateTimeOffset ts = DateTimeOffset.UtcNow;
        if (root.TryGetProperty("timestampUtc", out var tsEl) &&
            tsEl.ValueKind == JsonValueKind.String &&
            DateTimeOffset.TryParse(tsEl.GetString(), out var parsedTs))
        {
            ts = parsedTs.ToUniversalTime();
        }

        if (!string.Equals(service, "phonekey-server", StringComparison.OrdinalIgnoreCase))
        {
            throw new FormatException($"Unexpected service identifier '{service}'. Expected 'phonekey-server'.");
        }

        return new ServerHealthStatus
        {
            Status = status,
            Service = service,
            Version = version,
            ProtocolVersion = protocolVersion,
            Database = database,
            DatabaseProvider = databaseProvider,
            ActiveWebSocketConnections = activeWs,
            WindowsUnlockAuthority = unlockAuthority,
            TimestampUtc = ts
        };
    }

    private static string GetRequiredString(JsonElement obj, string propName)
    {
        if (!obj.TryGetProperty(propName, out var el) || el.ValueKind != JsonValueKind.String)
        {
            throw new FormatException($"Health response missing required string field '{propName}'.");
        }
        string? val = el.GetString();
        if (string.IsNullOrWhiteSpace(val))
        {
            throw new FormatException($"Health response field '{propName}' cannot be empty.");
        }
        return val;
    }

    private static string? GetOptionalString(JsonElement obj, string propName)
        => obj.TryGetProperty(propName, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    private static int? GetOptionalInt(JsonElement obj, string propName)
        => obj.TryGetProperty(propName, out var el) && el.ValueKind == JsonValueKind.Number && el.TryGetInt32(out int v) ? v : null;
}
