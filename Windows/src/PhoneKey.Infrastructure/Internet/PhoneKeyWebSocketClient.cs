using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Real-time authenticated WebSocket client for <c>/ws</c> on the PhoneKey backend server.
///
/// <para>
/// Security invariants:
/// - Single-flight connection guard prevents duplicate concurrent WebSocket connections.
/// - Never appends session tokens or secrets to the WebSocket URL query string.
/// - Never reports authenticated before receiving an explicit <c>DEVICE_AUTH_ACK</c> from the server.
/// - Rejects binary frames, messages exceeding 8,192 bytes, and unsupported protocol versions.
/// - Sends periodic application-level <c>HEARTBEAT</c> frames and shuts down cleanly on disconnect.
/// </para>
/// </summary>
public sealed class PhoneKeyWebSocketClient : IPhoneKeyWebSocketClient
{
    private readonly ILogger<PhoneKeyWebSocketClient>? _logger;
    private readonly Func<LocalTlsPinContext>? _localTlsContextProvider;
    private readonly SemaphoreSlim _connectGate = new(1, 1);
    private readonly SemaphoreSlim _sendGate = new(1, 1);

    private ClientWebSocket? _socket;
    private CancellationTokenSource? _sessionCts;
    private Task? _receiveTask;
    private Task? _heartbeatTask;
    private volatile bool _isAuthenticated;
    private volatile bool _intentionalDisconnect;
    private int _disposed;
    private DateTimeOffset? _lastActivityUtc;
    private int _heartbeatIntervalMs = 25_000;

    public PhoneKeyWebSocketClient(
        ILogger<PhoneKeyWebSocketClient>? logger = null,
        Func<LocalTlsPinContext>? localTlsContextProvider = null)
    {
        _logger = logger;
        _localTlsContextProvider = localTlsContextProvider;
    }

    public event EventHandler<WebSocketAuthAckEvent>? Authenticated;
    public event EventHandler<DeviceOnlineStatusEvent>? DeviceStatusReceived;
    public event EventHandler<PairingNotificationEvent>? PairingNotificationReceived;
    public event EventHandler<RemoteAuthRequestEvent>? AuthSessionRequested;
    public event EventHandler<RemoteAuthResponseEvent>? AuthResponseReceived;
    public event EventHandler<RemoteAuthLifecycleEvent>? AuthLifecycleReceived;
    public event EventHandler<WebSocketServerErrorEvent>? ServerErrorReceived;
    public event EventHandler<string>? Disconnected;

    public bool IsConnected => _socket is { State: WebSocketState.Open };
    public bool IsAuthenticated => IsConnected && _isAuthenticated;
    public DateTimeOffset? LastActivityUtc => _lastActivityUtc;

    public async Task<WebSocketAuthAckEvent> ConnectAndAuthenticateAsync(
        Uri webSocketUri,
        string sessionToken,
        TimeSpan connectTimeout,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(webSocketUri);
        if (string.IsNullOrWhiteSpace(sessionToken))
        {
            throw new ArgumentException("Session token is required for in-band DEVICE_AUTH.", nameof(sessionToken));
        }

        if (!string.IsNullOrEmpty(webSocketUri.Query))
        {
            throw new InvalidOperationException("Session credentials or query parameters must never be placed in WebSocket URLs.");
        }

        await _connectGate.WaitAsync(cancellationToken);
        try
        {
            if (IsAuthenticated)
            {
                throw new InvalidOperationException("An authenticated WebSocket connection is already active.");
            }

            // Ensure any previous stale socket is closed completely before opening a new one.
            await CleanupSocketLockedAsync("Replacing stale socket", CancellationToken.None);

            _intentionalDisconnect = false;
            _isAuthenticated = false;

            var ws = new ClientWebSocket();
            ws.Options.KeepAliveInterval = TimeSpan.FromSeconds(25);
            if (_localTlsContextProvider is not null &&
                string.Equals(webSocketUri.Scheme, "wss", StringComparison.OrdinalIgnoreCase))
            {
                string targetHost = webSocketUri.Host;
                ws.Options.RemoteCertificateValidationCallback = (_, cert, _, sslPolicyErrors) =>
                {
                    if (sslPolicyErrors == SslPolicyErrors.None)
                    {
                        return true;
                    }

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
                            _localTlsContextProvider());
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

            using var connectTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            connectTimeoutCts.CancelAfter(connectTimeout);

            await ws.ConnectAsync(webSocketUri, connectTimeoutCts.Token);
            _socket = ws;
            _lastActivityUtc = DateTimeOffset.UtcNow;

            // Step 1: Receive server DEVICE_CONNECT welcome envelope
            var connectEnvelope = await ReceiveSingleEnvelopeAsync(ws, connectTimeoutCts.Token)
                ?? throw new InvalidOperationException("Server closed WebSocket before sending DEVICE_CONNECT.");

            if (!string.Equals(connectEnvelope.Type, WsMessageTypes.DeviceConnect, StringComparison.Ordinal))
            {
                if (string.Equals(connectEnvelope.Type, WsMessageTypes.Error, StringComparison.Ordinal))
                {
                    var err = ParseError(connectEnvelope);
                    throw new InvalidOperationException($"WebSocket rejected on connect [{err.Code}]: {err.Message}");
                }
                throw new InvalidOperationException($"Expected DEVICE_CONNECT handshake frame, received '{connectEnvelope.Type}'.");
            }

            if (connectEnvelope.Payload.TryGetProperty("heartbeatIntervalMs", out var hbEl) &&
                hbEl.ValueKind == JsonValueKind.Number &&
                hbEl.TryGetInt32(out int serverHb))
            {
                _heartbeatIntervalMs = Math.Clamp(serverHb, 10_000, 45_000);
            }

            // Step 2: Send in-band DEVICE_AUTH (NEVER in URL)
            string authCorrelationId = GenerateCorrelationId("auth");
            byte[] authBytes = WebSocketEnvelopeParser.SerializeOutgoing(
                WsMessageTypes.DeviceAuth,
                authCorrelationId,
                new { sessionToken });

            await SendBytesAsync(ws, authBytes, connectTimeoutCts.Token);

            // Step 3: Wait strictly for DEVICE_AUTH_ACK (or ERROR)
            var ackEnvelope = await ReceiveSingleEnvelopeAsync(ws, connectTimeoutCts.Token)
                ?? throw new InvalidOperationException("Server closed WebSocket before DEVICE_AUTH_ACK.");

            if (string.Equals(ackEnvelope.Type, WsMessageTypes.Error, StringComparison.Ordinal))
            {
                var err = ParseError(ackEnvelope);
                await CleanupSocketLockedAsync($"Auth rejected: {err.Code}", CancellationToken.None);
                throw new WebSocketAuthenticationException(err.Code, err.Message);
            }

            if (!string.Equals(ackEnvelope.Type, WsMessageTypes.DeviceAuthAck, StringComparison.Ordinal))
            {
                await CleanupSocketLockedAsync("Unexpected handshake frame", CancellationToken.None);
                throw new InvalidOperationException($"Expected DEVICE_AUTH_ACK, received '{ackEnvelope.Type}'.");
            }

            var authAck = ParseAuthAck(ackEnvelope.Payload);
            _isAuthenticated = true;
            _lastActivityUtc = DateTimeOffset.UtcNow;

            // Start continuous receive and heartbeat loops
            _sessionCts = new CancellationTokenSource();
            _receiveTask = Task.Run(() => ReceiveLoopAsync(ws, _sessionCts.Token));
            _heartbeatTask = Task.Run(() => HeartbeatLoopAsync(ws, _sessionCts.Token));

            Authenticated?.Invoke(this, authAck);
            return authAck;
        }
        catch
        {
            await CleanupSocketLockedAsync("Handshake failed", CancellationToken.None);
            throw;
        }
        finally
        {
            _connectGate.Release();
        }
    }

    public Task SendAuthChallengeAsync(
        string authSessionId,
        AuthenticationChallenge challenge,
        string correlationId,
        CancellationToken cancellationToken = default)
    {
        EnsureAuthenticated();
        byte[] bytes = WebSocketEnvelopeParser.SerializeOutgoing(
            WsMessageTypes.AuthChallenge,
            string.IsNullOrWhiteSpace(correlationId) ? GenerateCorrelationId("chl") : correlationId,
            new
            {
                authSessionId,
                challenge = AuthChallengeWireDto.FromChallenge(challenge)
            });

        return SendBytesAsync(_socket!, bytes, cancellationToken);
    }

    public Task SendAuthVerificationResultAsync(
        string authSessionId,
        bool verified,
        string status,
        string message,
        string correlationId,
        CancellationToken cancellationToken = default)
    {
        EnsureAuthenticated();
        byte[] bytes = WebSocketEnvelopeParser.SerializeOutgoing(
            WsMessageTypes.AuthVerificationResult,
            string.IsNullOrWhiteSpace(correlationId) ? GenerateCorrelationId("ver") : correlationId,
            new
            {
                authSessionId,
                verified,
                status,
                message
            });

        return SendBytesAsync(_socket!, bytes, cancellationToken);
    }

    public Task SendAuthCancelAsync(
        string authSessionId,
        string? reason,
        string correlationId,
        CancellationToken cancellationToken = default)
    {
        EnsureAuthenticated();
        byte[] bytes = WebSocketEnvelopeParser.SerializeOutgoing(
            WsMessageTypes.AuthCancel,
            string.IsNullOrWhiteSpace(correlationId) ? GenerateCorrelationId("can") : correlationId,
            new
            {
                authSessionId,
                reason = string.IsNullOrWhiteSpace(reason) ? "Cancelled by Windows client" : reason
            });

        return SendBytesAsync(_socket!, bytes, cancellationToken);
    }

    public Task SendSessionRefreshAsync(
        string newSessionToken,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(newSessionToken))
        {
            throw new ArgumentException("Session token is required for SESSION_REFRESH.", nameof(newSessionToken));
        }

        EnsureAuthenticated();
        byte[] bytes = WebSocketEnvelopeParser.SerializeOutgoing(
            WsMessageTypes.SessionRefresh,
            GenerateCorrelationId("ref"),
            new { sessionToken = newSessionToken });

        return SendBytesAsync(_socket!, bytes, cancellationToken);
    }

    public Task SendWindowsSessionStateAsync(
        WindowsSessionLockState sessionState,
        DateTimeOffset observedAtUtc,
        CancellationToken cancellationToken = default)
    {
        EnsureAuthenticated();
        byte[] bytes = WebSocketEnvelopeParser.SerializeOutgoing(
            WsMessageTypes.WindowsSessionState,
            GenerateCorrelationId("wss"),
            new
            {
                sessionState = WindowsSessionLockStateWire.ToWire(sessionState),
                observedAtUtc = observedAtUtc.ToUniversalTime().ToString("O")
            });

        return SendBytesAsync(_socket!, bytes, cancellationToken);
    }

    public async Task DisconnectAsync(string reason = "Client disconnecting", CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _connectGate.WaitAsync(cancellationToken);
        try
        {
            _intentionalDisconnect = true;
            await CleanupSocketLockedAsync(reason, cancellationToken);
        }
        finally
        {
            _connectGate.Release();
        }
    }

    private void EnsureAuthenticated()
    {
        if (!IsAuthenticated || _socket is null)
        {
            throw new InvalidOperationException("WebSocket is not connected and authenticated.");
        }
    }

    private async Task ReceiveLoopAsync(ClientWebSocket ws, CancellationToken ct)
    {
        string disconnectReason = "Connection closed.";
        try
        {
            while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                var envelope = await ReceiveSingleEnvelopeAsync(ws, ct);
                if (envelope is null)
                {
                    disconnectReason = ws.CloseStatus.HasValue
                        ? $"Server closed WebSocket ({(int)ws.CloseStatus.Value}: {ws.CloseStatusDescription ?? ws.CloseStatus.Value.ToString()})."
                        : "WebSocket stream closed by server.";
                    break;
                }

                _lastActivityUtc = DateTimeOffset.UtcNow;
                DispatchIncomingEnvelope(envelope);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            disconnectReason = "Disconnected cleanly by client.";
        }
        catch (WebSocketException ex)
        {
            disconnectReason = $"WebSocket transport interrupted: {ex.Message}";
            _logger?.LogWarning(ex, "WebSocket receive loop interrupted.");
        }
        catch (Exception ex)
        {
            disconnectReason = $"WebSocket protocol error: {ex.Message}";
            _logger?.LogWarning(ex, "Unexpected WebSocket receive loop error.");
        }
        finally
        {
            _isAuthenticated = false;
            if (!_intentionalDisconnect)
            {
                Disconnected?.Invoke(this, disconnectReason);
            }
        }
    }

    private async Task HeartbeatLoopAsync(ClientWebSocket ws, CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested && ws.State == WebSocketState.Open)
            {
                await Task.Delay(_heartbeatIntervalMs, ct);
                if (ct.IsCancellationRequested || ws.State != WebSocketState.Open)
                {
                    break;
                }

                byte[] hb = WebSocketEnvelopeParser.SerializeOutgoing(
                    WsMessageTypes.Heartbeat,
                    GenerateCorrelationId("hb"),
                    new { clientTimeUtc = DateTimeOffset.UtcNow.ToString("O") });

                await SendBytesAsync(ws, hb, ct);

                // Detect half-open NAT/reverse-proxy sockets where no inbound frame/ACK arrived within 3x heartbeat window
                var lastInbound = _lastActivityUtc;
                if (lastInbound.HasValue &&
                    (DateTimeOffset.UtcNow - lastInbound.Value) > TimeSpan.FromMilliseconds(_heartbeatIntervalMs * 3.0))
                {
                    _logger?.LogWarning("WebSocket heartbeat liveness timeout exceeded; aborting stale socket to trigger reconnect.");
                    try { ws.Abort(); } catch { /* ignore */ }
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown
        }
        catch (Exception ex)
        {
            _logger?.LogDebug(ex, "Heartbeat loop ended.");
        }
    }

    private async Task<ParsedWsEnvelope?> ReceiveSingleEnvelopeAsync(ClientWebSocket ws, CancellationToken ct)
    {
        byte[] chunk = new byte[4096];
        using var ms = new MemoryStream();

        while (true)
        {
            var result = await ws.ReceiveAsync(new ArraySegment<byte>(chunk), ct);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                return null;
            }

            if (result.MessageType == WebSocketMessageType.Binary)
            {
                throw new InvalidOperationException("Binary WebSocket frames are unsupported by PhoneKey protocol v1.");
            }

            if (ms.Length + result.Count > PhoneKeyProtocolConstants.MaxWebSocketMessageBytes)
            {
                throw new InvalidOperationException(
                    $"Incoming WebSocket message exceeded maximum size of {PhoneKeyProtocolConstants.MaxWebSocketMessageBytes} bytes.");
            }

            ms.Write(chunk, 0, result.Count);
            if (result.EndOfMessage)
            {
                break;
            }
        }

        if (!WebSocketEnvelopeParser.TryParse(ms.ToArray(), out var envelope, out string errCode, out string errMsg) ||
            envelope is null)
        {
            _logger?.LogWarning("Rejected invalid incoming WebSocket envelope [{Code}]: {Message}", errCode, errMsg);
            throw new InvalidOperationException($"Invalid WebSocket envelope [{errCode}]: {errMsg}");
        }

        return envelope;
    }

    private void DispatchIncomingEnvelope(ParsedWsEnvelope envelope)
    {
        try
        {
            switch (envelope.Type)
            {
                case WsMessageTypes.HeartbeatAck:
                case WsMessageTypes.SessionRefreshAck:
                    // Activity timestamp already updated.
                    break;

                case WsMessageTypes.DeviceStatus:
                {
                    var p = envelope.Payload;
                    string deviceId = p.GetProperty("deviceId").GetString() ?? string.Empty;
                    bool online = p.TryGetProperty("online", out var onEl) && onEl.ValueKind == JsonValueKind.True;
                    bool revoked = p.TryGetProperty("revoked", out var revEl) && revEl.ValueKind == JsonValueKind.True;
                    string? devType = p.TryGetProperty("deviceType", out var dtEl) && dtEl.ValueKind == JsonValueKind.String ? dtEl.GetString() : null;
                    string? displayName = p.TryGetProperty("displayName", out var dnEl) && dnEl.ValueKind == JsonValueKind.String ? dnEl.GetString() : null;
                    DateTimeOffset? lastSeen = p.TryGetProperty("lastSeenAtUtc", out var lsEl) && lsEl.ValueKind == JsonValueKind.String && DateTimeOffset.TryParse(lsEl.GetString(), out var parsed)
                        ? parsed.ToUniversalTime()
                        : null;

                    DeviceStatusReceived?.Invoke(this, new DeviceOnlineStatusEvent
                    {
                        DeviceId = deviceId,
                        DeviceType = devType,
                        DisplayName = displayName,
                        IsOnline = online,
                        IsRevoked = revoked,
                        LastSeenAtUtc = lastSeen
                    });
                    break;
                }

                case WsMessageTypes.PairingNotification:
                {
                    var p = envelope.Payload;
                    var evt = new PairingNotificationEvent
                    {
                        Event = p.GetProperty("event").GetString() ?? string.Empty,
                        PairingId = p.GetProperty("pairingId").GetString() ?? string.Empty,
                        WindowsDeviceId = p.GetProperty("windowsDeviceId").GetString() ?? string.Empty,
                        AndroidDeviceId = GetOptString(p, "androidDeviceId"),
                        AndroidDisplayName = GetOptString(p, "androidDisplayName"),
                        AndroidPublicKeySpkiBase64 = GetOptString(p, "androidPublicKeySpkiBase64"),
                        AndroidPublicKeyFingerprint = GetOptString(p, "androidPublicKeyFingerprint"),
                        WindowsPublicKeyFingerprint = GetOptString(p, "windowsPublicKeyFingerprint")
                    };
                    PairingNotificationReceived?.Invoke(this, evt);
                    break;
                }

                case WsMessageTypes.AuthSessionRequest:
                {
                    var p = envelope.Payload;
                    string authSessionId = p.GetProperty("authSessionId").GetString() ?? string.Empty;
                    string androidDeviceId = p.GetProperty("androidDeviceId").GetString() ?? string.Empty;
                    string androidName = GetOptString(p, "androidDisplayName") ?? androidDeviceId;
                    string purposeWire = p.GetProperty("purpose").GetString() ?? string.Empty;
                    DateTimeOffset expiresAt = DateTimeOffset.TryParse(GetOptString(p, "expiresAtUtc"), out var dto)
                        ? dto.ToUniversalTime()
                        : DateTimeOffset.UtcNow.AddSeconds(60);
                    bool isSim = p.TryGetProperty("isSimulated", out var sEl) && sEl.ValueKind == JsonValueKind.True;

                    AuthSessionRequested?.Invoke(this, new RemoteAuthRequestEvent
                    {
                        CorrelationId = envelope.CorrelationId,
                        AuthSessionId = authSessionId,
                        AndroidDeviceId = androidDeviceId,
                        AndroidDisplayName = androidName,
                        PurposeWire = purposeWire,
                        ExpiresAtUtc = expiresAt,
                        IsSimulated = isSim
                    });
                    break;
                }

                case WsMessageTypes.AuthResponse:
                {
                    var p = envelope.Payload;
                    string authSessionId = p.GetProperty("authSessionId").GetString() ?? string.Empty;
                    var respEl = p.GetProperty("response");
                    var wire = JsonSerializer.Deserialize<AuthResponseWireDto>(respEl.GetRawText(), WebSocketEnvelopeParser.WireJsonOptions);
                    if (wire is not null)
                    {
                        AuthResponseReceived?.Invoke(this, new RemoteAuthResponseEvent
                        {
                            CorrelationId = envelope.CorrelationId,
                            AuthSessionId = authSessionId,
                            Response = wire.ToCoreResponse()
                        });
                    }
                    break;
                }

                case WsMessageTypes.AuthCancel:
                case WsMessageTypes.AuthExpired:
                {
                    var p = envelope.Payload;
                    AuthLifecycleReceived?.Invoke(this, new RemoteAuthLifecycleEvent
                    {
                        CorrelationId = envelope.CorrelationId,
                        AuthSessionId = GetOptString(p, "authSessionId") ?? string.Empty,
                        EventType = envelope.Type,
                        CancelledByDeviceId = GetOptString(p, "cancelledByDeviceId"),
                        Message = GetOptString(p, "reason") ?? GetOptString(p, "message")
                    });
                    break;
                }

                case WsMessageTypes.Error:
                {
                    var err = ParseError(envelope);
                    ServerErrorReceived?.Invoke(this, err);
                    break;
                }
            }
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Error dispatching incoming WebSocket envelope '{Type}'.", envelope.Type);
        }
    }

    private async Task SendBytesAsync(ClientWebSocket ws, byte[] payload, CancellationToken ct)
    {
        await _sendGate.WaitAsync(ct);
        try
        {
            if (ws.State != WebSocketState.Open)
            {
                throw new WebSocketException("WebSocket is not open.");
            }
            await ws.SendAsync(new ArraySegment<byte>(payload), WebSocketMessageType.Text, endOfMessage: true, ct);
        }
        finally
        {
            _sendGate.Release();
        }
    }

    private async Task CleanupSocketLockedAsync(string reason, CancellationToken ct)
    {
        _isAuthenticated = false;

        if (_sessionCts is not null)
        {
            try { _sessionCts.Cancel(); } catch { /* ignore */ }
        }

        if (_socket is not null)
        {
            var ws = _socket;
            _socket = null;
            try
            {
                if (ws.State == WebSocketState.Open || ws.State == WebSocketState.CloseReceived)
                {
                    using var closeCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    closeCts.CancelAfter(TimeSpan.FromSeconds(2));
                    await ws.CloseAsync(WebSocketCloseStatus.NormalClosure, reason, closeCts.Token);
                }
            }
            catch
            {
                try { ws.Abort(); } catch { /* ignore */ }
            }
            finally
            {
                ws.Dispose();
            }
        }

        if (_receiveTask is not null)
        {
            try { await _receiveTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { /* ignore */ }
            _receiveTask = null;
        }

        if (_heartbeatTask is not null)
        {
            try { await _heartbeatTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { /* ignore */ }
            _heartbeatTask = null;
        }

        _sessionCts?.Dispose();
        _sessionCts = null;
    }

    private static WebSocketAuthAckEvent ParseAuthAck(JsonElement p)
    {
        var paired = new List<string>();
        if (p.TryGetProperty("pairedDeviceIds", out var pdEl) && pdEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in pdEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                {
                    paired.Add(s);
                }
            }
        }

        var online = new List<string>();
        if (p.TryGetProperty("onlinePairedDeviceIds", out var opEl) && opEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in opEl.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.String && item.GetString() is { } s)
                {
                    online.Add(s);
                }
            }
        }

        return new WebSocketAuthAckEvent
        {
            DeviceId = GetOptString(p, "deviceId") ?? string.Empty,
            DeviceType = GetOptString(p, "deviceType") ?? "WINDOWS",
            DisplayName = GetOptString(p, "displayName") ?? Environment.MachineName,
            PairedDeviceIds = paired,
            OnlinePairedDeviceIds = online
        };
    }

    private static WebSocketServerErrorEvent ParseError(ParsedWsEnvelope envelope)
    {
        var p = envelope.Payload;
        return new WebSocketServerErrorEvent
        {
            CorrelationId = envelope.CorrelationId,
            Code = GetOptString(p, "code") ?? "WS_ERROR",
            Message = GetOptString(p, "message") ?? "Server reported a WebSocket error.",
            AuthSessionId = GetOptString(p, "authSessionId")
        };
    }

    private static string? GetOptString(JsonElement obj, string name)
        => obj.TryGetProperty(name, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;

    private static string GenerateCorrelationId(string prefix)
        => $"{prefix}_{Convert.ToHexString(RandomNumberGenerator.GetBytes(6)).ToLowerInvariant()}";

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _connectGate.WaitAsync();
        try
        {
            _intentionalDisconnect = true;
            await CleanupSocketLockedAsync("Disposing client", CancellationToken.None);
        }
        finally
        {
            _connectGate.Release();
        }

        _connectGate.Dispose();
        _sendGate.Dispose();
    }
}

/// <summary>
/// Thrown when the server explicitly rejects in-band WebSocket <c>DEVICE_AUTH</c>.
/// </summary>
public sealed class WebSocketAuthenticationException : Exception
{
    public string ErrorCode { get; }

    public WebSocketAuthenticationException(string errorCode, string message)
        : base($"[{errorCode}] {message}")
    {
        ErrorCode = errorCode;
    }
}
