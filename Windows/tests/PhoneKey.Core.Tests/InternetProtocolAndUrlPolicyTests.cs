using System.Security.Cryptography;
using System.Text;
using PhoneKey.Core.Protocol;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class InternetProtocolAndUrlPolicyTests
{
    [Fact]
    public void ParseHealthResponse_ValidBackendPayload_SucceedsAndMatchesContract()
    {
        const string json = """
        {
          "status": "ok",
          "service": "phonekey-server",
          "version": "1.0.0",
          "protocolVersion": 1,
          "database": "connected",
          "databaseProvider": "sqlite",
          "activeWebSocketConnections": 1,
          "windowsUnlockAuthority": false,
          "timestampUtc": "2026-12-17T06:00:00.000Z"
        }
        """;

        var health = WebSocketEnvelopeParser.ParseHealthResponse(json);

        Assert.True(health.IsHealthy);
        Assert.True(health.IsProtocolCompatible);
        Assert.Equal("ok", health.Status);
        Assert.Equal("phonekey-server", health.Service);
        Assert.Equal("1.0.0", health.Version);
        Assert.Equal(1, health.ProtocolVersion);
        Assert.Equal("connected", health.Database);
        Assert.Equal("sqlite", health.DatabaseProvider);
        Assert.Equal(1, health.ActiveWebSocketConnections);
        Assert.False(health.WindowsUnlockAuthority);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-json")]
    [InlineData("[]")]
    [InlineData("""{"status":"ok","service":"other-service","database":"connected"}""")]
    [InlineData("""{"status":"ok","database":"connected"}""")]
    public void ParseHealthResponse_InvalidBackendResponses_ThrowsFormatException(string rawJson)
    {
        Assert.ThrowsAny<Exception>(() => WebSocketEnvelopeParser.ParseHealthResponse(rawJson));
    }

    [Fact]
    public void ServerUrlPolicy_EnforcesHttpsForRemoteHosts_AndPermitsLoopbackHttpOnlyWhenOptedIn()
    {
        // Remote HTTPS succeeds and resolves WSS
        Assert.True(ServerUrlPolicy.TryValidateAndResolve("https://relay.nuranova.example:8443", false, out var httpsEp, out _));
        Assert.NotNull(httpsEp);
        Assert.True(httpsEp!.IsEncryptedTls);
        Assert.Equal("wss://relay.nuranova.example:8443/ws", httpsEp.WebSocketUri.ToString());

        // Remote HTTP is ALWAYS rejected even if loopback HTTP is enabled
        Assert.False(ServerUrlPolicy.TryValidateAndResolve("http://relay.nuranova.example:8443", allowInsecureLoopbackHttp: true, out _, out string remoteErr));
        Assert.Contains("non-loopback", remoteErr, StringComparison.OrdinalIgnoreCase);

        // Local loopback HTTP succeeds when opted in for development
        Assert.True(ServerUrlPolicy.TryValidateAndResolve("http://127.0.0.1:8443", allowInsecureLoopbackHttp: true, out var devEp, out _));
        Assert.NotNull(devEp);
        Assert.True(devEp!.IsLoopback);
        Assert.False(devEp.IsEncryptedTls);
        Assert.Equal("ws://127.0.0.1:8443/ws", devEp.WebSocketUri.ToString());

        // Local loopback HTTP rejected when opted out
        Assert.False(ServerUrlPolicy.TryValidateAndResolve("http://127.0.0.1:8443", allowInsecureLoopbackHttp: false, out _, out _));

        // Production mode rejects even loopback HTTP
        Assert.False(ServerUrlPolicy.TryValidateAndResolve("http://127.0.0.1:8443", allowInsecureLoopbackHttp: true, out _, out _, requireStrictProductionTls: true));

        // Embedded URL credentials rejected
        Assert.False(ServerUrlPolicy.TryValidateAndResolve("https://user:pass@relay.example.com", false, out _, out _));

        // Query parameters rejected
        Assert.False(ServerUrlPolicy.TryValidateAndResolve("https://relay.example.com?token=abc", false, out _, out _));
    }

    [Fact]
    public void WebSocketEnvelopeParser_ParsesValidEnvelope_AndRejectsUnsupportedProtocolOrOversizedPayload()
    {
        const string validJson = """
        {
          "protocolVersion": 1,
          "correlationId": "con_1234abcd",
          "type": "DEVICE_CONNECT",
          "timestampUtc": "2026-12-17T06:00:00.000Z",
          "payload": { "serverVersion": "1.0.0" }
        }
        """;

        Assert.True(WebSocketEnvelopeParser.TryParse(Encoding.UTF8.GetBytes(validJson), out var env, out _, out _));
        Assert.NotNull(env);
        Assert.Equal(WsMessageTypes.DeviceConnect, env!.Type);
        Assert.Equal("con_1234abcd", env.CorrelationId);

        // Unsupported protocol version rejected
        const string badVersion = """
        {
          "protocolVersion": 99,
          "correlationId": "con_1234abcd",
          "type": "DEVICE_CONNECT",
          "payload": {}
        }
        """;
        Assert.False(WebSocketEnvelopeParser.TryParse(Encoding.UTF8.GetBytes(badVersion), out _, out string verErr, out _));
        Assert.Equal("UNSUPPORTED_PROTOCOL_VERSION", verErr);

        // Unknown message type rejected
        const string badType = """
        {
          "protocolVersion": 1,
          "correlationId": "con_1234abcd",
          "type": "UNLOCK_WINDOWS_NOW",
          "payload": {}
        }
        """;
        Assert.False(WebSocketEnvelopeParser.TryParse(Encoding.UTF8.GetBytes(badType), out _, out string typeErr, out _));
        Assert.Equal("UNSUPPORTED_MESSAGE_TYPE", typeErr);

        // Oversized message (> 8192 bytes) rejected fail-closed
        byte[] oversized = new byte[PhoneKeyProtocolConstants.MaxWebSocketMessageBytes + 1];
        Array.Fill(oversized, (byte)' ');
        Assert.False(WebSocketEnvelopeParser.TryParse(oversized, out _, out string sizeErr, out _));
        Assert.Equal("MESSAGE_TOO_LARGE", sizeErr);
    }

    [Fact]
    public void ProofOfPossessionCodec_DeterministicBinaryEncoding_VerifiesWithEcdsaP256Der()
    {
        byte[] payloadA = ProofOfPossessionCodec.EncodeRegistrationPayload(
            "owner_test",
            "win_00112233",
            "WINDOWS",
            "AA:BB:CC:DD",
            "2026-12-17T06:00:00.000Z",
            Convert.ToBase64String(new byte[32]));

        byte[] payloadB = ProofOfPossessionCodec.EncodeRegistrationPayload(
            "owner_test",
            "win_00112233",
            "WINDOWS",
            "AA:BB:CC:DD",
            "2026-12-17T06:00:00.000Z",
            Convert.ToBase64String(new byte[32]));

        Assert.Equal(payloadA, payloadB);
        Assert.StartsWith(PhoneKeyProtocolConstants.PopRegisterDomain, Encoding.ASCII.GetString(payloadA));

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] sig = ecdsa.SignData(payloadA, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        Assert.True(ecdsa.VerifyData(payloadA, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

        // Tampering any field must invalidate signature
        byte[] tampered = ProofOfPossessionCodec.EncodeRegistrationPayload(
            "owner_attacker",
            "win_00112233",
            "WINDOWS",
            "AA:BB:CC:DD",
            "2026-12-17T06:00:00.000Z",
            Convert.ToBase64String(new byte[32]));
        Assert.False(ecdsa.VerifyData(tampered, sig, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));
    }

    [Fact]
    public void ReconnectBackoffPolicy_GrowsExponentially_StaysBoundedAndAppliesJitter()
    {
        var policy = new ReconnectBackoffPolicy(
            baseDelay: TimeSpan.FromSeconds(1),
            maxDelay: TimeSpan.FromSeconds(30),
            jitterRatio: 0.25);

        var d1 = policy.ComputeDelay(1, unitRandomFactor: 0.5); // 1s
        var d2 = policy.ComputeDelay(2, unitRandomFactor: 0.5); // 2s
        var d3 = policy.ComputeDelay(3, unitRandomFactor: 0.5); // 4s
        var d10 = policy.ComputeDelay(10, unitRandomFactor: 1.0); // capped at 30s

        Assert.Equal(TimeSpan.FromSeconds(1), d1);
        Assert.Equal(TimeSpan.FromSeconds(2), d2);
        Assert.Equal(TimeSpan.FromSeconds(4), d3);
        Assert.Equal(TimeSpan.FromSeconds(30), d10);

        var lowJitter = policy.ComputeDelay(3, unitRandomFactor: 0.0);  // 3.0s
        var highJitter = policy.ComputeDelay(3, unitRandomFactor: 1.0); // 5.0s
        Assert.True(lowJitter < d3 && d3 < highJitter);
    }

    [Fact]
    public async Task BackendApiClient_ParsesHealthAndStructuredServerErrors_AndSendsBearerHeaderNotQueryParam()
    {
        string? observedAuthHeader = null;
        string? observedQuery = null;

        var handler = new StubHttpHandler(req =>
        {
            observedAuthHeader = req.Headers.Authorization?.ToString();
            observedQuery = req.RequestUri?.Query;

            if (req.RequestUri!.AbsolutePath == "/api/v1/health")
            {
                return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.OK)
                {
                    Content = new System.Net.Http.StringContent("""
                    {
                      "status": "ok",
                      "service": "phonekey-server",
                      "version": "1.0.0",
                      "protocolVersion": 1,
                      "database": "connected",
                      "databaseProvider": "sqlite",
                      "activeWebSocketConnections": 2,
                      "windowsUnlockAuthority": false,
                      "timestampUtc": "2026-12-17T06:00:00.000Z"
                    }
                    """, Encoding.UTF8, "application/json")
                };
            }

            if (req.RequestUri.AbsolutePath == "/api/v1/devices")
            {
                return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.Unauthorized)
                {
                    Content = new System.Net.Http.StringContent("""
                    { "error": { "code": "INVALID_OR_EXPIRED_SESSION", "message": "Session expired." } }
                    """, Encoding.UTF8, "application/json")
                };
            }

            return new System.Net.Http.HttpResponseMessage(System.Net.HttpStatusCode.NotFound);
        });

        using var client = new PhoneKey.Infrastructure.Internet.PhoneKeyBackendApiClient(handler);
        var baseUri = new Uri("http://127.0.0.1:8443");

        var health = await client.GetHealthAsync(baseUri, TimeSpan.FromSeconds(5));
        Assert.True(health.IsHealthy);
        Assert.Equal(2, health.ActiveWebSocketConnections);

        var ex = await Assert.ThrowsAsync<PhoneKey.Core.Models.BackendApiException>(
            () => client.ListDevicesAsync(baseUri, "pks_test_bearer_token_1234567890", TimeSpan.FromSeconds(5)));

        Assert.Equal("INVALID_OR_EXPIRED_SESSION", ex.ErrorCode);
        Assert.Equal("Bearer pks_test_bearer_token_1234567890", observedAuthHeader);
        Assert.True(string.IsNullOrEmpty(observedQuery));
    }

    private sealed class StubHttpHandler : System.Net.Http.HttpMessageHandler
    {
        private readonly Func<System.Net.Http.HttpRequestMessage, System.Net.Http.HttpResponseMessage> _responder;
        public StubHttpHandler(Func<System.Net.Http.HttpRequestMessage, System.Net.Http.HttpResponseMessage> responder)
            => _responder = responder;

        protected override Task<System.Net.Http.HttpResponseMessage> SendAsync(
            System.Net.Http.HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(_responder(request));
    }
}
