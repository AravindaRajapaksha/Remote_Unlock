using System.Security.Cryptography;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Core.Authentication;

/// <summary>
/// Isolated, development-only authentication simulator that generates ephemeral in-memory
/// ECDSA P-256 key pairs and exercises the real <see cref="AuthenticationEngine"/> and
/// <see cref="EcdsaP256SignatureVerifier"/> across all 12 security test scenarios.
///
/// <para>
/// Security isolation guarantees:
/// - Ephemeral keys exist ONLY in memory inside this simulator and are never written to disk.
/// - Uses a completely isolated in-memory <see cref="ITrustedDeviceStore"/>; never touches
///   production registered devices.
/// - Every verification outcome is marked <c>IsSimulationOnly = true</c> and displays:
///   "DEVELOPMENT SIMULATION — NOT REAL PHONE AUTHENTICATION".
/// </para>
/// </summary>
public sealed class DevelopmentAuthSimulator : IDisposable
{
    public const string SimulationBanner = "DEVELOPMENT SIMULATION — NOT REAL PHONE AUTHENTICATION";

    private sealed class MutableTestClock : IClock
    {
        public DateTimeOffset UtcNow { get; set; } = DateTimeOffset.UtcNow;
    }

    private sealed class InMemoryIsolatedTrustedStore : ITrustedDeviceStore
    {
        private readonly Dictionary<string, RegisteredDevice> _devices = new(StringComparer.Ordinal);

        public Task<IReadOnlyList<RegisteredDevice>> GetAllAsync(CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<RegisteredDevice>>(_devices.Values.ToList());

        public Task<RegisteredDevice?> GetByIdAsync(string deviceId, CancellationToken ct = default)
            => Task.FromResult(_devices.TryGetValue(deviceId, out var d) ? d : null);

        public Task SaveOrUpdateAsync(RegisteredDevice device, CancellationToken ct = default)
        {
            _devices[device.DeviceId] = device;
            return Task.CompletedTask;
        }

        public Task<bool> RemoveAsync(string deviceId, CancellationToken ct = default)
            => Task.FromResult(_devices.Remove(deviceId));

        public Task<bool> VerifyStoreIntegrityAsync(CancellationToken ct = default)
            => Task.FromResult(true);
    }

    private sealed class SimulatedTimeoutTransport : IPhoneKeyTransport
    {
        public bool IsProtocolSupportedByPeer => true;
        public string TransportStatusMessage => "Simulated timeout transport";

        public async Task<AuthenticationResponse> ExchangeChallengeAsync(
            RegisteredDevice targetDevice,
            AuthenticationChallenge challenge,
            TimeSpan timeout,
            CancellationToken cancellationToken = default)
        {
            await Task.Delay(TimeSpan.FromSeconds(10), cancellationToken);
            throw new TimeoutException("Simulated peer did not respond within timeout.");
        }
    }

    private readonly ECDsa _ephemeralPrimaryKey;
    private readonly ECDsa _ephemeralWrongKey;
    private readonly DevicePublicKey _simulatedPublicKey;
    private readonly IActivityHistoryStore? _activityHistory;
    private bool _disposed;

    public string SimulatedDeviceId { get; } = "sim_dev_phone_ephemeral";
    public string SimulatedDeviceName { get; } = "Simulated Test Phone (Ephemeral P-256)";
    public string SimulatedPublicKeyFingerprint => _simulatedPublicKey.FingerprintSha256;

    public DevelopmentAuthSimulator(IActivityHistoryStore? activityHistory = null)
    {
        _activityHistory = activityHistory;
        _ephemeralPrimaryKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _ephemeralWrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        byte[] spkiBytes = _ephemeralPrimaryKey.ExportSubjectPublicKeyInfo();
        _simulatedPublicKey = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(
            spkiBytes,
            DateTimeOffset.UtcNow,
            attestationVerified: false);
    }

    /// <summary>
    /// Executes all 12 required development simulation scenarios against the genuine cryptographic
    /// verification engine and returns structured results for display in the UI or CLI.
    /// </summary>
    public async Task<IReadOnlyList<SimulationScenarioResult>> RunFullSuiteAsync(
        string laptopDeviceId,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var results = new List<SimulationScenarioResult>
        {
            await RunValidSignatureAsync(laptopDeviceId, cancellationToken),
            await RunInvalidSignatureAsync(laptopDeviceId, cancellationToken),
            await RunWrongPublicKeyAsync(laptopDeviceId, cancellationToken),
            await RunExpiredChallengeAsync(laptopDeviceId, cancellationToken),
            await RunReusedChallengeAsync(laptopDeviceId, cancellationToken),
            await RunUnknownDeviceAsync(laptopDeviceId, cancellationToken),
            await RunDisabledDeviceAsync(laptopDeviceId, cancellationToken),
            await RunModifiedChallengeAsync(laptopDeviceId, cancellationToken),
            await RunMalformedResponseAsync(laptopDeviceId, cancellationToken),
            await RunUnsupportedProtocolAsync(laptopDeviceId, cancellationToken),
            await RunConnectionTimeoutAsync(laptopDeviceId, cancellationToken),
            await RunCancelledRequestAsync(laptopDeviceId, cancellationToken)
        };

        if (_activityHistory is not null)
        {
            int passed = results.Count(r => r.PassedExpectation);
            await _activityHistory.RecordAsync(
                ActivityCategory.Simulator,
                passed == results.Count ? ActivityOutcome.Success : ActivityOutcome.Warning,
                "Simulation Suite Executed",
                $"{SimulationBanner} — {passed}/{results.Count} scenarios matched expected security behavior.",
                SimulatedDeviceName,
                cancellationToken);
        }

        return results;
    }

    public async Task<SimulationScenarioResult> RunValidSignatureAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, _, _, device) = CreateIsolatedHarness();
        var challenge = await engine.IssueChallengeAsync(laptopId, device.DeviceId, AuthenticationPurpose.DevelopmentSimulation, null, ct);
        var response = SignChallenge(challenge, _ephemeralPrimaryKey);
        var outcome = await engine.VerifyResponseAsync(response, ct);

        return BuildResult("Valid ECDSA P-256 Signature", "Verified", outcome, VerificationStatus.Verified);
    }

    public async Task<SimulationScenarioResult> RunInvalidSignatureAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, _, _, device) = CreateIsolatedHarness();
        var challenge = await engine.IssueChallengeAsync(laptopId, device.DeviceId, AuthenticationPurpose.DevelopmentSimulation, null, ct);
        var validResponse = SignChallenge(challenge, _ephemeralPrimaryKey);
        var sigBytes = Convert.FromBase64String(validResponse.SignatureBase64);
        sigBytes[^1] ^= 0xFF; // Tamper final byte of DER signature

        var tampered = validResponse with { SignatureBase64 = Convert.ToBase64String(sigBytes) };
        var outcome = await engine.VerifyResponseAsync(tampered, ct);

        return BuildResult("Invalid Signature (Tampered Bytes)", "Rejected (InvalidSignature)", outcome, VerificationStatus.InvalidSignature);
    }

    public async Task<SimulationScenarioResult> RunWrongPublicKeyAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, _, _, device) = CreateIsolatedHarness();
        var challenge = await engine.IssueChallengeAsync(laptopId, device.DeviceId, AuthenticationPurpose.DevelopmentSimulation, null, ct);
        // Sign with a different P-256 key pair than the one registered in the isolated store
        var response = SignChallenge(challenge, _ephemeralWrongKey);
        var outcome = await engine.VerifyResponseAsync(response, ct);

        return BuildResult("Wrong Public Key / Key Mismatch", "Rejected (InvalidSignature)", outcome, VerificationStatus.InvalidSignature);
    }

    public async Task<SimulationScenarioResult> RunExpiredChallengeAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, clock, _, device) = CreateIsolatedHarness();
        var challenge = await engine.IssueChallengeAsync(laptopId, device.DeviceId, AuthenticationPurpose.DevelopmentSimulation, TimeSpan.FromSeconds(30), ct);
        var response = SignChallenge(challenge, _ephemeralPrimaryKey);

        clock.UtcNow = clock.UtcNow.AddSeconds(45); // Advance past 30s lifetime
        var outcome = await engine.VerifyResponseAsync(response, ct);

        return BuildResult("Expired Challenge", "Rejected (ExpiredChallenge)", outcome, VerificationStatus.ExpiredChallenge);
    }

    public async Task<SimulationScenarioResult> RunReusedChallengeAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, _, _, device) = CreateIsolatedHarness();
        var challenge = await engine.IssueChallengeAsync(laptopId, device.DeviceId, AuthenticationPurpose.DevelopmentSimulation, null, ct);
        var response = SignChallenge(challenge, _ephemeralPrimaryKey);

        _ = await engine.VerifyResponseAsync(response, ct); // First valid use consumes challenge
        var replayOutcome = await engine.VerifyResponseAsync(response, ct); // Replay attempt

        return BuildResult("Reused Challenge (Replay Attack)", "Rejected (ChallengeAlreadyConsumed)", replayOutcome, VerificationStatus.ChallengeAlreadyConsumed);
    }

    public async Task<SimulationScenarioResult> RunUnknownDeviceAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, _, _, _) = CreateIsolatedHarness();
        var challenge = await engine.IssueChallengeAsync(laptopId, "unknown_unregistered_phone", AuthenticationPurpose.DevelopmentSimulation, null, ct);
        var response = SignChallenge(challenge, _ephemeralPrimaryKey);
        var outcome = await engine.VerifyResponseAsync(response, ct);

        return BuildResult("Unknown / Unregistered Device", "Rejected (UnknownDevice)", outcome, VerificationStatus.UnknownDevice);
    }

    public async Task<SimulationScenarioResult> RunDisabledDeviceAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, _, store, device) = CreateIsolatedHarness();
        await store.SaveOrUpdateAsync(device with { IsEnabled = false }, ct);

        var challenge = await engine.IssueChallengeAsync(laptopId, device.DeviceId, AuthenticationPurpose.DevelopmentSimulation, null, ct);
        var response = SignChallenge(challenge, _ephemeralPrimaryKey);
        var outcome = await engine.VerifyResponseAsync(response, ct);

        return BuildResult("Disabled Registered Device", "Rejected (DisabledDevice)", outcome, VerificationStatus.DisabledDevice);
    }

    public async Task<SimulationScenarioResult> RunModifiedChallengeAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, _, _, device) = CreateIsolatedHarness();
        var challenge = await engine.IssueChallengeAsync(laptopId, device.DeviceId, AuthenticationPurpose.DevelopmentSimulation, null, ct);

        // Attacker signs a modified challenge bound to a different laptop ID
        var modifiedChallenge = challenge with { LaptopDeviceId = "attacker_laptop_id" };
        var response = SignChallenge(modifiedChallenge, _ephemeralPrimaryKey);
        var outcome = await engine.VerifyResponseAsync(response, ct);

        return BuildResult("Modified Challenge Payload", "Rejected (InvalidSignature)", outcome, VerificationStatus.InvalidSignature);
    }

    public async Task<SimulationScenarioResult> RunMalformedResponseAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, _, _, _) = CreateIsolatedHarness();
        var outcome = await engine.VerifyRawResponseJsonAsync("{ \"protocolVersion\": 1, \"signatureBase64\": \"%%%NOT-BASE64%%%\" ", ct);

        return BuildResult("Malformed Response Payload", "Rejected (MalformedResponse)", outcome, VerificationStatus.MalformedResponse);
    }

    public async Task<SimulationScenarioResult> RunUnsupportedProtocolAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, _, _, device) = CreateIsolatedHarness();
        var challenge = await engine.IssueChallengeAsync(laptopId, device.DeviceId, AuthenticationPurpose.DevelopmentSimulation, null, ct);
        var response = SignChallenge(challenge, _ephemeralPrimaryKey) with { ProtocolVersion = 99 };
        var outcome = await engine.VerifyResponseAsync(response, ct);

        return BuildResult("Unsupported Protocol Version (v99)", "Rejected (UnsupportedProtocolVersion)", outcome, VerificationStatus.UnsupportedProtocolVersion);
    }

    public async Task<SimulationScenarioResult> RunConnectionTimeoutAsync(string laptopId, CancellationToken ct = default)
    {
        var clock = new MutableTestClock();
        var store = new InMemoryIsolatedTrustedStore();
        var device = CreateSimulatedDevice(clock.UtcNow);
        await store.SaveOrUpdateAsync(device, ct);

        var engine = new AuthenticationEngine(
            new ChallengeManager(clock),
            store,
            new EcdsaP256SignatureVerifier(),
            clock,
            transport: new SimulatedTimeoutTransport(),
            isSimulationEngine: true);

        var outcome = await engine.ExecuteTransportAuthenticationAsync(
            laptopId,
            device,
            AuthenticationPurpose.DevelopmentSimulation,
            TimeSpan.FromMilliseconds(120),
            ct);

        return BuildResult("Connection Timeout", "Rejected (TimedOut)", outcome, VerificationStatus.TimedOut);
    }

    public async Task<SimulationScenarioResult> RunCancelledRequestAsync(string laptopId, CancellationToken ct = default)
    {
        var (engine, _, _, device) = CreateIsolatedHarness();
        var challenge = await engine.IssueChallengeAsync(laptopId, device.DeviceId, AuthenticationPurpose.DevelopmentSimulation, null, ct);
        engine.CancelActiveAuthentication();

        var response = SignChallenge(challenge, _ephemeralPrimaryKey);
        var outcome = await engine.VerifyResponseAsync(response, ct);

        return BuildResult("Cancelled Authentication Request", "Rejected (Cancelled)", outcome, VerificationStatus.Cancelled);
    }

    private (AuthenticationEngine Engine, MutableTestClock Clock, InMemoryIsolatedTrustedStore Store, RegisteredDevice Device)
        CreateIsolatedHarness()
    {
        var clock = new MutableTestClock();
        var store = new InMemoryIsolatedTrustedStore();
        var device = CreateSimulatedDevice(clock.UtcNow);
        store.SaveOrUpdateAsync(device).GetAwaiter().GetResult();

        var engine = new AuthenticationEngine(
            new ChallengeManager(clock),
            store,
            new EcdsaP256SignatureVerifier(),
            clock,
            isSimulationEngine: true);

        return (engine, clock, store, device);
    }

    private RegisteredDevice CreateSimulatedDevice(DateTimeOffset now) => new()
    {
        DeviceId = SimulatedDeviceId,
        Name = SimulatedDeviceName,
        PublicKey = _simulatedPublicKey,
        RegisteredAtUtc = now,
        IsEnabled = true,
        IsSimulated = true
    };

    private static AuthenticationResponse SignChallenge(AuthenticationChallenge challenge, ECDsa signingKey)
    {
        byte[] canonicalBytes = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);
        byte[] derSignature = signingKey.SignData(
            canonicalBytes,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.Rfc3279DerSequence);

        return new AuthenticationResponse
        {
            ProtocolVersion = challenge.ProtocolVersion,
            ChallengeId = challenge.ChallengeId,
            SmartphoneDeviceId = challenge.SmartphoneDeviceId,
            SignatureAlgorithm = PhoneKeyProtocolConstants.SupportedSignatureAlgorithm,
            SignatureBase64 = Convert.ToBase64String(derSignature),
            RespondedAtUtc = DateTimeOffset.UtcNow
        };
    }

    private static SimulationScenarioResult BuildResult(
        string name,
        string expected,
        VerificationOutcome outcome,
        VerificationStatus expectedStatus)
    {
        return new SimulationScenarioResult
        {
            ScenarioName = name,
            ExpectedBehavior = expected,
            ActualStatus = outcome.Status,
            PassedExpectation = outcome.Status == expectedStatus,
            Summary = outcome.Message,
            ExecutedAtUtc = outcome.EvaluatedAtUtc
        };
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _ephemeralPrimaryKey.Dispose();
        _ephemeralWrongKey.Dispose();
    }
}
