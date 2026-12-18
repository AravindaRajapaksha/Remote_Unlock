using PhoneKey.Core.Authentication;
using PhoneKey.Core.Models;

namespace PhoneKey.Core.Interfaces;

/// <summary>
/// Verifies ECDSA P-256 digital signatures produced by Android Keystore (RFC 3279 ASN.1 DER).
/// </summary>
public interface ISignatureVerificationService
{
    bool VerifyChallengeSignature(
        AuthenticationChallenge challenge,
        DevicePublicKey publicKey,
        byte[] derSignatureBytes);
}

/// <summary>
/// Manages generation, atomic single-use consumption, cancellation, and expiration of challenges.
/// </summary>
public interface IChallengeManager
{
    AuthenticationChallenge CreateChallenge(
        string laptopDeviceId,
        string smartphoneDeviceId,
        AuthenticationPurpose purpose,
        TimeSpan? lifetime = null);

    bool TryGetActiveChallenge(string challengeId, out AuthenticationChallenge? challenge);
    bool CancelChallenge(string challengeId);
    int PurgeExpiredChallenges();
    IReadOnlyCollection<AuthenticationChallenge> GetActiveChallenges();
}

/// <summary>
/// Core authentication orchestrator validating responses and enforcing security invariants.
/// </summary>
public interface IAuthenticationEngine
{
    event EventHandler<AuthenticationState>? StateChanged;

    AuthenticationState CurrentState { get; }
    AuthenticationChallenge? CurrentChallenge { get; }
    AuthenticationChallenge? LastCompletedChallenge { get; }
    VerificationOutcome? LastOutcome { get; }

    Task<AuthenticationChallenge> IssueChallengeAsync(
        string laptopDeviceId,
        string smartphoneDeviceId,
        AuthenticationPurpose purpose,
        TimeSpan? lifetime = null,
        CancellationToken cancellationToken = default);

    Task<VerificationOutcome> VerifyResponseAsync(
        AuthenticationResponse response,
        CancellationToken cancellationToken = default);

    Task<VerificationOutcome> VerifyRawResponseJsonAsync(
        string rawResponseJson,
        CancellationToken cancellationToken = default);

    Task<VerificationOutcome> ExecuteTransportAuthenticationAsync(
        string laptopDeviceId,
        RegisteredDevice targetDevice,
        AuthenticationPurpose purpose,
        TimeSpan timeout,
        CancellationToken cancellationToken = default);

    bool CancelActiveAuthentication(string? reason = null, bool recordActivity = true);

    bool MarkActiveChallengeExpired(string? challengeId = null, string? reason = null, bool recordActivity = false);
}
