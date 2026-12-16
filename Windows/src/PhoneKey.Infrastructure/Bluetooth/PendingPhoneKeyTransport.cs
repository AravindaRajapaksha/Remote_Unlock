using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Infrastructure.Bluetooth;

/// <summary>
/// Explicit, honest placeholder transport reflecting the verified state of the Android repository:
/// the existing Android Phase 01 application implements local AndroidX BiometricPrompt verification
/// only and does NOT yet expose a PhoneKey BLE GATT server or public-key registration protocol.
///
/// <para>
/// This class prevents any fake connections or mock authentication successes until Android Phase 02
/// implements the documented BLE GATT peripheral and Keystore signing contracts.
/// </para>
/// </summary>
public sealed class PendingPhoneKeyTransport : IPhoneKeyTransport
{
    public bool IsProtocolSupportedByPeer => false;

    public string TransportStatusMessage =>
        "PhoneKey BLE GATT protocol is pending Android Phase 02 integration. " +
        "The existing Android Phase 01 app currently performs local biometric authentication only.";

    public Task<AuthenticationResponse> ExchangeChallengeAsync(
        RegisteredDevice targetDevice,
        AuthenticationChallenge challenge,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        throw new NotSupportedException(TransportStatusMessage);
    }
}

/// <summary>
/// Pairing workflow coordinator that truthfully reports pending Android BLE pairing support while
/// keeping cryptographic public-key registration ready for explicit user-approved registration.
/// </summary>
public sealed class PendingPairingService : IPairingService
{
    public bool IsInteractiveBlePairingAvailable => false;

    public string AvailabilityNotice =>
        "Interactive BLE key-exchange pairing requires Android Phase 02 (Keystore EC P-256 key generation " +
        "and PhoneKey BLE GATT peripheral). Nearby Bluetooth devices are never automatically trusted.";

    public Task<PairingWorkflowResult> BeginPairingAsync(
        string deviceIdentifier,
        string displayName,
        CancellationToken cancellationToken = default)
    {
        return Task.FromResult(new PairingWorkflowResult
        {
            Succeeded = false,
            PendingAndroidSupport = true,
            Message = AvailabilityNotice
        });
    }
}
