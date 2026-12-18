using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Core.Authentication;

/// <summary>
/// Evaluates all mandatory cryptographic and connection prerequisites for live remote fingerprint
/// authentication and selects the best eligible paired smartphone without weakening any check.
/// </summary>
public static class AuthenticationPrerequisiteEvaluator
{
    /// <summary>
    /// Selects the active locally pinned smartphone:
    /// 1. Honors <paramref name="preferredDeviceId"/> if it exists AND is enabled + online.
    /// 2. Otherwise prefers any locally pinned, enabled, online smartphone so stale offline records
    ///    from previous app installs never shadow an active online paired phone.
    /// 3. Otherwise falls back to <paramref name="preferredDeviceId"/> if pinned, or the first pinned device.
    /// </summary>
    public static RegisteredDevice? SelectBestSmartphone(
        IReadOnlyList<RegisteredDevice> pinnedDevices,
        string? preferredDeviceId,
        IReadOnlyCollection<string> onlinePairedIds)
    {
        if (pinnedDevices is null || pinnedDevices.Count == 0)
        {
            return null;
        }

        var onlineSet = onlinePairedIds is HashSet<string> hs
            ? hs
            : new HashSet<string>(onlinePairedIds ?? Array.Empty<string>(), StringComparer.Ordinal);

        RegisteredDevice? preferred = string.IsNullOrWhiteSpace(preferredDeviceId)
            ? null
            : pinnedDevices.FirstOrDefault(d => string.Equals(d.DeviceId, preferredDeviceId, StringComparison.Ordinal));

        if (preferred is { IsEnabled: true, IsSimulated: false } && onlineSet.Contains(preferred.DeviceId))
        {
            return preferred;
        }

        RegisteredDevice? firstOnlineEnabled = pinnedDevices.FirstOrDefault(d =>
            d.IsEnabled && !d.IsSimulated && onlineSet.Contains(d.DeviceId));
        if (firstOnlineEnabled is not null)
        {
            return firstOnlineEnabled;
        }

        return preferred ?? pinnedDevices[0];
    }

    public static AuthenticationPrerequisiteReport Evaluate(
        InternetConnectionSnapshot netSnap,
        bool storeIntegrityOk,
        RegisteredDevice? selected,
        bool hasActiveRemoteAuth,
        bool isRequestInFlight,
        PhoneKeyOperatingMode operatingMode = PhoneKeyOperatingMode.DesktopMode)
    {
        bool backendAuthenticated = netSnap.IsWebSocketAuthenticated;
        bool windowsRegValid = netSnap.IsDeviceRegistered &&
                               netSnap.WindowsIdentity is { IsRevoked: false };
        bool smartphoneSelected = selected is not null && !selected.IsSimulated;
        bool smartphoneEnabled = smartphoneSelected && selected!.IsEnabled;
        bool publicKeyPinned = smartphoneSelected && IsLocallyPinnedKeyValid(selected!);

        // Android registers and pairs its Android Keystore BIOMETRIC_STRONG ECDSA P-256 signing key
        // (ALIAS_BIOMETRIC_AUTH). A locally pinned, cryptographically validated EC-P256 X.509-SPKI-DER
        // key paired via explicit PhoneKey QR approval establishes biometric signing key enrollment.
        bool biometricSigningKeyEnrolled = publicKeyPinned;
        bool liveProtocolSupported = publicKeyPinned &&
                                     (netSnap.LastHealth is null || netSnap.LastHealth.IsProtocolCompatible);

        bool smartphoneOnline = smartphoneSelected &&
                                backendAuthenticated &&
                                netSnap.OnlinePairedSmartphoneIds.Contains(selected!.DeviceId, StringComparer.Ordinal);

        bool activeChallenge = hasActiveRemoteAuth || isRequestInFlight;

        string blockingReason;
        string connectionSummary;

        if (!storeIntegrityOk)
        {
            blockingReason = "Local trusted-device store failed HMAC integrity verification (fail-closed).";
            connectionSummary = "Blocked — Trusted device store failed HMAC integrity check";
        }
        else if (!backendAuthenticated)
        {
            if (operatingMode == PhoneKeyOperatingMode.BackgroundServiceMode)
            {
                blockingReason = $"PhoneKey Background Service is running, but its relay WebSocket is not authenticated yet (current state: {netSnap.State}). Wait for service reconnection or verify the backend server.";
                connectionSummary = $"Background Service Mode — Relay {netSnap.State}";
            }
            else
            {
                blockingReason = $"Windows is not connected and authenticated to the PhoneKey backend relay (current state: {netSnap.State}). Open Connections and click Connect.";
                connectionSummary = $"Desktop Mode — Relay {netSnap.State}";
            }
        }
        else if (!windowsRegValid)
        {
            blockingReason = "Windows device registration is missing, invalid, or revoked for the configured server.";
            connectionSummary = "Windows device registration invalid or revoked";
        }
        else if (selected is null)
        {
            blockingReason = "No smartphone is paired and locally pinned. Open Devices → Create Pairing QR Code and scan it with PhoneKey Android.";
            connectionSummary = "Relay Connected & Authenticated — No paired smartphone pinned locally";
        }
        else if (selected.IsSimulated)
        {
            blockingReason = "Simulated development devices cannot be used for live remote fingerprint authentication.";
            connectionSummary = "Blocked — Simulated device selected";
        }
        else if (!smartphoneEnabled)
        {
            blockingReason = $"Selected smartphone '{selected.Name}' ({selected.DeviceId}) is disabled. Enable it on the Devices page.";
            connectionSummary = $"Relay Connected — Smartphone '{selected.Name}' is disabled";
        }
        else if (!publicKeyPinned)
        {
            blockingReason = $"Selected smartphone '{selected.Name}' ({selected.DeviceId}) does not have a valid locally pinned ECDSA P-256 (X.509-SPKI-DER) public key. Re-pair via QR code.";
            connectionSummary = $"Blocked — Invalid or missing pinned public key for '{selected.Name}'";
        }
        else if (!liveProtocolSupported)
        {
            blockingReason = $"Backend protocol version v{netSnap.LastHealth?.ProtocolVersion} is incompatible with Protocol v{PhoneKeyProtocolConstants.CurrentProtocolVersion}.";
            connectionSummary = "Blocked — Incompatible server protocol version";
        }
        else if (!smartphoneOnline)
        {
            int totalWs = netSnap.LastHealth?.ActiveWebSocketConnections ?? 0;
            string reinstallHint = totalWs >= 2
                ? " Another Android device appears connected to the server, but it is NOT paired with this PC (for example after reinstalling PhoneKey Android). Open Devices → Create Pairing QR Code to pair the current Android installation, and optionally remove the old offline device."
                : " Open PhoneKey on your smartphone and tap Connect on the Connections screen.";
            blockingReason = $"Pinned smartphone '{selected.Name}' ({selected.DeviceId}) is currently offline.{reinstallHint}";
            connectionSummary = $"Relay Connected & Authenticated — Pinned smartphone '{selected.Name}' ({selected.DeviceId}) is offline";
        }
        else if (activeChallenge)
        {
            blockingReason = $"An authentication challenge is already in progress with '{selected.Name}'. Wait for completion or click Cancel Authentication Request.";
            connectionSummary = $"Relay Connected & Authenticated — Request in progress with '{selected.Name}'";
        }
        else
        {
            string modePrefix = operatingMode == PhoneKeyOperatingMode.BackgroundServiceMode
                ? "Connected via Background Service (IPC)"
                : "Desktop Mode — Relay Connected & Authenticated";
            blockingReason = "None — all security prerequisites satisfied.";
            connectionSummary = $"{modePrefix} • '{selected.Name}' ({selected.DeviceId}) online (ECDSA P-256 Protocol v1 Ready)";
        }

        bool enabled = storeIntegrityOk &&
                       backendAuthenticated &&
                       windowsRegValid &&
                       smartphoneSelected &&
                       smartphoneEnabled &&
                       publicKeyPinned &&
                       biometricSigningKeyEnrolled &&
                       liveProtocolSupported &&
                       smartphoneOnline &&
                       !activeChallenge;

        return new AuthenticationPrerequisiteReport
        {
            BackendAuthenticated = backendAuthenticated,
            WindowsRegistrationValid = windowsRegValid,
            TrustedStoreIntegrityVerified = storeIntegrityOk,
            SmartphoneSelected = smartphoneSelected,
            SelectedDeviceId = selected?.DeviceId,
            SelectedDeviceName = selected?.Name,
            SmartphoneOnline = smartphoneOnline,
            SmartphoneEnabled = smartphoneEnabled,
            PublicKeyPinned = publicKeyPinned,
            BiometricSigningKeyEnrolled = biometricSigningKeyEnrolled,
            LiveProtocolSupported = liveProtocolSupported,
            ActiveChallengeInProgress = activeChallenge,
            RequestCommandEnabled = enabled,
            BlockingReason = blockingReason,
            ConnectionSummary = connectionSummary
        };
    }

    public static bool IsLocallyPinnedKeyValid(RegisteredDevice device)
    {
        if (device.PublicKey is null ||
            !string.Equals(device.PublicKey.Algorithm, PhoneKeyProtocolConstants.SupportedPublicKeyAlgorithm, StringComparison.Ordinal) ||
            !string.Equals(device.PublicKey.Format, PhoneKeyProtocolConstants.SupportedPublicKeyFormat, StringComparison.Ordinal) ||
            string.IsNullOrWhiteSpace(device.PublicKey.SubjectPublicKeyInfoBase64))
        {
            return false;
        }

        try
        {
            byte[] spki = Convert.FromBase64String(device.PublicKey.SubjectPublicKeyInfoBase64);
            var validated = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(
                spki,
                device.PublicKey.ImportedAtUtc,
                device.PublicKey.AttestationVerified);
            return string.Equals(validated.FingerprintSha256, device.PublicKey.FingerprintSha256, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Formats truthful, consistent challenge status and countdown strings so completed,
    /// consumed, cancelled, or expired challenges are NEVER shown as active.
    /// </summary>
    public static (string ChallengeStatus, string CountdownText, bool CanCancel) FormatChallengeDisplay(
        RemoteAuthWorkflowSnapshot workflow,
        AuthenticationChallenge? activeEngineChallenge,
        AuthenticationChallenge? lastCompletedChallenge,
        AuthenticationState engineState,
        DateTimeOffset utcNow)
    {
        if (workflow.IsInProgress && workflow.ExpiresAtUtc is { } wfExp && !string.IsNullOrWhiteSpace(workflow.ChallengeId))
        {
            var remaining = wfExp - utcNow;
            if (remaining <= TimeSpan.Zero)
            {
                return (
                    $"No active challenge (Last: {workflow.ChallengeId} — Expired)",
                    "Challenge Expired (0s)",
                    false);
            }

            return (
                $"Active Live Challenge: {workflow.ChallengeId} ({workflow.TargetDeviceName})",
                $"{(int)Math.Ceiling(remaining.TotalSeconds)}s remaining",
                true);
        }

        if (activeEngineChallenge is not null &&
            engineState is AuthenticationState.AuthenticationRequested or AuthenticationState.WaitingForPhoneApproval)
        {
            var localRem = activeEngineChallenge.GetRemainingLifetime(utcNow);
            if (localRem <= TimeSpan.Zero)
            {
                return (
                    $"No active challenge (Last: {activeEngineChallenge.ChallengeId} — Expired)",
                    "Challenge Expired (0s)",
                    false);
            }

            return (
                $"Active Challenge: {activeEngineChallenge.ChallengeId}",
                $"{(int)Math.Ceiling(localRem.TotalSeconds)}s remaining",
                true);
        }

        string? terminalChallengeId = !string.IsNullOrWhiteSpace(workflow.ChallengeId)
            ? workflow.ChallengeId
            : lastCompletedChallenge?.ChallengeId;

        AuthenticationState terminalState = workflow.State != AuthenticationState.Idle
            ? workflow.State
            : engineState;

        if (!string.IsNullOrWhiteSpace(terminalChallengeId) && terminalState != AuthenticationState.Idle)
        {
            return terminalState switch
            {
                AuthenticationState.AuthorizationVerified => (
                    $"No active challenge (Last: {terminalChallengeId} — Consumed & Verified)",
                    "Consumed (Single-Use)",
                    false),
                AuthenticationState.AuthorizationRejected => (
                    $"No active challenge (Last: {terminalChallengeId} — Consumed & Rejected)",
                    "Rejected",
                    false),
                AuthenticationState.AuthenticationCancelled => (
                    $"No active challenge (Last: {terminalChallengeId} — Cancelled)",
                    "Cancelled",
                    false),
                AuthenticationState.AuthenticationExpired => (
                    $"No active challenge (Last: {terminalChallengeId} — Expired)",
                    "Challenge Expired",
                    false),
                AuthenticationState.ConnectionLost => (
                    $"No active challenge (Last: {terminalChallengeId} — Connection Lost)",
                    "Connection Lost",
                    false),
                _ => (
                    $"No active challenge (Last: {terminalChallengeId})",
                    "--",
                    false)
            };
        }

        return ("No active challenge", "--", false);
    }
}
