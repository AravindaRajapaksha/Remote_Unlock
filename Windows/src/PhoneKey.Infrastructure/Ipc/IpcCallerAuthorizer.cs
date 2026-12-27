using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Infrastructure.Ipc;

/// <summary>
/// Enforces explicit least-privilege authorization on every local Named Pipe IPC request.
///
/// <para>
/// Security controls:
/// - Allowlists ONLY the 4 documented safe commands (<c>GET_STATUS</c>, <c>REQUEST_AUTH</c>,
///   <c>GET_AUTH_STATUS</c>, <c>CANCEL_AUTH</c>).
/// - Strictly rejects prohibited commands (such as <c>UNLOCK_WINDOWS</c> or credential export).
/// - Denies any caller whose verified OS SID is not LocalSystem, Administrators, or the
///   authorized local owner SID.
/// - Optionally restricts active authentication requests to verified process names when configured.
/// </para>
/// </summary>
public sealed class IpcCallerAuthorizer : IIpcCallerAuthorizer
{
    private static readonly HashSet<string> AllowedCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        PhoneKeyIpcConstants.CmdGetStatus,
        PhoneKeyIpcConstants.CmdRequestAuth,
        PhoneKeyIpcConstants.CmdGetAuthStatus,
        PhoneKeyIpcConstants.CmdCancelAuth,
        PhoneKeyIpcConstants.CmdCreatePairing,
        PhoneKeyIpcConstants.CmdGetPairingStatus,
        PhoneKeyIpcConstants.CmdApprovePairing,
        PhoneKeyIpcConstants.CmdRejectPairing,
        PhoneKeyIpcConstants.CmdCancelPairing
    };

    private static readonly HashSet<string> PairingCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        PhoneKeyIpcConstants.CmdCreatePairing,
        PhoneKeyIpcConstants.CmdGetPairingStatus,
        PhoneKeyIpcConstants.CmdApprovePairing,
        PhoneKeyIpcConstants.CmdRejectPairing,
        PhoneKeyIpcConstants.CmdCancelPairing
    };

    private readonly HashSet<string>? _allowedAuthExecutableNames;

    public IpcCallerAuthorizer(IEnumerable<string>? allowedAuthExecutableNames = null)
    {
        if (allowedAuthExecutableNames is not null)
        {
            _allowedAuthExecutableNames = new HashSet<string>(
                allowedAuthExecutableNames.Where(n => !string.IsNullOrWhiteSpace(n)).Select(n => n.Trim()),
                StringComparer.OrdinalIgnoreCase);
        }
    }

    public IpcAuthorizationResult Authorize(IpcCallerIdentity caller, string command)
    {
        if (caller is null || string.IsNullOrWhiteSpace(caller.AccountSid))
        {
            return IpcAuthorizationResult.Deny(
                "MISSING_CALLER_IDENTITY",
                "Caller Windows security identifier could not be verified (fail-closed).");
        }

        if (string.IsNullOrWhiteSpace(command) || !AllowedCommands.Contains(command.Trim()))
        {
            return IpcAuthorizationResult.Deny(
                "UNSUPPORTED_OR_PROHIBITED_COMMAND",
                $"IPC command '{command}' is unsupported or prohibited. PhoneKey does not expose a generic Windows unlock endpoint.");
        }

        string normalizedCmd = command.Trim().ToUpperInvariant();

        // Reject anonymous or network identities explicitly even if OS ACL was misconfigured.
        if (string.Equals(caller.AccountSid, "S-1-5-7", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(caller.AccountSid, "S-1-5-2", StringComparison.OrdinalIgnoreCase))
        {
            return IpcAuthorizationResult.Deny(
                "UNAUTHORIZED_CALLER",
                "Anonymous and network callers are strictly prohibited from PhoneKey local IPC.");
        }

        bool isTrustedPrincipal = caller.IsLocalSystem || caller.IsAuthorizedOwner || caller.IsAdministrator;
        if (!isTrustedPrincipal)
        {
            return IpcAuthorizationResult.Deny(
                "UNAUTHORIZED_CALLER",
                $"Caller SID '{caller.AccountSid}' is not authorized to access PhoneKey local IPC.");
        }

        if (normalizedCmd == PhoneKeyIpcConstants.CmdGetStatus)
        {
            var role = caller.IsLocalSystem
                ? IpcClientRole.CredentialProviderPrototype
                : IpcClientRole.DesktopStatusReader;
            return IpcAuthorizationResult.Allow(role, "Authorized status query.");
        }

        // Pairing management commands are strictly restricted to the authorized desktop owner
        // (never LocalSystem/LogonUI, never anonymous, never arbitrary local users).
        if (PairingCommands.Contains(normalizedCmd))
        {
            if (!caller.IsAuthorizedOwner)
            {
                return IpcAuthorizationResult.Deny(
                    "UNAUTHORIZED_PAIRING_CLIENT",
                    "Only the authorized interactive device owner may create, inspect, approve, reject, or cancel device pairing sessions.");
            }

            if (_allowedAuthExecutableNames is not null && _allowedAuthExecutableNames.Count > 0)
            {
                string exeName = string.IsNullOrWhiteSpace(caller.ExecutablePath)
                    ? string.Empty
                    : Path.GetFileName(caller.ExecutablePath);

                if (string.IsNullOrWhiteSpace(exeName) || !_allowedAuthExecutableNames.Contains(exeName))
                {
                    return IpcAuthorizationResult.Deny(
                        "UNAUTHORIZED_CALLER_EXECUTABLE",
                        $"Caller executable '{(string.IsNullOrWhiteSpace(exeName) ? "unknown" : exeName)}' is not on the authorized IPC client allowlist.");
                }
            }

            return IpcAuthorizationResult.Allow(IpcClientRole.DesktopStatusReader, "Authorized desktop pairing client.");
        }

        // Authentication control commands require LocalSystem (LogonUI/Credential Provider) or authorized owner.
        if (!caller.IsLocalSystem && !caller.IsAuthorizedOwner)
        {
            return IpcAuthorizationResult.Deny(
                "UNAUTHORIZED_AUTH_CLIENT",
                "Only LocalSystem (Credential Provider host) or the authorized device owner may manage authentication requests.");
        }

        if (_allowedAuthExecutableNames is not null && _allowedAuthExecutableNames.Count > 0)
        {
            string exeName = string.IsNullOrWhiteSpace(caller.ExecutablePath)
                ? string.Empty
                : Path.GetFileName(caller.ExecutablePath);

            if (string.IsNullOrWhiteSpace(exeName) || !_allowedAuthExecutableNames.Contains(exeName))
            {
                return IpcAuthorizationResult.Deny(
                    "UNAUTHORIZED_CALLER_EXECUTABLE",
                    $"Caller executable '{(string.IsNullOrWhiteSpace(exeName) ? "unknown" : exeName)}' is not on the authorized IPC client allowlist.");
            }
        }

        var authRole = caller.IsLocalSystem
            ? IpcClientRole.CredentialProviderPrototype
            : IpcClientRole.DesktopStatusReader;

        return IpcAuthorizationResult.Allow(authRole, "Authorized session-bound authentication client.");
    }
}
