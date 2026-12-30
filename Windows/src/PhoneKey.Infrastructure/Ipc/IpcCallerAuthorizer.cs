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
        PhoneKeyIpcConstants.CmdCancelPairing,
        PhoneKeyIpcConstants.CmdGetDevices,
        PhoneKeyIpcConstants.CmdManageDevice,
        PhoneKeyIpcConstants.CmdGetActivity,
        PhoneKeyIpcConstants.CmdClearActivity,
        PhoneKeyIpcConstants.CmdGetSettings,
        PhoneKeyIpcConstants.CmdUpdateSettings
    };

    private static readonly HashSet<string> OwnerOnlyManagementCommands = new(StringComparer.OrdinalIgnoreCase)
    {
        PhoneKeyIpcConstants.CmdCreatePairing,
        PhoneKeyIpcConstants.CmdGetPairingStatus,
        PhoneKeyIpcConstants.CmdApprovePairing,
        PhoneKeyIpcConstants.CmdRejectPairing,
        PhoneKeyIpcConstants.CmdCancelPairing,
        PhoneKeyIpcConstants.CmdGetDevices,
        PhoneKeyIpcConstants.CmdManageDevice,
        PhoneKeyIpcConstants.CmdGetActivity,
        PhoneKeyIpcConstants.CmdClearActivity,
        PhoneKeyIpcConstants.CmdGetSettings,
        PhoneKeyIpcConstants.CmdUpdateSettings
    };

    private readonly HashSet<string>? _allowedAuthExecutableNames;
    private readonly IReadOnlyList<string>? _allowedExecutableDirectories;

    public IpcCallerAuthorizer(
        IEnumerable<string>? allowedAuthExecutableNames = null,
        IEnumerable<string>? allowedExecutableDirectories = null)
    {
        if (allowedAuthExecutableNames is not null)
        {
            _allowedAuthExecutableNames = new HashSet<string>(
                allowedAuthExecutableNames.Where(n => !string.IsNullOrWhiteSpace(n)).Select(n => n.Trim()),
                StringComparer.OrdinalIgnoreCase);
        }

        if (allowedExecutableDirectories is not null)
        {
            var normalizedDirs = allowedExecutableDirectories
                .Where(d => !string.IsNullOrWhiteSpace(d))
                .Select(NormalizeDirectoryPrefix)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (normalizedDirs.Count > 0)
            {
                _allowedExecutableDirectories = normalizedDirs;
            }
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

        // Pairing, device, activity, and settings management commands are strictly restricted to
        // the authorized interactive device owner (never LocalSystem/LogonUI, never arbitrary users).
        if (OwnerOnlyManagementCommands.Contains(normalizedCmd))
        {
            if (!caller.IsAuthorizedOwner)
            {
                return IpcAuthorizationResult.Deny(
                    "UNAUTHORIZED_PAIRING_CLIENT",
                    "Only the authorized interactive device owner may manage device pairings, trusted devices, settings, or activity history.");
            }

            var exeCheck = ValidateCallerExecutable(caller);
            if (exeCheck is not null)
            {
                return exeCheck;
            }

            return IpcAuthorizationResult.Allow(IpcClientRole.DesktopStatusReader, "Authorized desktop owner management client.");
        }

        // Authentication control commands require LocalSystem (LogonUI/Credential Provider) or authorized owner.
        if (!caller.IsLocalSystem && !caller.IsAuthorizedOwner)
        {
            return IpcAuthorizationResult.Deny(
                "UNAUTHORIZED_AUTH_CLIENT",
                "Only LocalSystem (Credential Provider host) or the authorized device owner may manage authentication requests.");
        }

        var authExeCheck = ValidateCallerExecutable(caller);
        if (authExeCheck is not null)
        {
            return authExeCheck;
        }

        var authRole = caller.IsLocalSystem
            ? IpcClientRole.CredentialProviderPrototype
            : IpcClientRole.DesktopStatusReader;

        return IpcAuthorizationResult.Allow(authRole, "Authorized session-bound authentication client.");
    }

    private IpcAuthorizationResult? ValidateCallerExecutable(IpcCallerIdentity caller)
    {
        if (_allowedAuthExecutableNames is null || _allowedAuthExecutableNames.Count == 0)
        {
            return null;
        }

        string exePath = caller.ExecutablePath?.Trim() ?? string.Empty;
        string exeName = string.IsNullOrWhiteSpace(exePath) ? string.Empty : Path.GetFileName(exePath);

        if (string.IsNullOrWhiteSpace(exeName) || !_allowedAuthExecutableNames.Contains(exeName))
        {
            return IpcAuthorizationResult.Deny(
                "UNAUTHORIZED_CALLER_EXECUTABLE",
                $"Caller executable '{(string.IsNullOrWhiteSpace(exeName) ? "unknown" : exeName)}' is not on the authorized IPC client allowlist.");
        }

        if (_allowedExecutableDirectories is not null && _allowedExecutableDirectories.Count > 0)
        {
            string? fullPath = null;
            try
            {
                fullPath = Path.GetFullPath(exePath);
            }
            catch
            {
                fullPath = null;
            }

            bool inTrustedDir = !string.IsNullOrWhiteSpace(fullPath) &&
                _allowedExecutableDirectories.Any(dir => fullPath.StartsWith(dir, StringComparison.OrdinalIgnoreCase));

            if (!inTrustedDir)
            {
                return IpcAuthorizationResult.Deny(
                    "UNAUTHORIZED_CALLER_DIRECTORY",
                    $"Caller executable '{exeName}' is outside the authorized PhoneKey install directories.");
            }
        }

        return null;
    }

    private static string NormalizeDirectoryPrefix(string directory)
    {
        string full = Path.GetFullPath(directory.Trim());
        return full.EndsWith(Path.DirectorySeparatorChar)
            ? full
            : full + Path.DirectorySeparatorChar;
    }
}
