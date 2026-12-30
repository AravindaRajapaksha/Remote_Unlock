using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace PhoneKey.Infrastructure.System;

/// <summary>
/// Hardens and audits NTFS directory ACLs and Machine CNG key security descriptors
/// for Session 0 Windows Service operation (<c>NT SERVICE\PhoneKeyBackgroundService</c>).
///
/// <para>
/// Security controls:
/// - Disables ACL inheritance on the service data directory so standard local users and
///   <c>Everyone</c> cannot read or tamper with service settings, DPAPI blobs, or logs.
/// - Grants access ONLY to <c>NT AUTHORITY\SYSTEM</c>, <c>BUILTIN\Administrators</c>, and
///   the explicit service/owner security identifier.
/// - Generates binary Win32 security descriptors (<c>DACL</c>) for Machine-scoped CNG keys
///   via <c>NCRYPT_SECURITY_DESCR_PROPERTY</c>.
/// </para>
/// </summary>
[SupportedOSPlatform("windows")]
public static class ServiceDirectorySecurity
{
    public const string DefaultServiceAccountName = @"NT SERVICE\PhoneKeyBackgroundService";
    public const int GenericAllAccessMask = 0x10000000;

    /// <summary>
    /// Applies a hardened, non-inherited NTFS DACL to <paramref name="directoryPath"/>
    /// allowing only SYSTEM, BUILTIN\Administrators, and <paramref name="serviceSid"/>
    /// (defaulting to the current process user SID).
    /// </summary>
    public static void ApplyHardenedServiceDirectoryAcl(
        string directoryPath,
        SecurityIdentifier? serviceSid = null)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            throw new ArgumentException("Directory path is required.", nameof(directoryPath));
        }

        Directory.CreateDirectory(directoryPath);
        var dirInfo = new DirectoryInfo(directoryPath);
        var effectiveSid = serviceSid ?? WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Unable to determine Windows SID for hardened directory ACL.");

        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

        var flags = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            FileSystemRights.FullControl,
            flags,
            PropagationFlags.None,
            AccessControlType.Allow));

        security.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            FileSystemRights.FullControl,
            flags,
            PropagationFlags.None,
            AccessControlType.Allow));

        if (!effectiveSid.IsWellKnown(WellKnownSidType.LocalSystemSid) &&
            !effectiveSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
        {
            security.AddAccessRule(new FileSystemAccessRule(
                effectiveSid,
                FileSystemRights.FullControl,
                flags,
                PropagationFlags.None,
                AccessControlType.Allow));
        }

        dirInfo.SetAccessControl(security);
    }

    /// <summary>
    /// Audits the NTFS DACL on <paramref name="directoryPath"/> using a strict allowlist:
    /// inheritance MUST be disabled (<c>AreAccessRulesProtected == true</c>) and every Allow ACE
    /// MUST belong solely to <c>SYSTEM</c>, <c>BUILTIN\Administrators</c>, <c>CREATOR OWNER</c>,
    /// the current process user, <c>NT SERVICE\PhoneKeyBackgroundService</c>, or
    /// <paramref name="expectedServiceSid"/>.
    /// </summary>
    public static bool VerifyHardenedServiceDirectoryAcl(
        string directoryPath,
        out string diagnosticSummary,
        SecurityIdentifier? expectedServiceSid = null)
    {
        if (string.IsNullOrWhiteSpace(directoryPath) || !Directory.Exists(directoryPath))
        {
            diagnosticSummary = "Service data directory does not exist.";
            return false;
        }

        var dirInfo = new DirectoryInfo(directoryPath);
        var security = dirInfo.GetAccessControl(AccessControlSections.Access);
        if (!security.AreAccessRulesProtected)
        {
            diagnosticSummary = "Service directory ACL inheritance is enabled (AreAccessRulesProtected=False); fail-closed.";
            return false;
        }

        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));

        var allowedSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value,
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value,
            new SecurityIdentifier(WellKnownSidType.CreatorOwnerSid, null).Value
        };

        var currentUserSid = WindowsIdentity.GetCurrent().User;
        if (currentUserSid is not null)
        {
            allowedSids.Add(currentUserSid.Value);
        }

        if (expectedServiceSid is not null)
        {
            allowedSids.Add(expectedServiceSid.Value);
        }

        if (TryResolveAccountSid(DefaultServiceAccountName, out var defaultServiceSid) && defaultServiceSid is not null)
        {
            allowedSids.Add(defaultServiceSid.Value);
        }

        var violations = new List<string>();
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            if (rule.IdentityReference is SecurityIdentifier sid)
            {
                if (!allowedSids.Contains(sid.Value))
                {
                    violations.Add($"{sid.Value} ({rule.FileSystemRights})");
                }
            }
            else
            {
                violations.Add($"{rule.IdentityReference.Value} ({rule.FileSystemRights})");
            }
        }

        if (violations.Count > 0)
        {
            diagnosticSummary = "Unauthorized non-allowlisted allow ACE(s) detected: " + string.Join(", ", violations);
            return false;
        }

        diagnosticSummary = $"Hardened DACL verified (AreAccessRulesProtected={security.AreAccessRulesProtected}, BroadAllowRules=0, StrictAllowlist=True).";
        return true;
    }

    private static bool TryResolveAccountSid(string accountName, out SecurityIdentifier? sid)
    {
        sid = null;
        try
        {
            var nt = new NTAccount(accountName);
            sid = (SecurityIdentifier)nt.Translate(typeof(SecurityIdentifier));
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Audits the NTFS DACL on a file or directory (service binary, Node.js runtime, backend scripts,
    /// or dependencies) to verify that unauthorized standard users (<c>BUILTIN\Users</c>,
    /// <c>Everyone</c>, <c>Authenticated Users</c>, <c>Anonymous</c>) hold ZERO write, modify,
    /// delete, append, change-permissions, or take-ownership allow rights.
    /// </summary>
    public static bool VerifyNoUnauthorizedWriteAccess(string targetPath, out string diagnosticSummary)
    {
        if (string.IsNullOrWhiteSpace(targetPath))
        {
            diagnosticSummary = "Target path is empty.";
            return false;
        }

        FileSystemSecurity security;
        if (Directory.Exists(targetPath))
        {
            security = new DirectoryInfo(targetPath).GetAccessControl(AccessControlSections.Access);
        }
        else if (File.Exists(targetPath))
        {
            security = new FileInfo(targetPath).GetAccessControl(AccessControlSections.Access);
        }
        else
        {
            diagnosticSummary = $"Path does not exist: '{targetPath}'.";
            return false;
        }

        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier));
        var nonPrivilegedSids = new[]
        {
            new SecurityIdentifier(WellKnownSidType.WorldSid, null),
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            new SecurityIdentifier(WellKnownSidType.AnonymousSid, null)
        };

        // Check ONLY atomic write, delete, permission-mutation, and generic write/all bits.
        // Do NOT include composite flags like FileSystemRights.Modify or FileSystemRights.FullControl
        // because they contain Read/Execute/Synchronize bits and would false-positive on legitimate
        // ReadAndExecute ACEs (such as BUILTIN\Users:(RX) on C:\Program Files and node.exe).
        const FileSystemRights forbiddenWriteMask =
            FileSystemRights.Write |
            FileSystemRights.Delete |
            FileSystemRights.DeleteSubdirectoriesAndFiles |
            FileSystemRights.WriteData |
            FileSystemRights.AppendData |
            FileSystemRights.WriteAttributes |
            FileSystemRights.WriteExtendedAttributes |
            FileSystemRights.ChangePermissions |
            FileSystemRights.TakeOwnership |
            unchecked((FileSystemRights)0x10000000) | // GENERIC_ALL
            unchecked((FileSystemRights)0x40000000);  // GENERIC_WRITE

        var violations = new List<string>();
        foreach (FileSystemAccessRule rule in rules)
        {
            if (rule.AccessControlType != AccessControlType.Allow)
            {
                continue;
            }

            if (rule.IdentityReference is SecurityIdentifier sid &&
                nonPrivilegedSids.Any(f => f.Equals(sid)) &&
                (rule.FileSystemRights & forbiddenWriteMask) != 0)
            {
                violations.Add($"{sid.Value} ({rule.FileSystemRights})");
            }
        }

        if (violations.Count > 0)
        {
            diagnosticSummary = "Unauthorized standard-user write ACE(s) detected: " + string.Join(", ", violations);
            return false;
        }

        diagnosticSummary = $"Tamper-protection DACL verified (StandardUserWriteRules=0, Protected={security.AreAccessRulesProtected}).";
        return true;
    }

    /// <summary>
    /// Builds a binary Win32 <c>SECURITY_DESCRIPTOR</c> containing a DACL restricted solely to
    /// SYSTEM, BUILTIN\Administrators, and <paramref name="serviceSid"/> for Machine-scoped CNG keys.
    /// </summary>
    public static byte[] BuildMachineCngKeySecurityDescriptorBinary(SecurityIdentifier? serviceSid = null)
    {
        var effectiveSid = serviceSid ?? WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("Unable to determine Windows SID for CNG key security descriptor.");

        var dacl = new DiscretionaryAcl(isContainer: false, isDS: false, capacity: 4);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        dacl.AddAccess(AccessControlType.Allow, systemSid, GenericAllAccessMask, InheritanceFlags.None, PropagationFlags.None);
        dacl.AddAccess(AccessControlType.Allow, adminsSid, GenericAllAccessMask, InheritanceFlags.None, PropagationFlags.None);

        if (!effectiveSid.Equals(systemSid) && !effectiveSid.Equals(adminsSid))
        {
            dacl.AddAccess(AccessControlType.Allow, effectiveSid, GenericAllAccessMask, InheritanceFlags.None, PropagationFlags.None);
        }

        // Leave owner null because NCryptSetProperty receives DACL_SECURITY_INFORMATION (0x4) only;
        // passing a non-self owner can fail when a least-privilege Virtual Service Account creates the key.
        var descriptor = new CommonSecurityDescriptor(
            isContainer: false,
            isDS: false,
            ControlFlags.DiscretionaryAclPresent | ControlFlags.DiscretionaryAclProtected,
            owner: null,
            group: null,
            systemAcl: null,
            discretionaryAcl: dacl);

        byte[] binary = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(binary, 0);
        return binary;
    }

    /// <summary>
    /// Parses a Windows SID string (<c>S-1-...</c>) safely without throwing on malformed input.
    /// </summary>
    public static bool TryParseSid(string? sidValue, out SecurityIdentifier? sid)
    {
        sid = null;
        if (string.IsNullOrWhiteSpace(sidValue))
        {
            return false;
        }

        try
        {
            sid = new SecurityIdentifier(sidValue.Trim());
            return true;
        }
        catch
        {
            return false;
        }
    }
}
