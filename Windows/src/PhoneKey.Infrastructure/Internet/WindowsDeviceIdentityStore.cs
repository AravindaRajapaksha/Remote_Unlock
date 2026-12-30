using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Manages this Windows computer's persistent cryptographic device identity (ECDSA P-256).
///
/// <para>
/// Security design:
/// - Prefers Windows CNG persisted non-exportable key storage
///   (<see cref="CngProvider.MicrosoftSoftwareKeyStorageProvider"/>, <see cref="CngExportPolicies.None"/>).
/// - Falls back to Windows DPAPI (<see cref="DataProtectionScope.CurrentUser"/>) encrypted PKCS#8
///   only if CNG persisted key creation is unavailable in the current Windows user context.
/// - NEVER writes plaintext private keys to configuration files and NEVER transmits private keys.
/// - Kept completely separate from any Windows sign-in credential.
/// </para>
/// </summary>
public sealed class WindowsDeviceIdentityStore : IWindowsDeviceIdentityStore
{
    private const string StorageModeCng = "WindowsCng";
    private const string StorageModeCngMachine = "WindowsCngMachine";
    private const string StorageModeDpapi = "WindowsDpapi";
    private const string StorageModeDpapiMachine = "WindowsDpapiMachine";

    // Win32 DACL_SECURITY_INFORMATION flag (0x00000004) for NCRYPT_SECURITY_DESCR_PROPERTY
    private const CngPropertyOptions CngDaclSecurityDescriptorOptions =
        CngPropertyOptions.Persist | (CngPropertyOptions)0x00000004;

    private static readonly byte[] DpapiKeyEntropy =
        Encoding.UTF8.GetBytes("PhoneKey.WindowsDeviceIdentity.PrivateKey.v1");
    private static readonly byte[] ServiceMachineDpapiKeyEntropy =
        Encoding.UTF8.GetBytes("PhoneKey.WindowsDeviceIdentity.PrivateKey.ServiceMachine.v1");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private sealed class StoredIdentityMetadata
    {
        public int SchemaVersion { get; set; } = 1;
        public string DeviceId { get; set; } = string.Empty;
        public string OwnerKey { get; set; } = string.Empty;
        public string DisplayName { get; set; } = string.Empty;
        public string StorageMode { get; set; } = StorageModeCng;
        public string? CngKeyName { get; set; }
        public string PublicKeySpkiBase64 { get; set; } = string.Empty;
        public string PublicKeyFingerprint { get; set; } = string.Empty;
        public bool IsRegisteredOnServer { get; set; }
        public string? RegisteredServerUrl { get; set; }
        public DateTimeOffset? RegisteredAtUtc { get; set; }
        public bool IsRevoked { get; set; }
    }

    private readonly AppDataPaths _paths;
    private readonly ILogger<WindowsDeviceIdentityStore>? _logger;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public WindowsDeviceIdentityStore(
        AppDataPaths paths,
        ILogger<WindowsDeviceIdentityStore>? logger = null)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
        _logger = logger;
    }

    public async Task<WindowsDeviceIdentityInfo?> LoadExistingIdentityAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var meta = await LoadMetadataLockedAsync(cancellationToken, throwOnCorruption: false);
            if (meta is null)
            {
                return null;
            }

            // Confirm private key backing store is still intact
            if (!VerifyPrivateKeyExistsLocked(meta))
            {
                _logger?.LogWarning("Windows device identity metadata exists, but protected private key handle is missing.");
                return null;
            }

            return ToPublicInfo(meta);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<WindowsDeviceIdentityInfo> GetOrCreateIdentityAsync(
        string ownerKey,
        string displayName,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ownerKey))
        {
            throw new ArgumentException("Owner key is required.", nameof(ownerKey));
        }

        string safeDisplayName = string.IsNullOrWhiteSpace(displayName)
            ? Environment.MachineName
            : displayName.Trim();

        await _gate.WaitAsync(cancellationToken);
        try
        {
            var existing = await LoadMetadataLockedAsync(cancellationToken, throwOnCorruption: true);
            if (existing is not null)
            {
                if (VerifyPrivateKeyExistsLocked(existing))
                {
                    bool changed = false;
                    if (!string.Equals(existing.OwnerKey, ownerKey.Trim(), StringComparison.Ordinal))
                    {
                        // Allow updating OwnerKey whenever unregistered or migrating to a new server
                        if (!existing.IsRegisteredOnServer)
                        {
                            existing.OwnerKey = ownerKey.Trim();
                            changed = true;
                        }
                    }

                    if (!string.Equals(existing.DisplayName, safeDisplayName, StringComparison.Ordinal))
                    {
                        existing.DisplayName = safeDisplayName;
                        changed = true;
                    }

                    if (changed)
                    {
                        await SaveMetadataLockedAsync(existing, cancellationToken);
                    }

                    return ToPublicInfo(existing);
                }

                // Security boundary: NEVER silently replace a registered cryptographic identity
                // whose private key handle is inaccessible in the current security principal.
                if (existing.IsRegisteredOnServer)
                {
                    throw new InvalidOperationException(
                        $"Existing registered Windows cryptographic identity '{existing.DeviceId}' ({existing.StorageMode}) " +
                        "cannot be accessed by the current Windows security context. Refusing to silently replace the private key " +
                        "or invalidate existing pairings. Run the reversible service migration workflow or restore the owning context.");
                }
            }

            string deviceId = ResolveOrCreateDeviceIdLocked();
            var created = CreateProtectedKeyPairLocked(deviceId, ownerKey.Trim(), safeDisplayName);
            await SaveMetadataLockedAsync(created, cancellationToken);

            _logger?.LogInformation(
                "Created persistent Windows PhoneKey device identity {DeviceId} using {StorageMode} (Fingerprint: {Fingerprint}).",
                created.DeviceId,
                created.StorageMode,
                created.PublicKeyFingerprint[..23] + "...");

            return ToPublicInfo(created);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<byte[]> SignCanonicalDataAsync(byte[] canonicalData, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(canonicalData);
        if (canonicalData.Length == 0)
        {
            throw new ArgumentException("Canonical payload to sign cannot be empty.", nameof(canonicalData));
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            var meta = await LoadMetadataLockedAsync(cancellationToken)
                ?? throw new InvalidOperationException("Windows device identity has not been initialized yet.");

            if (string.Equals(meta.StorageMode, StorageModeCng, StringComparison.Ordinal) ||
                string.Equals(meta.StorageMode, StorageModeCngMachine, StringComparison.Ordinal))
            {
                CngKeyOpenOptions openOptions = string.Equals(meta.StorageMode, StorageModeCngMachine, StringComparison.Ordinal)
                    ? CngKeyOpenOptions.MachineKey
                    : CngKeyOpenOptions.None;

                if (string.IsNullOrWhiteSpace(meta.CngKeyName) ||
                    !CngKey.Exists(meta.CngKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions))
                {
                    throw new CryptographicException("Protected Windows CNG device key is unavailable.");
                }

                using var cngKey = CngKey.Open(meta.CngKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions);
                using var ecdsa = new ECDsaCng(cngKey);
                return ecdsa.SignData(canonicalData, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
            }

            if (string.Equals(meta.StorageMode, StorageModeDpapi, StringComparison.Ordinal) ||
                string.Equals(meta.StorageMode, StorageModeDpapiMachine, StringComparison.Ordinal))
            {
                if (!File.Exists(_paths.WindowsIdentityKeyFallbackPath))
                {
                    throw new CryptographicException("DPAPI-protected Windows device key file is missing.");
                }

                bool isMachine = string.Equals(meta.StorageMode, StorageModeDpapiMachine, StringComparison.Ordinal);
                byte[] encrypted = await File.ReadAllBytesAsync(_paths.WindowsIdentityKeyFallbackPath, cancellationToken);
                byte[] pkcs8 = ProtectedData.Unprotect(
                    encrypted,
                    isMachine ? ServiceMachineDpapiKeyEntropy : DpapiKeyEntropy,
                    isMachine ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser);
                try
                {
                    using var ecdsa = ECDsa.Create();
                    ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
                    return ecdsa.SignData(canonicalData, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(pkcs8);
                }
            }

            throw new InvalidOperationException($"Unsupported key storage mode '{meta.StorageMode}'.");
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task MarkRegisteredAsync(
        string serverUrl,
        DateTimeOffset registeredAtUtc,
        CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var meta = await LoadMetadataLockedAsync(cancellationToken)
                ?? throw new InvalidOperationException("Windows device identity does not exist.");

            meta.IsRegisteredOnServer = true;
            meta.RegisteredServerUrl = serverUrl.Trim().TrimEnd('/');
            meta.RegisteredAtUtc = registeredAtUtc.ToUniversalTime();
            meta.IsRevoked = false;

            await SaveMetadataLockedAsync(meta, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task MarkRevokedAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var meta = await LoadMetadataLockedAsync(cancellationToken);
            if (meta is null)
            {
                return;
            }

            meta.IsRevoked = true;
            await SaveMetadataLockedAsync(meta, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task ResetRegistrationStateAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var meta = await LoadMetadataLockedAsync(cancellationToken);
            if (meta is null)
            {
                return;
            }

            meta.IsRegisteredOnServer = false;
            meta.RegisteredServerUrl = null;
            meta.RegisteredAtUtc = null;
            meta.IsRevoked = false;
            await SaveMetadataLockedAsync(meta, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    /// <summary>
    /// Removes the CNG persisted key container associated with this store (used during automated test teardown).
    /// </summary>
    public async Task CleanupPersistedKeyContainerAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var meta = await LoadMetadataLockedAsync(cancellationToken);
            if (meta is not null &&
                (string.Equals(meta.StorageMode, StorageModeCng, StringComparison.Ordinal) ||
                 string.Equals(meta.StorageMode, StorageModeCngMachine, StringComparison.Ordinal)) &&
                !string.IsNullOrWhiteSpace(meta.CngKeyName))
            {
                CngKeyOpenOptions openOptions = string.Equals(meta.StorageMode, StorageModeCngMachine, StringComparison.Ordinal)
                    ? CngKeyOpenOptions.MachineKey
                    : CngKeyOpenOptions.None;
                if (CngKey.Exists(meta.CngKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions))
                {
                    using var cngKey = CngKey.Open(meta.CngKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions);
                    cngKey.Delete();
                }
            }
        }
        catch
        {
            // Best-effort cleanup
        }
        finally
        {
            _gate.Release();
        }
    }

    private StoredIdentityMetadata CreateProtectedKeyPairLocked(string deviceId, string ownerKey, string displayName)
    {
        bool isMachineScoped = _paths.StorageScope == StorageSecurityScope.ServiceMachineScoped;
        string dirHash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(_paths.RootDirectory.ToLowerInvariant())))[..12];
        string cngKeyName = isMachineScoped
            ? $"PhoneKey.WinSvcIdentity.v1.{dirHash}.{deviceId}"
            : $"PhoneKey.WinIdentity.v1.{dirHash}.{deviceId}";
        CngKeyOpenOptions openOptions = isMachineScoped ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;

        try
        {
            if (CngKey.Exists(cngKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions))
            {
                using var oldKey = CngKey.Open(cngKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions);
                oldKey.Delete();
            }

            var creationParams = new CngKeyCreationParameters
            {
                Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
                ExportPolicy = CngExportPolicies.None,
                KeyUsage = CngKeyUsages.Signing,
                KeyCreationOptions = isMachineScoped
                    ? (CngKeyCreationOptions.MachineKey | CngKeyCreationOptions.OverwriteExistingKey)
                    : CngKeyCreationOptions.OverwriteExistingKey
            };

            if (isMachineScoped)
            {
                byte[] sddlBinary = ServiceDirectorySecurity.BuildMachineCngKeySecurityDescriptorBinary();
                creationParams.Parameters.Add(new CngProperty("Security Descr", sddlBinary, CngDaclSecurityDescriptorOptions));
            }

            using var cngKey = CngKey.Create(CngAlgorithm.ECDsaP256, cngKeyName, creationParams);
            using var ecdsa = new ECDsaCng(cngKey);
            byte[] spkiBytes = ecdsa.ExportSubjectPublicKeyInfo();
            string spkiBase64 = Convert.ToBase64String(spkiBytes);
            var validated = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(spkiBase64, DateTimeOffset.UtcNow);

            return new StoredIdentityMetadata
            {
                DeviceId = deviceId,
                OwnerKey = ownerKey,
                DisplayName = displayName,
                StorageMode = isMachineScoped ? StorageModeCngMachine : StorageModeCng,
                CngKeyName = cngKeyName,
                PublicKeySpkiBase64 = validated.SubjectPublicKeyInfoBase64,
                PublicKeyFingerprint = validated.FingerprintSha256,
                IsRegisteredOnServer = false,
                IsRevoked = false
            };
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(
                ex,
                "Windows CNG persisted key creation ({Scope}) unavailable in current context; falling back to DPAPI-encrypted PKCS#8 storage.",
                _paths.StorageScope);

            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            byte[] spkiBytes = ecdsa.ExportSubjectPublicKeyInfo();
            string spkiBase64 = Convert.ToBase64String(spkiBytes);
            var validated = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(spkiBase64, DateTimeOffset.UtcNow);

            byte[] pkcs8 = ecdsa.ExportPkcs8PrivateKey();
            try
            {
                byte[] protectedBlob = ProtectedData.Protect(
                    pkcs8,
                    isMachineScoped ? ServiceMachineDpapiKeyEntropy : DpapiKeyEntropy,
                    isMachineScoped ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser);
                string tmpKey = _paths.WindowsIdentityKeyFallbackPath + ".tmp";
                File.WriteAllBytes(tmpKey, protectedBlob);
                File.Move(tmpKey, _paths.WindowsIdentityKeyFallbackPath, overwrite: true);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pkcs8);
            }

            return new StoredIdentityMetadata
            {
                DeviceId = deviceId,
                OwnerKey = ownerKey,
                DisplayName = displayName,
                StorageMode = isMachineScoped ? StorageModeDpapiMachine : StorageModeDpapi,
                CngKeyName = null,
                PublicKeySpkiBase64 = validated.SubjectPublicKeyInfoBase64,
                PublicKeyFingerprint = validated.FingerprintSha256,
                IsRegisteredOnServer = false,
                IsRevoked = false
            };
        }
    }

    private bool VerifyPrivateKeyExistsLocked(StoredIdentityMetadata meta)
    {
        if (string.Equals(meta.StorageMode, StorageModeCng, StringComparison.Ordinal))
        {
            return !string.IsNullOrWhiteSpace(meta.CngKeyName) &&
                   CngKey.Exists(meta.CngKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.None);
        }

        if (string.Equals(meta.StorageMode, StorageModeCngMachine, StringComparison.Ordinal))
        {
            return !string.IsNullOrWhiteSpace(meta.CngKeyName) &&
                   CngKey.Exists(meta.CngKeyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey);
        }

        if (string.Equals(meta.StorageMode, StorageModeDpapi, StringComparison.Ordinal) ||
            string.Equals(meta.StorageMode, StorageModeDpapiMachine, StringComparison.Ordinal))
        {
            return File.Exists(_paths.WindowsIdentityKeyFallbackPath);
        }

        return false;
    }

    private string ResolveOrCreateDeviceIdLocked()
    {
        try
        {
            if (File.Exists(_paths.LaptopIdentityFilePath))
            {
                string existing = File.ReadAllText(_paths.LaptopIdentityFilePath).Trim();
                if (existing.Length >= 3 && existing.Length <= 128 &&
                    existing.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or ':' or '-'))
                {
                    return existing;
                }
            }
        }
        catch
        {
            // Fall through to generate fresh stable ID
        }

        string id = $"win_{Convert.ToHexString(RandomNumberGenerator.GetBytes(8)).ToLowerInvariant()}";
        File.WriteAllText(_paths.LaptopIdentityFilePath, id, Encoding.UTF8);
        return id;
    }

    private async Task<StoredIdentityMetadata?> LoadMetadataLockedAsync(
        CancellationToken ct,
        bool throwOnCorruption = false)
    {
        if (!File.Exists(_paths.WindowsIdentityMetadataFilePath))
        {
            return null;
        }

        try
        {
            string json = await File.ReadAllTextAsync(_paths.WindowsIdentityMetadataFilePath, Encoding.UTF8, ct);
            var meta = JsonSerializer.Deserialize<StoredIdentityMetadata>(json, JsonOptions);
            if (meta is null ||
                string.IsNullOrWhiteSpace(meta.DeviceId) ||
                string.IsNullOrWhiteSpace(meta.PublicKeySpkiBase64) ||
                string.IsNullOrWhiteSpace(meta.PublicKeyFingerprint))
            {
                if (throwOnCorruption)
                {
                    throw new InvalidOperationException(
                        $"Existing Windows identity metadata file '{_paths.WindowsIdentityMetadataFilePath}' is corrupted or incomplete. " +
                        "Refusing to silently replace the Windows cryptographic identity (fail-closed).");
                }
                return null;
            }
            return meta;
        }
        catch (InvalidOperationException) when (throwOnCorruption)
        {
            throw;
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Unable to parse Windows identity metadata file.");
            if (throwOnCorruption)
            {
                throw new InvalidOperationException(
                    $"Existing Windows identity metadata file '{_paths.WindowsIdentityMetadataFilePath}' could not be parsed ({ex.Message}). " +
                    "Refusing to silently replace the Windows cryptographic identity (fail-closed).",
                    ex);
            }
            return null;
        }
    }

    private async Task SaveMetadataLockedAsync(StoredIdentityMetadata meta, CancellationToken ct)
    {
        string json = JsonSerializer.Serialize(meta, JsonOptions);
        string tmpPath = _paths.WindowsIdentityMetadataFilePath + ".tmp";
        await File.WriteAllTextAsync(tmpPath, json, Encoding.UTF8, ct);
        File.Move(tmpPath, _paths.WindowsIdentityMetadataFilePath, overwrite: true);
    }

    private static WindowsDeviceIdentityInfo ToPublicInfo(StoredIdentityMetadata meta) => new()
    {
        DeviceId = meta.DeviceId,
        OwnerKey = meta.OwnerKey,
        DisplayName = meta.DisplayName,
        PublicKeyAlgorithm = PhoneKeyProtocolConstants.SupportedPublicKeyAlgorithm,
        PublicKeyFormat = PhoneKeyProtocolConstants.SupportedPublicKeyFormat,
        PublicKeySpkiBase64 = meta.PublicKeySpkiBase64,
        PublicKeyFingerprint = meta.PublicKeyFingerprint,
        KeyStorageProvider = meta.StorageMode switch
        {
            StorageModeCng => "Windows CNG (Microsoft Software Key Storage Provider — Non-Exportable User Key)",
            StorageModeCngMachine => "Windows CNG (Microsoft Software Key Storage Provider — Non-Exportable Service-ACL Machine Key)",
            StorageModeDpapiMachine => "Windows DPAPI (ACL-Hardened Service Machine Encrypted PKCS#8)",
            _ => "Windows DPAPI (CurrentUser Encrypted PKCS#8)"
        },
        IsRegisteredOnServer = meta.IsRegisteredOnServer,
        RegisteredServerUrl = meta.RegisteredServerUrl,
        RegisteredAtUtc = meta.RegisteredAtUtc,
        IsRevoked = meta.IsRevoked
    };
}
