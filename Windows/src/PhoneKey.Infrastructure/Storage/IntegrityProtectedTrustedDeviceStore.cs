using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Infrastructure.Storage;

/// <summary>
/// Stores trusted smartphone public keys locally with tamper detection via HMAC-SHA256.
///
/// <para>
/// Integrity protection architecture:
/// - A 32-byte random HMAC signing key is generated once per Windows user profile and protected
///   at rest via Windows DPAPI (<see cref="DataProtectionScope.CurrentUser"/>).
/// - Every write wraps the serialized device list in an envelope containing the canonical payload
///   and its HMAC-SHA256 tag.
/// - Every read verifies the HMAC tag in constant time before trusting any record; unauthorized
///   edits on disk cause a fail-closed <see cref="TrustedStoreIntegrityException"/>.
/// - Only public keys and non-sensitive metadata are ever persisted; simulated devices are rejected.
/// </para>
/// </summary>
public sealed class IntegrityProtectedTrustedDeviceStore : ITrustedDeviceStore
{
    private static readonly byte[] DpapiEntropy =
        Encoding.UTF8.GetBytes("PhoneKey.TrustedDeviceStore.IntegrityKey.v1");
    private static readonly byte[] ServiceMachineDpapiEntropy =
        Encoding.UTF8.GetBytes("PhoneKey.TrustedDeviceStore.IntegrityKey.ServiceMachine.v1");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private sealed class IntegrityEnvelope
    {
        public int SchemaVersion { get; set; } = 1;
        public string PayloadBase64 { get; set; } = string.Empty;
        public string HmacSha256Base64 { get; set; } = string.Empty;
    }

    private readonly AppDataPaths _paths;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public IntegrityProtectedTrustedDeviceStore(AppDataPaths paths)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
    }

    public async Task<IReadOnlyList<RegisteredDevice>> GetAllAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            return await LoadVerifiedDevicesLockedAsync(cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<RegisteredDevice?> GetByIdAsync(string deviceId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            return null;
        }

        var all = await GetAllAsync(cancellationToken);
        return all.FirstOrDefault(d => string.Equals(d.DeviceId, deviceId, StringComparison.Ordinal));
    }

    public async Task SaveOrUpdateAsync(RegisteredDevice device, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(device);

        if (device.IsSimulated)
        {
            throw new InvalidOperationException(
                "Simulated development devices are strictly prohibited from entering the production trusted-device store.");
        }

        // Validate ECDSA P-256 public key before persisting
        _ = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(
            device.PublicKey.SubjectPublicKeyInfoBase64,
            device.PublicKey.ImportedAtUtc,
            device.PublicKey.AttestationVerified);

        await _gate.WaitAsync(cancellationToken);
        try
        {
            var devices = await LoadVerifiedDevicesLockedAsync(cancellationToken);
            int idx = devices.FindIndex(d => string.Equals(d.DeviceId, device.DeviceId, StringComparison.Ordinal));
            if (idx >= 0)
            {
                devices[idx] = device;
            }
            else
            {
                devices.Add(device);
            }

            await PersistProtectedDevicesLockedAsync(devices, cancellationToken);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> RemoveAsync(string deviceId, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            return false;
        }

        await _gate.WaitAsync(cancellationToken);
        try
        {
            var devices = await LoadVerifiedDevicesLockedAsync(cancellationToken);
            int removed = devices.RemoveAll(d => string.Equals(d.DeviceId, deviceId, StringComparison.Ordinal));
            if (removed > 0)
            {
                await PersistProtectedDevicesLockedAsync(devices, cancellationToken);
                return true;
            }
            return false;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> VerifyStoreIntegrityAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            _ = await LoadVerifiedDevicesLockedAsync(cancellationToken);
            return true;
        }
        catch (TrustedStoreIntegrityException)
        {
            return false;
        }
        finally
        {
            _gate.Release();
        }
    }

    private async Task<List<RegisteredDevice>> LoadVerifiedDevicesLockedAsync(CancellationToken ct)
    {
        if (!File.Exists(_paths.TrustedDevicesFilePath))
        {
            return new List<RegisteredDevice>();
        }

        string rawJson;
        try
        {
            rawJson = await File.ReadAllTextAsync(_paths.TrustedDevicesFilePath, Encoding.UTF8, ct);
        }
        catch (Exception ex)
        {
            throw new TrustedStoreIntegrityException("Unable to read trusted device store file.", ex);
        }

        IntegrityEnvelope? envelope;
        try
        {
            envelope = JsonSerializer.Deserialize<IntegrityEnvelope>(rawJson, JsonOptions);
        }
        catch (JsonException ex)
        {
            throw new TrustedStoreIntegrityException("Trusted device store JSON is corrupted or modified.", ex);
        }

        if (envelope is null ||
            envelope.SchemaVersion != 1 ||
            string.IsNullOrWhiteSpace(envelope.PayloadBase64) ||
            string.IsNullOrWhiteSpace(envelope.HmacSha256Base64))
        {
            throw new TrustedStoreIntegrityException("Trusted device store envelope is invalid or missing integrity tag.");
        }

        byte[] payloadBytes;
        byte[] storedHmac;
        try
        {
            payloadBytes = Convert.FromBase64String(envelope.PayloadBase64);
            storedHmac = Convert.FromBase64String(envelope.HmacSha256Base64);
        }
        catch (FormatException ex)
        {
            throw new TrustedStoreIntegrityException("Trusted device store payload/HMAC encoding is corrupted.", ex);
        }

        byte[] integrityKey = GetOrCreateIntegrityKey();
        byte[] computedHmac = HMACSHA256.HashData(integrityKey, payloadBytes);

        if (storedHmac.Length != computedHmac.Length ||
            !CryptographicOperations.FixedTimeEquals(storedHmac, computedHmac))
        {
            throw new TrustedStoreIntegrityException(
                "Trusted device store HMAC integrity check failed. Unauthorized modification detected.");
        }

        try
        {
            var devices = JsonSerializer.Deserialize<List<RegisteredDevice>>(payloadBytes, JsonOptions)
                ?? new List<RegisteredDevice>();

            // Enforce strict defense-in-depth: never return simulated records from production store
            if (devices.Any(d => d.IsSimulated))
            {
                throw new TrustedStoreIntegrityException("Simulated device record found in production trusted store.");
            }

            return devices;
        }
        catch (TrustedStoreIntegrityException)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new TrustedStoreIntegrityException("Failed to deserialize verified trusted device list.", ex);
        }
    }

    private async Task PersistProtectedDevicesLockedAsync(List<RegisteredDevice> devices, CancellationToken ct)
    {
        byte[] payloadBytes = JsonSerializer.SerializeToUtf8Bytes(devices, JsonOptions);
        byte[] integrityKey = GetOrCreateIntegrityKey();
        byte[] hmac = HMACSHA256.HashData(integrityKey, payloadBytes);

        var envelope = new IntegrityEnvelope
        {
            SchemaVersion = 1,
            PayloadBase64 = Convert.ToBase64String(payloadBytes),
            HmacSha256Base64 = Convert.ToBase64String(hmac)
        };

        string envelopeJson = JsonSerializer.Serialize(envelope, JsonOptions);
        string tempPath = _paths.TrustedDevicesFilePath + ".tmp";

        await File.WriteAllTextAsync(tempPath, envelopeJson, Encoding.UTF8, ct);
        File.Move(tempPath, _paths.TrustedDevicesFilePath, overwrite: true);
    }

    private byte[] GetOrCreateIntegrityKey()
    {
        bool isMachineScoped = _paths.StorageScope == StorageSecurityScope.ServiceMachineScoped;
        DataProtectionScope scope = isMachineScoped
            ? DataProtectionScope.LocalMachine
            : DataProtectionScope.CurrentUser;
        byte[] entropy = isMachineScoped ? ServiceMachineDpapiEntropy : DpapiEntropy;

        if (File.Exists(_paths.StoreIntegrityKeyFilePath))
        {
            try
            {
                byte[] protectedKey = File.ReadAllBytes(_paths.StoreIntegrityKeyFilePath);
                byte[] unprotected = ProtectedData.Unprotect(protectedKey, entropy, scope);
                if (unprotected.Length != 32)
                {
                    throw new TrustedStoreIntegrityException("DPAPI-protected store integrity key has unexpected length.");
                }
                return unprotected;
            }
            catch (TrustedStoreIntegrityException)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new TrustedStoreIntegrityException(
                    "Unable to unprotect DPAPI integrity key for trusted-device store.", ex);
            }
        }

        byte[] newKey = RandomNumberGenerator.GetBytes(32);
        byte[] encrypted = ProtectedData.Protect(newKey, entropy, scope);
        File.WriteAllBytes(_paths.StoreIntegrityKeyFilePath, encrypted);
        return newKey;
    }
}
