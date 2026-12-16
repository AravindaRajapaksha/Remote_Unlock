using System.Security.Cryptography;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Storage;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class TrustedDeviceStoreTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppDataPaths _paths;

    public TrustedDeviceStoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "PhoneKeyTests_" + Guid.NewGuid().ToString("N"));
        _paths = new AppDataPaths(_tempDir);
    }

    [Fact]
    public async Task IntegrityProtectedStore_RoundTripsPublicKeysAndDetectsUnauthorizedFileModification()
    {
        var store = new IntegrityProtectedTrustedDeviceStore(_paths);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(
            ecdsa.ExportSubjectPublicKeyInfo(),
            DateTimeOffset.UtcNow);

        var device = new RegisteredDevice
        {
            DeviceId = "s21fe_trusted_01",
            Name = "Samsung Galaxy S21 FE",
            PublicKey = pub,
            RegisteredAtUtc = DateTimeOffset.UtcNow,
            IsEnabled = true,
            IsSimulated = false
        };

        await store.SaveOrUpdateAsync(device);
        Assert.True(await store.VerifyStoreIntegrityAsync());

        var loaded = await store.GetByIdAsync(device.DeviceId);
        Assert.NotNull(loaded);
        Assert.Equal(device.PublicKey.FingerprintSha256, loaded!.PublicKey.FingerprintSha256);

        // Simulate unauthorized tampering of trusted-devices.json on disk
        string originalJson = await File.ReadAllTextAsync(_paths.TrustedDevicesFilePath);
        string tamperedJson = originalJson.Replace("\"schemaVersion\": 1", "\"schemaVersion\": 1 ");
        // Modify a character inside payloadBase64 to break HMAC verification
        int idx = originalJson.IndexOf("\"payloadBase64\": \"", StringComparison.Ordinal) + 20;
        char flipped = originalJson[idx] == 'A' ? 'B' : 'A';
        tamperedJson = originalJson[..idx] + flipped + originalJson[(idx + 1)..];
        await File.WriteAllTextAsync(_paths.TrustedDevicesFilePath, tamperedJson);

        Assert.False(await store.VerifyStoreIntegrityAsync());
        await Assert.ThrowsAsync<TrustedStoreIntegrityException>(() => store.GetAllAsync());
    }

    [Fact]
    public async Task IntegrityProtectedStore_RejectsSimulatedDevices()
    {
        var store = new IntegrityProtectedTrustedDeviceStore(_paths);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(
            ecdsa.ExportSubjectPublicKeyInfo(),
            DateTimeOffset.UtcNow);

        var simDevice = new RegisteredDevice
        {
            DeviceId = "sim_only",
            Name = "Simulated Phone",
            PublicKey = pub,
            RegisteredAtUtc = DateTimeOffset.UtcNow,
            IsSimulated = true
        };

        await Assert.ThrowsAsync<InvalidOperationException>(() => store.SaveOrUpdateAsync(simDevice));
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore temp cleanup race in test runner.
        }
    }
}
