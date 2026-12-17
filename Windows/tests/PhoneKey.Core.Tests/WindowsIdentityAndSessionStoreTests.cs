using System.Security.Cryptography;
using System.Text;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Internet;
using PhoneKey.Infrastructure.Storage;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class WindowsIdentityAndSessionStoreTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppDataPaths _paths;
    private readonly WindowsDeviceIdentityStore _identityStore;

    public WindowsIdentityAndSessionStoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "PhoneKeyTests_Identity_" + Guid.NewGuid().ToString("N"));
        _paths = new AppDataPaths(_tempDir);
        _identityStore = new WindowsDeviceIdentityStore(_paths);
    }

    [Fact]
    public async Task WindowsDeviceIdentityStore_PersistsKeyAndMetadata_SignsVerifiably_AndNeverStoresPlaintextPrivateKey()
    {
        var first = await _identityStore.GetOrCreateIdentityAsync("owner_unit", "LENOVO-V14-TEST");
        var second = await _identityStore.GetOrCreateIdentityAsync("owner_unit", "LENOVO-V14-TEST");

        // Persistent identity across calls
        Assert.Equal(first.DeviceId, second.DeviceId);
        Assert.Equal(first.PublicKeySpkiBase64, second.PublicKeySpkiBase64);
        Assert.Equal(first.PublicKeyFingerprint, second.PublicKeyFingerprint);
        Assert.False(first.IsRegisteredOnServer);

        // Sign canonical bytes and verify with exported X.509 SPKI public key
        byte[] message = Encoding.UTF8.GetBytes("PHONEKEY-TEST-POP-CANONICAL-BYTES");
        byte[] signature = await _identityStore.SignCanonicalDataAsync(message);

        using var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(Convert.FromBase64String(first.PublicKeySpkiBase64), out _);
        Assert.True(verifier.VerifyData(message, signature, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence));

        // Persist registration status cleanly
        var now = DateTimeOffset.UtcNow;
        await _identityStore.MarkRegisteredAsync("http://127.0.0.1:8443", now);
        var loaded = await _identityStore.LoadExistingIdentityAsync();
        Assert.NotNull(loaded);
        Assert.True(loaded!.IsRegisteredOnServer);
        Assert.Equal("http://127.0.0.1:8443", loaded.RegisteredServerUrl);

        // Verify metadata JSON file on disk contains ZERO private key material
        string metadataText = await File.ReadAllTextAsync(_paths.WindowsIdentityMetadataFilePath);
        Assert.DoesNotContain("PRIVATE KEY", metadataText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("pkcs8", metadataText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task DpapiSessionTokenStore_EncryptsAtRest_RoundTrips_AndClearsCleanly()
    {
        var store = new DpapiSessionTokenStore(_paths);
        string rawSecretToken = "pks_super_secret_test_session_token_9876543210";

        var session = new IssuedDeviceSession
        {
            SessionId = "sess_01",
            SessionToken = rawSecretToken,
            ExpiresAtUtc = DateTimeOffset.UtcNow.AddHours(1),
            ServerUrl = "http://127.0.0.1:8443"
        };

        await store.SaveAsync(session);

        // Verify disk file is encrypted DPAPI ciphertext (raw token MUST NOT appear in plaintext)
        string diskRaw = await File.ReadAllTextAsync(_paths.InternetSessionFilePath, Encoding.UTF8);
        Assert.DoesNotContain(rawSecretToken, diskRaw, StringComparison.Ordinal);

        var loaded = await store.LoadAsync();
        Assert.NotNull(loaded);
        Assert.Equal(session.SessionId, loaded!.SessionId);
        Assert.Equal(rawSecretToken, loaded.SessionToken);
        Assert.Equal(session.ServerUrl, loaded.ServerUrl);

        await store.ClearAsync();
        Assert.Null(await store.LoadAsync());
    }

    [Fact]
    public void ConnectionOwnershipCoordinator_PreventsDuplicateOwners_AndReleasesCleanly()
    {
        using var ownerA = new ConnectionOwnershipCoordinator(_paths);
        using var ownerB = new ConnectionOwnershipCoordinator(_paths);

        Assert.True(ownerA.TryAcquireOwnership());
        Assert.True(ownerA.HasOwnership);

        // Second process / coordinator MUST NOT acquire while ownerA holds ownership
        Assert.False(ownerB.TryAcquireOwnership());
        Assert.False(ownerB.HasOwnership);

        // After ownerA releases, ownerB acquires cleanly
        ownerA.ReleaseOwnership();
        Assert.False(ownerA.HasOwnership);
        Assert.True(ownerB.TryAcquireOwnership());
        Assert.True(ownerB.HasOwnership);
    }

    public void Dispose()
    {
        _identityStore.CleanupPersistedKeyContainerAsync().GetAwaiter().GetResult();
        try
        {
            if (Directory.Exists(_tempDir))
            {
                Directory.Delete(_tempDir, recursive: true);
            }
        }
        catch
        {
            // Ignore temp cleanup races
        }
    }
}
