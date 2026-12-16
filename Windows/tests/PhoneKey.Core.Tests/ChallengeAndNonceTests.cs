using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using Xunit;

namespace PhoneKey.Core.Tests;

internal sealed class FakeClock : IClock
{
    public DateTimeOffset UtcNow { get; set; } = new(2026, 12, 16, 10, 0, 0, TimeSpan.Zero);
}

internal sealed class InMemoryTrustedStore : ITrustedDeviceStore
{
    private readonly Dictionary<string, RegisteredDevice> _devices = new(StringComparer.Ordinal);

    public Task<IReadOnlyList<RegisteredDevice>> GetAllAsync(CancellationToken ct = default)
        => Task.FromResult<IReadOnlyList<RegisteredDevice>>(_devices.Values.ToList());

    public Task<RegisteredDevice?> GetByIdAsync(string deviceId, CancellationToken ct = default)
        => Task.FromResult(_devices.TryGetValue(deviceId, out var d) ? d : null);

    public Task SaveOrUpdateAsync(RegisteredDevice device, CancellationToken ct = default)
    {
        _devices[device.DeviceId] = device;
        return Task.CompletedTask;
    }

    public Task<bool> RemoveAsync(string deviceId, CancellationToken ct = default)
        => Task.FromResult(_devices.Remove(deviceId));

    public Task<bool> VerifyStoreIntegrityAsync(CancellationToken ct = default)
        => Task.FromResult(true);
}

public sealed class ChallengeAndNonceTests
{
    [Fact]
    public void SecureNonceGenerator_GeneratesAtLeast32RandomBytesAndRejectsTooSmall()
    {
        byte[] n1 = SecureNonceGenerator.GenerateBytes();
        byte[] n2 = SecureNonceGenerator.GenerateBytes();

        Assert.Equal(32, n1.Length);
        Assert.Equal(32, n2.Length);
        Assert.NotEqual(Convert.ToBase64String(n1), Convert.ToBase64String(n2));
        Assert.Throws<ArgumentOutOfRangeException>(() => SecureNonceGenerator.GenerateBytes(16));
    }

    [Fact]
    public void ChallengeManager_GeneratesUniqueSingleUseChallengesWithUtcTimestamps()
    {
        var clock = new FakeClock();
        var manager = new ChallengeManager(clock);

        var c1 = manager.CreateChallenge("win_laptop_01", "phone_s21fe", AuthenticationPurpose.WorkstationUnlock);
        var c2 = manager.CreateChallenge("win_laptop_01", "phone_s21fe", AuthenticationPurpose.WorkstationUnlock);

        Assert.NotEqual(c1.ChallengeId, c2.ChallengeId);
        Assert.NotEqual(c1.NonceBase64, c2.NonceBase64);
        Assert.Equal(TimeSpan.Zero, c1.IssuedAtUtc.Offset);
        Assert.Equal(TimeSpan.FromSeconds(60), c1.ExpiresAtUtc - c1.IssuedAtUtc);
        Assert.True(c1.GetNonceBytes().Length >= 32);
    }

    [Fact]
    public void ChallengePayloadCodec_ProducesDeterministicCanonicalBytesSensitiveToEveryField()
    {
        var clock = new FakeClock();
        var manager = new ChallengeManager(clock);
        var challenge = manager.CreateChallenge("win_lenovo_v14", "phone_s21fe", AuthenticationPurpose.WorkstationUnlock);

        byte[] first = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);
        byte[] second = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge);
        byte[] diffLaptop = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge with { LaptopDeviceId = "win_other" });
        byte[] diffPurpose = ChallengePayloadCodec.EncodeCanonicalSignableBytes(challenge with { Purpose = AuthenticationPurpose.SessionVerification });

        Assert.Equal(first, second);
        Assert.NotEqual(first, diffLaptop);
        Assert.NotEqual(first, diffPurpose);
    }
}
