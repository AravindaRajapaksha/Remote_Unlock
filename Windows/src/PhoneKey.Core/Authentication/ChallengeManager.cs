using System.Collections.Concurrent;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Core.Authentication;

/// <summary>
/// Outcome of attempting to atomically claim (consume) a challenge for single-use verification.
/// </summary>
public enum ChallengeConsumptionResult
{
    Consumed,
    NotFound,
    AlreadyConsumed,
    Cancelled,
    Expired
}

/// <summary>
/// Thread-safe, atomic single-use challenge manager preventing replay and concurrent race attacks.
/// </summary>
public sealed class ChallengeManager : IChallengeManager
{
    private const int StateActive = 0;
    private const int StateConsumed = 1;
    private const int StateCancelled = 2;
    private const int StateExpired = 3;

    private const int MaxTrackedChallenges = 256;

    private sealed class ChallengeSlot
    {
        public required AuthenticationChallenge Challenge { get; init; }
        public int State; // Atomic via Interlocked
    }

    private readonly IClock _clock;
    private readonly ConcurrentDictionary<string, ChallengeSlot> _slots = new(StringComparer.Ordinal);

    public ChallengeManager(IClock clock)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
    }

    public AuthenticationChallenge CreateChallenge(
        string laptopDeviceId,
        string smartphoneDeviceId,
        AuthenticationPurpose purpose,
        TimeSpan? lifetime = null)
    {
        if (string.IsNullOrWhiteSpace(laptopDeviceId) || laptopDeviceId.Length > PhoneKeyProtocolConstants.MaxDeviceIdLength)
        {
            throw new ArgumentException("Laptop device ID is missing or exceeds maximum length.", nameof(laptopDeviceId));
        }

        if (string.IsNullOrWhiteSpace(smartphoneDeviceId) || smartphoneDeviceId.Length > PhoneKeyProtocolConstants.MaxDeviceIdLength)
        {
            throw new ArgumentException("Smartphone device ID is missing or exceeds maximum length.", nameof(smartphoneDeviceId));
        }

        PurgeExpiredChallenges();

        var effectiveLifetime = lifetime ?? TimeSpan.FromSeconds(PhoneKeyProtocolConstants.DefaultChallengeLifetimeSeconds);
        int clampedSeconds = (int)Math.Clamp(
            Math.Round(effectiveLifetime.TotalSeconds),
            PhoneKeyProtocolConstants.MinChallengeLifetimeSeconds,
            PhoneKeyProtocolConstants.MaxChallengeLifetimeSeconds);

        var issuedAt = _clock.UtcNow;
        var expiresAt = issuedAt.AddSeconds(clampedSeconds);

        var nonceBytes = SecureNonceGenerator.GenerateBytes(PhoneKeyProtocolConstants.DefaultNonceLengthBytes);
        string challengeId = SecureNonceGenerator.GenerateChallengeId();

        var challenge = new AuthenticationChallenge
        {
            ProtocolVersion = PhoneKeyProtocolConstants.CurrentProtocolVersion,
            ChallengeId = challengeId,
            NonceBase64 = Convert.ToBase64String(nonceBytes),
            LaptopDeviceId = laptopDeviceId.Trim(),
            SmartphoneDeviceId = smartphoneDeviceId.Trim(),
            Purpose = purpose,
            IssuedAtUtc = issuedAt,
            ExpiresAtUtc = expiresAt
        };

        challenge.ValidateStructure();

        if (_slots.Count >= MaxTrackedChallenges)
        {
            EvictOldestCompletedSlots();
        }

        var slot = new ChallengeSlot { Challenge = challenge, State = StateActive };
        if (!_slots.TryAdd(challengeId, slot))
        {
            throw new InvalidOperationException("Failed to register unique challenge identifier.");
        }

        return challenge;
    }

    public bool TryGetActiveChallenge(string challengeId, out AuthenticationChallenge? challenge)
    {
        challenge = null;
        if (string.IsNullOrWhiteSpace(challengeId))
        {
            return false;
        }

        if (!_slots.TryGetValue(challengeId, out var slot))
        {
            return false;
        }

        if (Volatile.Read(ref slot.State) != StateActive)
        {
            return false;
        }

        if (slot.Challenge.IsExpired(_clock.UtcNow))
        {
            Interlocked.CompareExchange(ref slot.State, StateExpired, StateActive);
            return false;
        }

        challenge = slot.Challenge;
        return true;
    }

    /// <summary>
    /// Atomically transitions a challenge from <c>Active</c> to <c>Consumed</c>.
    /// Guarantees that under concurrent replay attempts, at most one caller can ever consume a challenge.
    /// </summary>
    public ChallengeConsumptionResult TryConsumeChallenge(
        string challengeId,
        out AuthenticationChallenge? challenge)
    {
        challenge = null;
        if (string.IsNullOrWhiteSpace(challengeId) || !_slots.TryGetValue(challengeId, out var slot))
        {
            return ChallengeConsumptionResult.NotFound;
        }

        // Check expiration BEFORE atomic consume so expired challenges report accurately.
        if (slot.Challenge.IsExpired(_clock.UtcNow))
        {
            int prev = Interlocked.CompareExchange(ref slot.State, StateExpired, StateActive);
            return prev switch
            {
                StateConsumed => ChallengeConsumptionResult.AlreadyConsumed,
                StateCancelled => ChallengeConsumptionResult.Cancelled,
                _ => ChallengeConsumptionResult.Expired
            };
        }

        int previousState = Interlocked.CompareExchange(ref slot.State, StateConsumed, StateActive);
        if (previousState == StateActive)
        {
            challenge = slot.Challenge;
            return ChallengeConsumptionResult.Consumed;
        }

        return previousState switch
        {
            StateConsumed => ChallengeConsumptionResult.AlreadyConsumed,
            StateCancelled => ChallengeConsumptionResult.Cancelled,
            StateExpired => ChallengeConsumptionResult.Expired,
            _ => ChallengeConsumptionResult.AlreadyConsumed
        };
    }

    public bool CancelChallenge(string challengeId)
    {
        if (string.IsNullOrWhiteSpace(challengeId) || !_slots.TryGetValue(challengeId, out var slot))
        {
            return false;
        }

        return Interlocked.CompareExchange(ref slot.State, StateCancelled, StateActive) == StateActive;
    }

    public int PurgeExpiredChallenges()
    {
        var now = _clock.UtcNow;
        int purged = 0;

        foreach (var kvp in _slots)
        {
            var slot = kvp.Value;
            if (slot.Challenge.IsExpired(now))
            {
                Interlocked.CompareExchange(ref slot.State, StateExpired, StateActive);
                // Retain recently expired/consumed IDs briefly for clear replay diagnostics, remove very old ones
                if (now - slot.Challenge.ExpiresAtUtc > TimeSpan.FromMinutes(15))
                {
                    if (_slots.TryRemove(kvp.Key, out _))
                    {
                        purged++;
                    }
                }
            }
        }

        return purged;
    }

    public IReadOnlyCollection<AuthenticationChallenge> GetActiveChallenges()
    {
        var now = _clock.UtcNow;
        var active = new List<AuthenticationChallenge>();
        foreach (var slot in _slots.Values)
        {
            if (Volatile.Read(ref slot.State) == StateActive && !slot.Challenge.IsExpired(now))
            {
                active.Add(slot.Challenge);
            }
        }
        return active;
    }

    private void EvictOldestCompletedSlots()
    {
        var candidates = _slots
            .Where(kvp => Volatile.Read(ref kvp.Value.State) != StateActive)
            .OrderBy(kvp => kvp.Value.Challenge.IssuedAtUtc)
            .Take(64)
            .Select(kvp => kvp.Key)
            .ToList();

        foreach (var key in candidates)
        {
            _slots.TryRemove(key, out _);
        }
    }
}
