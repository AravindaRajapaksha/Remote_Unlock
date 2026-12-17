namespace PhoneKey.Core.Protocol;

/// <summary>
/// Computes bounded exponential backoff delays with jitter for WebSocket reconnection loops,
/// preventing thundering-herd retries and infinite tight failure loops.
/// </summary>
public sealed class ReconnectBackoffPolicy
{
    public TimeSpan BaseDelay { get; }
    public TimeSpan MaxDelay { get; }
    public double JitterRatio { get; }

    public ReconnectBackoffPolicy(
        TimeSpan? baseDelay = null,
        TimeSpan? maxDelay = null,
        double jitterRatio = 0.25)
    {
        BaseDelay = baseDelay ?? TimeSpan.FromSeconds(1);
        MaxDelay = maxDelay ?? TimeSpan.FromSeconds(60);
        JitterRatio = Math.Clamp(jitterRatio, 0.0, 0.5);
    }

    /// <summary>
    /// Computes the delay for a 1-based retry attempt using a caller-provided random factor in [0, 1].
    /// </summary>
    public TimeSpan ComputeDelay(int attemptNumber, double? unitRandomFactor = null)
    {
        int clampedAttempt = Math.Clamp(attemptNumber, 1, 20);
        double exponent = Math.Pow(2, clampedAttempt - 1);
        double rawMs = Math.Min(BaseDelay.TotalMilliseconds * exponent, MaxDelay.TotalMilliseconds);

        double rand = unitRandomFactor ?? Random.Shared.NextDouble();
        rand = Math.Clamp(rand, 0.0, 1.0);

        // Apply symmetric jitter: rawMs * [1 - JitterRatio, 1 + JitterRatio], capped at MaxDelay
        double jitterFactor = 1.0 + ((rand * 2.0 - 1.0) * JitterRatio);
        double finalMs = Math.Clamp(rawMs * jitterFactor, BaseDelay.TotalMilliseconds * 0.5, MaxDelay.TotalMilliseconds);

        return TimeSpan.FromMilliseconds(finalMs);
    }
}
