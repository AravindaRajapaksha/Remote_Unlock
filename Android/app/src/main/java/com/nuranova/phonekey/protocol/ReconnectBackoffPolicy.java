package com.nuranova.phonekey.protocol;

import java.util.Random;

/**
 * Bounded exponential reconnection backoff with symmetric jitter (1s -> 60s max, ±25% jitter).
 */
public final class ReconnectBackoffPolicy {

    private final long baseDelayMs;
    private final long maxDelayMs;
    private final double jitterRatio;
    private final Random random = new Random();

    public ReconnectBackoffPolicy() {
        this(1_000L, 60_000L, 0.25);
    }

    public ReconnectBackoffPolicy(long baseDelayMs, long maxDelayMs, double jitterRatio) {
        this.baseDelayMs = Math.max(250L, baseDelayMs);
        this.maxDelayMs = Math.max(this.baseDelayMs, maxDelayMs);
        this.jitterRatio = Math.max(0.0, Math.min(0.5, jitterRatio));
    }

    public long computeDelayMillis(int attemptNumber) {
        return computeDelayMillis(attemptNumber, random.nextDouble());
    }

    public long computeDelayMillis(int attemptNumber, double unitRandomFactor) {
        int clampedAttempt = Math.max(1, Math.min(20, attemptNumber));
        double raw = Math.min(baseDelayMs * Math.pow(2.0, clampedAttempt - 1), (double) maxDelayMs);
        double clampedRand = Math.max(0.0, Math.min(1.0, unitRandomFactor));
        double jittered = raw * (1.0 + ((clampedRand * 2.0 - 1.0) * jitterRatio));
        double minBound = baseDelayMs * 0.5;
        return Math.round(Math.max(minBound, Math.min((double) maxDelayMs, jittered)));
    }
}
