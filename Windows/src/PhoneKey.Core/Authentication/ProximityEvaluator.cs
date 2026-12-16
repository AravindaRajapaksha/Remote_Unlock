using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;

namespace PhoneKey.Core.Authentication;

/// <summary>
/// Evaluates BLE RSSI advertisement samples using bounded moving-window averaging and cooldown
/// protection.
///
/// <para>
/// Security disclaimer: BLE RSSI fluctuates due to walls, human bodies, and antenna orientation
/// and is vulnerable to RF relay / amplification attacks. RSSI is treated strictly as an
/// approximate discovery signal, NEVER as proof of physical proximity or authorization to unlock.
/// </para>
/// </summary>
public sealed class ProximityEvaluator
{
    private readonly IClock _clock;
    private readonly Queue<(short Rssi, DateTimeOffset Timestamp)> _samples = new();
    private readonly object _sync = new();

    private int _rssiThresholdDbm;
    private int _sampleWindow;
    private TimeSpan _sampleStaleAfter;
    private TimeSpan _cooldown;
    private DateTimeOffset? _lastTriggerCandidateUtc;

    public ProximityEvaluator(
        IClock clock,
        int rssiThresholdDbm = -68,
        int sampleWindow = 5,
        TimeSpan? sampleStaleAfter = null,
        TimeSpan? cooldown = null)
    {
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _rssiThresholdDbm = Math.Clamp(rssiThresholdDbm, -95, -35);
        _sampleWindow = Math.Clamp(sampleWindow, 3, 15);
        _sampleStaleAfter = sampleStaleAfter ?? TimeSpan.FromSeconds(15);
        _cooldown = cooldown ?? TimeSpan.FromSeconds(20);
    }

    public void UpdateConfiguration(int rssiThresholdDbm, int sampleWindow, TimeSpan cooldown)
    {
        lock (_sync)
        {
            _rssiThresholdDbm = Math.Clamp(rssiThresholdDbm, -95, -35);
            _sampleWindow = Math.Clamp(sampleWindow, 3, 15);
            _cooldown = cooldown < TimeSpan.FromSeconds(5) ? TimeSpan.FromSeconds(5) : cooldown;
            while (_samples.Count > _sampleWindow)
            {
                _samples.Dequeue();
            }
        }
    }

    public ProximitySnapshot AddSample(string deviceId, string deviceName, short rssiDbm)
    {
        lock (_sync)
        {
            var now = _clock.UtcNow;
            PruneStaleSamplesLocked(now);

            _samples.Enqueue((rssiDbm, now));
            while (_samples.Count > _sampleWindow)
            {
                _samples.Dequeue();
            }

            return BuildSnapshotLocked(deviceId, deviceName, now);
        }
    }

    public ProximitySnapshot GetCurrentSnapshot(string? deviceId, string? deviceName)
    {
        lock (_sync)
        {
            var now = _clock.UtcNow;
            PruneStaleSamplesLocked(now);
            return BuildSnapshotLocked(deviceId, deviceName, now);
        }
    }

    public bool CanRequestNewEvaluation()
    {
        lock (_sync)
        {
            if (_lastTriggerCandidateUtc is null)
            {
                return true;
            }
            return (_clock.UtcNow - _lastTriggerCandidateUtc.Value) >= _cooldown;
        }
    }

    public void MarkEvaluationTriggered()
    {
        lock (_sync)
        {
            _lastTriggerCandidateUtc = _clock.UtcNow;
        }
    }

    public void Reset()
    {
        lock (_sync)
        {
            _samples.Clear();
            _lastTriggerCandidateUtc = null;
        }
    }

    private void PruneStaleSamplesLocked(DateTimeOffset now)
    {
        while (_samples.Count > 0 && (now - _samples.Peek().Timestamp) > _sampleStaleAfter)
        {
            _samples.Dequeue();
        }
    }

    private ProximitySnapshot BuildSnapshotLocked(string? deviceId, string? deviceName, DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
        {
            return new ProximitySnapshot
            {
                ThresholdDbm = _rssiThresholdDbm,
                StatusMessage = "No registered device selected for discovery monitoring."
            };
        }

        if (_samples.Count == 0)
        {
            return new ProximitySnapshot
            {
                TargetDeviceId = deviceId,
                TargetDeviceName = deviceName,
                ThresholdDbm = _rssiThresholdDbm,
                StatusMessage = "No recent BLE advertisement samples received."
            };
        }

        double average = _samples.Average(s => (double)s.Rssi);
        double variance = _samples.Average(s => Math.Pow(s.Rssi - average, 2));
        double stdDev = Math.Sqrt(variance);
        bool isStable = _samples.Count >= Math.Min(3, _sampleWindow) && stdDev <= 10.0;
        bool isNearby = isStable && average >= _rssiThresholdDbm;
        var lastTimestamp = _samples.Last().Timestamp;

        string status = isNearby
            ? $"Approximate BLE signal candidate ({average:F1} dBm >= {_rssiThresholdDbm} dBm). RSSI is not proximity proof."
            : $"Signal monitoring active ({average:F1} dBm avg across {_samples.Count} sample(s)).";

        return new ProximitySnapshot
        {
            TargetDeviceId = deviceId,
            TargetDeviceName = deviceName,
            IsNearbyCandidate = isNearby,
            AveragedRssiDbm = Math.Round(average, 1),
            SampleCount = _samples.Count,
            ThresholdDbm = _rssiThresholdDbm,
            IsStable = isStable,
            LastSampleUtc = lastTimestamp,
            StatusMessage = status
        };
    }
}
