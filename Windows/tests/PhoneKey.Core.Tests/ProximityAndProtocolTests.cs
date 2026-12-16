using System.Text;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Protocol;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class ProximityAndProtocolTests
{
    [Fact]
    public void ProtocolFrameCodec_FragmentsAndReassemblesBoundedMessages()
    {
        byte[] original = Encoding.UTF8.GetBytes(new string('P', 512));
        var frames = ProtocolFrameCodec.Fragment(original, messageId: 42, maxChunkPayloadBytes: 120);

        Assert.True(frames.Count > 1);
        byte[] reassembled = ProtocolFrameCodec.Reassemble(frames.Reverse().ToList());
        Assert.Equal(original, reassembled);
    }

    [Fact]
    public void ProtocolFrameCodec_RejectsOversizedPayload()
    {
        byte[] oversized = new byte[PhoneKeyProtocolConstants.MaxFramePayloadBytes + 1];
        Assert.Throws<ArgumentException>(() => ProtocolFrameCodec.Fragment(oversized, messageId: 1));
    }

    [Fact]
    public void ProximityEvaluator_AveragesSamplesAndEnforcesCooldown()
    {
        var clock = new FakeClock();
        var evaluator = new ProximityEvaluator(clock, rssiThresholdDbm: -68, sampleWindow: 4, cooldown: TimeSpan.FromSeconds(15));

        evaluator.AddSample("phone_1", "Galaxy S21 FE", -64);
        evaluator.AddSample("phone_1", "Galaxy S21 FE", -62);
        var snap = evaluator.AddSample("phone_1", "Galaxy S21 FE", -63);

        Assert.True(snap.IsStable);
        Assert.True(snap.IsNearbyCandidate);
        Assert.Equal(-63.0, snap.AveragedRssiDbm);

        Assert.True(evaluator.CanRequestNewEvaluation());
        evaluator.MarkEvaluationTriggered();
        Assert.False(evaluator.CanRequestNewEvaluation());

        clock.UtcNow = clock.UtcNow.AddSeconds(16);
        Assert.True(evaluator.CanRequestNewEvaluation());
    }
}
