using System.Buffers.Binary;

namespace PhoneKey.Core.Protocol;

/// <summary>
/// Bounded BLE message fragmentation and reassembly codec for future GATT characteristic
/// transfers (where ATT MTU limits individual writes/notifications to ~20-512 bytes).
///
/// Frame header (8 bytes):
/// [2 bytes] uint16 ProtocolVersion (big-endian)
/// [2 bytes] uint16 MessageId
/// [2 bytes] uint16 FragmentIndex (0-based)
/// [2 bytes] uint16 TotalFragments (>= 1)
/// [N bytes] Payload chunk
/// </summary>
public static class ProtocolFrameCodec
{
    public const int FrameHeaderSize = 8;

    public static IReadOnlyList<byte[]> Fragment(
        ReadOnlySpan<byte> messagePayload,
        ushort messageId,
        int maxChunkPayloadBytes = PhoneKeyProtocolConstants.DefaultBleMtuPayloadChunkBytes)
    {
        if (messagePayload.Length == 0)
        {
            throw new ArgumentException("Message payload cannot be empty.", nameof(messagePayload));
        }

        if (messagePayload.Length > PhoneKeyProtocolConstants.MaxFramePayloadBytes)
        {
            throw new ArgumentException(
                $"Message payload exceeds maximum allowed size of {PhoneKeyProtocolConstants.MaxFramePayloadBytes} bytes.",
                nameof(messagePayload));
        }

        if (maxChunkPayloadBytes < 16 || maxChunkPayloadBytes > 504)
        {
            throw new ArgumentOutOfRangeException(nameof(maxChunkPayloadBytes), "Chunk size must be between 16 and 504 bytes.");
        }

        int totalFragments = (messagePayload.Length + maxChunkPayloadBytes - 1) / maxChunkPayloadBytes;
        var frames = new List<byte[]>(totalFragments);

        for (int i = 0; i < totalFragments; i++)
        {
            int start = i * maxChunkPayloadBytes;
            int length = Math.Min(maxChunkPayloadBytes, messagePayload.Length - start);
            var frame = new byte[FrameHeaderSize + length];
            var span = frame.AsSpan();

            BinaryPrimitives.WriteUInt16BigEndian(span[0..2], PhoneKeyProtocolConstants.CurrentProtocolVersion);
            BinaryPrimitives.WriteUInt16BigEndian(span[2..4], messageId);
            BinaryPrimitives.WriteUInt16BigEndian(span[4..6], (ushort)i);
            BinaryPrimitives.WriteUInt16BigEndian(span[6..8], (ushort)totalFragments);
            messagePayload.Slice(start, length).CopyTo(span[FrameHeaderSize..]);
            frames.Add(frame);
        }

        return frames;
    }

    public static byte[] Reassemble(IReadOnlyCollection<byte[]> frames)
    {
        ArgumentNullException.ThrowIfNull(frames);
        if (frames.Count == 0)
        {
            throw new InvalidDataException("No protocol frames provided for reassembly.");
        }

        ushort? expectedMessageId = null;
        ushort? expectedTotal = null;
        var orderedChunks = new SortedDictionary<ushort, byte[]>();
        int totalPayloadBytes = 0;

        foreach (var frame in frames)
        {
            if (frame is null || frame.Length <= FrameHeaderSize)
            {
                throw new InvalidDataException("Malformed or truncated protocol frame.");
            }

            var span = frame.AsSpan();
            ushort protocolVersion = BinaryPrimitives.ReadUInt16BigEndian(span[0..2]);
            ushort messageId = BinaryPrimitives.ReadUInt16BigEndian(span[2..4]);
            ushort fragmentIndex = BinaryPrimitives.ReadUInt16BigEndian(span[4..6]);
            ushort totalFragments = BinaryPrimitives.ReadUInt16BigEndian(span[6..8]);

            if (protocolVersion != PhoneKeyProtocolConstants.CurrentProtocolVersion)
            {
                throw new InvalidDataException($"Unsupported protocol frame version: {protocolVersion}.");
            }

            if (totalFragments == 0 || fragmentIndex >= totalFragments)
            {
                throw new InvalidDataException("Invalid protocol fragment index or total fragment count.");
            }

            expectedMessageId ??= messageId;
            expectedTotal ??= totalFragments;

            if (messageId != expectedMessageId.Value || totalFragments != expectedTotal.Value)
            {
                throw new InvalidDataException("Inconsistent protocol frame metadata during reassembly.");
            }

            if (orderedChunks.ContainsKey(fragmentIndex))
            {
                throw new InvalidDataException($"Duplicate protocol fragment index {fragmentIndex}.");
            }

            int payloadLen = frame.Length - FrameHeaderSize;
            totalPayloadBytes += payloadLen;
            if (totalPayloadBytes > PhoneKeyProtocolConstants.MaxFramePayloadBytes)
            {
                throw new InvalidDataException("Reassembled protocol payload exceeds maximum permitted size.");
            }

            orderedChunks[fragmentIndex] = span[FrameHeaderSize..].ToArray();
        }

        if (orderedChunks.Count != expectedTotal!.Value)
        {
            throw new InvalidDataException($"Incomplete protocol message: expected {expectedTotal.Value} fragments, received {orderedChunks.Count}.");
        }

        var result = new byte[totalPayloadBytes];
        int offset = 0;
        for (ushort i = 0; i < expectedTotal.Value; i++)
        {
            var chunk = orderedChunks[i];
            chunk.CopyTo(result, offset);
            offset += chunk.Length;
        }

        return result;
    }
}
