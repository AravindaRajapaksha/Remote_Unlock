using System.Security.Cryptography;
using PhoneKey.Core.Protocol;

namespace PhoneKey.Core.Cryptography;

/// <summary>
/// Cryptographically secure random nonce generator backed by <see cref="RandomNumberGenerator"/>.
/// </summary>
public static class SecureNonceGenerator
{
    public static byte[] GenerateBytes(int lengthBytes = PhoneKeyProtocolConstants.DefaultNonceLengthBytes)
    {
        if (lengthBytes < PhoneKeyProtocolConstants.MinimumNonceLengthBytes ||
            lengthBytes > PhoneKeyProtocolConstants.MaximumNonceLengthBytes)
        {
            throw new ArgumentOutOfRangeException(
                nameof(lengthBytes),
                $"Nonce length must be between {PhoneKeyProtocolConstants.MinimumNonceLengthBytes} and {PhoneKeyProtocolConstants.MaximumNonceLengthBytes} bytes.");
        }

        var buffer = new byte[lengthBytes];
        RandomNumberGenerator.Fill(buffer);
        return buffer;
    }

    public static string GenerateChallengeId()
    {
        var bytes = new byte[16];
        RandomNumberGenerator.Fill(bytes);
        return $"chk_{Convert.ToHexString(bytes).ToLowerInvariant()}";
    }
}
