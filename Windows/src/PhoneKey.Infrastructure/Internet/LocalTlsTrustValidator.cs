using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Current local TLS pinning context read from PhoneKey settings.
/// </summary>
public sealed record LocalTlsPinContext(
    NetworkConnectionProfile Profile,
    PinnedLocalServerTrust? PinnedServer);

/// <summary>
/// Provides strict pinned local TLS certificate validation for Self-Hosted Local Wi-Fi Mode
/// without ever disabling TLS validation globally, accepting arbitrary self-signed certificates,
/// or weakening Public Internet Mode CA validation.
/// </summary>
public static class LocalTlsTrustValidator
{
    public static bool ValidateServerCertificate(
        string? targetHost,
        X509Certificate2? certificate,
        SslPolicyErrors sslPolicyErrors,
        LocalTlsPinContext? context)
    {
        // Standard OS CA chain + hostname match succeeded with zero TLS errors.
        if (sslPolicyErrors == SslPolicyErrors.None)
        {
            return true;
        }

        // Fail closed for all modes other than explicitly configured Local Wi-Fi Mode.
        if (context is null ||
            context.Profile != NetworkConnectionProfile.LocalWifi ||
            context.PinnedServer is null ||
            certificate is null)
        {
            return false;
        }

        // Pinned self-signed certificates are strictly restricted to private RFC 1918 LAN or loopback hosts.
        if (!ServerUrlPolicy.IsPrivateLanOrLoopbackHost(targetHost))
        {
            return false;
        }

        // Enforce certificate validity window even for pinned self-signed certs.
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (now < certificate.NotBefore.ToUniversalTime() || now > certificate.NotAfter.ToUniversalTime())
        {
            return false;
        }

        // Require ECDSA P-256 server key matching PhoneKey's local TLS certificate standard.
        using var ecdsa = certificate.GetECDsaPublicKey();
        if (ecdsa is null || ecdsa.KeySize != 256)
        {
            return false;
        }

        byte[] actualSpkiHash = SHA256.HashData(ecdsa.ExportSubjectPublicKeyInfo());
        byte[] actualCertHash = SHA256.HashData(certificate.RawData);

        // Primary verification: SPKI SHA-256 pin (survives DHCP LAN IP changes when server re-signs
        // its leaf certificate with the exact same persistent ECDSA P-256 private key).
        if (TryParseSha256Fingerprint(context.PinnedServer.SpkiPinSha256, out byte[] expectedSpkiHash))
        {
            return CryptographicOperations.FixedTimeEquals(actualSpkiHash, expectedSpkiHash);
        }

        // Secondary fallback if only leaf certificate SHA-256 was supplied.
        if (TryParseSha256Fingerprint(context.PinnedServer.CertFingerprintSha256, out byte[] expectedCertHash))
        {
            return CryptographicOperations.FixedTimeEquals(actualCertHash, expectedCertHash);
        }

        return false;
    }

    public static string ComputeCertFingerprintSha256(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return FormatColonSha256(SHA256.HashData(certificate.RawData));
    }

    public static string ComputeSpkiPinSha256(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        using var ecdsa = certificate.GetECDsaPublicKey()
            ?? throw new CryptographicException("Certificate does not contain an ECDSA public key.");
        return FormatColonSha256(SHA256.HashData(ecdsa.ExportSubjectPublicKeyInfo()));
    }

    public static string FormatColonSha256(byte[] sha256Bytes)
    {
        string hex = Convert.ToHexString(sha256Bytes);
        return string.Join(':', Enumerable.Range(0, hex.Length / 2).Select(i => hex.Substring(i * 2, 2)));
    }

    public static bool TryParseSha256Fingerprint(string? raw, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string cleaned = raw.Trim().Replace(":", string.Empty, StringComparison.Ordinal)
            .Replace("-", string.Empty, StringComparison.Ordinal)
            .Replace(" ", string.Empty, StringComparison.Ordinal);

        if (cleaned.Length != 64)
        {
            return false;
        }

        try
        {
            bytes = Convert.FromHexString(cleaned);
            return bytes.Length == 32;
        }
        catch (FormatException)
        {
            bytes = Array.Empty<byte>();
            return false;
        }
    }
}

/// <summary>
/// Cross-process settings reader used inside background TLS handshake callbacks so both
/// PhoneKey.App and PhoneKey.Service always validate against the latest explicitly enrolled
/// local server certificate pin without blocking the WPF UI thread.
/// </summary>
public sealed class FileBackedLocalTlsPinProvider
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private readonly string _settingsFilePath;
    private readonly object _cacheLock = new();
    private DateTime _lastWriteUtc = DateTime.MinValue;
    private LocalTlsPinContext _cached = new(NetworkConnectionProfile.UsbDevelopment, null);

    public FileBackedLocalTlsPinProvider(AppDataPaths paths)
    {
        ArgumentNullException.ThrowIfNull(paths);
        _settingsFilePath = paths.SettingsFilePath;
    }

    public LocalTlsPinContext GetCurrentContext()
    {
        lock (_cacheLock)
        {
            try
            {
                if (!File.Exists(_settingsFilePath))
                {
                    return new LocalTlsPinContext(NetworkConnectionProfile.UsbDevelopment, null);
                }

                DateTime writeUtc = File.GetLastWriteTimeUtc(_settingsFilePath);
                if (writeUtc == _lastWriteUtc)
                {
                    return _cached;
                }

                string json = File.ReadAllText(_settingsFilePath);
                var settings = JsonSerializer.Deserialize<AppSettings>(json, JsonOptions);
                _lastWriteUtc = writeUtc;
                _cached = settings is not null
                    ? new LocalTlsPinContext(settings.ConnectionProfile, settings.PinnedLocalServer)
                    : new LocalTlsPinContext(NetworkConnectionProfile.UsbDevelopment, null);
                return _cached;
            }
            catch
            {
                // Fail closed on read/parse error
                return new LocalTlsPinContext(NetworkConnectionProfile.PublicInternet, null);
            }
        }
    }
}
