using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.Infrastructure.Internet;

/// <summary>
/// Persists short-lived backend session tokens encrypted at rest via Windows DPAPI
/// (<see cref="DataProtectionScope.CurrentUser"/>). Plaintext session tokens are never written
/// to disk and memory buffers are cleared promptly after encryption/decryption.
/// </summary>
public sealed class DpapiSessionTokenStore : IInternetSessionStore
{
    private static readonly byte[] DpapiEntropy =
        Encoding.UTF8.GetBytes("PhoneKey.InternetSessionToken.v1");
    private static readonly byte[] ServiceMachineDpapiEntropy =
        Encoding.UTF8.GetBytes("PhoneKey.InternetSessionToken.ServiceMachine.v1");

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    private readonly AppDataPaths _paths;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public DpapiSessionTokenStore(AppDataPaths paths)
    {
        _paths = paths ?? throw new ArgumentNullException(nameof(paths));
    }

    public async Task<IssuedDeviceSession?> LoadAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (!File.Exists(_paths.InternetSessionFilePath))
            {
                return null;
            }

            byte[] encrypted = await File.ReadAllBytesAsync(_paths.InternetSessionFilePath, cancellationToken);
            byte[]? plaintext = null;
            try
            {
                bool isMachineScoped = _paths.StorageScope == StorageSecurityScope.ServiceMachineScoped;
                plaintext = ProtectedData.Unprotect(
                    encrypted,
                    isMachineScoped ? ServiceMachineDpapiEntropy : DpapiEntropy,
                    isMachineScoped ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser);
                var session = JsonSerializer.Deserialize<IssuedDeviceSession>(plaintext, JsonOptions);
                if (session is null ||
                    string.IsNullOrWhiteSpace(session.SessionId) ||
                    string.IsNullOrWhiteSpace(session.SessionToken))
                {
                    return null;
                }
                return session;
            }
            catch
            {
                // Fail-closed: corrupt or un-decryptable token store is treated as no session.
                return null;
            }
            finally
            {
                if (plaintext is not null)
                {
                    CryptographicOperations.ZeroMemory(plaintext);
                }
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task SaveAsync(IssuedDeviceSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);

        await _gate.WaitAsync(cancellationToken);
        try
        {
            byte[] plaintext = JsonSerializer.SerializeToUtf8Bytes(session, JsonOptions);
            try
            {
                bool isMachineScoped = _paths.StorageScope == StorageSecurityScope.ServiceMachineScoped;
                byte[] encrypted = ProtectedData.Protect(
                    plaintext,
                    isMachineScoped ? ServiceMachineDpapiEntropy : DpapiEntropy,
                    isMachineScoped ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser);
                string tmp = _paths.InternetSessionFilePath + ".tmp";
                await File.WriteAllBytesAsync(tmp, encrypted, cancellationToken);
                File.Move(tmp, _paths.InternetSessionFilePath, overwrite: true);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task ClearAsync(CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            if (File.Exists(_paths.InternetSessionFilePath))
            {
                File.Delete(_paths.InternetSessionFilePath);
            }
        }
        catch
        {
            // Best-effort clear
        }
        finally
        {
            _gate.Release();
        }
    }
}
