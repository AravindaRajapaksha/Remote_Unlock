using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Internet;
using PhoneKey.Infrastructure.Storage;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class Phase08ALocalWifiTests
{
    private static X509Certificate2 CreateSelfSignedEcdsaP256Cert(
        ECDsa key,
        string cn,
        IPAddress sanIp,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        var req = new CertificateRequest(
            $"CN={cn}, O=Nuranova Solutions PhoneKey Test",
            key,
            HashAlgorithmName.SHA256);

        var sanBuilder = new SubjectAlternativeNameBuilder();
        sanBuilder.AddIpAddress(sanIp);
        sanBuilder.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(sanBuilder.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));

        using var ephemeral = req.CreateSelfSigned(notBefore, notAfter);
        // Re-import with Exportable PFX so Windows Schannel SslStream can serve it cleanly in live TLS tests
        byte[] pfx = ephemeral.Export(X509ContentType.Pfx);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }

    [Fact]
    public void ServerUrlPolicy_EnforcesStrictRulesAcrossAllThreeConnectionProfiles()
    {
        // Local Wi-Fi accepts private LAN & loopback HTTPS
        Assert.True(ServerUrlPolicy.TryValidateAndResolve(
            "https://192.168.1.42:8443", false, out var lanEp, out _, connectionProfile: NetworkConnectionProfile.LocalWifi));
        Assert.True(lanEp!.IsPrivateLan);
        Assert.True(lanEp.IsEncryptedTls);
        Assert.Equal("wss://192.168.1.42:8443/ws", lanEp.WebSocketUri.ToString());

        Assert.True(ServerUrlPolicy.TryValidateAndResolve(
            "https://10.0.0.12:8443", false, out _, out _, connectionProfile: NetworkConnectionProfile.LocalWifi));
        Assert.True(ServerUrlPolicy.TryValidateAndResolve(
            "https://172.16.5.9:8443", false, out _, out _, connectionProfile: NetworkConnectionProfile.LocalWifi));

        // Local Wi-Fi REJECTS cleartext HTTP even if allowInsecureLoopbackHttp=true
        Assert.False(ServerUrlPolicy.TryValidateAndResolve(
            "http://192.168.1.42:8443", true, out _, out string httpLanErr, connectionProfile: NetworkConnectionProfile.LocalWifi));
        Assert.Contains("HTTPS", httpLanErr, StringComparison.OrdinalIgnoreCase);

        Assert.False(ServerUrlPolicy.TryValidateAndResolve(
            "http://127.0.0.1:8443", true, out _, out _, connectionProfile: NetworkConnectionProfile.LocalWifi));

        // Local Wi-Fi REJECTS public internet hosts
        Assert.False(ServerUrlPolicy.TryValidateAndResolve(
            "https://relay.example.com:8443", false, out _, out string pubErr, connectionProfile: NetworkConnectionProfile.LocalWifi));
        Assert.Contains("private LAN", pubErr, StringComparison.OrdinalIgnoreCase);

        Assert.False(ServerUrlPolicy.TryValidateAndResolve(
            "https://8.8.8.8:8443", false, out _, out _, connectionProfile: NetworkConnectionProfile.LocalWifi));

        // Public Internet REJECTS loopback HTTP even when allowInsecureLoopbackHttp=true
        Assert.False(ServerUrlPolicy.TryValidateAndResolve(
            "http://127.0.0.1:8443", true, out _, out _, connectionProfile: NetworkConnectionProfile.PublicInternet));

        // USB Development preserves existing loopback HTTP behavior
        Assert.True(ServerUrlPolicy.TryValidateAndResolve(
            "http://127.0.0.1:8443", true, out var usbEp, out _, connectionProfile: NetworkConnectionProfile.UsbDevelopment));
        Assert.True(usbEp!.IsLoopback);
        Assert.False(usbEp.IsEncryptedTls);
    }

    [Fact]
    public void LocalTlsTrustValidator_AcceptsPinnedSpkiAcrossDhcpIpChange_AndRejectsSpoofedExpiredAndPublicHosts()
    {
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var attackerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using var originalCert = CreateSelfSignedEcdsaP256Cert(
            serverKey, "PhoneKey-PC", IPAddress.Parse("192.168.1.42"), now.AddMinutes(-5), now.AddDays(365));
        // Re-signed leaf certificate after DHCP changes PC IP to 192.168.1.99 (same persistent ECDSA P-256 key)
        using var dhcpResignedCert = CreateSelfSignedEcdsaP256Cert(
            serverKey, "PhoneKey-PC", IPAddress.Parse("192.168.1.99"), now.AddMinutes(-5), now.AddDays(365));
        using var expiredCert = CreateSelfSignedEcdsaP256Cert(
            serverKey, "PhoneKey-PC", IPAddress.Parse("192.168.1.42"), now.AddDays(-60), now.AddDays(-1));
        using var spoofedCert = CreateSelfSignedEcdsaP256Cert(
            attackerKey, "PhoneKey-PC", IPAddress.Parse("192.168.1.42"), now.AddMinutes(-5), now.AddDays(365));

        var pinnedTrust = new PinnedLocalServerTrust
        {
            ServerId = "srv_test001",
            DisplayName = "LENOVO-V14",
            CertFingerprintSha256 = LocalTlsTrustValidator.ComputeCertFingerprintSha256(originalCert),
            SpkiPinSha256 = LocalTlsTrustValidator.ComputeSpkiPinSha256(originalCert),
            LastKnownBaseUrl = "https://192.168.1.42:8443",
            CertNotAfterUtc = originalCert.NotAfter.ToUniversalTime()
        };

        var localWifiCtx = new LocalTlsPinContext(NetworkConnectionProfile.LocalWifi, pinnedTrust);

        // 1. Original cert on private LAN accepted
        Assert.True(LocalTlsTrustValidator.ValidateServerCertificate(
            "192.168.1.42", originalCert, SslPolicyErrors.RemoteCertificateChainErrors, localWifiCtx));

        // 2. Re-signed cert after DHCP IP change accepted because SPKI pin matches in constant time
        Assert.True(LocalTlsTrustValidator.ValidateServerCertificate(
            "192.168.1.99", dhcpResignedCert, SslPolicyErrors.RemoteCertificateChainErrors, localWifiCtx));

        // 3. Spoofed server with different ECDSA keypair REJECTED
        Assert.False(LocalTlsTrustValidator.ValidateServerCertificate(
            "192.168.1.42", spoofedCert, SslPolicyErrors.RemoteCertificateChainErrors, localWifiCtx));

        // 4. Expired cert REJECTED even when SPKI matches
        Assert.False(LocalTlsTrustValidator.ValidateServerCertificate(
            "192.168.1.42", expiredCert, SslPolicyErrors.RemoteCertificateChainErrors, localWifiCtx));

        // 5. Public internet host REJECTED even when SPKI matches
        Assert.False(LocalTlsTrustValidator.ValidateServerCertificate(
            "8.8.8.8", originalCert, SslPolicyErrors.RemoteCertificateChainErrors, localWifiCtx));
        Assert.False(LocalTlsTrustValidator.ValidateServerCertificate(
            "relay.example.com", originalCert, SslPolicyErrors.RemoteCertificateChainErrors, localWifiCtx));

        // 6. PublicInternet and UsbDevelopment profiles REJECT pinned self-signed certs
        Assert.False(LocalTlsTrustValidator.ValidateServerCertificate(
            "192.168.1.42", originalCert, SslPolicyErrors.RemoteCertificateChainErrors,
            new LocalTlsPinContext(NetworkConnectionProfile.PublicInternet, pinnedTrust)));
        Assert.False(LocalTlsTrustValidator.ValidateServerCertificate(
            "192.168.1.42", originalCert, SslPolicyErrors.RemoteCertificateChainErrors,
            new LocalTlsPinContext(NetworkConnectionProfile.UsbDevelopment, pinnedTrust)));

        // 7. Missing pin in LocalWifi mode REJECTED (never accepts arbitrary self-signed cert)
        Assert.False(LocalTlsTrustValidator.ValidateServerCertificate(
            "192.168.1.42", originalCert, SslPolicyErrors.RemoteCertificateChainErrors,
            new LocalTlsPinContext(NetworkConnectionProfile.LocalWifi, null)));
    }

    [Fact]
    public async Task LiveLocalHttpsHandshake_AcceptsPinnedServer_AndRejectsUntrustedServer()
    {
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var wrongKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset now = DateTimeOffset.UtcNow;

        using var serverCert = CreateSelfSignedEcdsaP256Cert(
            serverKey, "PhoneKey-Live-Test", IPAddress.Loopback, now.AddMinutes(-5), now.AddDays(30));
        using var wrongCert = CreateSelfSignedEcdsaP256Cert(
            wrongKey, "PhoneKey-Wrong-Test", IPAddress.Loopback, now.AddMinutes(-5), now.AddDays(30));

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using var serverCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        Task acceptLoop = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                try
                {
                    using var tcp = await listener.AcceptTcpClientAsync(serverCts.Token);
                    using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
                    await ssl.AuthenticateAsServerAsync(
                        new SslServerAuthenticationOptions
                        {
                            ServerCertificate = serverCert,
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                            ClientCertificateRequired = false
                        },
                        serverCts.Token);

                    byte[] reqBuf = new byte[2048];
                    _ = await ssl.ReadAsync(reqBuf, serverCts.Token);

                    const string json =
                        """{"status":"ok","service":"phonekey-server","version":"1.0.0","protocolVersion":1,"database":"connected","databaseProvider":"sqlite","activeWebSocketConnections":0,"windowsUnlockAuthority":false}""";
                    string response =
                        $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {Encoding.UTF8.GetByteCount(json)}\r\nConnection: close\r\n\r\n{json}";
                    byte[] respBytes = Encoding.UTF8.GetBytes(response);
                    await ssl.WriteAsync(respBytes, serverCts.Token);
                    await ssl.FlushAsync(serverCts.Token);
                }
                catch
                {
                    // Expected on rejected client handshake or shutdown
                }
            }
        });

        try
        {
            var baseUri = new Uri($"https://127.0.0.1:{port}");

            // 1. Pinned Local Wi-Fi client SUCCEEDS over real TLS 1.2/1.3
            var validPin = new PinnedLocalServerTrust
            {
                ServerId = "srv_live01",
                DisplayName = "PhoneKey-Live-Test",
                CertFingerprintSha256 = LocalTlsTrustValidator.ComputeCertFingerprintSha256(serverCert),
                SpkiPinSha256 = LocalTlsTrustValidator.ComputeSpkiPinSha256(serverCert),
                LastKnownBaseUrl = baseUri.ToString().TrimEnd('/')
            };
            using (var pinnedClient = new PhoneKeyBackendApiClient(
                customHandler: null,
                localTlsContextProvider: () => new LocalTlsPinContext(NetworkConnectionProfile.LocalWifi, validPin)))
            {
                var health = await pinnedClient.GetHealthAsync(baseUri, TimeSpan.FromSeconds(5));
                Assert.True(health.IsHealthy);
                Assert.False(health.WindowsUnlockAuthority);
            }

            // 2. Client pinning a DIFFERENT certificate MUST FAIL TLS handshake
            var wrongPin = new PinnedLocalServerTrust
            {
                ServerId = "srv_other",
                DisplayName = "PhoneKey-Wrong-Test",
                CertFingerprintSha256 = LocalTlsTrustValidator.ComputeCertFingerprintSha256(wrongCert),
                SpkiPinSha256 = LocalTlsTrustValidator.ComputeSpkiPinSha256(wrongCert),
                LastKnownBaseUrl = baseUri.ToString().TrimEnd('/')
            };
            using (var wrongPinClient = new PhoneKeyBackendApiClient(
                customHandler: null,
                localTlsContextProvider: () => new LocalTlsPinContext(NetworkConnectionProfile.LocalWifi, wrongPin)))
            {
                await Assert.ThrowsAnyAsync<HttpRequestException>(() =>
                    wrongPinClient.GetHealthAsync(baseUri, TimeSpan.FromSeconds(5)));
            }

            // 3. Unpinned PublicInternet client MUST FAIL TLS handshake
            using (var publicClient = new PhoneKeyBackendApiClient(
                customHandler: null,
                localTlsContextProvider: () => new LocalTlsPinContext(NetworkConnectionProfile.PublicInternet, validPin)))
            {
                await Assert.ThrowsAnyAsync<HttpRequestException>(() =>
                    publicClient.GetHealthAsync(baseUri, TimeSpan.FromSeconds(5)));
            }
        }
        finally
        {
            serverCts.Cancel();
            listener.Stop();
            try { await acceptLoop; } catch { /* ignore */ }
        }
    }

    [Fact]
    public async Task LocalWifiServerMonitor_BuildsNonSecretQrPayload_AndFileBackedPinProviderHotReloads()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"phonekey-wifi-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);

        try
        {
            string infoPath = Path.Combine(tempDir, "local-server-info.json");
            var infoJson = JsonSerializer.Serialize(new
            {
                serverId = "srv_mon01",
                computerName = "LENOVO-V14",
                adapterName = "Wi-Fi",
                lanIp = "192.168.1.42",
                port = 8443,
                httpsBaseUrl = "https://192.168.1.42:8443",
                wssUrl = "wss://192.168.1.42:8443/ws",
                certFingerprintSha256 = "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99",
                spkiPinSha256 = "11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00",
                certNotAfterUtc = DateTimeOffset.UtcNow.AddDays(365).ToString("O"),
                lanOnlyRestricted = true,
                discoveryEnabled = true,
                discoveryUdpPort = 45843,
                pid = 999999
            });
            await File.WriteAllTextAsync(infoPath, infoJson);

            var monitor = new LocalWifiServerMonitor(infoPath);
            var status = await monitor.InspectAsync(ownerKey: "owner_rusal");

            Assert.Equal("srv_mon01", status.ServerId);
            Assert.Equal("192.168.1.42", status.LanIp);
            Assert.Equal(8443, status.Port);
            Assert.Equal("Wi-Fi", status.AdapterName);
            Assert.False(status.IsLocalServerRunning); // No local-server.pid present -> truthfully stopped
            Assert.NotNull(status.QrPayloadJson);
            Assert.Contains("PHONEKEY_LOCAL_WIFI_V1", status.QrPayloadJson!);
            Assert.Contains("owner_rusal", status.QrPayloadJson!);
            Assert.DoesNotContain("BEGIN PRIVATE KEY", status.QrPayloadJson!);

            // Verify FileBackedLocalTlsPinProvider hot-reloads settings.json across processes
            var paths = new AppDataPaths(tempDir);
            var settingsStore = new JsonSettingsStore(paths);
            var provider = new FileBackedLocalTlsPinProvider(paths);

            Assert.Equal(NetworkConnectionProfile.UsbDevelopment, provider.GetCurrentContext().Profile);
            Assert.Null(provider.GetCurrentContext().PinnedServer);

            var updated = new AppSettings
            {
                ConnectionProfile = NetworkConnectionProfile.LocalWifi,
                ServerBaseUrl = "https://192.168.1.42:8443",
                AllowInsecureLoopbackHttp = true, // Normalize must force this back to false!
                PinnedLocalServer = new PinnedLocalServerTrust
                {
                    ServerId = "srv_mon01",
                    DisplayName = "LENOVO-V14",
                    CertFingerprintSha256 = status.CertFingerprintSha256,
                    SpkiPinSha256 = status.SpkiPinSha256,
                    LastKnownBaseUrl = status.HttpsBaseUrl
                }
            };
            updated.Normalize();
            Assert.False(updated.AllowInsecureLoopbackHttp);
            Assert.False(updated.EnableWindowsSignInIntegration);
            await settingsStore.SaveAsync(updated);

            var reloaded = provider.GetCurrentContext();
            Assert.Equal(NetworkConnectionProfile.LocalWifi, reloaded.Profile);
            Assert.Equal("srv_mon01", reloaded.PinnedServer?.ServerId);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { /* ignore */ }
        }
    }
}
