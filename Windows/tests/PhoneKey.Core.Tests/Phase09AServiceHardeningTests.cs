using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Internet;
using PhoneKey.Infrastructure.Ipc;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;
using PhoneKey.Service.Hosting;
using PhoneKey.Service.Workers;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class Phase09AServiceHardeningTests
{
    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"PhoneKeyP09A_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static RegisteredDevice CreateSampleSmartphone(string deviceId, string name)
    {
        using var ecdsa = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        string spkiBase64 = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        var validated = DevicePublicKeyValidator.ImportAndValidateSpkiBase64(spkiBase64, DateTimeOffset.UtcNow);
        return new RegisteredDevice
        {
            DeviceId = deviceId,
            Name = name,
            RegisteredAtUtc = DateTimeOffset.UtcNow.AddDays(-2),
            IsEnabled = true,
            PublicKey = validated
        };
    }

    [Fact]
    public async Task ServiceMigrationCoordinator_MigratesNonDestructively_PreservesConsentAndPins_AndVerifiesRollback()
    {
        string sourceDir = CreateTempDir("MigSrc");
        string targetDir = CreateTempDir("MigDst");
        var sourcePaths = new AppDataPaths(sourceDir, StorageSecurityScope.CurrentUser);
        var sourceIdentityStore = new WindowsDeviceIdentityStore(sourcePaths);

        try
        {
            // Seed source user directory (simulating %LOCALAPPDATA%)
            var sourceSettingsStore = new JsonSettingsStore(sourcePaths);
            var consentTs = new DateTimeOffset(2026, 12, 27, 13, 19, 13, TimeSpan.Zero);
            await sourceSettingsStore.SaveAsync(new AppSettings
            {
                SettingsSchemaVersion = AppSettings.CurrentSettingsSchemaVersion,
                ServerBaseUrl = "https://192.168.10.82:8443",
                ConnectionProfile = NetworkConnectionProfile.LocalWifi,
                AllowInsecureLoopbackHttp = false,
                RemoteAuthorizationEnabled = true,
                RemoteAuthorizationConsentRecorded = true,
                RemoteAuthorizationConsentAtUtc = consentTs,
                SelectedRegisteredDeviceId = "and_0be7f02b9ca2f68f"
            });

            var sourceTrustedStore = new IntegrityProtectedTrustedDeviceStore(sourcePaths);
            await sourceTrustedStore.SaveOrUpdateAsync(CreateSampleSmartphone("and_f6e33af6715646d0", "Samsung Old 1"));
            await sourceTrustedStore.SaveOrUpdateAsync(CreateSampleSmartphone("and_10eb3df890f30213", "Samsung Old 2"));
            await sourceTrustedStore.SaveOrUpdateAsync(CreateSampleSmartphone("and_0be7f02b9ca2f68f", "Samsung S21 FE"));

            var userIdentity = await sourceIdentityStore.GetOrCreateIdentityAsync("owner_rusal", "RUSALA_SM02");
            await sourceIdentityStore.MarkRegisteredAsync("https://192.168.10.82:8443", DateTimeOffset.UtcNow);

            string ownerSid = WindowsIdentity.GetCurrent().User?.Value ?? "S-1-5-21-1000-2000-3000-1001";
            var coordinator = new ServiceMigrationCoordinator();
            var result = await coordinator.MigrateUserDataToServiceDirectoryAsync(
                sourceUserDataDirectory: sourceDir,
                targetServiceDataDirectory: targetDir,
                targetStorageScope: StorageSecurityScope.ServiceMachineScoped,
                authorizedOwnerSid: ownerSid,
                authorizedOwnerAccount: @"RUSALA_SM02\rusal",
                localBackendConfig: new LocalBackendSupervisorConfig
                {
                    Enabled = true,
                    NodeExecutablePath = @"C:\Program Files\nodejs\node.exe",
                    ServerDirectory = @"C:\Server",
                    Port = 8443
                });

            Assert.True(result.Succeeded, result.Message);
            Assert.Equal(3, result.MigratedTrustedDeviceCount);
            Assert.True(result.RequiresExplicitServiceIdentityPairing);
            Assert.NotNull(result.Manifest);
            Assert.Equal(userIdentity.DeviceId, result.Manifest!.PreservedUserDeviceId);
            Assert.True(result.Manifest.RollbackSupported);
            Assert.True(result.Manifest.PreservedRemoteAuthConsentRecorded);

            // Verify target store has valid ServiceMachineScoped HMAC, settings, and service-config.json
            var targetPaths = new AppDataPaths(targetDir);
            Assert.Equal(StorageSecurityScope.ServiceMachineScoped, targetPaths.StorageScope);

            var targetConfig = targetPaths.TryLoadServiceConfig();
            Assert.NotNull(targetConfig);
            Assert.Equal("WindowsService", targetConfig!.HostingMode);
            Assert.Equal(ownerSid, targetConfig.AuthorizedOwnerSid);
            Assert.True(targetConfig.LocalBackendSupervision.Enabled);
            Assert.False(targetConfig.WindowsUnlockAuthority);

            var targetSettings = await new JsonSettingsStore(targetPaths).LoadAsync();
            Assert.Equal(AppSettings.CurrentSettingsSchemaVersion, targetSettings.SettingsSchemaVersion);
            Assert.Equal("https://127.0.0.1:8443", targetSettings.ServerBaseUrl);
            Assert.True(targetSettings.IsRemoteAuthorizationAuthorized);
            Assert.Equal(consentTs, targetSettings.RemoteAuthorizationConsentAtUtc);
            Assert.Equal("and_0be7f02b9ca2f68f", targetSettings.SelectedRegisteredDeviceId);

            // Source settings URL must remain 100% untouched for Console Mode rollback
            var preservedSourceSettings = await sourceSettingsStore.LoadAsync();
            Assert.Equal("https://192.168.10.82:8443", preservedSourceSettings.ServerBaseUrl);

            var targetTrustedStore = new IntegrityProtectedTrustedDeviceStore(targetPaths);
            Assert.True(await targetTrustedStore.VerifyStoreIntegrityAsync());
            var targetDevices = await targetTrustedStore.GetAllAsync();
            Assert.Equal(3, targetDevices.Count);
            Assert.Contains(targetDevices, d => d.DeviceId == "and_0be7f02b9ca2f68f");

            // Non-exportable CurrentUser identity MUST NOT be silently copied into target service dir
            Assert.False(File.Exists(targetPaths.WindowsIdentityMetadataFilePath));

            // Source user directory must remain 100% intact for zero-loss rollback
            var rollback = await coordinator.VerifyRollbackReadinessAsync(sourceDir);
            Assert.True(rollback.ReadyForRollback, rollback.Summary);
            Assert.Equal(3, rollback.PreservedTrustedDeviceCount);
            Assert.Equal(userIdentity.DeviceId, rollback.PreservedUserDeviceId);
            Assert.True(rollback.PreservedUserPrivateKeyAccessible);
        }
        finally
        {
            await sourceIdentityStore.CleanupPersistedKeyContainerAsync();
            if (Directory.Exists(sourceDir)) Directory.Delete(sourceDir, recursive: true);
            if (Directory.Exists(targetDir)) Directory.Delete(targetDir, recursive: true);
        }
    }

    [Fact]
    public async Task ServiceMigrationCoordinator_FailsClosed_WhenSourceTrustedStoreTampered()
    {
        string sourceDir = CreateTempDir("TamperSrc");
        string targetDir = CreateTempDir("TamperDst");
        try
        {
            var sourcePaths = new AppDataPaths(sourceDir, StorageSecurityScope.CurrentUser);
            var sourceTrusted = new IntegrityProtectedTrustedDeviceStore(sourcePaths);
            await sourceTrusted.SaveOrUpdateAsync(CreateSampleSmartphone("and_valid_1", "Galaxy S21 FE"));

            // Deterministically tamper with the stored HMAC tag in trusted-devices.json
            string raw = await File.ReadAllTextAsync(sourcePaths.TrustedDevicesFilePath);
            using var doc = JsonDocument.Parse(raw);
            string origPayload = doc.RootElement.GetProperty("payloadBase64").GetString()!;
            string origHmac = doc.RootElement.GetProperty("hmacSha256Base64").GetString()!;
            char flipped = origHmac[0] == 'A' ? 'B' : 'A';
            string tamperedHmac = flipped + origHmac[1..];
            string tamperedJson = JsonSerializer.Serialize(new
            {
                schemaVersion = 1,
                payloadBase64 = origPayload,
                hmacSha256Base64 = tamperedHmac
            });
            await File.WriteAllTextAsync(sourcePaths.TrustedDevicesFilePath, tamperedJson);

            var coordinator = new ServiceMigrationCoordinator();
            var result = await coordinator.MigrateUserDataToServiceDirectoryAsync(
                sourceDir,
                targetDir,
                StorageSecurityScope.ServiceMachineScoped,
                authorizedOwnerSid: "S-1-5-21-1000-2000-3000-1001");

            Assert.False(result.Succeeded);
            Assert.Contains("HMAC integrity", result.Message, StringComparison.OrdinalIgnoreCase);
            Assert.False(File.Exists(Path.Combine(targetDir, "trusted-devices.json")));
        }
        finally
        {
            if (Directory.Exists(sourceDir)) Directory.Delete(sourceDir, recursive: true);
            if (Directory.Exists(targetDir)) Directory.Delete(targetDir, recursive: true);
        }
    }

    [Fact]
    public async Task WindowsDeviceIdentityStore_RefusesToSilentlyReplaceRegisteredIdentityWithMissingPrivateKey()
    {
        string dir = CreateTempDir("NoSilentReplace");
        try
        {
            var paths = new AppDataPaths(dir, StorageSecurityScope.ServiceMachineScoped);
            // Simulate a registered CurrentUser CNG identity whose private key is inaccessible in another principal
            string metadataJson = """
            {
              "schemaVersion": 1,
              "deviceId": "win_a0df4bf20cb4d14a",
              "ownerKey": "owner_rusal",
              "displayName": "RUSALA_SM02",
              "storageMode": "WindowsCng",
              "cngKeyName": "PhoneKey.NonExistent.InaccessibleUserKey.12345",
              "publicKeySpkiBase64": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4gEyHF5DWprznY6cW8mu+G/qhu0yWq8r6o3btWfblu4RbrGLc/c/zDsmG9GyCAoL7GROGOpdTF4KY66n/PhrGA==",
              "publicKeyFingerprint": "DD:B1:5B:2E:31:32:5C:EC:EE:E2:19:70:9F:D6:D5:E6:B7:03:2A:EF:72:E1:C8:00:C8:36:5C:BC:73:53:3F:3B",
              "isRegisteredOnServer": true,
              "registeredServerUrl": "https://192.168.10.82:8443",
              "isRevoked": false
            }
            """;
            await File.WriteAllTextAsync(paths.WindowsIdentityMetadataFilePath, metadataJson);

            var store = new WindowsDeviceIdentityStore(paths);
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(
                () => store.GetOrCreateIdentityAsync("owner_rusal", "RUSALA_SM02"));

            Assert.Contains("Refusing to silently replace", ex.Message, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("win_a0df4bf20cb4d14a", ex.Message, StringComparison.Ordinal);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task ServiceMachineScoped_DpapiSessionAndTrustedStore_RoundTripAndDetectTampering()
    {
        string dir = CreateTempDir("SvcScopeStore");
        try
        {
            var paths = new AppDataPaths(dir, StorageSecurityScope.ServiceMachineScoped);
            var sessionStore = new DpapiSessionTokenStore(paths);
            var issued = new IssuedDeviceSession
            {
                SessionId = "sess_svc_01",
                SessionToken = "tok_test_service_scoped_only",
                ServerUrl = "https://192.168.10.82:8443",
                ExpiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(15)
            };

            await sessionStore.SaveAsync(issued);
            var loaded = await sessionStore.LoadAsync();
            Assert.NotNull(loaded);
            Assert.Equal("sess_svc_01", loaded!.SessionId);
            Assert.Equal("tok_test_service_scoped_only", loaded.SessionToken);

            // Trusted store tamper detection under ServiceMachineScoped
            var trustedStore = new IntegrityProtectedTrustedDeviceStore(paths);
            await trustedStore.SaveOrUpdateAsync(CreateSampleSmartphone("and_svc_1", "Galaxy S21 FE"));
            Assert.True(await trustedStore.VerifyStoreIntegrityAsync());
            Assert.Single(await trustedStore.GetAllAsync());

            string tampered = (await File.ReadAllTextAsync(paths.TrustedDevicesFilePath)).Replace("Galaxy", "Tampered");
            if (tampered == await File.ReadAllTextAsync(paths.TrustedDevicesFilePath))
            {
                tampered = tampered.Replace("\"schemaVersion\": 1", "\"schemaVersion\": 2");
            }
            await File.WriteAllTextAsync(paths.TrustedDevicesFilePath, tampered);
            Assert.False(await trustedStore.VerifyStoreIntegrityAsync());
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void CrossSessionOwnershipAndServiceGuard_PreventDuplicatesAcrossDistinctDirectories()
    {
        string scope = Guid.NewGuid().ToString("N");
        string serviceDir = CreateTempDir("XSessionSvc");
        string desktopDir = CreateTempDir("XSessionApp");

        try
        {
            var servicePaths = new AppDataPaths(serviceDir, StorageSecurityScope.ServiceMachineScoped, globalCoordinationScope: scope);
            var desktopPaths = new AppDataPaths(desktopDir, StorageSecurityScope.CurrentUser, globalCoordinationScope: scope);

            using (var svcOwner = new ConnectionOwnershipCoordinator(servicePaths))
            using (var appOwner = new ConnectionOwnershipCoordinator(desktopPaths))
            {
                Assert.True(svcOwner.TryAcquireOwnership());
                Assert.True(svcOwner.HasOwnership);

                // Even though desktop uses a DIFFERENT data directory, cross-session handle blocks duplicate owner!
                Assert.False(appOwner.TryAcquireOwnership());
                Assert.False(appOwner.HasOwnership);

                svcOwner.ReleaseOwnership();
                Assert.False(svcOwner.HasOwnership);

                // Once released (or after crash cleanup), next coordinator can acquire cleanly
                Assert.True(appOwner.TryAcquireOwnership());
                Assert.True(appOwner.HasOwnership);
            }

            using (var svcGuard1 = new SingleInstanceServiceGuard(servicePaths))
            using (var svcGuard2 = new SingleInstanceServiceGuard(desktopPaths))
            {
                Assert.True(svcGuard1.TryAcquire());
                Assert.False(svcGuard2.TryAcquire());
            }
        }
        finally
        {
            if (Directory.Exists(serviceDir)) Directory.Delete(serviceDir, recursive: true);
            if (Directory.Exists(desktopDir)) Directory.Delete(desktopDir, recursive: true);
        }
    }

    [Fact]
    public void HardenedNamedPipeAndIpcAuthorizer_AllowExplicitOwnerSid_AndRejectUnauthorizedCallersAndExecutables()
    {
        var explicitOwnerSid = new SecurityIdentifier("S-1-5-21-3910481959-1123660918-2427202263-1001");
        var dummyCoordinator = new StubCoordinator();
        var server = new SecureNamedPipeIpcServer(
            dummyCoordinator,
            logger: null,
            pipeName: "PhoneKey.TestPipe." + Guid.NewGuid().ToString("N"),
            authorizedOwnerSid: explicitOwnerSid);

        var pipeSec = server.BuildHardenedPipeSecurity();
        var rules = pipeSec.GetAccessRules(true, false, typeof(SecurityIdentifier)).Cast<PipeAccessRule>().ToList();

        Assert.Contains(rules, r =>
            r.AccessControlType == AccessControlType.Deny &&
            r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.NetworkSid, null)));
        Assert.Contains(rules, r =>
            r.AccessControlType == AccessControlType.Deny &&
            r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.AnonymousSid, null)));
        Assert.Contains(rules, r =>
            r.AccessControlType == AccessControlType.Allow &&
            r.IdentityReference.Equals(explicitOwnerSid));

        var authorizer = new IpcCallerAuthorizer(new[] { "PhoneKey.exe", "PhoneKey.Cli.exe", "LogonUI.exe" });

        // 1. Authorized owner running PhoneKey.exe succeeds on REQUEST_AUTH and CREATE_PAIRING
        var ownerCaller = new IpcCallerIdentity
        {
            AccountSid = explicitOwnerSid.Value,
            IsAuthorizedOwner = true,
            ExecutablePath = @"C:\App\PhoneKey.exe"
        };
        Assert.True(authorizer.Authorize(ownerCaller, PhoneKeyIpcConstants.CmdRequestAuth).Allowed);
        Assert.True(authorizer.Authorize(ownerCaller, PhoneKeyIpcConstants.CmdCreatePairing).Allowed);

        // 2. Unauthorized third-party executable running under owner SID is rejected on mutating commands,
        //    while read-only GET_STATUS remains available for diagnostics.
        var rogueExeCaller = ownerCaller with { ExecutablePath = @"C:\Temp\untrusted-tool.exe" };
        Assert.True(authorizer.Authorize(rogueExeCaller, PhoneKeyIpcConstants.CmdGetStatus).Allowed);
        var blockedAuth = authorizer.Authorize(rogueExeCaller, PhoneKeyIpcConstants.CmdRequestAuth);
        Assert.False(blockedAuth.Allowed);
        Assert.Equal("UNAUTHORIZED_CALLER_EXECUTABLE", blockedAuth.ErrorCode);

        // 3. Different unauthorized local user SID is rejected on every command
        var otherUserCaller = new IpcCallerIdentity
        {
            AccountSid = "S-1-5-21-999999999-111111111-222222222-1099",
            IsAuthorizedOwner = false,
            IsAdministrator = false,
            IsLocalSystem = false,
            ExecutablePath = @"C:\App\PhoneKey.exe"
        };
        var deniedUser = authorizer.Authorize(otherUserCaller, PhoneKeyIpcConstants.CmdGetStatus);
        Assert.False(deniedUser.Allowed);
        Assert.Equal("UNAUTHORIZED_CALLER", deniedUser.ErrorCode);

        // 4. LocalSystem cannot invoke pairing commands (strictly owner-only)
        var systemCaller = new IpcCallerIdentity
        {
            AccountSid = "S-1-5-18",
            IsLocalSystem = true,
            ExecutablePath = @"C:\Windows\System32\LogonUI.exe"
        };
        Assert.False(authorizer.Authorize(systemCaller, PhoneKeyIpcConstants.CmdApprovePairing).Allowed);
        Assert.False(authorizer.Authorize(ownerCaller, "UNLOCK_WINDOWS").Allowed);
    }

    [Fact]
    public async Task LocalWifiBackendSupervisor_AdoptsExternal_RefusesPortConflict_AndRecoversManagedCrash()
    {
        // 1. Adopts already-running verified PhoneKey Local Wi-Fi backend without spawning duplicate
        int spawnCalls = 0;
        var adoptingSup = new LocalWifiBackendSupervisor(
            new LocalBackendSupervisorConfig { Enabled = true, Port = 8443 },
            probeHealthyPhoneKeyBackendAsync: (_, _) => Task.FromResult(true),
            isTcpPortInUse: _ => true,
            spawnBackendProcess: _ => { spawnCalls++; return new FakeManagedBackendProcess(1001); });

        await adoptingSup.RunSupervisionTickAsync(CancellationToken.None);
        Assert.Equal(0, spawnCalls);
        Assert.Equal(LocalBackendSupervisionState.AdoptingExternal, adoptingSup.CurrentSnapshot.State);

        // 2. Refuses to kill unrelated process occupying port 8443
        var conflictSup = new LocalWifiBackendSupervisor(
            new LocalBackendSupervisorConfig { Enabled = true, Port = 8443 },
            probeHealthyPhoneKeyBackendAsync: (_, _) => Task.FromResult(false),
            isTcpPortInUse: _ => true,
            spawnBackendProcess: _ => { spawnCalls++; return new FakeManagedBackendProcess(1002); });

        await conflictSup.RunSupervisionTickAsync(CancellationToken.None);
        Assert.Equal(0, spawnCalls);
        Assert.Equal(LocalBackendSupervisionState.PortConflictExternal, conflictSup.CurrentSnapshot.State);

        // 3. Spawns managed backend when port is free, detects crash, increments RestartCount, and restarts cleanly
        FakeManagedBackendProcess? activeProc = null;
        int nextPid = 5000;
        bool healthy = false;
        var managedSup = new LocalWifiBackendSupervisor(
            new LocalBackendSupervisorConfig { Enabled = true, Port = 8443, HealthCheckIntervalSeconds = 5 },
            probeHealthyPhoneKeyBackendAsync: (_, _) => Task.FromResult(healthy),
            isTcpPortInUse: _ => false,
            spawnBackendProcess: _ =>
            {
                activeProc = new FakeManagedBackendProcess(++nextPid);
                healthy = true;
                return activeProc;
            });

        await managedSup.RunSupervisionTickAsync(CancellationToken.None);
        Assert.NotNull(activeProc);
        Assert.Equal(5001, managedSup.CurrentSnapshot.ManagedProcessId);
        Assert.Equal(LocalBackendSupervisionState.RunningManaged, managedSup.CurrentSnapshot.State);

        // Simulate unexpected child crash
        activeProc!.SimulateCrash(exitCode: -1073741819);
        healthy = false;
        TimeSpan backoff = await managedSup.RunSupervisionTickAsync(CancellationToken.None);
        Assert.True(backoff >= TimeSpan.FromSeconds(1));
        Assert.Equal(LocalBackendSupervisionState.Restarting, managedSup.CurrentSnapshot.State);
        Assert.Equal(1, managedSup.CurrentSnapshot.RestartCount);

        // Next tick respawns a fresh managed backend cleanly
        await managedSup.RunSupervisionTickAsync(CancellationToken.None);
        Assert.Equal(5002, managedSup.CurrentSnapshot.ManagedProcessId);
        Assert.Equal(LocalBackendSupervisionState.RunningManaged, managedSup.CurrentSnapshot.State);

        // Graceful stop terminates managed child
        managedSup.StopManagedBackend("Test shutdown");
        Assert.True(activeProc.Disposed);
    }

    [Fact]
    public void ServiceDirectorySecurity_HardensAclAndGeneratesValidMachineCngSecurityDescriptor()
    {
        string dir = CreateTempDir("AclHardening");
        try
        {
            ServiceDirectorySecurity.ApplyHardenedServiceDirectoryAcl(dir);
            Assert.True(
                ServiceDirectorySecurity.VerifyHardenedServiceDirectoryAcl(dir, out string summary),
                summary);
            Assert.Contains("BroadAllowRules=0", summary, StringComparison.Ordinal);
            Assert.Contains("StrictAllowlist=True", summary, StringComparison.Ordinal);

            // Re-enabling ACL inheritance MUST fail strict service directory verification (fail-closed)
            var inheritedDir = CreateTempDir("AclInherited");
            try
            {
                Assert.False(ServiceDirectorySecurity.VerifyHardenedServiceDirectoryAcl(inheritedDir, out string inhSummary));
                Assert.Contains("inheritance", inhSummary, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                if (Directory.Exists(inheritedDir)) Directory.Delete(inheritedDir, recursive: true);
            }

            byte[] sdBinary = ServiceDirectorySecurity.BuildMachineCngKeySecurityDescriptorBinary();
            Assert.NotNull(sdBinary);
            Assert.True(sdBinary.Length > 20);
            var parsed = new CommonSecurityDescriptor(isContainer: false, isDS: false, sdBinary, 0);
            Assert.NotNull(parsed.DiscretionaryAcl);
            Assert.True(parsed.DiscretionaryAcl!.Count >= 2);
            Assert.Null(parsed.Owner);

            // Tamper-protection verifier must pass on hardened directory and on Program-Files-style ReadAndExecute ACEs,
            // and fail when Users receives any write/modify/delete/permission-change access.
            Assert.True(
                ServiceDirectorySecurity.VerifyNoUnauthorizedWriteAccess(dir, out string roSummary),
                roSummary);
            Assert.Contains("StandardUserWriteRules=0", roSummary, StringComparison.Ordinal);

            var dirInfo = new DirectoryInfo(dir);
            var rxSec = dirInfo.GetAccessControl();
            rxSec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            rxSec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                FileSystemRights.ReadAndExecute | FileSystemRights.Synchronize,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(rxSec);
            Assert.True(
                ServiceDirectorySecurity.VerifyNoUnauthorizedWriteAccess(dir, out string rxSummary),
                $"Legitimate ReadAndExecute ACE must pass tamper-protection check: {rxSummary}");
            Assert.Contains("StandardUserWriteRules=0", rxSummary, StringComparison.Ordinal);

            var sec = dirInfo.GetAccessControl();
            sec.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
                FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(sec);
            Assert.False(ServiceDirectorySecurity.VerifyNoUnauthorizedWriteAccess(dir, out string tamperSummary));
            Assert.Contains("Unauthorized standard-user write ACE", tamperSummary, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void LocalWifiBackendSupervisor_PublicTlsMirror_CopiesOnlyPublicFiles_NeverPrivateKey()
    {
        string tlsDir = CreateTempDir("TlsSrc");
        string publicDir = CreateTempDir("TlsPub");
        try
        {
            File.WriteAllText(Path.Combine(tlsDir, "server-key.pem"), "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----");
            File.WriteAllText(Path.Combine(tlsDir, "server-cert.pem"), "-----BEGIN CERTIFICATE-----\nPUBLIC\n-----END CERTIFICATE-----");
            File.WriteAllText(Path.Combine(tlsDir, "local-server-info.json"), "{\"httpsBaseUrl\":\"https://10.0.0.5:8443\"}");
            File.WriteAllText(Path.Combine(tlsDir, "local-server.pid"), "4242");
            File.WriteAllText(Path.Combine(tlsDir, "server-identity.json"), "{\"serverId\":\"srv_test\"}");

            var cfg = new LocalBackendSupervisorConfig
            {
                Enabled = true,
                LocalTlsDirectory = tlsDir,
                PublicTlsInfoDirectory = publicDir
            };

            LocalWifiBackendSupervisor.MirrorPublicLocalTlsInfoIfConfigured(cfg);

            Assert.True(File.Exists(Path.Combine(publicDir, "server-cert.pem")));
            Assert.True(File.Exists(Path.Combine(publicDir, "local-server-info.json")));
            Assert.True(File.Exists(Path.Combine(publicDir, "local-server.pid")));
            // Private key and internal metadata MUST NEVER be mirrored to the public directory
            Assert.False(File.Exists(Path.Combine(publicDir, "server-key.pem")));
            Assert.False(File.Exists(Path.Combine(publicDir, "server-identity.json")));
        }
        finally
        {
            if (Directory.Exists(tlsDir)) Directory.Delete(tlsDir, recursive: true);
            if (Directory.Exists(publicDir)) Directory.Delete(publicDir, recursive: true);
        }
    }

    [Fact]
    public void SessionZeroMonitor_TracksPreLogonLogonLockUnlockLogoffTransitionsAccurately()
    {
        var clock = new SystemClock();
        // Start in pre-logon state (no active console user yet)
        int? activeSession = null;
        int connectState = WindowsSessionStateMonitor.WtsConnectStateDisconnected;
        int sessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsUnknown;

        using var monitor = new WindowsSessionStateMonitor(
            clock,
            () => new WtsSessionProbeResult
            {
                QuerySucceeded = true,
                ActiveConsoleSessionId = activeSession,
                ConnectState = activeSession.HasValue ? connectState : null,
                SessionFlags = activeSession.HasValue ? sessionFlags : null,
                Source = "TestSession0Probe"
            },
            TimeSpan.FromHours(1));

        // Pre-logon before interactive sign-in -> Disconnected
        Assert.Equal(WindowsSessionLockState.Disconnected, monitor.CurrentState.State);

        // User signs in -> SessionLogon (Unlocked)
        activeSession = 1;
        connectState = WindowsSessionStateMonitor.WtsConnectStateActive;
        sessionFlags = WindowsSessionStateMonitor.WtsSessionFlagsUnlocked;
        monitor.NotifySessionEvent(WindowsSessionLockState.Unlocked, 1, "ServiceBase.OnSessionChange(SessionLogon)");
        Assert.Equal(WindowsSessionLockState.Unlocked, monitor.CurrentState.State);

        // User presses Win + L -> SessionLock (Locked), held even if WTSSessionInfoEx lags
        monitor.NotifySessionEvent(WindowsSessionLockState.Locked, 1, "ServiceBase.OnSessionChange(SessionLock)");
        Assert.Equal(WindowsSessionLockState.Locked, monitor.CurrentState.State);
        Assert.Equal(WindowsSessionLockState.Locked, monitor.RefreshNow().State);

        // User signs back in -> SessionUnlock (Unlocked)
        monitor.NotifySessionEvent(WindowsSessionLockState.Unlocked, 1, "ServiceBase.OnSessionChange(SessionUnlock)");
        Assert.Equal(WindowsSessionLockState.Unlocked, monitor.CurrentState.State);

        // User signs out -> SessionLogoff (Disconnected)
        monitor.NotifySessionEvent(WindowsSessionLockState.Disconnected, 1, "ServiceBase.OnSessionChange(SessionLogoff)");
        Assert.Equal(WindowsSessionLockState.Disconnected, monitor.CurrentState.State);
    }

    private sealed class FakeManagedBackendProcess : LocalWifiBackendSupervisor.IManagedBackendProcess
    {
        private bool _exited;
        private int? _exitCode;
        public bool Disposed { get; private set; }
        public int Id { get; }
        public bool HasExited => _exited;
        public int? ExitCodeSafe => _exitCode;

        public FakeManagedBackendProcess(int id) => Id = id;
        public void SimulateCrash(int exitCode) { _exited = true; _exitCode = exitCode; }
        public void TerminateGracefully() { _exited = true; _exitCode ??= 0; }
        public void Dispose() { TerminateGracefully(); Disposed = true; }
    }

    private sealed class StubCoordinator : IBackgroundAuthenticationCoordinator
    {
        public Task<IpcResponseEnvelope> HandleRawJsonRequestAsync(string rawRequestJson, IpcCallerIdentity caller, CancellationToken cancellationToken = default)
            => Task.FromResult(IpcResponseEnvelope.Failure("STUB", "Stub"));

        public Task<IpcResponseEnvelope> HandleRequestAsync(IpcRequestEnvelope request, IpcCallerIdentity caller, CancellationToken cancellationToken = default)
            => Task.FromResult(IpcResponseEnvelope.Failure("STUB", "Stub"));
    }
}
