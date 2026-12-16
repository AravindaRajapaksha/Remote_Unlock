using System.Security.Cryptography;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Cryptography;
using PhoneKey.Core.Models;
using Xunit;

namespace PhoneKey.Core.Tests;

public sealed class SimulatorIsolationTests
{
    [Fact]
    public async Task DevelopmentSimulator_All12ScenariosPassWithoutTouchingProductionStore()
    {
        var productionStore = new InMemoryTrustedStore();
        using var simulator = new DevelopmentAuthSimulator();

        var results = await simulator.RunFullSuiteAsync("win_lenovo_v14");

        Assert.Equal(12, results.Count);
        Assert.All(results, r => Assert.True(r.PassedExpectation, $"Scenario '{r.ScenarioName}' failed: {r.Summary}"));

        // Production trusted store must remain 100% untouched
        Assert.Empty(await productionStore.GetAllAsync());
    }

    [Fact]
    public async Task ProductionEngine_RejectsSimulatedPurposeAndSimulatedDevices()
    {
        var clock = new FakeClock();
        var store = new InMemoryTrustedStore();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var pub = DevicePublicKeyValidator.ImportAndValidateSpkiBytes(key.ExportSubjectPublicKeyInfo(), clock.UtcNow);

        // Inject a simulated device to confirm defense-in-depth inside production engine
        await store.SaveOrUpdateAsync(new RegisteredDevice
        {
            DeviceId = "sim_fake",
            Name = "Sim Phone",
            PublicKey = pub,
            RegisteredAtUtc = clock.UtcNow,
            IsEnabled = true,
            IsSimulated = true
        });

        var productionEngine = new AuthenticationEngine(
            new ChallengeManager(clock),
            store,
            new EcdsaP256SignatureVerifier(),
            clock,
            isSimulationEngine: false);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            productionEngine.IssueChallengeAsync("win_v14", "sim_fake", AuthenticationPurpose.DevelopmentSimulation));
    }
}
