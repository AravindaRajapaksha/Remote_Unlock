using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using PhoneKey.Core.Authentication;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Infrastructure.Configuration;
using PhoneKey.Infrastructure.Ipc;
using PhoneKey.Infrastructure.Logging;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;
using Xunit;

namespace PhoneKey.Core.Tests;

/// <summary>
/// Regression tests verifying that PhoneKey Windows starts cleanly without UI-thread deadlocks
/// and handles unavailable backend servers or stopped background services gracefully.
/// </summary>
public sealed class StartupResilienceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly AppDataPaths _paths;

    public StartupResilienceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "PhoneKeyTests_Startup_" + Guid.NewGuid().ToString("N"));
        _paths = new AppDataPaths(_tempDir);
    }

    [Fact]
    public async Task ServiceProvider_ResolvesAuthenticationEngine_OnWpfLikeSyncContext_WithoutDeadlock()
    {
        // Pre-populate settings.json on disk (the exact condition that previously triggered the
        // WPF DispatcherSynchronizationContext deadlock inside ServiceCollectionExtensions).
        var seedStore = new JsonSettingsStore(_paths);
        await seedStore.SaveAsync(new AppSettings
        {
            SelectedRegisteredDeviceId = "and_s21fe_existing",
            AuthRequestCooldownSeconds = 12,
            AutoConnectOnStartup = false
        });
        Assert.True(File.Exists(_paths.SettingsFilePath));

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddPhoneKeyServices(_tempDir);
        await using var provider = services.BuildServiceProvider();

        // Execute DI resolution on a strict non-pumping SynchronizationContext that mirrors a
        // blocked WPF STA UI thread. Any synchronous .GetAwaiter().GetResult() over an async method
        // capturing this context will hang immediately and fail the 2-second timeout.
        var completed = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var uiThread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new BlockingTrapSynchronizationContext());
            try
            {
                var authEngine = provider.GetRequiredService<AuthenticationEngine>();
                var internetManager = provider.GetRequiredService<IInternetConnectionManager>();
                var diagnostics = provider.GetRequiredService<IWindowsIntegrationDiagnosticsService>();
                var startupLog = provider.GetRequiredService<StartupDiagnosticLogger>();

                Assert.NotNull(authEngine);
                Assert.NotNull(internetManager);
                Assert.NotNull(diagnostics);
                Assert.NotNull(startupLog);
                completed.TrySetResult(true);
            }
            catch (Exception ex)
            {
                completed.TrySetException(ex);
            }
        });
        uiThread.SetApartmentState(ApartmentState.STA);
        uiThread.IsBackground = true;
        uiThread.Start();

        var winner = await Task.WhenAny(completed.Task, Task.Delay(TimeSpan.FromSeconds(3)));
        Assert.Same(completed.Task, winner);
        Assert.True(await completed.Task);
    }

    [Fact]
    public async Task JsonSettingsStore_LoadAsync_DoesNotDeadlockWhenCalledUnderNonPumpingSyncContext()
    {
        var store = new JsonSettingsStore(_paths);
        await store.SaveAsync(new AppSettings { OwnerKey = "owner_deadlock_test" });

        var tcs = new TaskCompletionSource<AppSettings>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new BlockingTrapSynchronizationContext());
            try
            {
                // Even if an external caller ever blocks synchronously, ConfigureAwait(false) prevents deadlock
                var loaded = store.LoadAsync().GetAwaiter().GetResult();
                tcs.TrySetResult(loaded);
            }
            catch (Exception ex)
            {
                tcs.TrySetException(ex);
            }
        });
        thread.IsBackground = true;
        thread.Start();

        var winner = await Task.WhenAny(tcs.Task, Task.Delay(TimeSpan.FromSeconds(3)));
        Assert.Same(tcs.Task, winner);
        var result = await tcs.Task;
        Assert.Equal("owner_deadlock_test", result.OwnerKey);
    }

    [Fact]
    public async Task WindowsIntegrationDiagnostics_WhenBackgroundServiceStopped_CompletesWithinBoundedTimeout()
    {
        var ipcClient = new SecureNamedPipeIpcClient("PhoneKey.StoppedServicePipe." + Guid.NewGuid().ToString("N"));
        var diag = new WindowsIntegrationDiagnosticsService(ipcClient);

        var sw = Stopwatch.StartNew();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var snap = await diag.GetIntegrationStatusAsync(cts.Token);
        sw.Stop();

        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Diagnostics took too long: {sw.ElapsedMilliseconds}ms");
        Assert.False(snap.BackgroundServiceReachable);
        Assert.Contains("Stopped", snap.BackgroundServiceStatus, StringComparison.OrdinalIgnoreCase);
        Assert.False(snap.WindowsUnlockReady);
    }

    [Fact]
    public async Task InternetConnectionManager_WhenBackendUnavailable_ReportsOfflineWithoutThrowingStartupCrash()
    {
        var settingsStore = new JsonSettingsStore(_paths);
        await settingsStore.SaveAsync(new AppSettings
        {
            // Unreachable loopback port with fast bounded timeout
            ServerBaseUrl = "http://127.0.0.1:19",
            AllowInsecureLoopbackHttp = true,
            InternetConnectionTimeoutSeconds = 5,
            InternetAutoReconnectEnabled = false
        });

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddPhoneKeyServices(_tempDir);
        await using var provider = services.BuildServiceProvider();

        var manager = provider.GetRequiredService<IInternetConnectionManager>();

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var snapshot = await manager.ConnectAsync(cts.Token);

        Assert.False(snapshot.IsServerReachable);
        Assert.False(snapshot.IsWebSocketAuthenticated);
        Assert.True(
            snapshot.State is InternetConnectionState.ServerUnavailable or InternetConnectionState.ConnectionError or InternetConnectionState.Disconnected,
            $"Unexpected state when backend unavailable: {snapshot.State}");
    }

    [Fact]
    public void StartupDiagnosticLogger_PersistsTimestampedStagesAndFullStackTraces()
    {
        var logger = new StartupDiagnosticLogger(_paths);
        logger.LogStage("ProcessStarted", "UnitTest");
        logger.LogWarning("ServiceCheck", "Background service stopped");

        try
        {
            throw new InvalidOperationException("Simulated startup probe failure");
        }
        catch (Exception ex)
        {
            logger.LogError("SimulatedStageError", ex, "Captured safely");
        }

        Assert.True(File.Exists(logger.LogFilePath));
        string content = File.ReadAllText(logger.LogFilePath);
        Assert.Contains("[ProcessStarted]", content);
        Assert.Contains("[ServiceCheck]", content);
        Assert.Contains("[SimulatedStageError]", content);
        Assert.Contains("System.InvalidOperationException: Simulated startup probe failure", content);
        Assert.Contains("StackTrace:", content);
    }

    /// <summary>
    /// Simulates a blocked UI SynchronizationContext where Post() callbacks never run while
    /// the calling thread is synchronously waiting. Any missing ConfigureAwait(false) during
    /// synchronous wait immediately deadlocks against this context.
    /// </summary>
    private sealed class BlockingTrapSynchronizationContext : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object? state)
        {
            // Intentionally does not execute on a blocked UI thread — reproduces WPF STA deadlock!
        }
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }
}
