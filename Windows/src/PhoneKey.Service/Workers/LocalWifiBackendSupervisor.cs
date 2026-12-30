using System.Diagnostics;
using System.Net.Sockets;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PhoneKey.Core.Interfaces;
using PhoneKey.Core.Models;
using PhoneKey.Core.Protocol;
using PhoneKey.Infrastructure.Storage;
using PhoneKey.Infrastructure.System;
using PhoneKey.Service.Hosting;

namespace PhoneKey.Service.Workers;

/// <summary>
/// Supervises the self-hosted Local Wi-Fi HTTPS/WSS Node.js backend from Session 0 inside
/// <c>PhoneKeyBackgroundService</c> so the local relay starts automatically at Windows boot
/// <b>before interactive user sign-in</b>, recovers cleanly from crashes with bounded backoff,
/// never creates duplicate backend instances, never terminates unrelated processes on port
/// conflicts, and cleans up its managed child cleanly via a Win32 Job Object on service stop.
/// </summary>
public sealed class LocalWifiBackendSupervisor : BackgroundService, ILocalBackendSupervisorStatusProvider
{
    public interface IManagedBackendProcess : IDisposable
    {
        int Id { get; }
        bool HasExited { get; }
        int? ExitCodeSafe { get; }
        void TerminateGracefully();
    }

    private sealed class ProcessHandleAdapter : IManagedBackendProcess
    {
        private readonly Process _process;
        private readonly Win32JobObject? _job;

        public ProcessHandleAdapter(Process process, Win32JobObject? job)
        {
            _process = process;
            _job = job;
        }

        public int Id => _process.Id;
        public bool HasExited
        {
            get
            {
                try { return _process.HasExited; }
                catch { return true; }
            }
        }

        public int? ExitCodeSafe
        {
            get
            {
                try { return _process.HasExited ? _process.ExitCode : null; }
                catch { return null; }
            }
        }

        public void TerminateGracefully()
        {
            try
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                    _process.WaitForExit(3000);
                }
            }
            catch
            {
                // Best-effort process tree teardown; Win32 Job Object also guarantees cleanup on Dispose.
            }
        }

        public void Dispose()
        {
            TerminateGracefully();
            try { _process.Dispose(); } catch { }
            try { _job?.Dispose(); } catch { }
        }
    }

    private readonly LocalBackendSupervisorConfig _config;
    private readonly Func<int, CancellationToken, Task<bool>> _probeHealthyPhoneKeyBackendAsync;
    private readonly Func<int, bool> _isTcpPortInUse;
    private readonly Func<LocalBackendSupervisorConfig, IManagedBackendProcess> _spawnBackendProcess;
    private readonly ILogger<LocalWifiBackendSupervisor>? _logger;
    private readonly ReconnectBackoffPolicy _restartBackoff;
    private readonly object _stateGate = new();

    private IManagedBackendProcess? _managedProcess;
    private LocalBackendSupervisorSnapshot _snapshot;
    private int _consecutiveFailures;
    private int _restartCount;

    public LocalWifiBackendSupervisor(
        AppDataPaths paths,
        IBackendApiClient backendApiClient,
        ILogger<LocalWifiBackendSupervisor>? logger = null)
        : this(
            LoadSupervisorConfig(paths),
            (port, ct) => DefaultProbeHealthAsync(backendApiClient, port, ct),
            DefaultIsTcpPortInUse,
            cfg => DefaultSpawnManagedProcess(cfg, enforceTamperProtectionAcl: paths.StorageScope == StorageSecurityScope.ServiceMachineScoped),
            logger)
    {
    }

    /// <summary>
    /// Deterministic test constructor allowing full supervision, adoption, port-conflict, and
    /// crash-recovery verification without spawning real Node.js processes.
    /// </summary>
    public LocalWifiBackendSupervisor(
        LocalBackendSupervisorConfig config,
        Func<int, CancellationToken, Task<bool>> probeHealthyPhoneKeyBackendAsync,
        Func<int, bool> isTcpPortInUse,
        Func<LocalBackendSupervisorConfig, IManagedBackendProcess> spawnBackendProcess,
        ILogger<LocalWifiBackendSupervisor>? logger = null)
    {
        _config = config ?? new LocalBackendSupervisorConfig();
        _config.Normalize();
        _probeHealthyPhoneKeyBackendAsync = probeHealthyPhoneKeyBackendAsync ?? throw new ArgumentNullException(nameof(probeHealthyPhoneKeyBackendAsync));
        _isTcpPortInUse = isTcpPortInUse ?? throw new ArgumentNullException(nameof(isTcpPortInUse));
        _spawnBackendProcess = spawnBackendProcess ?? throw new ArgumentNullException(nameof(spawnBackendProcess));
        _logger = logger;
        _restartBackoff = new ReconnectBackoffPolicy(
            baseDelay: TimeSpan.FromSeconds(2),
            maxDelay: TimeSpan.FromSeconds(_config.MaxRestartBackoffSeconds),
            jitterRatio: 0.2);

        _snapshot = new LocalBackendSupervisorSnapshot
        {
            State = _config.Enabled ? LocalBackendSupervisionState.Starting : LocalBackendSupervisionState.Disabled,
            Port = _config.Port,
            StatusMessage = _config.Enabled
                ? $"Local Wi-Fi backend supervision enabled on port {_config.Port}."
                : "Local Wi-Fi backend supervision disabled in current hosting mode."
        };
    }

    public LocalBackendSupervisorSnapshot CurrentSnapshot
    {
        get
        {
            lock (_stateGate) return _snapshot;
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_config.Enabled)
        {
            _logger?.LogInformation("Local Wi-Fi backend supervision is disabled in current hosting mode.");
            return;
        }

        _logger?.LogInformation(
            "Starting Session 0 Local Wi-Fi backend supervisor (Port={Port}, Bind={Bind}, ServerDir={ServerDir}).",
            _config.Port, _config.BindAddress, _config.ServerDirectory);

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                TimeSpan delay = await RunSupervisionTickAsync(stoppingToken);
                try
                {
                    await Task.Delay(delay, stoppingToken);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
            }
        }
        finally
        {
            StopManagedBackend("Windows Service shutting down");
            UpdateSnapshot(
                LocalBackendSupervisionState.Stopped,
                managedPid: null,
                statusMessage: "Supervised Local Wi-Fi backend stopped cleanly.",
                lastError: null);
        }
    }

    /// <summary>
    /// Executes one deterministic supervision check (exposed internally for automated tests).
    /// </summary>
    internal async Task<TimeSpan> RunSupervisionTickAsync(CancellationToken ct)
    {
        if (!_config.Enabled)
        {
            UpdateSnapshot(
                LocalBackendSupervisionState.Disabled,
                managedPid: null,
                statusMessage: "Local Wi-Fi backend supervision disabled.",
                lastError: null);
            return TimeSpan.FromSeconds(30);
        }

        // 1. If we currently manage a child process, verify it is still alive & healthy
        if (_managedProcess is not null)
        {
            if (!_managedProcess.HasExited)
            {
                bool healthy = await SafeProbeHealthAsync(ct);
                if (healthy)
                {
                    _consecutiveFailures = 0;
                    MirrorPublicLocalTlsInfoIfConfigured(_config);
                    UpdateSnapshot(
                        LocalBackendSupervisionState.RunningManaged,
                        managedPid: _managedProcess.Id,
                        statusMessage: $"Managed Local Wi-Fi backend healthy (PID={_managedProcess.Id}, Port={_config.Port}).",
                        lastError: null,
                        markHealthy: true);
                }
                else
                {
                    UpdateSnapshot(
                        LocalBackendSupervisionState.Starting,
                        managedPid: _managedProcess.Id,
                        statusMessage: $"Waiting for managed Local Wi-Fi backend health on port {_config.Port} (PID={_managedProcess.Id})...",
                        lastError: null);
                }

                return TimeSpan.FromSeconds(_config.HealthCheckIntervalSeconds);
            }

            // Managed process exited unexpectedly — clean up and apply bounded exponential backoff
            int? exitCode = _managedProcess.ExitCodeSafe;
            _logger?.LogWarning(
                "Managed Local Wi-Fi backend (PID={Pid}) exited unexpectedly (ExitCode={ExitCode}). Scheduling bounded restart.",
                _managedProcess.Id, exitCode);
            DisposeManagedProcessOnly();
            _consecutiveFailures++;
            _restartCount++;
            TimeSpan backoff = _restartBackoff.ComputeDelay(_consecutiveFailures);
            UpdateSnapshot(
                LocalBackendSupervisionState.Restarting,
                managedPid: null,
                statusMessage: $"Managed Local Wi-Fi backend exited (code={exitCode?.ToString() ?? "unknown"}); restarting in {backoff.TotalSeconds:F1}s (restarts={_restartCount}).",
                lastError: $"Backend process exited unexpectedly with code {exitCode?.ToString() ?? "unknown"}.");
            return backoff;
        }

        // 2. No managed child yet — check if a verified PhoneKey Local Wi-Fi backend is already running
        if (await SafeProbeHealthAsync(ct))
        {
            _consecutiveFailures = 0;
            UpdateSnapshot(
                LocalBackendSupervisionState.AdoptingExternal,
                managedPid: null,
                statusMessage: $"Existing verified PhoneKey Local Wi-Fi backend detected on port {_config.Port}; monitoring passively without spawning duplicates.",
                lastError: null,
                markHealthy: true);
            return TimeSpan.FromSeconds(_config.HealthCheckIntervalSeconds);
        }

        // 3. Never terminate unrelated processes occupying the configured TCP port
        if (_isTcpPortInUse(_config.Port))
        {
            string conflictMsg = $"TCP port {_config.Port} is already occupied by a non-PhoneKey or unverified process. Refusing to terminate unrelated processes.";
            _logger?.LogWarning("{Message}", conflictMsg);
            UpdateSnapshot(
                LocalBackendSupervisionState.PortConflictExternal,
                managedPid: null,
                statusMessage: conflictMsg,
                lastError: conflictMsg);
            return TimeSpan.FromSeconds(_config.HealthCheckIntervalSeconds);
        }

        // 4. Spawn managed Local Wi-Fi backend bound to Win32 Job Object
        try
        {
            var proc = _spawnBackendProcess(_config);
            _managedProcess = proc;
            _logger?.LogInformation(
                "Launched managed Local Wi-Fi backend (PID={Pid}, Port={Port}). Waiting for HTTPS health readiness...",
                proc.Id, _config.Port);
            UpdateSnapshot(
                LocalBackendSupervisionState.Starting,
                managedPid: proc.Id,
                statusMessage: $"Started managed Local Wi-Fi backend (PID={proc.Id}, Port={_config.Port}); awaiting HTTPS readiness.",
                lastError: null);

            // Brief initial readiness poll so PhoneKeyBackgroundWorker connects quickly after boot
            for (int attempt = 0; attempt < 10 && !ct.IsCancellationRequested; attempt++)
            {
                if (proc.HasExited)
                {
                    break;
                }
                if (await SafeProbeHealthAsync(ct))
                {
                    _consecutiveFailures = 0;
                    MirrorPublicLocalTlsInfoIfConfigured(_config);
                    UpdateSnapshot(
                        LocalBackendSupervisionState.RunningManaged,
                        managedPid: proc.Id,
                        statusMessage: $"Managed Local Wi-Fi backend ready and healthy (PID={proc.Id}, Port={_config.Port}).",
                        lastError: null,
                        markHealthy: true);
                    return TimeSpan.FromSeconds(_config.HealthCheckIntervalSeconds);
                }
                await Task.Delay(TimeSpan.FromMilliseconds(500), ct);
            }

            return TimeSpan.FromSeconds(Math.Min(5, _config.HealthCheckIntervalSeconds));
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _consecutiveFailures++;
            TimeSpan backoff = _restartBackoff.ComputeDelay(_consecutiveFailures);
            _logger?.LogError(ex, "Failed to launch managed Local Wi-Fi backend; retrying in {DelaySeconds:F1}s.", backoff.TotalSeconds);
            UpdateSnapshot(
                LocalBackendSupervisionState.Faulted,
                managedPid: null,
                statusMessage: $"Unable to start Local Wi-Fi backend; retrying in {backoff.TotalSeconds:F1}s.",
                lastError: ex.Message);
            return backoff;
        }
    }

    internal void StopManagedBackend(string reason)
    {
        if (_managedProcess is null)
        {
            return;
        }

        _logger?.LogInformation("Stopping managed Local Wi-Fi backend (PID={Pid}, Reason={Reason}).", _managedProcess.Id, reason);
        DisposeManagedProcessOnly();
        CleanupMirroredPidFileIfConfigured(_config);
    }

    /// <summary>
    /// Mirrors ONLY strictly public non-secret TLS metadata (<c>server-cert.pem</c>,
    /// <c>local-server-info.json</c>, and <c>local-server.pid</c>) to the read-only public mirror
    /// directory so the non-elevated desktop UI and diagnostics can display the Local Wi-Fi QR code
    /// and verify pinned TLS health without ever accessing <c>server-key.pem</c> or <c>phonekey.db</c>.
    /// </summary>
    internal static void MirrorPublicLocalTlsInfoIfConfigured(LocalBackendSupervisorConfig cfg)
    {
        if (string.IsNullOrWhiteSpace(cfg.PublicTlsInfoDirectory))
        {
            return;
        }

        string sourceTlsDir = !string.IsNullOrWhiteSpace(cfg.LocalTlsDirectory)
            ? cfg.LocalTlsDirectory
            : (!string.IsNullOrWhiteSpace(cfg.ServerDirectory)
                ? Path.Combine(cfg.ServerDirectory, "data", "local-tls")
                : string.Empty);

        if (string.IsNullOrWhiteSpace(sourceTlsDir) || !Directory.Exists(sourceTlsDir))
        {
            return;
        }

        try
        {
            Directory.CreateDirectory(cfg.PublicTlsInfoDirectory);
            // Strictly allowlist ONLY non-secret public files (NEVER server-key.pem!)
            string[] allowedPublicFiles = { "server-cert.pem", "local-server-info.json", "local-server.pid" };
            foreach (string fileName in allowedPublicFiles)
            {
                string src = Path.Combine(sourceTlsDir, fileName);
                if (!File.Exists(src))
                {
                    continue;
                }
                string dst = Path.Combine(cfg.PublicTlsInfoDirectory, fileName);
                string tmp = dst + ".tmp";
                File.Copy(src, tmp, overwrite: true);
                File.Move(tmp, dst, overwrite: true);
            }
        }
        catch
        {
            // Best-effort public metadata mirror; never interrupt backend supervision.
        }
    }

    private static void CleanupMirroredPidFileIfConfigured(LocalBackendSupervisorConfig cfg)
    {
        if (string.IsNullOrWhiteSpace(cfg.PublicTlsInfoDirectory))
        {
            return;
        }

        try
        {
            string pidFile = Path.Combine(cfg.PublicTlsInfoDirectory, "local-server.pid");
            if (File.Exists(pidFile))
            {
                File.Delete(pidFile);
            }
        }
        catch
        {
            // Best-effort cleanup
        }
    }

    private void DisposeManagedProcessOnly()
    {
        var proc = _managedProcess;
        _managedProcess = null;
        try { proc?.Dispose(); } catch { }
    }

    private async Task<bool> SafeProbeHealthAsync(CancellationToken ct)
    {
        try
        {
            return await _probeHealthyPhoneKeyBackendAsync(_config.Port, ct);
        }
        catch
        {
            return false;
        }
    }

    private void UpdateSnapshot(
        LocalBackendSupervisionState state,
        int? managedPid,
        string statusMessage,
        string? lastError,
        bool markHealthy = false)
    {
        lock (_stateGate)
        {
            _snapshot = new LocalBackendSupervisorSnapshot
            {
                State = state,
                ManagedProcessId = managedPid,
                Port = _config.Port,
                RestartCount = _restartCount,
                LastHealthyUtc = markHealthy ? DateTimeOffset.UtcNow : _snapshot.LastHealthyUtc,
                StatusMessage = statusMessage,
                LastError = lastError
            };
        }
    }

    private static LocalBackendSupervisorConfig LoadSupervisorConfig(AppDataPaths paths)
    {
        var svcCfg = paths.TryLoadServiceConfig();
        return svcCfg?.LocalBackendSupervision ?? new LocalBackendSupervisorConfig { Enabled = false };
    }

    private static async Task<bool> DefaultProbeHealthAsync(IBackendApiClient apiClient, int port, CancellationToken ct)
    {
        var baseUri = new Uri($"https://127.0.0.1:{port}");
        var health = await apiClient.GetHealthAsync(baseUri, TimeSpan.FromSeconds(4), ct);
        return health is not null && health.IsHealthy && health.IsProtocolCompatible;
    }

    private static bool DefaultIsTcpPortInUse(int port)
    {
        try
        {
            using var client = new TcpClient();
            var task = client.ConnectAsync("127.0.0.1", port);
            return task.Wait(350) && client.Connected;
        }
        catch
        {
            return false;
        }
    }

    private static IManagedBackendProcess DefaultSpawnManagedProcess(
        LocalBackendSupervisorConfig cfg,
        bool enforceTamperProtectionAcl)
    {
        if (string.IsNullOrWhiteSpace(cfg.NodeExecutablePath) || !File.Exists(cfg.NodeExecutablePath))
        {
            throw new FileNotFoundException($"Configured Node.js executable not found: '{cfg.NodeExecutablePath}'.");
        }

        if (string.IsNullOrWhiteSpace(cfg.ServerDirectory) || !Directory.Exists(cfg.ServerDirectory))
        {
            throw new DirectoryNotFoundException($"Configured PhoneKey Server directory not found: '{cfg.ServerDirectory}'.");
        }

        string scriptPath = Path.Combine(cfg.ServerDirectory, cfg.EntryScriptRelativePath.Replace('/', Path.DirectorySeparatorChar));
        if (!File.Exists(scriptPath))
        {
            throw new FileNotFoundException($"PhoneKey Local Wi-Fi entry script not found: '{scriptPath}'.");
        }

        if (enforceTamperProtectionAcl && OperatingSystem.IsWindows())
        {
            if (!ServiceDirectorySecurity.VerifyNoUnauthorizedWriteAccess(cfg.NodeExecutablePath, out string nodeAcl))
            {
                throw new UnauthorizedAccessException(
                    $"Refusing to launch Node.js backend from untrusted/writable path '{cfg.NodeExecutablePath}': {nodeAcl}");
            }

            if (!ServiceDirectorySecurity.VerifyNoUnauthorizedWriteAccess(scriptPath, out string scriptAcl))
            {
                throw new UnauthorizedAccessException(
                    $"Refusing to launch backend entry script from untrusted/writable path '{scriptPath}': {scriptAcl}");
            }

            if (!ServiceDirectorySecurity.VerifyNoUnauthorizedWriteAccess(cfg.ServerDirectory, out string serverDirAcl))
            {
                throw new UnauthorizedAccessException(
                    $"Refusing to launch backend from untrusted/writable server directory '{cfg.ServerDirectory}': {serverDirAcl}");
            }
        }

        bool captureLogs = !string.IsNullOrWhiteSpace(cfg.LogDirectory);
        string? logFilePath = null;
        if (captureLogs)
        {
            try
            {
                Directory.CreateDirectory(cfg.LogDirectory!);
                logFilePath = Path.Combine(cfg.LogDirectory!, "backend-supervisor.log");
            }
            catch
            {
                captureLogs = false;
            }
        }

        var psi = new ProcessStartInfo
        {
            FileName = cfg.NodeExecutablePath,
            WorkingDirectory = cfg.ServerDirectory,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = captureLogs,
            RedirectStandardError = captureLogs
        };
        psi.ArgumentList.Add(scriptPath);

        psi.Environment["DEPLOYMENT_MODE"] = "local_wifi";
        psi.Environment["PORT"] = cfg.Port.ToString();
        psi.Environment["LOCAL_BIND_ADDRESS"] = cfg.BindAddress;
        psi.Environment["REQUIRE_HTTPS"] = "true";
        psi.Environment["ALLOW_INSECURE_LOOPBACK_HTTP"] = "false";
        if (!string.IsNullOrWhiteSpace(cfg.DatabaseUrl))
        {
            psi.Environment["DATABASE_URL"] = cfg.DatabaseUrl;
        }
        if (!string.IsNullOrWhiteSpace(cfg.LocalTlsDirectory))
        {
            Directory.CreateDirectory(cfg.LocalTlsDirectory);
            psi.Environment["LOCAL_TLS_DIR"] = cfg.LocalTlsDirectory;
        }

        var process = new Process { StartInfo = psi };
        if (captureLogs && !string.IsNullOrWhiteSpace(logFilePath))
        {
            var logGate = new object();
            void AppendLine(string streamLabel, string? line)
            {
                if (string.IsNullOrEmpty(line)) return;
                try
                {
                    lock (logGate)
                    {
                        var fi = new FileInfo(logFilePath);
                        if (fi.Exists && fi.Length > 2 * 1024 * 1024)
                        {
                            File.WriteAllText(logFilePath, string.Empty);
                        }
                        File.AppendAllText(logFilePath, $"[{DateTimeOffset.UtcNow:O}] [{streamLabel}] {line}{Environment.NewLine}");
                    }
                }
                catch
                {
                    // Never fail child I/O callback on log write error
                }
            }

            process.OutputDataReceived += (_, e) => AppendLine("OUT", e.Data);
            process.ErrorDataReceived += (_, e) => AppendLine("ERR", e.Data);
        }

        if (!process.Start())
        {
            process.Dispose();
            throw new InvalidOperationException("OS failed to start managed Node.js Local Wi-Fi backend.");
        }

        if (captureLogs)
        {
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
        }

        Win32JobObject? job = null;
        if (OperatingSystem.IsWindows())
        {
            job = new Win32JobObject();
            if (!job.TryAssignProcess(process))
            {
                job.Dispose();
                job = null;
            }
        }

        return new ProcessHandleAdapter(process, job);
    }
}
