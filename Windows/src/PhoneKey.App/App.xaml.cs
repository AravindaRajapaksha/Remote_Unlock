using System.Windows;
using System.Windows.Interop;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PhoneKey.App.ViewModels;
using PhoneKey.Infrastructure.Configuration;
using PhoneKey.Infrastructure.Logging;
using PhoneKey.Infrastructure.Storage;

namespace PhoneKey.App;

public partial class App : System.Windows.Application
{
    private IHost? _host;
    private StartupDiagnosticLogger? _startupLog;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        string? customDataDir = null;
        for (int i = 0; i < e.Args.Length; i++)
        {
            if (e.Args[i].StartsWith("--data-dir=", StringComparison.OrdinalIgnoreCase))
            {
                customDataDir = e.Args[i].Substring("--data-dir=".Length).Trim('"');
                break;
            }
            if (string.Equals(e.Args[i], "--data-dir", StringComparison.OrdinalIgnoreCase) && i + 1 < e.Args.Length)
            {
                customDataDir = e.Args[i + 1].Trim('"');
                break;
            }
        }

        var bootstrapPaths = new AppDataPaths(string.IsNullOrWhiteSpace(customDataDir) ? null : customDataDir);
        _startupLog = new StartupDiagnosticLogger(bootstrapPaths);
        _startupLog.LogStage(
            "ProcessStarted",
            $"PhoneKey WPF starting | Args=[{string.Join(" ", e.Args)}] | OS={Environment.OSVersion} | Runtime={Environment.Version}");

        DispatcherUnhandledException += (_, args) =>
        {
            _startupLog?.LogError("DispatcherUnhandledException", args.Exception);
            try
            {
                System.Windows.MessageBox.Show(
                    $"An unexpected error occurred in PhoneKey:\n{args.Exception.Message}\n\nDetails were written to:\n{_startupLog?.LogFilePath}",
                    "PhoneKey Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
            catch
            {
                // Ignore secondary dialog errors
            }
            args.Handled = true;
        };

        AppDomain.CurrentDomain.UnhandledException += (_, args) =>
        {
            if (args.ExceptionObject is Exception ex)
            {
                _startupLog?.LogError("AppDomainUnhandledException", ex, $"IsTerminating={args.IsTerminating}");
            }
        };

        TaskScheduler.UnobservedTaskException += (_, args) =>
        {
            _startupLog?.LogError("UnobservedTaskException", args.Exception);
            args.SetObserved();
        };

        _startupLog.LogStage("ExceptionHandlersRegistered");

        try
        {
            _startupLog.LogStage("HostBuilding");
            _host = Host.CreateDefaultBuilder(e.Args)
                .ConfigureLogging(logging =>
                {
                    logging.SetMinimumLevel(LogLevel.Information);
                })
                .ConfigureServices(services =>
                {
                    services.AddPhoneKeyServices(string.IsNullOrWhiteSpace(customDataDir) ? null : customDataDir);
                    services.AddSingleton(_startupLog);
                    services.AddSingleton<MainViewModel>();
                    services.AddSingleton<MainWindow>();
                })
                .Build();
            _startupLog.LogStage("HostBuilt");

            _startupLog.LogStage("HostStarting");
            using (var startCts = new CancellationTokenSource(TimeSpan.FromSeconds(10)))
            {
                await _host.StartAsync(startCts.Token);
            }
            _startupLog.LogStage("HostStarted");

            _startupLog.LogStage("ResolvingMainWindow");
            var mainWindow = _host.Services.GetRequiredService<MainWindow>();
            MainWindow = mainWindow;
            _startupLog.LogStage("MainWindowResolved", $"Title='{mainWindow.Title}'");

            bool startMinimized = e.Args.Any(a => string.Equals(a, "--minimized", StringComparison.OrdinalIgnoreCase));
            _startupLog.LogStage("ShowingMainWindow", $"StartMinimized={startMinimized}");

            if (startMinimized)
            {
                mainWindow.WindowState = WindowState.Minimized;
                mainWindow.Show();
                mainWindow.Hide();
            }
            else
            {
                mainWindow.WindowState = WindowState.Normal;
                mainWindow.Show();
                mainWindow.Activate();
            }

            IntPtr hwnd = new WindowInteropHelper(mainWindow).Handle;
            _startupLog.LogStage(
                "MainWindowShown",
                $"Handle=0x{hwnd.ToInt64():X} | Visible={mainWindow.IsVisible} | Title='{mainWindow.Title}'");
        }
        catch (Exception ex)
        {
            _startupLog.LogError("StartupFatalException", ex);
            try
            {
                System.Windows.MessageBox.Show(
                    $"PhoneKey failed to start:\n{ex.Message}\n\nDiagnostic log:\n{_startupLog.LogFilePath}",
                    "PhoneKey Startup Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
            catch
            {
                // Ignore secondary dialog errors
            }
            Shutdown(1);
        }
    }

    protected override async void OnExit(ExitEventArgs e)
    {
        _startupLog?.LogStage("ApplicationExiting", $"ExitCode={e.ApplicationExitCode}");
        if (_host is not null)
        {
            try
            {
                await _host.StopAsync(TimeSpan.FromSeconds(3));
            }
            catch (Exception ex)
            {
                _startupLog?.LogError("HostStopError", ex);
            }
            if (_host is IAsyncDisposable asyncHost)
            {
                await asyncHost.DisposeAsync();
            }
            else
            {
                _host.Dispose();
            }
        }
        base.OnExit(e);
    }
}
