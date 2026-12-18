using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using PhoneKey.App.ViewModels;
using PhoneKey.Infrastructure.Logging;
using Drawing = System.Drawing;
using WinForms = System.Windows.Forms;

namespace PhoneKey.App;

public partial class MainWindow : Window
{
    private const int DwmwaUseImmersiveDarkMode = 20;

    [DllImport("dwmapi.dll", PreserveSig = true)]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

    private readonly MainViewModel _viewModel;
    private readonly StartupDiagnosticLogger? _startupLog;
    private WinForms.NotifyIcon? _trayIcon;
    private WinForms.ToolStripMenuItem? _trayStatusItem;
    private bool _isExplicitExit;

    public MainWindow(MainViewModel viewModel, StartupDiagnosticLogger? startupLog = null)
    {
        _startupLog = startupLog;
        _startupLog?.LogStage("MainWindowConstructorBegin");
        InitializeComponent();
        _viewModel = viewModel;
        DataContext = viewModel;

        SourceInitialized += (_, _) => EnableWindowsDarkTitleBar();
        Loaded += OnLoaded;
        StateChanged += OnWindowStateChanged;
        Closing += OnWindowClosing;

        InitializeSystemTray();
        _startupLog?.LogStage("MainWindowConstructorComplete");
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        _startupLog?.LogStage("MainWindowLoaded", $"Visible={IsVisible} | Title='{Title}'");
        try
        {
            await _viewModel.InitializeAsync();
            UpdateTrayStatusText();
            _startupLog?.LogStage("MainWindowInitializeComplete");
        }
        catch (Exception ex)
        {
            _startupLog?.LogError("MainWindowInitializeError", ex);
        }
    }

    private void InitializeSystemTray()
    {
        try
        {
            Drawing.Icon? icon = null;
            string iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "PhoneKey.ico");
            if (File.Exists(iconPath))
            {
                icon = new Drawing.Icon(iconPath);
            }

            _trayStatusItem = new WinForms.ToolStripMenuItem("Status: Disconnected")
            {
                Enabled = false
            };

            var menu = new WinForms.ContextMenuStrip();
            menu.Items.Add("Open Dashboard", null, (_, _) => RestoreAndNavigate("Dashboard"));
            menu.Items.Add(_trayStatusItem);
            menu.Items.Add(new WinForms.ToolStripSeparator());
            menu.Items.Add("Settings", null, (_, _) => RestoreAndNavigate("Settings"));
            menu.Items.Add("Exit PhoneKey", null, (_, _) => ExitApplicationExplicitly());

            _trayIcon = new WinForms.NotifyIcon
            {
                Icon = icon ?? Drawing.SystemIcons.Shield,
                Text = "PhoneKey — Your Phone. Your Key.",
                ContextMenuStrip = menu,
                Visible = true
            };

            _trayIcon.DoubleClick += (_, _) => RestoreAndNavigate("Dashboard");
            _viewModel.PropertyChanged += (_, args) =>
            {
                if (args.PropertyName == nameof(MainViewModel.TrayConnectionSummary))
                {
                    UpdateTrayStatusText();
                }
            };
        }
        catch
        {
            // Tray initialization failures must never prevent the desktop app from opening.
        }
    }

    private void UpdateTrayStatusText()
    {
        if (_trayStatusItem is not null)
        {
            _trayStatusItem.Text = $"Status: {_viewModel.TrayConnectionSummary}";
        }
    }

    private void RestoreAndNavigate(string pageKey)
    {
        Dispatcher.Invoke(() =>
        {
            Show();
            WindowState = WindowState.Normal;
            Activate();
            _viewModel.NavigateTo(pageKey);
        });
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        if (WindowState == WindowState.Minimized && _viewModel.MinimizeToSystemTrayCached)
        {
            Hide();
        }
    }

    private void OnWindowClosing(object? sender, CancelEventArgs e)
    {
        if (_isExplicitExit)
        {
            DisposeTrayIcon();
            return;
        }

        // Respect cached MinimizeToSystemTray preference without blocking the WPF UI thread
        if (_viewModel.MinimizeToSystemTrayCached && _trayIcon is not null)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        DisposeTrayIcon();
    }

    public async void ExitApplicationExplicitly()
    {
        _isExplicitExit = true;
        DisposeTrayIcon();
        await _viewModel.ShutdownAsync();
        _viewModel.Dispose();
        System.Windows.Application.Current.Shutdown();
    }

    private void DisposeTrayIcon()
    {
        if (_trayIcon is not null)
        {
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            _trayIcon = null;
        }
    }

    private void EnableWindowsDarkTitleBar()
    {
        try
        {
            var hwnd = new WindowInteropHelper(this).Handle;
            if (hwnd != IntPtr.Zero)
            {
                int darkMode = 1;
                _ = DwmSetWindowAttribute(hwnd, DwmwaUseImmersiveDarkMode, ref darkMode, sizeof(int));
            }
        }
        catch
        {
            // Optional Windows 11 DWM cosmetic enhancement.
        }
    }
}
