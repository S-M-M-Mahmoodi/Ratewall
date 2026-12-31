using System.ComponentModel;
using System.Windows;
using Ratewall.App.Services;
using Ratewall.App.ViewModels;
using Ratewall.App.Views;
using Ratewall.Core.Firewall;
using Ratewall.Core.Storage.Models;

namespace Ratewall.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _vm;
    private bool _allowRealClose;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();

        var workArea = SystemParameters.WorkArea;
        if (workArea.Width > 0 && workArea.Height > 0)
        {
            MinWidth = Math.Min(MinWidth, Math.Max(640, workArea.Width - 32));
            MinHeight = Math.Min(MinHeight, Math.Max(480, workArea.Height - 32));
            Width = Math.Min(Width, Math.Max(MinWidth, workArea.Width - 32));
            Height = Math.Min(Height, Math.Max(MinHeight, workArea.Height - 32));
        }

        _vm = viewModel;
        DataContext = viewModel;
        Icon = BrandIconGenerator.CreateWindowIcon();

        _vm.ConfirmBlockIpCallback = (ip, rdns, risk) =>
        {
            var dlg = new ConfirmBlockIpDialog(ip, rdns, risk, _vm.OperatingMode) { Owner = this };
            return dlg.ShowDialog() == true;
        };

        _vm.SaveExportPathCallback = (defaultFileName, filter) =>
        {
            var dialog = new Microsoft.Win32.SaveFileDialog
            {
                FileName = defaultFileName,
                Filter = filter,
                OverwritePrompt = true,
                Title = "Export Ratewall Data"
            };
            return dialog.ShowDialog(this) == true ? dialog.FileName : null;
        };

        _vm.ConfirmActiveModeCallback = mode =>
        {
            var msg = mode == Core.Engine.EngineOperatingMode.NetshFirewall
                ? "Enable Windows Firewall Mode (HNetCfg.FwPolicy2 COM)?\n\n• Only rules prefixed with 'Ratewall_' will be managed.\n• Windows Default Outbound Policy is NEVER modified.\n• Requires Administrator privileges.\n• You can click 'Cleanup / Restore' anytime."
                : "Enable WinDivert Active Filter + Shaper Mode?\n\n• Dynamically loads optional WinDivert.dll / WinDivert64.sys beside Ratewall.exe.\n• Uses FLOW/SOCKET PID mapping, scheduled non-blocking delay queue, checksum recalculation, and a Fail-Open watchdog.\n• Requires Administrator privileges.\n• Press Cancel to stay safely in Monitoring / Dry-Run mode.";
            return MessageBox.Show(this, msg, $"Confirm {Core.Engine.EngineOperatingModeExtensions.ToDisplayBadge(mode)}", MessageBoxButton.OKCancel, MessageBoxImage.Warning) == MessageBoxResult.OK;
        };

        Loaded += (_, _) => ThemeManager.ApplyTitleBarTheme(this, _vm.IsDarkTheme);
        IsVisibleChanged += (_, _) => _vm.IsWindowVisible = IsVisible && WindowState != WindowState.Minimized;
        StateChanged += (_, _) => _vm.IsWindowVisible = IsVisible && WindowState != WindowState.Minimized;
    }

    public void PrepareForExplicitExit() => _allowRealClose = true;

    public void RestoreFromTray()
    {
        Show();
        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Activate();
        Focus();
        _vm.IsWindowVisible = true;
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!_allowRealClose && _vm.MinimizeToTrayOnClose)
        {
            e.Cancel = true;
            Hide();
            _vm.IsWindowVisible = false;
            return;
        }

        base.OnClosing(e);
    }

    private void OnAppsGridMouseEnter(object sender, System.Windows.Input.MouseEventArgs e) =>
        _vm.IsAppsPointerOver = true;

    private void OnAppsGridMouseLeave(object sender, System.Windows.Input.MouseEventArgs e) =>
        _vm.IsAppsPointerOver = false;

    private void OnDashboardAppsGridMouseEnter(object sender, System.Windows.Input.MouseEventArgs e) =>
        _vm.IsDashboardAppsPointerOver = true;

    private void OnDashboardAppsGridMouseLeave(object sender, System.Windows.Input.MouseEventArgs e) =>
        _vm.IsDashboardAppsPointerOver = false;

    private void OnConnectionsGridMouseEnter(object sender, System.Windows.Input.MouseEventArgs e) =>
        _vm.IsConnectionsPointerOver = true;

    private void OnConnectionsGridMouseLeave(object sender, System.Windows.Input.MouseEventArgs e) =>
        _vm.IsConnectionsPointerOver = false;

    private void OnAppAllowClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AppRowViewModel row)
        {
            _vm.UpdateAppPolicy(row, action: AppDefaultAction.Allow);
        }
    }

    private void OnAppBlockClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AppRowViewModel row)
        {
            _vm.UpdateAppPolicy(row, action: AppDefaultAction.Block);
        }
    }

    private void OnAppCapDownloadClick(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement el &&
            el.DataContext is AppRowViewModel row &&
            el.Tag is string raw &&
            long.TryParse(raw, out var bps))
        {
            _vm.UpdateAppPolicy(row, downloadLimitBps: bps);
        }
    }

    private void OnNumericInputLostFocus(object sender, RoutedEventArgs e) =>
        _vm.NormalizeNumericInputs();

    private void OnAppCapCustomClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AppRowViewModel row)
        {
            _vm.NormalizeNumericInputs();
            _vm.UpdateAppPolicy(row, downloadLimitBps: _vm.CustomSpeedKbPerSec * 1024L);
        }
    }

    private void OnAppCapUploadCustomClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AppRowViewModel row)
        {
            _vm.NormalizeNumericInputs();
            _vm.UpdateAppPolicy(row, uploadLimitBps: _vm.CustomUploadSpeedKbPerSec * 1024L);
        }
    }

    private void OnAppClearCapsClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AppRowViewModel row)
        {
            _vm.UpdateAppPolicy(row, downloadLimitBps: 0, uploadLimitBps: 0);
        }
    }

    private void OnAppTogglePriorityClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AppRowViewModel row)
        {
            _vm.UpdateAppPolicy(row, isPriority: !row.IsPriority);
        }
    }

    private void OnAppToggleDistractionClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AppRowViewModel row)
        {
            _vm.UpdateAppPolicy(row, isDistraction: !row.IsDistraction);
        }
    }

    private void OnAskAllowPermanentClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AskPromptRowViewModel row)
        {
            _vm.ResolveAskPrompt(row, AskResolution.AllowPermanent);
        }
    }

    private void OnAskAllowSessionClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AskPromptRowViewModel row)
        {
            _vm.ResolveAskPrompt(row, AskResolution.AllowSessionOnly);
        }
    }

    private void OnAskBlockPermanentClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AskPromptRowViewModel row)
        {
            _vm.ResolveAskPrompt(row, AskResolution.BlockPermanent);
        }
    }

    private void OnAskBlockSessionClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is AskPromptRowViewModel row)
        {
            _vm.ResolveAskPrompt(row, AskResolution.BlockSessionOnly);
        }
    }

    private void OnConnBlockIpClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is ConnectionRowViewModel row)
        {
            _vm.QuickBlockIp(row);
        }
    }

    private void OnConnBlockAppClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is ConnectionRowViewModel row)
        {
            _vm.QuickBlockApp(row);
        }
    }

    private void OnConnCopyClick(object sender, RoutedEventArgs e)
    {
        if ((sender as FrameworkElement)?.DataContext is ConnectionRowViewModel row)
        {
            _vm.CopyConnectionDetails(row);
        }
    }

    private void OnBrowseFirewallRuleAppClick(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Select Application Executable",
            Filter = "Executable Files (*.exe)|*.exe|All Files (*.*)|*.*",
            CheckFileExists = true
        };

        if (dialog.ShowDialog(this) == true)
        {
            _vm.NewRuleAppPath = dialog.FileName;
        }
    }
}
