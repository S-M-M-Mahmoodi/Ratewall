using Ratewall.Core.Engine;

namespace Ratewall.App.Services;

public sealed class TrayIconManager : IDisposable
{
    private readonly System.Drawing.Icon _icon;
    private readonly System.Windows.Forms.ContextMenuStrip _menu;
    private readonly System.Windows.Forms.NotifyIcon _notifyIcon;
    private bool _disposed;

    public TrayIconManager(
        Action onOpen,
        Action<EngineOperatingMode> onSetMode,
        Action onToggleTheme,
        Action onQuit,
        Action? onToggleMiniWidget = null)
    {
        _icon = BrandIconGenerator.CreateTrayIcon(32);
        _menu = new System.Windows.Forms.ContextMenuStrip();

        _menu.Items.Add("Open Ratewall", null, (_, _) => onOpen());
        if (onToggleMiniWidget is not null)
        {
            _menu.Items.Add("Toggle Mini Speed Widget", null, (_, _) => onToggleMiniWidget());
        }

        _menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        _menu.Items.Add("Mode: Monitoring Only", null, (_, _) => onSetMode(EngineOperatingMode.MonitoringOnly));
        _menu.Items.Add("Mode: Dry-Run Simulation", null, (_, _) => onSetMode(EngineOperatingMode.DryRun));
        _menu.Items.Add("Toggle Dark / Light Theme", null, (_, _) => onToggleTheme());
        _menu.Items.Add(new System.Windows.Forms.ToolStripSeparator());
        _menu.Items.Add("Quit / Exit Ratewall", null, (_, _) => onQuit());

        _notifyIcon = new System.Windows.Forms.NotifyIcon
        {
            Icon = _icon,
            Text = "Ratewall — Safe Monitoring",
            ContextMenuStrip = _menu,
            Visible = true
        };

        _notifyIcon.DoubleClick += (_, _) => onOpen();
    }

    public void UpdateTooltip(string modeBadge)
    {
        if (_disposed)
        {
            return;
        }

        var text = $"Ratewall — {modeBadge}";
        _notifyIcon.Text = text.Length <= 63 ? text : text[..63];
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            // Explicitly hide before dispose so Windows Explorer removes the icon immediately (no ghost icon).
            _notifyIcon.Visible = false;
            _notifyIcon.ContextMenuStrip = null;
            _notifyIcon.Dispose();
        }
        finally
        {
            _menu.Dispose();
            _icon.Dispose();
        }
    }
}
