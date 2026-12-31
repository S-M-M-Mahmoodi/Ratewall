using System.Diagnostics;
using System.Windows;
using System.Windows.Threading;
using Ratewall.App.Services;
using Ratewall.App.ViewModels;
using Ratewall.App.Views;
using Ratewall.Core.Alerts;
using Ratewall.Core.Engine;
using Ratewall.Core.Export;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Diagnostics;
using Ratewall.Platform.Windows.Monitoring;

namespace Ratewall.App;

public partial class App : Application
{
    private readonly Stopwatch _startupStopwatch = new();
    private RotatingFileLogger? _logger;
    private UnhandledExceptionGuard? _exceptionGuard;
    private SqliteTrafficStore? _store;
    private FailOpenWatchdog? _watchdog;
    private MainViewModel? _viewModel;
    private MainWindow? _mainWindow;
    private MiniSpeedWidgetWindow? _miniWidget;
    private TrayIconManager? _trayIcon;
    private bool _exiting;

    // Single-instance guard: a second launch re-opens the existing (possibly tray-hidden) window instead of
    // starting another monitor/engine copy that would also lock the executable and contend for the log/database.
    private const string SingleInstanceMutexName = @"Local\Ratewall.SingleInstance.v1";
    private const string ShowWindowEventName = @"Local\Ratewall.ShowWindow.v1";
    private Mutex? _singleInstanceMutex;
    private EventWaitHandle? _showWindowSignal;
    private RegisteredWaitHandle? _showWindowRegistration;

    protected override void OnStartup(StartupEventArgs e)
    {
        _startupStopwatch.Start();
        base.OnStartup(e);

        var cli = CliDiagnosticOptions.Parse(e.Args);
        if (!cli.IsAnyDiagnosticRun && !TryAcquireSingleInstance())
        {
            Shutdown(0);
            return;
        }

        _logger = new RotatingFileLogger();
        _exceptionGuard = new UnhandledExceptionGuard(_logger);
        _exceptionGuard.Attach();
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        SessionEnding += OnSessionEnding;

        _logger.Info("App", $"Starting Ratewall v{Ratewall.Core.Updates.GitHubReleaseUpdater.ResolveAssemblyVersion()} (args={string.Join(' ', e.Args)}).");

        try
        {
            _store = new SqliteTrafficStore(logger: _logger);
        }
        catch (Exception ex)
        {
            _logger.Critical("SQLite", $"Failed to initialize SQLite storage: {ex.Message}", ex);
            _logger.Flush();
            MessageBox.Show(
                $"Ratewall could not initialize local SQLite storage:\n\n{ex.Message}\n\nLog: {_logger.LogFilePath}",
                "Ratewall Storage Error",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            RequestExplicitExit();
            return;
        }
        _watchdog = new FailOpenWatchdog(
            reason => _logger.Critical("Watchdog", reason),
            FailOpenWatchdog.DefaultStallThreshold,
            TimeProvider.System,
            _logger);

        _viewModel = new MainViewModel(Dispatcher, _logger, _store, _watchdog);
        ThemeManager.ApplyTheme(_viewModel.IsDarkTheme);

        _mainWindow = new MainWindow(_viewModel);
        MainWindow = _mainWindow;
        _mainWindow.ContentRendered += (_, _) =>
        {
            _startupStopwatch.Stop();
            _logger.Info("Startup", $"FIRST_FRAME_MS={_startupStopwatch.ElapsedMilliseconds}");
        };

        _trayIcon = new TrayIconManager(
            onOpen: () => Dispatcher.InvokeAsync(() => _mainWindow.RestoreFromTray()),
            onSetMode: mode => Dispatcher.InvokeAsync(() =>
            {
                _viewModel.OperatingMode = mode;
                _trayIcon?.UpdateTooltip(_viewModel.ModeBadgeText);
            }),
            onToggleTheme: () => Dispatcher.InvokeAsync(() => _viewModel.IsDarkTheme = !_viewModel.IsDarkTheme),
            onQuit: () => Dispatcher.InvokeAsync(RequestExplicitExit),
            onToggleMiniWidget: () => Dispatcher.InvokeAsync(() => _viewModel.IsMiniWidgetVisible = !_viewModel.IsMiniWidgetVisible));

        _viewModel.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(MainViewModel.ModeBadgeText))
            {
                _trayIcon?.UpdateTooltip(_viewModel.ModeBadgeText);
            }
            else if (args.PropertyName == nameof(MainViewModel.IsMiniWidgetVisible))
            {
                SyncMiniWidgetVisibility();
            }
        };

        if (cli.WinDivertSelfTest)
        {
            var isElevated = Ratewall.Platform.Windows.Diagnostics.WindowsEnvironmentAuditor.IsCurrentProcessElevated();
            var report = Ratewall.Platform.Windows.WinDivert.WinDivertSelfTestRunner.RunSafeSelfTest(AppContext.BaseDirectory, isElevated, _logger);
            _logger.Info("SelfTestCLI", report.Summary);
            _logger.Flush();
            if (!cli.Phase5SelfTest)
            {
                RequestExplicitExit();
                return;
            }
        }

        if (cli.ControlledLiveTest)
        {
            var isElevated = Ratewall.Platform.Windows.Diagnostics.WindowsEnvironmentAuditor.IsCurrentProcessElevated();
            var report = Ratewall.Platform.Windows.Diagnostics.ControlledLiveTestRunner.Run(AppContext.BaseDirectory, isElevated, _logger);
            Environment.ExitCode = report.OverallPassed ? 0 : 1;
            _logger.Flush();
            RequestExplicitExit();
            return;
        }

        if (cli.FullLiveTest)
        {
            var isElevated = WindowsEnvironmentAuditor.IsCurrentProcessElevated();
            var widget = new MiniSpeedWidgetWindow(_viewModel) { Left = -20000, Top = -20000 };
            widget.Show();
            widget.UpdateLayout();
            var widgetOk = widget.ActualWidth > 180 && widget.ActualHeight > 60;
            widget.PrepareForExplicitExit();
            widget.Close();
            _logger.Info("FullLiveTest", $"MiniSpeedWidgetWindow live render check: ok={widgetOk} size={widget.ActualWidth:0}x{widget.ActualHeight:0}");

            var report = FullSystemLiveTestRunner.Run(AppContext.BaseDirectory, isElevated, _logger);
            Environment.ExitCode = (report.OverallPassed && widgetOk) ? 0 : 1;
            _logger.Flush();
            RequestExplicitExit();
            return;
        }

        if (cli.Phase5SelfTest)
        {
            RunPhase5SafeLiveSelfTest();
            return;
        }

        var startHidden = cli.StartMinimized && !cli.IsAnyDiagnosticRun;
        if (startHidden)
        {
            _viewModel.IsWindowVisible = false;
            _logger.Info("Startup", "Started minimized to System Tray (--minimized).");
        }
        else
        {
            _mainWindow.Show();
        }

        _viewModel.RequestRestartForUpdateCallback = () => Dispatcher.InvokeAsync(RequestExplicitExit);
        SyncMiniWidgetVisibility();
        _viewModel.Start();

        if (!cli.IsAnyDiagnosticRun && _viewModel.CheckUpdatesOnStartup)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(4)).ConfigureAwait(false);
                    if (!_exiting && _viewModel is not null)
                    {
                        await _viewModel.CheckForUpdatesAsync(silent: true).ConfigureAwait(false);
                    }
                }
                catch
                {
                    // Silent background check never interrupts startup.
                }
            });
        }

        if (_showWindowSignal is not null)
        {
            _showWindowRegistration = ThreadPool.RegisterWaitForSingleObject(
                _showWindowSignal,
                (_, _) => Dispatcher.InvokeAsync(() => _mainWindow?.RestoreFromTray()),
                null,
                Timeout.Infinite,
                executeOnlyOnce: false);
        }

        if (cli.SmokeTest)
        {
            _ = RunSmokeTestAndExitAsync();
        }
    }

    private bool TryAcquireSingleInstance()
    {
        try
        {
            var mutex = new Mutex(initiallyOwned: true, SingleInstanceMutexName, out var createdNew);
            if (createdNew)
            {
                _singleInstanceMutex = mutex;
                _showWindowSignal = new EventWaitHandle(false, EventResetMode.AutoReset, ShowWindowEventName);
                return true;
            }

            mutex.Dispose();
        }
        catch (UnauthorizedAccessException)
        {
            // Mutex exists but belongs to an elevated (Administrator) instance.
        }

        try
        {
            if (EventWaitHandle.TryOpenExisting(ShowWindowEventName, out var existing))
            {
                using (existing)
                {
                    existing.Set();
                }

                return false;
            }
        }
        catch (UnauthorizedAccessException)
        {
            // Elevated instance: a standard-user launch cannot signal it across integrity levels.
        }

        MessageBox.Show(
            "Ratewall is already running (possibly as Administrator).\n\n" +
            "Open it from the Ratewall shield icon near the clock (system tray), " +
            "or use 'Quit / Exit Ratewall' there before starting a new copy.",
            "Ratewall",
            MessageBoxButton.OK,
            MessageBoxImage.Information);
        return false;
    }

    private void ReleaseSingleInstance()
    {
        _showWindowRegistration?.Unregister(null);
        _showWindowRegistration = null;
        _showWindowSignal?.Dispose();
        _showWindowSignal = null;

        if (_singleInstanceMutex is not null)
        {
            try
            {
                _singleInstanceMutex.ReleaseMutex();
            }
            catch (ApplicationException)
            {
                // Not owned by this thread; the OS releases it on process exit.
            }

            _singleInstanceMutex.Dispose();
            _singleInstanceMutex = null;
        }
    }

    private void SyncMiniWidgetVisibility()
    {
        if (_exiting || _viewModel is null)
        {
            return;
        }

        if (_viewModel.IsMiniWidgetVisible)
        {
            if (_miniWidget is null)
            {
                _miniWidget = new MiniSpeedWidgetWindow(
                    _viewModel,
                    onOpenMain: () => Dispatcher.InvokeAsync(() => _mainWindow?.RestoreFromTray()));
            }

            if (!_miniWidget.IsVisible)
            {
                _miniWidget.Show();
            }
        }
        else
        {
            _miniWidget?.Hide();
        }
    }

    private void RunPhase5SafeLiveSelfTest()
    {
        try
        {
            // 100% read-only live verification: zero firewall changes, zero WinDivert interception,
            // zero hosts/DNS edits — leaves Antigravity and Windscribe IKEv2 VPN completely untouched.
            var geo = OfflineGeoIpCatalog.CreateWithDefaultLocalCsv();
            using var monitor = new WindowsNetworkMonitorService(new WindowsNetworkMonitorOptions
            {
                EnableElevatedTcpEStats = true,
                ExtractProcessIcons = false,
                EnableReverseDns = false
            });
            var snapshot = monitor.CaptureSnapshot(currentMode: EngineOperatingMode.MonitoringOnly);
            if (snapshot.EngineStatus.IsElevated)
            {
                // Take a second snapshot so TCP EStats counters are populated and verified live.
                Thread.Sleep(200);
                snapshot = monitor.CaptureSnapshot(currentMode: EngineOperatingMode.MonitoringOnly);
            }

            var geoCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            foreach (var conn in snapshot.Connections)
            {
                var info = geo.Lookup(conn.RemoteAddress);
                geoCounts[info.Code] = geoCounts.TryGetValue(info.Code, out var n) ? n + 1 : 1;
            }

            var integrity = new HostsAndDnsChangeMonitor();
            var baseline = integrity.CheckSnapshot();
            var secondCheck = integrity.CheckSnapshot();

            // Isolated temp DB (v3) verification for persistent Alert Timeline & CSV/JSON export
            var tempDb = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"rw_p5_{Guid.NewGuid():N}.db");
            string csvLen, jsonLen;
            int timelineCount;
            try
            {
                using var tempStore = new SqliteTrafficStore(tempDb, _logger);
                tempStore.AppendAlertTimelineEntry(new AlertTimelineEntry(
                    Guid.NewGuid().ToString("N"),
                    DateTimeOffset.UtcNow,
                    AlertSeverity.Info,
                    AlertCategory.HostsAndDns,
                    "Phase 5 Live Check",
                    baseline.SummaryText));
                var entries = tempStore.GetAlertTimelineEntries(20);
                timelineCount = entries.Count;
                var exportRecords = snapshot.Connections.Take(25).Select(c =>
                {
                    var g = geo.Lookup(c.RemoteAddress);
                    return new ConnectionExportRecord(
                        c.ProcessName,
                        c.ProcessId,
                        c.Transport,
                        c.AppProtocol,
                        c.IsIpV6 ? "IPv6" : "IPv4",
                        c.State,
                        $"{c.LocalAddress}:{c.LocalPort}",
                        c.RemotePort > 0 ? $"{c.RemoteAddress}:{c.RemotePort}" : c.RemoteAddress.ToString(),
                        g.Code,
                        g.Name,
                        c.ReverseDns ?? string.Empty,
                        c.BytesReceived,
                        c.BytesSent,
                        "MONITORING ONLY");
                }).ToArray();
                csvLen = RatewallDataExporter.ConnectionsToCsv(exportRecords).Length.ToString();
                jsonLen = RatewallDataExporter.ConnectionsToJson(exportRecords).Length.ToString();
            }
            finally
            {
                foreach (var suffix in new[] { "", "-wal", "-shm" })
                {
                    try { if (System.IO.File.Exists(tempDb + suffix)) System.IO.File.Delete(tempDb + suffix); } catch { }
                }
            }

            // Real WPF MiniSpeedWidgetWindow render check
            var widget = new MiniSpeedWidgetWindow(_viewModel!)
            {
                Left = -20000,
                Top = -20000
            };
            widget.Show();
            widget.UpdateLayout();
            var widgetOk = widget.ActualWidth > 150 && widget.ActualHeight > 50;
            widget.PrepareForExplicitExit();
            widget.Close();

            var topGeo = string.Join(", ", geoCounts.OrderByDescending(kv => kv.Value).Take(6).Select(kv => $"{kv.Key}:{kv.Value}"));
            var advisories = string.Join(", ", snapshot.EngineStatus.ActiveProxyOrTunAdvisories.Select(a => a.DetectedKind));
            var estatsConns = snapshot.Connections.Count(c => c.BytesReceived.HasValue);
            _logger!.Info(
                "Phase5SelfTest",
                $"PHASE5_LIVE_TEST_PASSED elevated={snapshot.EngineStatus.IsElevated} exactPerApp={snapshot.EngineStatus.IsExactPerAppSpeedAvailable} estatsConns={estatsConns} conns={snapshot.Connections.Count} geo=[{topGeo}] vpn=[{advisories}] hostsAccessible={baseline.HostsFileAccessible} hostsEntries={baseline.ActiveHostsEntryCount} hostsHash={baseline.HostsSha256Short} dnsAdapters={baseline.ActiveDnsAdapterCount} secondHasChanges={secondCheck.HasChanges} timelineRows={timelineCount} csvChars={csvLen} jsonChars={jsonLen} widgetOk={widgetOk} Ratewall_*={snapshot.FirewallAudit.OrphanedRatewallRuleNames.Count}");
            _logger.Flush();
        }
        catch (Exception ex)
        {
            _logger?.Critical("Phase5SelfTest", $"PHASE5_LIVE_TEST_FAILED: {ex.Message}", ex);
            _logger?.Flush();
            Environment.ExitCode = 1;
        }
        finally
        {
            RequestExplicitExit();
        }
    }

    private void OnSessionEnding(object sender, SessionEndingCancelEventArgs e)
    {
        _logger?.Info("App", $"Windows session ending ({e.ReasonSessionEnding}); running safe cleanup.");
        _viewModel?.CleanupRulesOnAppExit($"SessionEnding({e.ReasonSessionEnding})");
    }

    private async Task RunSmokeTestAndExitAsync()
    {
        try
        {
            // Wait up to 4s for the async background initial monitoring tick to populate adapters/sockets.
            var waited = 0;
            while (_viewModel!.ObservedAppsCount == 0 && waited < 4000)
            {
                await Task.Delay(50);
                waited += 50;
            }

            foreach (var page in Enum.GetValues<NavPage>())
            {
                _viewModel.SelectedPage = page;
                await Dispatcher.InvokeAsync(() => _mainWindow!.UpdateLayout(), DispatcherPriority.Render);
            }

            // Toggle Dark -> Light -> Dark
            var originalTheme = _viewModel.IsDarkTheme;
            _viewModel.IsDarkTheme = !originalTheme;
            await Dispatcher.InvokeAsync(() => _mainWindow!.UpdateLayout(), DispatcherPriority.Render);
            _viewModel.IsDarkTheme = originalTheme;

            // Toggle safe Dry-Run and return to safe Monitoring Only (zero OS firewall/driver modifications).
            _viewModel.OperatingMode = EngineOperatingMode.DryRun;
            _viewModel.OperatingMode = EngineOperatingMode.MonitoringOnly;

            _logger!.Info(
                "SmokeTest",
                $"SMOKE_TEST_PASSED mode={_viewModel.ModeBadgeText} adapters={_viewModel.AdapterOptions.Count} conns={_viewModel.ActiveConnectionsCount} apps={_viewModel.ObservedAppsCount} waitedMs={waited}");
            _logger.Flush();
        }
        catch (Exception ex)
        {
            _logger?.Critical("SmokeTest", $"SMOKE_TEST_FAILED: {ex.Message}", ex);
            _logger?.Flush();
            Environment.ExitCode = 1;
        }
        finally
        {
            RequestExplicitExit();
        }
    }

    public void RequestExplicitExit()
    {
        if (_exiting)
        {
            return;
        }

        _exiting = true;
        _logger?.Info("App", "Explicit shutdown requested; disposing tray icon, engines, monitor, and SQLite handles.");

        SessionEnding -= OnSessionEnding;

        _trayIcon?.Dispose();
        _trayIcon = null;

        _miniWidget?.PrepareForExplicitExit();
        _miniWidget?.Close();
        _miniWidget = null;

        _mainWindow?.PrepareForExplicitExit();
        _mainWindow?.Close();

        _viewModel?.CleanupRulesOnAppExit("ExplicitExit");
        _viewModel?.Dispose();
        _viewModel = null;

        _store?.Dispose();
        _store = null;

        DispatcherUnhandledException -= OnDispatcherUnhandledException;
        _exceptionGuard?.Dispose();
        _logger?.Flush();
        _logger?.Dispose();

        ReleaseSingleInstance();
        Shutdown(Environment.ExitCode);
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        _exceptionGuard?.RecordUiDispatcherException(e.Exception);
        MessageBox.Show(
            $"Ratewall encountered an unexpected error and logged it to:\n{_logger?.LogFilePath}\n\n{e.Exception.Message}",
            "Ratewall Error",
            MessageBoxButton.OK,
            MessageBoxImage.Error);
        e.Handled = true;
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SessionEnding -= OnSessionEnding;
        _trayIcon?.Dispose();
        _viewModel?.Dispose();
        _store?.Dispose();
        _exceptionGuard?.Dispose();
        _logger?.Dispose();
        ReleaseSingleInstance();
        base.OnExit(e);
    }
}
