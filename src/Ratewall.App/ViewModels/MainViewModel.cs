using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Threading;
using Ratewall.App.Controls;
using Ratewall.App.Models;
using Ratewall.App.Services;
using Ratewall.Core.Alerts;
using Ratewall.Core.Engine;
using Ratewall.Core.Export;
using Ratewall.Core.Firewall;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Quotas;
using Ratewall.Core.Shaping;
using Ratewall.Core.Simulation;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;
using Ratewall.Core.Updates;
using Ratewall.Platform.Windows.Adapters;
using Ratewall.Platform.Windows.Diagnostics;
using Ratewall.Platform.Windows.Firewall;
using Ratewall.Platform.Windows.Monitoring;
using Ratewall.Platform.Windows.Processes;
using Ratewall.Platform.Windows.WinDivert;

namespace Ratewall.App.ViewModels;

public sealed class MainViewModel : ObservableObject, IDisposable
{
    private static readonly IReadOnlyList<SpeedPresetOption> s_speedPresets =
    [
        new("Unlimited", SpeedLimitPresets.Unlimited),
        new("100 KB/s", SpeedLimitPresets.Kb100),
        new("500 KB/s", SpeedLimitPresets.Kb500),
        new("1 MB/s", SpeedLimitPresets.Mb1),
        new("5 MB/s", SpeedLimitPresets.Mb5)
    ];

    private static readonly IReadOnlyList<string> s_protocolFilters = ["All", "TCP", "UDP", "TLS", "QUIC", "DNS", "HTTP"];
    private static readonly IReadOnlyList<string> s_stateFilters = ["All", "ESTABLISHED", "LISTEN", "TIME_WAIT"];
    private static readonly IReadOnlyList<string> s_connectionSortModes = ["Traffic (Total)", "Download", "Upload", "Process", "State", "Protocol"];
    private static readonly IReadOnlyList<string> s_historyPeriodOptions = ["24 Hours", "7 Days", "30 Days", "90 Days"];
    private static readonly IReadOnlyList<int> s_retentionDayOptions = [7, 30, 90, 365];

    public IReadOnlyList<SpeedPresetOption> SpeedPresets => s_speedPresets;
    public IReadOnlyList<string> ProtocolFilters => s_protocolFilters;
    public IReadOnlyList<string> StateFilters => s_stateFilters;
    public IReadOnlyList<string> ConnectionSortModes => s_connectionSortModes;
    public IReadOnlyList<string> HistoryPeriodOptions => s_historyPeriodOptions;
    public IReadOnlyList<int> RetentionDayOptions => s_retentionDayOptions;

    private readonly Dispatcher _dispatcher;
    private readonly RotatingFileLogger _logger;
    private readonly SqliteTrafficStore _store;
    private readonly Action<Action> _uiPost;
    private readonly Func<bool> _isElevatedFunc;
    private readonly TimeSpan _comResyncDebounce;
    private readonly Dictionary<string, AppPolicy> _policiesCache = new(StringComparer.Ordinal);
    private CancellationTokenSource? _comResyncCts;
    private readonly Lock _comResyncLock = new();

    private readonly WindowsNetworkMonitorService _monitor;
    private readonly WindowsComFirewallBackend _comFirewallBackend;
    private readonly FirewallRuleEngine _firewallEngine;
    private readonly TrafficShaperEngine _shaperEngine;
    private readonly SafetyPolicyGuard _safetyGuard;
    private readonly AskNewAppQueue _askQueue;
    private readonly FailOpenWatchdog _watchdog;
    private readonly TimeProvider _timeProvider;
    private readonly RollingQuotaMonitor _rollingQuotaMonitor;
    private readonly IWindowsStartupManager _startupManager;
    private readonly IGitHubReleaseUpdater _updater;
    private readonly OfflineGeoIpCatalog _geoIp = OfflineGeoIpCatalog.CreateWithDefaultLocalCsv();
    private readonly HostsAndDnsChangeMonitor _hostsDnsMonitor = new();
    private int _integrityTickCounter;
    private WinDivertActiveEngine? _winDivertEngine;
    private DynamicWinDivertNativeApi? _winDivertApi;
    private bool _comFirewallApplied;
    private bool _removeFirewallRulesOnExit = true;
    private readonly BandwidthSeriesBuffer _chartBuffer = new();
    private const int IconCacheMaxCapacity = 512;
    private readonly Dictionary<string, (ImageSource? Icon, LinkedListNode<string> Node)> _iconCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly LinkedList<string> _iconLru = new();
    private readonly Lock _sessionAppTrafficSync = new();
    private readonly Dictionary<string, SessionAppTrafficEntry> _sessionAppTraffic = new(StringComparer.Ordinal);

    private sealed class SessionAppTrafficEntry
    {
        public required string AppKey { get; init; }
        public string ProcessName { get; set; } = string.Empty;
        public string PolicyPath { get; set; } = string.Empty;
        public string DisplayPath { get; set; } = string.Empty;
        public int LastProcessId { get; set; }
        public bool IsProxyOrVpn { get; set; }
        public string ProxyTooltip { get; set; } = string.Empty;
        public byte[]? SmallIconPng { get; set; }
        public long RxBytes { get; set; }
        public long TxBytes { get; set; }
    }

    private readonly CancellationTokenSource _cts = new();
    private Task? _pollTask;
    private NetworkMonitorSnapshot? _latestSnapshot;
    private bool _isWindowVisible = true;
    private bool _disposed;

    // Navigation & Shell
    private NavPage _selectedPage = NavPage.Dashboard;
    private EngineOperatingMode _operatingMode = EngineOperatingMode.MonitoringOnly;
    private bool _isDarkTheme = true;
    private bool _minimizeToTrayOnClose = true;
    private string _statusToast = "Running in safe MONITORING ONLY mode. OS firewall and drivers are untouched.";

    // Dashboard
    private AdapterOption _selectedAdapter = AdapterOption.AllPhysical;
    private ChartRange _selectedRange = ChartRange.OneMinute;
    private BandwidthPoint[] _chartSamples = [];
    private string _currentDownloadText = "0 B/s";
    private string _currentUploadText = "0 B/s";
    private string _peakDownloadText = "0 B/s";
    private string _peakUploadText = "0 B/s";
    private string _sessionDownloadText = "0 B";
    private string _sessionUploadText = "0 B";
    private int _activeConnectionsCount;
    private int _observedAppsCount;
    private string _vpnBannerText = string.Empty;
    private bool _hasVpnBanner;
    private string _elevationSummary = "Standard User (Non-Admin)";
    private string _perAppSpeedBanner = string.Empty;

    // Apps Filters
    private string _appsSearchText = string.Empty;
    private string _appsSortMode = "Connections";
    private long _customSpeedKbPerSec = 250;
    private string _customSpeedKbText = "250";
    private long _customUploadSpeedKbPerSec = 100;
    private string _customUploadSpeedKbText = "100";

    // Connections Filters
    private string _connectionsSearchText = string.Empty;
    private string _selectedProtocolFilter = "All";
    private string _selectedStateFilter = "All";
    private string _connectionsSortMode = "Traffic (Total)";
    private bool _pauseConnections;
    private bool _enableReverseDns;
    private string _connectionsSummaryPrimary = "0 sockets shown";
    private string _connectionsSummaryNote = "Live snapshot of currently open sockets. Closed connections, UDP/QUIC traffic, and VPN/packet headers are included in Session Total, Apps, and History.";
    private bool _startWithWindows;
    private bool _startElevatedWithWindows;
    private bool _startMinimizedToTray;

    // Auto-Update (GitHub Releases)
    private bool _checkUpdatesOnStartup = true;
    private bool _isCheckingUpdates;
    private bool _isInstallingUpdate;
    private bool _hasUpdateAvailable;
    private string? _dismissedUpdateTag;
    private string _updateBannerTitle = string.Empty;
    private string _updateBannerSubtitle = string.Empty;
    private string _updateStatusText = "Ready — click 'Check for Updates' to query GitHub Releases.";
    private string _updateReleaseNotes = string.Empty;
    private string _updateProgressText = string.Empty;
    private string _updateInstallButtonText = "Update Now";
    private UpdateCheckResult? _latestUpdateResult;

    // Firewall State & Editor
    private FirewallProfileKind _activeProfile = FirewallProfileKind.Normal;
    private bool _isPanicMode;
    private bool _askOnNewAppEnabled;
    private bool _askFailClosedOnTimeout;
    private int _askTimeoutSeconds = 20;
    private string _askTimeoutSecondsText = "20";
    private bool _keepDnsInStrictAndPanic = true;
    private bool _exemptLanTraffic = true;
    private int _orphanedRatewallRuleCount;
    private int _externalBlockRuleCount;
    private string _newRuleName = string.Empty;
    private string _newRuleAppPath = string.Empty;
    private string _newRuleCidr = string.Empty;
    private string _newRulePorts = string.Empty;
    private string _newRuleLocalPorts = string.Empty;
    private RuleAction _newRuleAction = RuleAction.Block;
    private TrafficDirection _newRuleDirection = TrafficDirection.Outbound;
    private RuleProtocol _newRuleProtocol = RuleProtocol.Any;
    private NetworkScope _newRuleScope = NetworkScope.InternetOnly;

    // Limiter
    private long _globalDownloadLimitBps;
    private long _globalUploadLimitBps;
    private string _activeLimiterPresetKey = "Unrestricted";
    private string _limiterSummaryText = "No global speed limit active.";

    // History & Quotas
    private string _selectedHistoryPeriod = "7 Days";
    private IReadOnlyList<HistoryBarBucket> _historyBars = [];
    private string _newQuotaName = "Monthly Limit";
    private string _newQuotaAppPath = string.Empty;
    private string? _editingQuotaId;
    private double _newQuotaLimitGb = 50;
    private string _newQuotaLimitGbText = "50";
    private QuotaPeriod _newQuotaPeriod = QuotaPeriod.Monthly;
    private bool _newQuotaAutoBlock;
    private readonly HashSet<string> _warnedQuotaIds = new(StringComparer.Ordinal);
    private readonly HashSet<string> _enforcedExceededQuotaIds = new(StringComparer.Ordinal);

    // Settings & Diagnostics
    private int _retentionDays = 30;
    private int _quotaSoftCheckIntervalMinutes = RollingQuotaMonitor.DefaultSoftCheckIntervalMinutes;
    private string _quotaSoftCheckIntervalMinutesText = RollingQuotaMonitor.DefaultSoftCheckIntervalMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture);
    private long _quotaSoftCheckDeltaMb = RollingQuotaMonitor.DefaultSoftCheckTrafficDeltaMb;
    private string _quotaSoftCheckDeltaMbText = RollingQuotaMonitor.DefaultSoftCheckTrafficDeltaMb.ToString(System.Globalization.CultureInfo.InvariantCulture);
    private string _recentLogsText = string.Empty;
    private string _winDivertMetricsText = "WinDivert engine inactive (safe Monitoring / Dry-Run mode).";
    private string _winDivertSelfTestStatus = "Not run yet. Click 'Run Safe WinDivert Self-Test' to verify [S-02] and [F-05].";
    private bool _hasDatabaseRecoveryWarning;
    private bool _recoveryToastEmitted;
    private bool _isMiniWidgetVisible;
    private string _hostsDnsSummaryText = "Waiting for initial read-only hosts & DNS baseline scan...";
    private bool _hasHostsDnsChanges;
    private string _alertsSearchText = string.Empty;
    private string _selectedAlertCategoryFilter = "All";
    private string _selectedAlertSeverityFilter = "All";

    private static readonly IReadOnlyList<string> s_alertCategoryFilters =
        ["All", "System", "ModeChange", "Firewall", "AskQueue", "Quota", "HostsAndDns", "FailOpen"];
    private static readonly IReadOnlyList<string> s_alertSeverityFilters =
        ["All", "Info", "Warning", "Critical"];

    public IReadOnlyList<string> AlertCategoryFilters => s_alertCategoryFilters;
    public IReadOnlyList<string> AlertSeverityFilters => s_alertSeverityFilters;

    public Func<IPAddress, string?, CdnBlockRisk, bool>? ConfirmBlockIpCallback { get; set; }
    public Action? RequestRestartForUpdateCallback { get; set; }

    public bool CheckUpdatesOnStartup
    {
        get => _checkUpdatesOnStartup;
        set
        {
            if (SetProperty(ref _checkUpdatesOnStartup, value))
            {
                PersistSetting("check_updates_on_startup", value);
            }
        }
    }

    public string CurrentVersionText => $"v{_updater.CurrentVersion}";
    public bool IsCheckingUpdates
    {
        get => _isCheckingUpdates;
        private set
        {
            if (SetProperty(ref _isCheckingUpdates, value))
            {
                RaisePropertyChanged(nameof(CanInstallUpdate));
            }
        }
    }

    public bool IsInstallingUpdate
    {
        get => _isInstallingUpdate;
        private set
        {
            if (SetProperty(ref _isInstallingUpdate, value))
            {
                RaisePropertyChanged(nameof(CanInstallUpdate));
            }
        }
    }

    public bool HasUpdateAvailable
    {
        get => _hasUpdateAvailable;
        private set
        {
            if (SetProperty(ref _hasUpdateAvailable, value))
            {
                RaisePropertyChanged(nameof(ShowUpdateBanner));
                RaisePropertyChanged(nameof(CanInstallUpdate));
            }
        }
    }

    public bool ShowUpdateBanner =>
        _hasUpdateAvailable &&
        !string.IsNullOrWhiteSpace(_latestUpdateResult?.TagName) &&
        !string.Equals(_dismissedUpdateTag, _latestUpdateResult.TagName, StringComparison.OrdinalIgnoreCase);

    public string UpdateBannerTitle { get => _updateBannerTitle; private set => SetProperty(ref _updateBannerTitle, value); }
    public string UpdateBannerSubtitle { get => _updateBannerSubtitle; private set => SetProperty(ref _updateBannerSubtitle, value); }
    public string UpdateStatusText { get => _updateStatusText; private set => SetProperty(ref _updateStatusText, value); }

    public string UpdateReleaseNotes
    {
        get => _updateReleaseNotes;
        private set
        {
            if (SetProperty(ref _updateReleaseNotes, value))
            {
                RaisePropertyChanged(nameof(HasUpdateReleaseNotes));
            }
        }
    }

    public bool HasUpdateReleaseNotes => !string.IsNullOrWhiteSpace(_updateReleaseNotes);

    public string UpdateProgressText
    {
        get => _updateProgressText;
        private set
        {
            if (SetProperty(ref _updateProgressText, value))
            {
                RaisePropertyChanged(nameof(HasUpdateProgress));
            }
        }
    }

    public bool HasUpdateProgress => !string.IsNullOrWhiteSpace(_updateProgressText);
    public string UpdateInstallButtonText { get => _updateInstallButtonText; private set => SetProperty(ref _updateInstallButtonText, value); }
    public bool CanInstallUpdate => _hasUpdateAvailable && !string.IsNullOrWhiteSpace(_latestUpdateResult?.DownloadUrl) && !_isInstallingUpdate && !_isCheckingUpdates;
    public UpdateCheckResult? LatestUpdateResult => _latestUpdateResult;

    public RelayCommand CheckForUpdatesCommand { get; }
    public RelayCommand InstallUpdateCommand { get; }
    public RelayCommand DismissUpdateBannerCommand { get; }
    public RelayCommand OpenReleasePageCommand { get; }
    public RelayCommand OpenUpdateDetailsCommand { get; }

    public Func<EngineOperatingMode, bool>? ConfirmActiveModeCallback { get; set; }
    public Func<string, string, string?>? SaveExportPathCallback { get; set; }
    public Action<string>? StatusMessageCallback { get; set; }

    private static readonly IReadOnlyList<EngineOperatingMode> s_availableModes =
    [
        EngineOperatingMode.MonitoringOnly,
        EngineOperatingMode.DryRun,
        EngineOperatingMode.NetshFirewall,
        EngineOperatingMode.ActiveFilterAndShaper
    ];

    public IReadOnlyList<EngineOperatingMode> AvailableModes => s_availableModes;

    public bool RemoveFirewallRulesOnExit
    {
        get => _removeFirewallRulesOnExit;
        set
        {
            if (SetProperty(ref _removeFirewallRulesOnExit, value))
            {
                PersistSetting("remove_fw_on_exit", value);
            }
        }
    }

    public RotatingFileLogger Logger => _logger;
    public SqliteTrafficStore Store => _store;
    public RollingQuotaMonitor RollingQuotaMonitor => _rollingQuotaMonitor;
    public string LogFilePath => _logger.LogFilePath;
    public string DatabasePath => _store.DatabasePath;

    public ObservableCollection<AdapterOption> AdapterOptions { get; } = [AdapterOption.AllPhysical];
    public ObservableCollection<AppRowViewModel> Apps { get; } = [];
    public ObservableCollection<AppRowViewModel> TopActiveAppsPreview { get; } = [];
    public ObservableCollection<ConnectionRowViewModel> Connections { get; } = [];
    public ObservableCollection<FirewallRuleRowViewModel> FirewallRules { get; } = [];
    public ObservableCollection<ReadOnlyWindowsBlockRuleInfo> ExternalWindowsBlockRules { get; } = [];
    public ObservableCollection<AskPromptRowViewModel> PendingAskPrompts { get; } = [];
    public ObservableCollection<LimiterPresetViewModel> LimiterPresets { get; } = [];
    public ObservableCollection<LimiterAppRowViewModel> LimiterApps { get; } = [];
    public ObservableCollection<TopAppUsageRowViewModel> HistoryTopApps { get; } = [];
    public ObservableCollection<QuotaRowViewModel> Quotas { get; } = [];
    public ObservableCollection<string> RecentAlerts { get; } = [];
    public ObservableCollection<AlertTimelineRowViewModel> AlertTimelineRows { get; } = [];
    public ObservableCollection<string> HostsDnsChangeDetails { get; } = [];

    public NavPage SelectedPage
    {
        get => _selectedPage;
        set
        {
            if (SetProperty(ref _selectedPage, value))
            {
                if (_selectedPage == NavPage.History)
                {
                    RefreshHistory();
                }
                else if (_selectedPage == NavPage.Alerts)
                {
                    RefreshAlertTimeline();
                }
                else if (_selectedPage == NavPage.Settings)
                {
                    RefreshRecentLogs();
                }

                if (_latestSnapshot is not null)
                {
                    ApplySnapshotToUi(_latestSnapshot);
                }
            }
        }
    }

    public EngineOperatingMode OperatingMode
    {
        get => _operatingMode;
        set
        {
            if (_operatingMode == value)
            {
                return;
            }

            if (value is EngineOperatingMode.NetshFirewall or EngineOperatingMode.ActiveFilterAndShaper)
            {
                if (!TryEnterActiveMode(value, out var error))
                {
                    StatusToast = error;
                    RaisePropertyChanged(nameof(OperatingMode));
                    return;
                }
            }
            else
            {
                LeaveActiveModes(removeComRules: _comFirewallApplied);
            }

            if (SetProperty(ref _operatingMode, value))
            {
                RaisePropertyChanged(nameof(ModeBadgeText));
                RaisePropertyChanged(nameof(PanicBadgeText));
                RaisePropertyChanged(nameof(IsDryRunMode));
                RaisePropertyChanged(nameof(ModeExplanationText));
                RaisePropertyChanged(nameof(AppsPolicyStatusHint));
                _logger.Info("Engine", $"Switched operating mode to '{value.ToDisplayBadge()}'.");
                StatusToast = value switch
                {
                    EngineOperatingMode.DryRun => "DRY-RUN Simulation active: Rules and speed limits are simulated locally. Windows Firewall is untouched.",
                    EngineOperatingMode.NetshFirewall => "WINDOWS FIREWALL active via native HNetCfg.FwPolicy2 COM (Ratewall_* rules only; DefaultOutboundPolicy untouched).",
                    EngineOperatingMode.ActiveFilterAndShaper => "ACTIVE FILTER + SHAPER running via WinDivert 2.2 (FLOW + SOCKET + scheduled non-blocking pacer + Watchdog).",
                    _ => "MONITORING ONLY active: Real OS traffic monitoring (read-only). No packets blocked or shaped."
                };
                if (_latestSnapshot is not null)
                {
                    ApplySnapshotToUi(_latestSnapshot);
                }
            }
        }
    }

    public string ModeBadgeText => _operatingMode.ToDisplayBadge();
    public string PanicBadgeText => _operatingMode switch
    {
        EngineOperatingMode.NetshFirewall or EngineOperatingMode.ActiveFilterAndShaper => "PANIC ACTIVE (LIVE)",
        EngineOperatingMode.DryRun => "PANIC ACTIVE (DRY-RUN)",
        _ => "PANIC STAGED (SIM)"
    };
    public bool IsDryRunMode => _operatingMode == EngineOperatingMode.DryRun;
    public string ModeExplanationText => _operatingMode switch
    {
        EngineOperatingMode.DryRun => "DRY-RUN Simulation — Rules & caps evaluate virtually in-memory; Windows Firewall and drivers are untouched.",
        EngineOperatingMode.NetshFirewall => "Windows Firewall COM Mode — Managing Ratewall_* rules only. Default outbound policy is never modified.",
        EngineOperatingMode.ActiveFilterAndShaper => "WinDivert Active Mode — FLOW/SOCKET PID mapping, scheduled Token Bucket delay queue, checksum recalc, Fail-Open watchdog.",
        _ => "Safe Read-Only Mode — Monitoring OS adapters & sockets with zero firewall or driver modifications."
    };

    public string AppsPolicyStatusHint => _operatingMode switch
    {
        EngineOperatingMode.DryRun => "  Actions simulate live in DRY-RUN (Windows Firewall untouched)",
        EngineOperatingMode.NetshFirewall => "  Allow/Block sync to Windows Firewall (Ratewall_*); speed caps need Active Filter + Shaper",
        EngineOperatingMode.ActiveFilterAndShaper => "  Allow/Block and Download/Upload caps enforce live via WinDivert",
        _ => "  Actions save to Policy Store (switch to an active mode to enforce on Windows)"
    };

    public bool IsDarkTheme
    {
        get => _isDarkTheme;
        set
        {
            if (SetProperty(ref _isDarkTheme, value))
            {
                ThemeManager.ApplyTheme(value, Application.Current?.MainWindow);
                PersistSetting("dark_theme", value);
            }
        }
    }

    public bool MinimizeToTrayOnClose
    {
        get => _minimizeToTrayOnClose;
        set
        {
            if (SetProperty(ref _minimizeToTrayOnClose, value))
            {
                PersistSetting("minimize_to_tray", value);
            }
        }
    }

    public bool StartWithWindows
    {
        get => _startWithWindows;
        set
        {
            if (_startWithWindows == value)
            {
                return;
            }

            var exePath = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "Ratewall.exe");
            if (!_startupManager.TrySetEnabled(value, exePath, out var error, _startMinimizedToTray))
            {
                _logger.Warn("Startup", $"Failed to set Start with Windows={value}: {error}");
                StatusToast = $"Could not update Start with Windows: {error}";
                RaisePropertyChanged(nameof(StartWithWindows));
                return;
            }

            _startWithWindows = value;
            RaisePropertyChanged(nameof(StartWithWindows));
            if (value && _startElevatedWithWindows && _isElevatedFunc())
            {
                if (_startupManager.TrySetElevatedTaskEnabled(false, exePath, isElevated: true, out _))
                {
                    _startElevatedWithWindows = false;
                    RaisePropertyChanged(nameof(StartElevatedWithWindows));
                }
            }

            _logger.Info("Startup", $"Start with Windows set to {value} (HKCU Run, minimized={_startMinimizedToTray}).");
            AddAlert(
                value
                    ? "Enabled 'Start with Windows' (launches safely in MONITORING ONLY on sign-in)."
                    : "Disabled 'Start with Windows'.",
                AlertSeverity.Info,
                AlertCategory.System);
            StatusToast = value
                ? "Enabled 'Start with Windows' (launches safely in MONITORING ONLY on sign-in)."
                : "Disabled 'Start with Windows'.";
        }
    }

    public bool StartElevatedWithWindows
    {
        get => _startElevatedWithWindows;
        set
        {
            if (_startElevatedWithWindows == value)
            {
                return;
            }

            var exePath = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "Ratewall.exe");
            if (!_startupManager.TrySetElevatedTaskEnabled(value, exePath, _isElevatedFunc(), out var error, _startMinimizedToTray))
            {
                _logger.Warn("Startup", $"Failed to set StartElevatedWithWindows={value}: {error}");
                StatusToast = $"Could not update Elevated Startup: {error}";
                RaisePropertyChanged(nameof(StartElevatedWithWindows));
                return;
            }

            _startElevatedWithWindows = value;
            RaisePropertyChanged(nameof(StartElevatedWithWindows));

            // Disable standard HKCU Run entry when enabling elevated task so Ratewall never double-launches.
            if (value && _startWithWindows)
            {
                if (_startupManager.TrySetEnabled(false, exePath, out _))
                {
                    _startWithWindows = false;
                    RaisePropertyChanged(nameof(StartWithWindows));
                }
            }

            _logger.Info("Startup", $"StartElevatedWithWindows set to {value} (Task Scheduler '{RegistryWindowsStartupManager.ElevatedTaskName}', minimized={_startMinimizedToTray}).");
            AddAlert(
                value
                    ? "Enabled 'Start Elevated with Windows' via Task Scheduler (launches as Admin in safe MONITORING ONLY without UAC prompt)."
                    : "Disabled 'Start Elevated with Windows' (removed Task Scheduler task).",
                AlertSeverity.Info,
                AlertCategory.System);
            StatusToast = value
                ? "Enabled 'Start Elevated with Windows' via Task Scheduler (launches as Admin in safe MONITORING ONLY without UAC prompt)."
                : "Disabled 'Start Elevated with Windows' (removed Task Scheduler task).";
        }
    }

    public bool StartMinimizedToTray
    {
        get => _startMinimizedToTray;
        set
        {
            if (!SetProperty(ref _startMinimizedToTray, value))
            {
                return;
            }

            PersistSetting("start_minimized_to_tray", value);
            var exePath = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "Ratewall.exe");
            var needsAdminNote = false;

            if (_startWithWindows)
            {
                if (!_startupManager.TrySetEnabled(true, exePath, out var runError, value))
                {
                    _logger.Warn("Startup", $"Failed to update HKCU Run minimized flag={value}: {runError}");
                    StatusToast = $"Saved preference, but could not update Start with Windows entry: {runError}";
                    return;
                }
            }

            if (_startElevatedWithWindows)
            {
                if (_isElevatedFunc())
                {
                    if (!_startupManager.TrySetElevatedTaskEnabled(true, exePath, isElevated: true, out var taskError, value))
                    {
                        _logger.Warn("Startup", $"Failed to update Task Scheduler minimized flag={value}: {taskError}");
                        StatusToast = $"Saved preference, but could not update Elevated Startup task: {taskError}";
                        return;
                    }
                }
                else
                {
                    needsAdminNote = true;
                }
            }

            _logger.Info("Startup", $"StartMinimizedToTray set to {value}.");
            StatusToast = needsAdminNote
                ? "Saved 'Start Minimized to Tray' preference. Run as Administrator once to update the Task Scheduler startup entry."
                : value
                    ? "Windows Startup will launch Ratewall minimized in the System Tray (--minimized)."
                    : "Windows Startup will open the main Ratewall window normally.";
        }
    }

    public bool IsWindowVisible
    {
        get => _isWindowVisible;
        set
        {
            if (SetProperty(ref _isWindowVisible, value) && value && _latestSnapshot is not null)
            {
                ApplySnapshotToUi(_latestSnapshot);
            }
        }
    }

    public string StatusToast
    {
        get => _statusToast;
        set => SetProperty(ref _statusToast, value);
    }

    public AdapterOption SelectedAdapter
    {
        get => _selectedAdapter;
        set
        {
            if (value is not null && SetProperty(ref _selectedAdapter, value))
            {
                _chartBuffer.Clear();
                if (_latestSnapshot is not null)
                {
                    UpdateBandwidthCards(_latestSnapshot);
                    ChartSamples = _chartBuffer.GetSeries(_selectedRange);
                }
            }
        }
    }

    public ChartRange SelectedRange
    {
        get => _selectedRange;
        set
        {
            if (SetProperty(ref _selectedRange, value))
            {
                ChartSamples = _chartBuffer.GetSeries(value);
            }
        }
    }

    public BandwidthPoint[] ChartSamples
    {
        get => _chartSamples;
        private set => SetProperty(ref _chartSamples, value);
    }

    public string CurrentDownloadText { get => _currentDownloadText; private set => SetProperty(ref _currentDownloadText, value); }
    public string CurrentUploadText { get => _currentUploadText; private set => SetProperty(ref _currentUploadText, value); }
    public string PeakDownloadText { get => _peakDownloadText; private set => SetProperty(ref _peakDownloadText, value); }
    public string PeakUploadText { get => _peakUploadText; private set => SetProperty(ref _peakUploadText, value); }
    public string SessionDownloadText { get => _sessionDownloadText; private set => SetProperty(ref _sessionDownloadText, value); }
    public string SessionUploadText { get => _sessionUploadText; private set => SetProperty(ref _sessionUploadText, value); }
    public int ActiveConnectionsCount { get => _activeConnectionsCount; private set => SetProperty(ref _activeConnectionsCount, value); }
    public int ObservedAppsCount { get => _observedAppsCount; private set => SetProperty(ref _observedAppsCount, value); }
    public string VpnBannerText { get => _vpnBannerText; private set => SetProperty(ref _vpnBannerText, value); }
    public bool HasVpnBanner { get => _hasVpnBanner; private set => SetProperty(ref _hasVpnBanner, value); }
    public string ElevationSummary { get => _elevationSummary; private set => SetProperty(ref _elevationSummary, value); }
    public string PerAppSpeedBanner { get => _perAppSpeedBanner; private set => SetProperty(ref _perAppSpeedBanner, value); }

    public string AppsSearchText
    {
        get => _appsSearchText;
        set
        {
            if (SetProperty(ref _appsSearchText, value) && _latestSnapshot is not null)
            {
                RefreshApps(_latestSnapshot, forceReorder: true);
            }
        }
    }

    public string AppsSortMode
    {
        get => _appsSortMode;
        set
        {
            if (SetProperty(ref _appsSortMode, value) && _latestSnapshot is not null)
            {
                RefreshApps(_latestSnapshot, forceReorder: true);
            }
        }
    }

    public bool IsAppsPointerOver { get; set; }
    public bool IsConnectionsPointerOver { get; set; }
    public bool IsDashboardAppsPointerOver { get; set; }

    public long CustomSpeedKbPerSec
    {
        get => _customSpeedKbPerSec;
        set
        {
            var clamped = Math.Max(10, value);
            SetProperty(ref _customSpeedKbPerSec, clamped);
            SetProperty(ref _customSpeedKbText, clamped.ToString(System.Globalization.CultureInfo.InvariantCulture), nameof(CustomSpeedKbText));
        }
    }

    public string CustomSpeedKbText
    {
        get => _customSpeedKbText;
        set
        {
            if (SetProperty(ref _customSpeedKbText, value ?? string.Empty) &&
                long.TryParse((value ?? string.Empty).Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var parsed) &&
                parsed >= 1)
            {
                if (SetProperty(ref _customSpeedKbPerSec, parsed, nameof(CustomSpeedKbPerSec)))
                {
                    // Kept unclamped while typing so e.g. "2" -> "25" -> "250" never snaps to "10".
                }
            }
        }
    }

    public long CustomUploadSpeedKbPerSec
    {
        get => _customUploadSpeedKbPerSec;
        set
        {
            var clamped = Math.Max(10, value);
            SetProperty(ref _customUploadSpeedKbPerSec, clamped);
            SetProperty(ref _customUploadSpeedKbText, clamped.ToString(System.Globalization.CultureInfo.InvariantCulture), nameof(CustomUploadSpeedKbText));
        }
    }

    public string CustomUploadSpeedKbText
    {
        get => _customUploadSpeedKbText;
        set
        {
            if (SetProperty(ref _customUploadSpeedKbText, value ?? string.Empty) &&
                long.TryParse((value ?? string.Empty).Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var parsed) &&
                parsed >= 1)
            {
                SetProperty(ref _customUploadSpeedKbPerSec, parsed, nameof(CustomUploadSpeedKbPerSec));
            }
        }
    }

    public string ConnectionsSearchText
    {
        get => _connectionsSearchText;
        set
        {
            if (SetProperty(ref _connectionsSearchText, value) && _latestSnapshot is not null)
            {
                RefreshConnections(_latestSnapshot, forceReorder: true);
            }
        }
    }

    public string SelectedProtocolFilter
    {
        get => _selectedProtocolFilter;
        set
        {
            if (SetProperty(ref _selectedProtocolFilter, value) && _latestSnapshot is not null)
            {
                RefreshConnections(_latestSnapshot, forceReorder: true);
            }
        }
    }

    public string SelectedStateFilter
    {
        get => _selectedStateFilter;
        set
        {
            if (SetProperty(ref _selectedStateFilter, value) && _latestSnapshot is not null)
            {
                RefreshConnections(_latestSnapshot, forceReorder: true);
            }
        }
    }

    public string ConnectionsSortMode
    {
        get => _connectionsSortMode;
        set
        {
            var effective = s_connectionSortModes.Contains(value) ? value : "Traffic (Total)";
            if (SetProperty(ref _connectionsSortMode, effective))
            {
                PersistSetting("connections_sort_mode", effective);
                if (_latestSnapshot is not null)
                {
                    RefreshConnections(_latestSnapshot, forceReorder: true);
                }
            }
        }
    }

    public bool PauseConnections
    {
        get => _pauseConnections;
        set => SetProperty(ref _pauseConnections, value);
    }

    public string ConnectionsSummaryPrimary
    {
        get => _connectionsSummaryPrimary;
        set => SetProperty(ref _connectionsSummaryPrimary, value);
    }

    public string ConnectionsSummaryNote
    {
        get => _connectionsSummaryNote;
        set => SetProperty(ref _connectionsSummaryNote, value);
    }

    public bool EnableReverseDns
    {
        get => _enableReverseDns;
        set
        {
            if (SetProperty(ref _enableReverseDns, value))
            {
                _monitor.ReverseDns.IsEnabled = value;
                PersistSetting("enable_rdns", value);
            }
        }
    }

    public FirewallProfileKind ActiveProfile
    {
        get => _activeProfile;
        set
        {
            if (SetProperty(ref _activeProfile, value))
            {
                _firewallEngine.SetProfile(value);
                PersistSetting("active_profile", value.ToString());
                if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
                {
                    ScheduleComFirewallResync(immediate: false);
                    StatusToast = $"Firewall profile set to {value} — syncing to Windows Firewall...";
                }
                else
                {
                    StatusToast = $"Firewall profile set to {value} ({ModeBadgeText}).";
                }

                if (_latestSnapshot is not null)
                {
                    RefreshApps(_latestSnapshot);
                }
            }
        }
    }

    public bool IsPanicMode
    {
        get => _isPanicMode;
        private set
        {
            if (SetProperty(ref _isPanicMode, value))
            {
                RaisePropertyChanged(nameof(PanicBadgeText));
            }
        }
    }

    public bool AskOnNewAppEnabled
    {
        get => _askOnNewAppEnabled;
        set
        {
            if (SetProperty(ref _askOnNewAppEnabled, value))
            {
                _firewallEngine.AskOnNewAppEnabled = value;
                PersistSetting("ask_enabled", value);
            }
        }
    }

    public bool AskFailClosedOnTimeout
    {
        get => _askFailClosedOnTimeout;
        set
        {
            if (SetProperty(ref _askFailClosedOnTimeout, value))
            {
                _askQueue.TimeoutFallbackMode = value
                    ? AskTimeoutFallbackMode.TemporarySessionDeny
                    : AskTimeoutFallbackMode.TemporarySessionAllow;
                PersistSetting("ask_fail_closed", value);
                RefreshAskPrompts();
            }
        }
    }

    public int AskTimeoutSeconds
    {
        get => _askTimeoutSeconds;
        set
        {
            var clamped = Math.Clamp(value, 5, 120);
            SetProperty(ref _askTimeoutSecondsText, clamped.ToString(System.Globalization.CultureInfo.InvariantCulture), nameof(AskTimeoutSecondsText));
            if (SetProperty(ref _askTimeoutSeconds, clamped))
            {
                _askQueue.Timeout = TimeSpan.FromSeconds(clamped);
                PersistSetting("ask_timeout_sec", clamped);
            }
        }
    }

    public string AskTimeoutSecondsText
    {
        get => _askTimeoutSecondsText;
        set
        {
            if (SetProperty(ref _askTimeoutSecondsText, value ?? string.Empty) &&
                int.TryParse((value ?? string.Empty).Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var parsed) &&
                parsed is >= 5 and <= 120)
            {
                if (SetProperty(ref _askTimeoutSeconds, parsed, nameof(AskTimeoutSeconds)))
                {
                    _askQueue.Timeout = TimeSpan.FromSeconds(parsed);
                    PersistSetting("ask_timeout_sec", parsed);
                }
            }
        }
    }

    public bool KeepDnsInStrictAndPanic
    {
        get => _keepDnsInStrictAndPanic;
        set
        {
            if (SetProperty(ref _keepDnsInStrictAndPanic, value))
            {
                _safetyGuard.Options.KeepDnsInStrictAndPanic = value;
                PersistSetting("keep_dns", value);
            }
        }
    }

    public bool ExemptLanTraffic
    {
        get => _exemptLanTraffic;
        set
        {
            if (SetProperty(ref _exemptLanTraffic, value))
            {
                _safetyGuard.Options.ExemptLanTraffic = value;
                PersistSetting("exempt_lan", value);
            }
        }
    }

    public int OrphanedRatewallRuleCount { get => _orphanedRatewallRuleCount; private set => SetProperty(ref _orphanedRatewallRuleCount, value); }
    public int ExternalBlockRuleCount { get => _externalBlockRuleCount; private set => SetProperty(ref _externalBlockRuleCount, value); }

    public string NewRuleName { get => _newRuleName; set => SetProperty(ref _newRuleName, value); }
    public string NewRuleAppPath { get => _newRuleAppPath; set => SetProperty(ref _newRuleAppPath, value); }
    public string NewRuleCidr { get => _newRuleCidr; set => SetProperty(ref _newRuleCidr, value); }
    public string NewRulePorts { get => _newRulePorts; set => SetProperty(ref _newRulePorts, value); }
    public string NewRuleLocalPorts { get => _newRuleLocalPorts; set => SetProperty(ref _newRuleLocalPorts, value); }
    public RuleAction NewRuleAction { get => _newRuleAction; set => SetProperty(ref _newRuleAction, value); }
    public TrafficDirection NewRuleDirection { get => _newRuleDirection; set => SetProperty(ref _newRuleDirection, value); }
    public RuleProtocol NewRuleProtocol { get => _newRuleProtocol; set => SetProperty(ref _newRuleProtocol, value); }
    public NetworkScope NewRuleScope { get => _newRuleScope; set => SetProperty(ref _newRuleScope, value); }

    public long GlobalDownloadLimitBps
    {
        get => _globalDownloadLimitBps;
        set
        {
            if (SetProperty(ref _globalDownloadLimitBps, Math.Max(0, value)))
            {
                _shaperEngine.SetGlobalLimits(_globalDownloadLimitBps, _globalUploadLimitBps);
                PersistSetting("global_dl_limit", _globalDownloadLimitBps);
                UpdateLimiterSummary();
            }
        }
    }

    public long GlobalUploadLimitBps
    {
        get => _globalUploadLimitBps;
        set
        {
            if (SetProperty(ref _globalUploadLimitBps, Math.Max(0, value)))
            {
                _shaperEngine.SetGlobalLimits(_globalDownloadLimitBps, _globalUploadLimitBps);
                PersistSetting("global_ul_limit", _globalUploadLimitBps);
                UpdateLimiterSummary();
            }
        }
    }

    public string ActiveLimiterPresetKey { get => _activeLimiterPresetKey; private set => SetProperty(ref _activeLimiterPresetKey, value); }
    public string LimiterSummaryText { get => _limiterSummaryText; private set => SetProperty(ref _limiterSummaryText, value); }

    public string SelectedHistoryPeriod
    {
        get => _selectedHistoryPeriod;
        set
        {
            if (SetProperty(ref _selectedHistoryPeriod, value))
            {
                RefreshHistory();
            }
        }
    }

    public IReadOnlyList<HistoryBarBucket> HistoryBars { get => _historyBars; private set => SetProperty(ref _historyBars, value); }
    public string NewQuotaName { get => _newQuotaName; set => SetProperty(ref _newQuotaName, value); }
    public string NewQuotaAppPath { get => _newQuotaAppPath; set => SetProperty(ref _newQuotaAppPath, value); }
    public double NewQuotaLimitGb
    {
        get => _newQuotaLimitGb;
        set
        {
            var clamped = Math.Max(0.1, value);
            SetProperty(ref _newQuotaLimitGb, clamped);
            SetProperty(ref _newQuotaLimitGbText, clamped.ToString("0.##", System.Globalization.CultureInfo.InvariantCulture), nameof(NewQuotaLimitGbText));
        }
    }

    public string NewQuotaLimitGbText
    {
        get => _newQuotaLimitGbText;
        set
        {
            if (SetProperty(ref _newQuotaLimitGbText, value ?? string.Empty))
            {
                var trimmed = (value ?? string.Empty).Trim();
                if (double.TryParse(trimmed, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var parsed) && parsed > 0)
                {
                    SetProperty(ref _newQuotaLimitGb, parsed, nameof(NewQuotaLimitGb));
                }
                else if (double.TryParse(trimmed, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.CurrentCulture, out var localParsed) && localParsed > 0)
                {
                    SetProperty(ref _newQuotaLimitGb, localParsed, nameof(NewQuotaLimitGb));
                }
            }
        }
    }

    public void NormalizeNumericInputs()
    {
        CustomSpeedKbPerSec = long.TryParse(_customSpeedKbText.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var dl)
            ? dl
            : _customSpeedKbPerSec;
        CustomUploadSpeedKbPerSec = long.TryParse(_customUploadSpeedKbText.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var ul)
            ? ul
            : _customUploadSpeedKbPerSec;
        AskTimeoutSeconds = int.TryParse(_askTimeoutSecondsText.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var timeout)
            ? timeout
            : _askTimeoutSeconds;

        var quotaTrimmed = _newQuotaLimitGbText.Trim();
        if (double.TryParse(quotaTrimmed, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var quotaInv))
        {
            NewQuotaLimitGb = quotaInv;
        }
        else if (double.TryParse(quotaTrimmed, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.CurrentCulture, out var quotaLoc))
        {
            NewQuotaLimitGb = quotaLoc;
        }
        else
        {
            NewQuotaLimitGb = _newQuotaLimitGb;
        }

        QuotaSoftCheckIntervalMinutes = int.TryParse(_quotaSoftCheckIntervalMinutesText.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var softMin)
            ? softMin
            : _quotaSoftCheckIntervalMinutes;
        QuotaSoftCheckDeltaMb = long.TryParse(_quotaSoftCheckDeltaMbText.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var softMb)
            ? softMb
            : _quotaSoftCheckDeltaMb;

        foreach (var preset in LimiterPresets)
        {
            preset.NormalizeInputs();
        }
    }
    public QuotaPeriod NewQuotaPeriod { get => _newQuotaPeriod; set => SetProperty(ref _newQuotaPeriod, value); }
    public bool NewQuotaAutoBlock { get => _newQuotaAutoBlock; set => SetProperty(ref _newQuotaAutoBlock, value); }

    public int RetentionDays
    {
        get => _retentionDays;
        set
        {
            if (SetProperty(ref _retentionDays, value))
            {
                PersistSetting("retention_days", value);
            }
        }
    }

    public int QuotaSoftCheckIntervalMinutes
    {
        get => _quotaSoftCheckIntervalMinutes;
        set
        {
            var clamped = Math.Clamp(value, RollingQuotaMonitor.MinIntervalMinutes, RollingQuotaMonitor.MaxIntervalMinutes);
            SetProperty(ref _quotaSoftCheckIntervalMinutesText, clamped.ToString(System.Globalization.CultureInfo.InvariantCulture), nameof(QuotaSoftCheckIntervalMinutesText));
            if (SetProperty(ref _quotaSoftCheckIntervalMinutes, clamped))
            {
                _rollingQuotaMonitor.SoftCheckInterval = TimeSpan.FromMinutes(clamped);
                PersistSetting("quota_soft_interval_min", clamped);
            }
        }
    }

    public string QuotaSoftCheckIntervalMinutesText
    {
        get => _quotaSoftCheckIntervalMinutesText;
        set
        {
            if (SetProperty(ref _quotaSoftCheckIntervalMinutesText, value ?? string.Empty) &&
                int.TryParse((value ?? string.Empty).Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var parsed) &&
                parsed >= RollingQuotaMonitor.MinIntervalMinutes &&
                parsed <= RollingQuotaMonitor.MaxIntervalMinutes)
            {
                if (SetProperty(ref _quotaSoftCheckIntervalMinutes, parsed, nameof(QuotaSoftCheckIntervalMinutes)))
                {
                    _rollingQuotaMonitor.SoftCheckInterval = TimeSpan.FromMinutes(parsed);
                    PersistSetting("quota_soft_interval_min", parsed);
                }
            }
        }
    }

    public long QuotaSoftCheckDeltaMb
    {
        get => _quotaSoftCheckDeltaMb;
        set
        {
            var clamped = Math.Clamp(value, RollingQuotaMonitor.MinTrafficDeltaMb, RollingQuotaMonitor.MaxTrafficDeltaMb);
            SetProperty(ref _quotaSoftCheckDeltaMbText, clamped.ToString(System.Globalization.CultureInfo.InvariantCulture), nameof(QuotaSoftCheckDeltaMbText));
            if (SetProperty(ref _quotaSoftCheckDeltaMb, clamped))
            {
                _rollingQuotaMonitor.SoftCheckTrafficThresholdBytes = clamped * 1024L * 1024L;
                PersistSetting("quota_soft_delta_mb", clamped);
            }
        }
    }

    public string QuotaSoftCheckDeltaMbText
    {
        get => _quotaSoftCheckDeltaMbText;
        set
        {
            if (SetProperty(ref _quotaSoftCheckDeltaMbText, value ?? string.Empty) &&
                long.TryParse((value ?? string.Empty).Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var parsed) &&
                parsed >= RollingQuotaMonitor.MinTrafficDeltaMb &&
                parsed <= RollingQuotaMonitor.MaxTrafficDeltaMb)
            {
                if (SetProperty(ref _quotaSoftCheckDeltaMb, parsed, nameof(QuotaSoftCheckDeltaMb)))
                {
                    _rollingQuotaMonitor.SoftCheckTrafficThresholdBytes = parsed * 1024L * 1024L;
                    PersistSetting("quota_soft_delta_mb", parsed);
                }
            }
        }
    }

    public string RecentLogsText { get => _recentLogsText; private set => SetProperty(ref _recentLogsText, value); }
    public string WinDivertMetricsText { get => _winDivertMetricsText; private set => SetProperty(ref _winDivertMetricsText, value); }
    public string WinDivertSelfTestStatus { get => _winDivertSelfTestStatus; private set => SetProperty(ref _winDivertSelfTestStatus, value); }
    public bool HasDatabaseRecoveryWarning { get => _hasDatabaseRecoveryWarning; private set => SetProperty(ref _hasDatabaseRecoveryWarning, value); }
    public string DatabaseRecoveryBannerText => _store.RecoveredFromCorruption
        ? $"Corrupt SQLite database recovered automatically. Backup saved at: {_store.CorruptBackupPath}"
        : string.Empty;
    public bool IsLoggerInMemoryFallback => _logger.IsMemoryFallbackMode;
    public bool IsMiniWidgetVisible
    {
        get => _isMiniWidgetVisible;
        set
        {
            if (SetProperty(ref _isMiniWidgetVisible, value))
            {
                PersistSetting("show_mini_widget", value);
            }
        }
    }

    public string HostsDnsSummaryText { get => _hostsDnsSummaryText; private set => SetProperty(ref _hostsDnsSummaryText, value); }
    public bool HasHostsDnsChanges { get => _hasHostsDnsChanges; private set => SetProperty(ref _hasHostsDnsChanges, value); }
    public string AlertsSearchText
    {
        get => _alertsSearchText;
        set
        {
            if (SetProperty(ref _alertsSearchText, value))
            {
                RefreshAlertTimeline();
            }
        }
    }

    public string SelectedAlertCategoryFilter
    {
        get => _selectedAlertCategoryFilter;
        set
        {
            if (SetProperty(ref _selectedAlertCategoryFilter, value))
            {
                RefreshAlertTimeline();
            }
        }
    }

    public string SelectedAlertSeverityFilter
    {
        get => _selectedAlertSeverityFilter;
        set
        {
            if (SetProperty(ref _selectedAlertSeverityFilter, value))
            {
                RefreshAlertTimeline();
            }
        }
    }
    public string LoggerFallbackWarning => _logger.FallbackReason is null
        ? string.Empty
        : $"File logging unavailable (running in-memory ring buffer): {_logger.FallbackReason}";

    // Commands
    public RelayCommand ToggleThemeCommand { get; }
    public RelayCommand TogglePanicCommand { get; }
    public RelayCommand ToggleDryRunCommand { get; }
    public RelayCommand SetRangeCommand { get; }
    public RelayCommand SetProfileCommand { get; }
    public RelayCommand AddFirewallRuleCommand { get; }
    public RelayCommand DeleteFirewallRuleCommand { get; }
    public RelayCommand ToggleFirewallRuleCommand { get; }
    public RelayCommand CleanupRestoreAllCommand { get; }
    public RelayCommand RefreshFirewallAuditCommand { get; }
    public RelayCommand SimulateAskPromptCommand { get; }
    public RelayCommand ResolveAskCommand { get; }
    public RelayCommand RunShapingBurstCommand { get; }
    public RelayCommand RunFullDryRunCommand { get; }
    public RelayCommand ApplyLimiterPresetCommand { get; }
    public RelayCommand ResetLimiterPresetsCommand { get; }
    public RelayCommand ClearLimiterAppCapCommand { get; }
    public RelayCommand AddQuotaCommand { get; }
    public RelayCommand DeleteQuotaCommand { get; }
    public RelayCommand ToggleQuotaCommand { get; }
    public RelayCommand EditQuotaCommand { get; }
    public RelayCommand PurgeOldHistoryCommand { get; }
    public RelayCommand OpenLogFolderCommand { get; }
    public RelayCommand RefreshLogsCommand { get; }
    public RelayCommand RunWinDivertSelfTestCommand { get; }
    public RelayCommand DismissDatabaseRecoveryWarningCommand { get; }
    public RelayCommand ToggleMiniWidgetCommand { get; }
    public RelayCommand ScanHostsAndDnsCommand { get; }
    public RelayCommand ClearAlertTimelineCommand { get; }
    public RelayCommand ExportDataCommand { get; }

    public MainViewModel(
        Dispatcher dispatcher,
        RotatingFileLogger logger,
        SqliteTrafficStore store,
        FailOpenWatchdog watchdog,
        WindowsComFirewallBackend? comFirewallBackend = null,
        Func<bool>? isElevatedOverride = null,
        Action<Action>? uiPostOverride = null,
        TimeSpan? comResyncDebounce = null,
        bool enableMonitorIcons = true,
        TimeProvider? timeProvider = null,
        IWindowsStartupManager? startupManager = null,
        IGitHubReleaseUpdater? updater = null)
    {
        _dispatcher = dispatcher;
        _logger = logger;
        _store = store;
        _watchdog = watchdog;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _startupManager = startupManager ?? new RegistryWindowsStartupManager();
        _updater = updater ?? new GitHubReleaseUpdater(logger: _logger);
        _rollingQuotaMonitor = new RollingQuotaMonitor(
            _timeProvider,
            TimeSpan.FromMinutes(_quotaSoftCheckIntervalMinutes),
            _quotaSoftCheckDeltaMb * 1024L * 1024L,
            _logger);
        _uiPost = uiPostOverride ?? (action => _dispatcher.InvokeAsync(action, DispatcherPriority.Background));
        _comResyncDebounce = comResyncDebounce ?? TimeSpan.FromMilliseconds(1200);

        _safetyGuard = new SafetyPolicyGuard();
        _askQueue = new AskNewAppQueue(TimeSpan.FromSeconds(20), TimeProvider.System, _logger);
        _askQueue.PromptTimedOut += (_, evt) =>
        {
            _uiPost(() =>
            {
                AddAlert($"[Ask Timeout] '{evt.AppName}' -> {evt.Resolution} (session only).", AlertSeverity.Warning, AlertCategory.AskQueue);
                RefreshAskPrompts();
            });
        };

        _firewallEngine = new FirewallRuleEngine(_safetyGuard, _askQueue, _logger);
        _shaperEngine = new TrafficShaperEngine(_safetyGuard);
        _comFirewallBackend = comFirewallBackend ?? new WindowsComFirewallBackend(logger: _logger);
        _monitor = new WindowsNetworkMonitorService(
            new WindowsNetworkMonitorOptions
            {
                // [S-06] Enable honest read-only TCP EStats when running Elevated so apps never falsely say "Requires Admin".
                EnableElevatedTcpEStats = true,
                EnableReverseDns = false,
                ExtractProcessIcons = enableMonitorIcons
            },
            _logger,
            TimeProvider.System,
            _watchdog);
        _isElevatedFunc = isElevatedOverride ?? (() => _monitor.IsElevated);

        ToggleThemeCommand = new RelayCommand(() => IsDarkTheme = !IsDarkTheme);
        TogglePanicCommand = new RelayCommand(TogglePanic);
        ToggleDryRunCommand = new RelayCommand(() =>
            OperatingMode = OperatingMode == EngineOperatingMode.MonitoringOnly
                ? EngineOperatingMode.DryRun
                : EngineOperatingMode.MonitoringOnly);
        SetRangeCommand = new RelayCommand(p =>
        {
            if (p is string s && Enum.TryParse<ChartRange>(s, out var r))
                SelectedRange = r;
        });
        SetProfileCommand = new RelayCommand(p =>
        {
            if (p is string s && Enum.TryParse<FirewallProfileKind>(s, out var pf))
                ActiveProfile = pf;
        });
        AddFirewallRuleCommand = new RelayCommand(AddFirewallRule);
        DeleteFirewallRuleCommand = new RelayCommand(DeleteFirewallRule);
        ToggleFirewallRuleCommand = new RelayCommand(ToggleFirewallRule);
        CleanupRestoreAllCommand = new RelayCommand(CleanupAndRestoreAll);
        RefreshFirewallAuditCommand = new RelayCommand(RefreshFirewallAuditNow);
        SimulateAskPromptCommand = new RelayCommand(SimulateAskPrompt);
        ResolveAskCommand = new RelayCommand(ResolveAsk);
        RunShapingBurstCommand = new RelayCommand(RunDryRunShapingBurst);
        RunFullDryRunCommand = new RelayCommand(RunFullDryRunSuite);
        ApplyLimiterPresetCommand = new RelayCommand(ApplyLimiterPreset);
        ResetLimiterPresetsCommand = new RelayCommand(ResetLimiterPresetsToRecommended);
        ClearLimiterAppCapCommand = new RelayCommand(ClearLimiterAppCap);
        AddQuotaCommand = new RelayCommand(AddQuota);
        DeleteQuotaCommand = new RelayCommand(DeleteQuota);
        ToggleQuotaCommand = new RelayCommand(ToggleQuota);
        EditQuotaCommand = new RelayCommand(EditQuota);
        PurgeOldHistoryCommand = new RelayCommand(PurgeOldHistory);
        OpenLogFolderCommand = new RelayCommand(OpenLogFolder);
        RefreshLogsCommand = new RelayCommand(RefreshRecentLogs);
        RunWinDivertSelfTestCommand = new RelayCommand(RunWinDivertSelfTest);
        DismissDatabaseRecoveryWarningCommand = new RelayCommand(() => HasDatabaseRecoveryWarning = false);
        ToggleMiniWidgetCommand = new RelayCommand(() => IsMiniWidgetVisible = !IsMiniWidgetVisible);
        ScanHostsAndDnsCommand = new RelayCommand(ScanHostsAndDnsNow);
        ClearAlertTimelineCommand = new RelayCommand(ClearAlertTimeline);
        ExportDataCommand = new RelayCommand(ExportData);
        CheckForUpdatesCommand = new RelayCommand(() => _ = CheckForUpdatesAsync(silent: false));
        InstallUpdateCommand = new RelayCommand(() => _ = InstallAvailableUpdateAsync());
        DismissUpdateBannerCommand = new RelayCommand(DismissUpdateBanner);
        OpenReleasePageCommand = new RelayCommand(OpenReleasePage);
        OpenUpdateDetailsCommand = new RelayCommand(() => SelectedPage = NavPage.Settings);

        InitializeLimiterPresets();
        LoadPersistedState();
        ReloadRulesAndPoliciesIntoEngines();
        RefreshHistory();
        RefreshAlertTimeline();
        RefreshRecentLogs();
        _hasDatabaseRecoveryWarning = _store.RecoveredFromCorruption;

        AddAlert($"Ratewall {CurrentVersionText} initialized in safe '{ModeBadgeText}' mode.", AlertSeverity.Info, AlertCategory.System);
    }

    public void NotifyDatabaseRecoveryIfNeeded()
    {
        if (!_store.RecoveredFromCorruption || _recoveryToastEmitted)
        {
            return;
        }

        _recoveryToastEmitted = true;
        HasDatabaseRecoveryWarning = true;
        RaisePropertyChanged(nameof(DatabaseRecoveryBannerText));
        AddAlert($"[WARN] Corrupt SQLite database was backed up to '{_store.CorruptBackupPath}' and recreated cleanly.");
        StatusToast = "Recovered from corrupt SQLite database (backup saved).";
    }

    public void Start()
    {
        if (_pollTask is not null)
        {
            return;
        }

        // [V3-02] Emit DB recovery alert/toast after window & bindings are attached.
        _uiPost(NotifyDatabaseRecoveryIfNeeded);

        // Sub-0.5s startup: run the initial snapshot on the background thread, never blocking UI first frame.
        _pollTask = Task.Run(() => PollLoopAsync(_cts.Token));
    }

    public void CaptureAndApplySingleTick()
    {
        try
        {
            var snapshot = _monitor.CaptureSnapshot(currentMode: _operatingMode);
            _askQueue.SweepExpiredPrompts();
            _latestSnapshot = snapshot;

            if (_dispatcher.CheckAccess())
            {
                ApplySnapshotToUi(snapshot);
            }
            else
            {
                _dispatcher.InvokeAsync(() => ApplySnapshotToUi(snapshot), DispatcherPriority.Background);
            }
        }
        catch (Exception ex)
        {
            _logger.Error("MonitorLoop", $"Monitoring tick error: {ex.Message}", ex);
        }
    }

    private async Task PollLoopAsync(CancellationToken ct)
    {
        // Immediate first tick off the UI thread so window renders in < 500ms.
        try
        {
            var initialSnapshot = _monitor.CaptureSnapshot(currentMode: _operatingMode);
            _askQueue.SweepExpiredPrompts();
            _latestSnapshot = initialSnapshot;
            var baselineIntegrity = _hostsDnsMonitor.CheckSnapshot();
            RehydrateRollingQuotaMonitor();
            await _dispatcher.InvokeAsync(
                () =>
                {
                    ApplyHostsDnsSnapshot(baselineIntegrity);
                    ApplySnapshotToUi(initialSnapshot);
                },
                DispatcherPriority.Background,
                ct);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex)
        {
            _logger.Error("MonitorLoop", $"Initial background monitoring tick error: {ex.Message}", ex);
        }

        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1));
        try
        {
            while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
            {
                if (_disposed)
                {
                    break;
                }

                var snapshot = _monitor.CaptureSnapshot(currentMode: _operatingMode);
                _askQueue.SweepExpiredPrompts();
                _latestSnapshot = snapshot;
                UpdateSessionAppMetadata(snapshot.ObservedApps);

                if (!_disposed && _operatingMode == EngineOperatingMode.ActiveFilterAndShaper)
                {
                    var deltas = new List<(string AppPath, string AppName, long RxBytes, long TxBytes)>();
                    foreach (var tel in _shaperEngine.GetAppTelemetry())
                    {
                        if (tel.ActualDownloadBps > 0 || tel.ActualUploadBps > 0)
                        {
                            deltas.Add((tel.AppPath, tel.AppName, tel.ActualDownloadBps, tel.ActualUploadBps));
                        }
                    }

                    RecordLiveTrafficAndCheckQuotas(snapshot.CapturedUtc, deltas);
                }
                else if (!_disposed && snapshot.EngineStatus.IsExactPerAppSpeedAvailable)
                {
                    var deltas = new List<(string AppPath, string AppName, long RxBytes, long TxBytes)>();
                    foreach (var app in snapshot.ObservedApps)
                    {
                        var dl = app.DownloadBytesPerSec ?? 0;
                        var ul = app.UploadBytesPerSec ?? 0;
                        if (dl > 0 || ul > 0)
                        {
                            deltas.Add((app.ExecutablePath ?? app.ProcessName, app.ProcessName, dl, ul));
                        }
                    }

                    RecordLiveTrafficAndCheckQuotas(snapshot.CapturedUtc, deltas);
                }
                else if (!_disposed)
                {
                    RecordLiveTrafficAndCheckQuotas(snapshot.CapturedUtc, []);
                }

                HostsDnsIntegritySnapshot? integrityTick = null;
                if (++_integrityTickCounter >= 15)
                {
                    _integrityTickCounter = 0;
                    integrityTick = _hostsDnsMonitor.CheckSnapshot();
                }

                await _dispatcher.InvokeAsync(
                    () =>
                    {
                        if (integrityTick is not null)
                        {
                            ApplyHostsDnsSnapshot(integrityTick);
                        }

                        ApplySnapshotToUi(snapshot);
                    },
                    DispatcherPriority.Background,
                    ct);
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        catch (Exception ex)
        {
            _logger.Critical("MonitorLoop", $"Background polling loop terminated unexpectedly: {ex.Message}", ex);
            _logger.Flush();
        }
    }

    private void ApplySnapshotToUi(NetworkMonitorSnapshot snapshot)
    {
        if (_disposed)
        {
            return;
        }

        ElevationSummary = snapshot.EngineStatus.IsElevated
            ? "Administrator (Elevated)"
            : "Standard User (Non-Admin)";
        PerAppSpeedBanner = snapshot.EngineStatus.PerAppSpeedStatusMessage;
        OrphanedRatewallRuleCount = snapshot.EngineStatus.OrphanedRatewallRuleCount;
        ExternalBlockRuleCount = snapshot.EngineStatus.ConflictingWindowsOutboundBlockRuleCount;

        // Adapter options sync
        var currentLuids = AdapterOptions.Where(a => a.InterfaceLuid.HasValue).Select(a => a.InterfaceLuid!.Value).ToHashSet();
        foreach (var nic in snapshot.UserSelectableAdapters)
        {
            if (!currentLuids.Contains(nic.InterfaceLuid))
            {
                var tag = nic.Category switch
                {
                    AdapterCategory.PhysicalHardware => "[Physical]",
                    AdapterCategory.VirtualVpnOrTunnel => "[VPN/TUN]",
                    _ => "[Virtual]"
                };
                var stateTag = nic.IsUp ? "Up" : "Down";
                AdapterOptions.Add(new AdapterOption(
                    nic.InterfaceLuid,
                    $"{tag} {nic.Alias} — {nic.Description} ({stateTag})",
                    nic.Category,
                    nic.IsUp));
            }
        }

        // VPN / Proxy transparent advisory banner
        if (snapshot.EngineStatus.ActiveProxyOrTunAdvisories.Count > 0)
        {
            var first = snapshot.EngineStatus.ActiveProxyOrTunAdvisories[0];
            HasVpnBanner = true;
            VpnBannerText = $"VPN/Proxy Active ({first.DetectedKind}): {first.Explanation}";
        }
        else
        {
            HasVpnBanner = false;
            VpnBannerText = string.Empty;
        }

        UpdateBandwidthCards(snapshot, pushToBuffer: true);
        ActiveConnectionsCount = snapshot.Connections.Count;
        ObservedAppsCount = snapshot.ObservedApps.Count;

        // Skip expensive DataGrid refreshes when minimized to System Tray.
        if (!IsWindowVisible)
        {
            return;
        }

        if (_selectedPage == NavPage.Dashboard)
        {
            ChartSamples = _chartBuffer.GetSeries(_selectedRange);
            RefreshTopAppsPreview(snapshot);
        }
        else if (_selectedPage == NavPage.Apps)
        {
            RefreshApps(snapshot);
        }
        else if (_selectedPage == NavPage.Connections && !PauseConnections)
        {
            RefreshConnections(snapshot);
        }
        else if (_selectedPage == NavPage.Firewall)
        {
            RefreshExternalBlockRules(snapshot);
            RefreshAskPrompts();
        }
        else if (_selectedPage == NavPage.Limiter)
        {
            RefreshLimiterApps();
        }
        else if (_selectedPage == NavPage.Settings)
        {
            RefreshRecentLogs();
            UpdateWinDivertMetricsText();
        }
    }

    private void UpdateBandwidthCards(NetworkMonitorSnapshot snapshot, bool pushToBuffer = false)
    {
        long dlBps, ulBps, peakDl, peakUl;
        ulong sessRx, sessTx;

        if (_selectedAdapter.InterfaceLuid is null)
        {
            var agg = snapshot.AggregatePhysicalBandwidth;
            dlBps = agg.DownloadBytesPerSec;
            ulBps = agg.UploadBytesPerSec;
            peakDl = agg.PeakDownloadBytesPerSec;
            peakUl = agg.PeakUploadBytesPerSec;
            sessRx = agg.SessionRxBytes;
            sessTx = agg.SessionTxBytes;
        }
        else
        {
            var nic = snapshot.AllAdapters.FirstOrDefault(a => a.InterfaceLuid == _selectedAdapter.InterfaceLuid.Value);
            if (nic is null)
            {
                return;
            }

            dlBps = nic.DownloadBytesPerSec;
            ulBps = nic.UploadBytesPerSec;
            peakDl = nic.PeakDownloadBytesPerSec;
            peakUl = nic.PeakUploadBytesPerSec;
            sessRx = nic.SessionRxBytes;
            sessTx = nic.SessionTxBytes;
        }

        if (pushToBuffer)
        {
            _chartBuffer.AddSample(snapshot.CapturedUtc, dlBps, ulBps);
        }

        CurrentDownloadText = SpeedLimitPresets.FormatBytesPerSecond(dlBps);
        CurrentUploadText = SpeedLimitPresets.FormatBytesPerSecond(ulBps);
        PeakDownloadText = SpeedLimitPresets.FormatBytesPerSecond(peakDl);
        PeakUploadText = SpeedLimitPresets.FormatBytesPerSecond(peakUl);
        SessionDownloadText = HistoryBarChartControl.FormatBytes((long)Math.Min(long.MaxValue, sessRx));
        SessionUploadText = HistoryBarChartControl.FormatBytes((long)Math.Min(long.MaxValue, sessTx));
    }

    public void RefreshTopAppsPreview(NetworkMonitorSnapshot snapshot, bool forceReorder = false)
    {
        var shaperMap = GetShaperTelemetryMap();
        var desired = snapshot.ObservedApps
            .Take(6)
            .Select(app => BuildAppRow(app, _policiesCache, shaperMap))
            .ToArray();

        // Keep row objects alive so hover ToolTips never vanish on 1s ticks.
        if (IsDashboardAppsPointerOver && !forceReorder && TopActiveAppsPreview.Count > 0)
        {
            var desiredByKey = new Dictionary<string, AppRowViewModel>(desired.Length, StringComparer.Ordinal);
            foreach (var d in desired)
            {
                desiredByKey[d.RowKey] = d;
            }

            var existingKeys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var existing in TopActiveAppsPreview)
            {
                existingKeys.Add(existing.RowKey);
                if (desiredByKey.TryGetValue(existing.RowKey, out var updated))
                {
                    existing.ApplyFrom(updated);
                }
            }

            foreach (var d in desired)
            {
                if (!existingKeys.Contains(d.RowKey))
                {
                    TopActiveAppsPreview.Add(d);
                }
            }

            return;
        }

        var desiredKeySet = new HashSet<string>(desired.Select(d => d.RowKey), StringComparer.Ordinal);
        for (var i = TopActiveAppsPreview.Count - 1; i >= 0; i--)
        {
            if (!desiredKeySet.Contains(TopActiveAppsPreview[i].RowKey))
            {
                TopActiveAppsPreview.RemoveAt(i);
            }
        }

        for (var i = 0; i < desired.Length; i++)
        {
            var target = desired[i];
            var existingIdx = -1;
            for (var j = i; j < TopActiveAppsPreview.Count; j++)
            {
                if (string.Equals(TopActiveAppsPreview[j].RowKey, target.RowKey, StringComparison.Ordinal))
                {
                    existingIdx = j;
                    break;
                }
            }

            if (existingIdx >= 0)
            {
                TopActiveAppsPreview[existingIdx].ApplyFrom(target);
                if (existingIdx != i)
                {
                    TopActiveAppsPreview.Move(existingIdx, i);
                }
            }
            else
            {
                TopActiveAppsPreview.Insert(i, target);
            }
        }
    }

    public void RefreshApps(NetworkMonitorSnapshot snapshot, bool forceReorder = false)
    {
        UpdateSessionAppMetadata(snapshot.ObservedApps);
        var filter = _appsSearchText.Trim();
        var shaperMap = GetShaperTelemetryMap();

        var merged = new List<(ObservedAppSnapshot App, bool IsClosed)>(snapshot.ObservedApps.Count + 16);
        var liveKeys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var liveApp in snapshot.ObservedApps)
        {
            liveKeys.Add(SqliteTrafficStore.NormalizeAppPath(liveApp.ExecutablePath ?? liveApp.ProcessName));
            merged.Add((liveApp, false));
        }

        lock (_sessionAppTrafficSync)
        {
            foreach (var entry in _sessionAppTraffic.Values)
            {
                if (entry.RxBytes + entry.TxBytes <= 0 || liveKeys.Contains(entry.AppKey))
                {
                    continue;
                }

                merged.Add((new ObservedAppSnapshot(
                    ProcessId: entry.LastProcessId,
                    ProcessName: entry.ProcessName,
                    ExecutablePath: entry.PolicyPath,
                    DisplayPath: entry.DisplayPath,
                    AccessStatus: ProcessAccessStatus.FullAccess,
                    ActiveConnectionCount: 0,
                    EstablishedCount: 0,
                    DownloadBytesPerSec: 0,
                    UploadBytesPerSec: 0,
                    FormattedSpeedDisplay: "0 B/s",
                    ProxyAdvisory: new ProxyVpnAdvisory(
                        entry.IsProxyOrVpn,
                        entry.IsProxyOrVpn ? "VPN/Proxy" : string.Empty,
                        entry.ProxyTooltip),
                    SmallIconPng: entry.SmallIconPng), true));
            }
        }

        IEnumerable<(ObservedAppSnapshot App, bool IsClosed)> query = merged;
        if (!string.IsNullOrEmpty(filter))
        {
            query = query.Where(x =>
                x.App.ProcessName.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                x.App.DisplayPath.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                x.App.ProcessId.ToString().Contains(filter, StringComparison.Ordinal) ||
                (x.IsClosed && "closed".Contains(filter, StringComparison.OrdinalIgnoreCase)));
        }

        query = _appsSortMode switch
        {
            "Name" => query.OrderBy(x => x.App.ProcessName, StringComparer.OrdinalIgnoreCase),
            "Policy" => query.OrderByDescending(x =>
            {
                var k = SqliteTrafficStore.NormalizeAppPath(x.App.ExecutablePath ?? x.App.ProcessName);
                return _policiesCache.TryGetValue(k, out var p) && (p.Action != AppDefaultAction.Default || p.DownloadLimitBytesPerSec > 0 || p.UploadLimitBytesPerSec > 0 || p.IsPriorityUnthrottled || p.IsDistractionApp);
            }).ThenByDescending(x => x.App.ActiveConnectionCount),
            "Session Traffic" => query
                .OrderByDescending(x => GetSessionTotalBytes(SqliteTrafficStore.NormalizeAppPath(x.App.ExecutablePath ?? x.App.ProcessName)))
                .ThenByDescending(x => x.App.ActiveConnectionCount)
                .ThenBy(x => x.App.ProcessName, StringComparer.OrdinalIgnoreCase),
            _ => query.OrderByDescending(x => x.App.ActiveConnectionCount).ThenBy(x => x.App.ProcessName, StringComparer.OrdinalIgnoreCase)
        };

        var desired = query.Select(x => BuildAppRow(x.App, _policiesCache, shaperMap, isClosedSessionApp: x.IsClosed)).ToArray();

        // Keep row order and button visual trees completely frozen while the pointer hovers over the Apps grid,
        // preventing rows from swapping mid-click or swallowing single clicks.
        if (IsAppsPointerOver && !forceReorder && Apps.Count > 0)
        {
            var desiredByKey = new Dictionary<string, AppRowViewModel>(desired.Length, StringComparer.Ordinal);
            foreach (var d in desired)
            {
                desiredByKey[d.RowKey] = d;
            }

            var existingKeys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var existing in Apps)
            {
                existingKeys.Add(existing.RowKey);
                if (desiredByKey.TryGetValue(existing.RowKey, out var updated))
                {
                    existing.ApplyFrom(updated);
                }
            }

            foreach (var d in desired)
            {
                if (!existingKeys.Contains(d.RowKey))
                {
                    Apps.Add(d);
                }
            }

            return;
        }

        // Reconcile Apps in-place without calling Apps.Clear() so Button elements stay alive across 1s ticks.
        var desiredKeySet = new HashSet<string>(desired.Select(d => d.RowKey), StringComparer.Ordinal);
        for (var i = Apps.Count - 1; i >= 0; i--)
        {
            if (!desiredKeySet.Contains(Apps[i].RowKey))
            {
                Apps.RemoveAt(i);
            }
        }

        for (var i = 0; i < desired.Length; i++)
        {
            var target = desired[i];
            var existingIdx = -1;
            for (var j = i; j < Apps.Count; j++)
            {
                if (string.Equals(Apps[j].RowKey, target.RowKey, StringComparison.Ordinal))
                {
                    existingIdx = j;
                    break;
                }
            }

            if (existingIdx >= 0)
            {
                Apps[existingIdx].ApplyFrom(target);
                if (existingIdx != i)
                {
                    Apps.Move(existingIdx, i);
                }
            }
            else
            {
                Apps.Insert(i, target);
            }
        }
    }

    private Dictionary<string, AppShaperTelemetry>? GetShaperTelemetryMap() =>
        _operatingMode == EngineOperatingMode.ActiveFilterAndShaper || _operatingMode == EngineOperatingMode.DryRun
            ? _shaperEngine.GetAppTelemetry().ToDictionary(t => SqliteTrafficStore.NormalizeAppPath(t.AppPath), StringComparer.Ordinal)
            : null;

    private void RecordSessionAppTraffic(string appPath, string appName, long rxBytes, long txBytes)
    {
        if (rxBytes <= 0 && txBytes <= 0)
        {
            return;
        }

        var key = SqliteTrafficStore.NormalizeAppPath(appPath);
        lock (_sessionAppTrafficSync)
        {
            if (!_sessionAppTraffic.TryGetValue(key, out var entry))
            {
                entry = new SessionAppTrafficEntry
                {
                    AppKey = key,
                    ProcessName = appName,
                    PolicyPath = appPath,
                    DisplayPath = appPath
                };
                _sessionAppTraffic[key] = entry;
            }
            else if (string.IsNullOrWhiteSpace(entry.ProcessName) && !string.IsNullOrWhiteSpace(appName))
            {
                entry.ProcessName = appName;
            }

            if (rxBytes > 0)
            {
                entry.RxBytes += rxBytes;
            }

            if (txBytes > 0)
            {
                entry.TxBytes += txBytes;
            }
        }
    }

    private void UpdateSessionAppMetadata(IReadOnlyList<ObservedAppSnapshot> observedApps)
    {
        lock (_sessionAppTrafficSync)
        {
            foreach (var app in observedApps)
            {
                var policyPath = app.ExecutablePath ?? app.ProcessName;
                var key = SqliteTrafficStore.NormalizeAppPath(policyPath);
                if (!_sessionAppTraffic.TryGetValue(key, out var entry))
                {
                    if ((app.DownloadBytesPerSec ?? 0) <= 0 && (app.UploadBytesPerSec ?? 0) <= 0)
                    {
                        continue;
                    }

                    entry = new SessionAppTrafficEntry { AppKey = key };
                    _sessionAppTraffic[key] = entry;
                }

                entry.ProcessName = app.ProcessName;
                entry.PolicyPath = policyPath;
                entry.DisplayPath = app.DisplayPath;
                entry.LastProcessId = app.ProcessId;
                entry.IsProxyOrVpn = app.ProxyAdvisory.IsProxyOrVpn;
                entry.ProxyTooltip = app.ProxyAdvisory.Explanation;
                if (app.SmallIconPng is not null)
                {
                    entry.SmallIconPng = app.SmallIconPng;
                }
            }
        }
    }

    private bool TryGetSessionAppUsage(string appKey, out long rxBytes, out long txBytes)
    {
        lock (_sessionAppTrafficSync)
        {
            if (_sessionAppTraffic.TryGetValue(appKey, out var entry))
            {
                rxBytes = entry.RxBytes;
                txBytes = entry.TxBytes;
                return true;
            }
        }

        rxBytes = 0;
        txBytes = 0;
        return false;
    }

    private long GetSessionTotalBytes(string appKey) =>
        TryGetSessionAppUsage(appKey, out var rx, out var tx) ? rx + tx : 0L;

    private AppRowViewModel BuildAppRow(
        ObservedAppSnapshot app,
        Dictionary<string, AppPolicy> policies,
        Dictionary<string, AppShaperTelemetry>? shaperMap,
        bool isClosedSessionApp = false)
    {
        var policyPath = app.ExecutablePath ?? app.ProcessName;
        var key = SqliteTrafficStore.NormalizeAppPath(policyPath);
        policies.TryGetValue(key, out var policy);

        // [S-09] Bounded LRU icon cache (evicts oldest entry instead of clearing all 512 icons).
        ImageSource? icon;
        if (_iconCache.TryGetValue(key, out var cached) && (cached.Icon is not null || app.SmallIconPng is null))
        {
            _iconLru.Remove(cached.Node);
            _iconLru.AddFirst(cached.Node);
            icon = cached.Icon;
        }
        else
        {
            icon = BrandIconGenerator.DecodePngBytes(app.SmallIconPng);
            if (_iconCache.TryGetValue(key, out var existing))
            {
                _iconLru.Remove(existing.Node);
                _iconLru.AddFirst(existing.Node);
                _iconCache[key] = (icon, existing.Node);
            }
            else
            {
                while (_iconCache.Count >= IconCacheMaxCapacity && _iconLru.Last is not null)
                {
                    var oldestKey = _iconLru.Last.Value;
                    _iconLru.RemoveLast();
                    _iconCache.Remove(oldestKey);
                }

                var node = _iconLru.AddFirst(key);
                _iconCache[key] = (icon, node);
            }
        }

        var action = policy?.Action ?? AppDefaultAction.Default;
        var dlCap = policy?.DownloadLimitBytesPerSec ?? 0;
        var ulCap = policy?.UploadLimitBytesPerSec ?? 0;
        var priority = policy?.IsPriorityUnthrottled ?? false;
        var distraction = policy?.IsDistractionApp ?? false;
        var focusBlocked = _activeProfile == FirewallProfileKind.Focus && distraction && action != AppDefaultAction.Allow;

        // [S-06] Use live shaper telemetry in ACTIVE mode, Elevated EStats when Admin, "0 B/s" when idle; "Requires Admin" ONLY when non-Admin.
        string liveSpeedText;
        string sessionUsageText;
        long sessionTotalBytes;
        TryGetSessionAppUsage(key, out var sessionRx, out var sessionTx);

        if (shaperMap is not null && shaperMap.TryGetValue(key, out var tel))
        {
            liveSpeedText = tel.ActualDownloadBps == 0 && tel.ActualUploadBps == 0
                ? "0 B/s"
                : $"↓ {SpeedLimitPresets.FormatLiveRate(tel.ActualDownloadBps)}  ↑ {SpeedLimitPresets.FormatLiveRate(tel.ActualUploadBps)}";
        }
        else if (_isElevatedFunc())
        {
            var dl = app.DownloadBytesPerSec ?? 0;
            var ul = app.UploadBytesPerSec ?? 0;
            liveSpeedText = dl == 0 && ul == 0
                ? "0 B/s"
                : $"↓ {SpeedLimitPresets.FormatLiveRate(dl)}  ↑ {SpeedLimitPresets.FormatLiveRate(ul)}";
        }
        else
        {
            liveSpeedText = "Requires Admin";
        }

        if (_isElevatedFunc() || _operatingMode == EngineOperatingMode.ActiveFilterAndShaper || sessionRx > 0 || sessionTx > 0)
        {
            sessionUsageText = sessionRx == 0 && sessionTx == 0
                ? "0 B"
                : $"↓ {HistoryBarChartControl.FormatBytes(sessionRx)} / ↑ {HistoryBarChartControl.FormatBytes(sessionTx)}";
            sessionTotalBytes = sessionRx + sessionTx;
        }
        else
        {
            sessionUsageText = "Requires Admin";
            sessionTotalBytes = -1L;
        }

        var capSummary = string.Empty;
        if (dlCap > 0 || ulCap > 0)
        {
            var parts = new List<string>(2);
            if (dlCap > 0) parts.Add($"↓{FormatCompactCap(dlCap)}");
            if (ulCap > 0) parts.Add($"↑{FormatCompactCap(ulCap)}");
            capSummary = string.Join(" ", parts);
        }

        var verdictHint = _operatingMode switch
        {
            EngineOperatingMode.ActiveFilterAndShaper =>
                action == AppDefaultAction.Block ? "ACTIVE: BLOCK"
                : focusBlocked ? "ACTIVE: FOCUS-BLK"
                : priority ? "ACTIVE: PRIO"
                : !string.IsNullOrEmpty(capSummary) ? $"ACT: {capSummary}"
                : "ACTIVE: ALLOW",
            EngineOperatingMode.NetshFirewall =>
                action == AppDefaultAction.Block ? "FW: BLOCK" : focusBlocked ? "FW: FOCUS-BLK" : "FW: ALLOW",
            EngineOperatingMode.DryRun =>
                action == AppDefaultAction.Block ? "SIM: BLOCK"
                : focusBlocked ? "SIM: FOCUS-BLK"
                : priority ? "SIM: PRIORITY"
                : !string.IsNullOrEmpty(capSummary) ? $"SIM: {capSummary}"
                : "SIM: ALLOW",
            _ => focusBlocked ? "Focus Block (Staged)"
                : !string.IsNullOrEmpty(capSummary) ? $"Saved: {capSummary}"
                : action == AppDefaultAction.Block ? "Saved: BLOCK"
                : action == AppDefaultAction.Allow ? "Saved: ALLOW"
                : "Policy Only"
        };

        return new AppRowViewModel
        {
            RowKey = isClosedSessionApp ? $"closed|{key}" : $"{app.ProcessId}|{key}",
            AppKey = key,
            ProcessName = app.ProcessName,
            PolicyPath = policyPath,
            DisplayPath = app.DisplayPath,
            PidSummary = isClosedSessionApp ? "Closed" : $"PID {app.ProcessId}",
            ActiveConnections = app.ActiveConnectionCount,
            EstablishedConnections = app.EstablishedCount,
            LiveSpeedText = liveSpeedText,
            SessionUsageText = sessionUsageText,
            SessionTotalBytes = sessionTotalBytes,
            IsAccessDenied = app.AccessStatus == ProcessAccessStatus.AccessDeniedRequiresAdmin,
            IsProxyOrVpn = app.ProxyAdvisory.IsProxyOrVpn,
            ProxyTooltip = app.ProxyAdvisory.Explanation,
            Icon = icon,
            Action = action,
            DownloadLimitBps = dlCap,
            UploadLimitBps = ulCap,
            IsPriority = priority,
            IsDistraction = distraction,
            ActionBadge = action.ToString(),
            DownloadCapText = SpeedLimitPresets.FormatBytesPerSecond(dlCap),
            UploadCapText = SpeedLimitPresets.FormatBytesPerSecond(ulCap),
            EnforcementHint = verdictHint
        };
    }

    public void RefreshConnections(NetworkMonitorSnapshot snapshot, bool forceReorder = false)
    {
        var filter = _connectionsSearchText.Trim();
        var proto = _selectedProtocolFilter;
        var state = _selectedStateFilter;

        var query = snapshot.Connections.AsEnumerable();
        if (!string.IsNullOrEmpty(proto) && !string.Equals(proto, "All", StringComparison.OrdinalIgnoreCase))
        {
            query = query.Where(c =>
                string.Equals(c.AppProtocol, proto, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(c.Transport, proto, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrEmpty(state) && !string.Equals(state, "All", StringComparison.OrdinalIgnoreCase))
        {
            query = query.Where(c => string.Equals(c.State, state, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrEmpty(filter))
        {
            query = query.Where(c =>
                c.ProcessName.Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                c.RemoteAddress.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                c.LocalAddress.ToString().Contains(filter, StringComparison.OrdinalIgnoreCase) ||
                c.RemotePort.ToString().Contains(filter, StringComparison.Ordinal) ||
                (c.ReverseDns?.Contains(filter, StringComparison.OrdinalIgnoreCase) ?? false) ||
                _geoIp.Lookup(c.RemoteAddress).DisplayBadge.Contains(filter, StringComparison.OrdinalIgnoreCase));
        }

        var ordered = _connectionsSortMode switch
        {
            "Download" => query
                .OrderByDescending(c => c.BytesReceived ?? -1L)
                .ThenByDescending(c => c.BytesSent ?? -1L)
                .ThenBy(c => c.ProcessName, StringComparer.OrdinalIgnoreCase),
            "Upload" => query
                .OrderByDescending(c => c.BytesSent ?? -1L)
                .ThenByDescending(c => c.BytesReceived ?? -1L)
                .ThenBy(c => c.ProcessName, StringComparer.OrdinalIgnoreCase),
            "Process" => query
                .OrderBy(c => c.ProcessName, StringComparer.OrdinalIgnoreCase)
                .ThenByDescending(c => (c.BytesReceived.HasValue || c.BytesSent.HasValue) ? (c.BytesReceived ?? 0L) + (c.BytesSent ?? 0L) : -1L),
            "Protocol" => query
                .OrderBy(c => c.AppProtocol, StringComparer.OrdinalIgnoreCase)
                .ThenByDescending(c => (c.BytesReceived.HasValue || c.BytesSent.HasValue) ? (c.BytesReceived ?? 0L) + (c.BytesSent ?? 0L) : -1L),
            "State" => query
                .OrderByDescending(c => c.State == "ESTABLISHED")
                .ThenBy(c => c.State, StringComparer.OrdinalIgnoreCase)
                .ThenBy(c => c.ProcessName, StringComparer.OrdinalIgnoreCase),
            _ => query
                .OrderByDescending(c => (c.BytesReceived.HasValue || c.BytesSent.HasValue) ? (c.BytesReceived ?? 0L) + (c.BytesSent ?? 0L) : -1L)
                .ThenByDescending(c => c.State == "ESTABLISHED")
                .ThenBy(c => c.ProcessName, StringComparer.OrdinalIgnoreCase)
        };

        var orderedAll = ordered.ToArray();
        var rows = orderedAll
            .Take(400)
            .Select(c =>
            {
                string verdict = IsDryRunMode
                    ? _firewallEngine.Evaluate(new PacketFlowMetadata
                    {
                        ProcessId = c.ProcessId,
                        AppPath = c.ExecutablePath ?? c.ProcessName,
                        AppName = c.ProcessName,
                        Direction = TrafficDirection.Outbound,
                        IpProtocol = c.Transport == "UDP" ? 17 : 6,
                        LocalAddress = c.LocalAddress,
                        LocalPort = c.LocalPort,
                        RemoteAddress = c.RemoteAddress,
                        RemotePort = c.RemotePort
                    }).Action == RuleAction.Block ? "SIM: BLOCK" : "SIM: ALLOW"
                    : "MONITOR";

                var bytesDisplay = c.BytesReceived.HasValue && c.BytesSent.HasValue
                    ? $"↓ {HistoryBarChartControl.FormatBytes(c.BytesReceived.Value)} / ↑ {HistoryBarChartControl.FormatBytes(c.BytesSent.Value)}"
                    : _isElevatedFunc()
                        ? "—"
                        : "Requires Admin";

                var geo = _geoIp.Lookup(c.RemoteAddress);
                var totalBytes = (c.BytesReceived.HasValue || c.BytesSent.HasValue)
                    ? (c.BytesReceived ?? 0L) + (c.BytesSent ?? 0L)
                    : -1L;
                return new ConnectionRowViewModel(
                    Entry: c,
                    AppLabel: $"{c.ProcessName} ({c.ProcessId})",
                    ProtocolLabel: c.AppProtocol,
                    IpVersionLabel: c.IsIpV6 ? "IPv6" : "IPv4",
                    State: c.State,
                    LocalEndpoint: $"{c.LocalAddress}:{c.LocalPort}",
                    RemoteEndpoint: c.RemotePort > 0 ? $"{c.RemoteAddress}:{c.RemotePort}" : c.RemoteAddress.ToString(),
                    ReverseDnsDisplay: c.ReverseDns ?? (EnableReverseDns ? "Resolving..." : "—"),
                    BytesDisplay: bytesDisplay,
                    IsSharedCdn: c.CdnRisk.IsSharedCdnOrCritical,
                    CdnProvider: c.CdnRisk.ProviderName,
                    CdnWarningText: c.CdnRisk.WarningMessage,
                    IsProxyOrVpn: c.ProxyAdvisory.IsProxyOrVpn,
                    VerdictBadge: verdict,
                    GeoIpDisplay: geo.DisplayBadge,
                    GeoIpTooltip: geo.Tooltip,
                    TotalBytes: totalBytes);
            })
            .ToArray();

        // Reconcile Connections in-place so DataGridRow/TextBlock elements (and active hover ToolTips) stay alive across 1s ticks.
        if (IsConnectionsPointerOver && !forceReorder && Connections.Count > 0)
        {
            var desiredByKey = new Dictionary<string, ConnectionRowViewModel>(rows.Length, StringComparer.Ordinal);
            foreach (var r in rows)
            {
                desiredByKey[r.RowKey] = r;
            }

            var existingKeys = new HashSet<string>(StringComparer.Ordinal);
            foreach (var existing in Connections)
            {
                existingKeys.Add(existing.RowKey);
                if (desiredByKey.TryGetValue(existing.RowKey, out var updated))
                {
                    existing.ApplyFrom(updated);
                }
            }

            foreach (var r in rows)
            {
                if (!existingKeys.Contains(r.RowKey))
                {
                    Connections.Add(r);
                }
            }
        }
        else
        {
            var desiredKeySet = new HashSet<string>(rows.Select(r => r.RowKey), StringComparer.Ordinal);
            for (var i = Connections.Count - 1; i >= 0; i--)
            {
                if (!desiredKeySet.Contains(Connections[i].RowKey))
                {
                    Connections.RemoveAt(i);
                }
            }

            for (var i = 0; i < rows.Length; i++)
            {
                var target = rows[i];
                var existingIdx = -1;
                for (var j = i; j < Connections.Count; j++)
                {
                    if (string.Equals(Connections[j].RowKey, target.RowKey, StringComparison.Ordinal))
                    {
                        existingIdx = j;
                        break;
                    }
                }

                if (existingIdx >= 0)
                {
                    Connections[existingIdx].ApplyFrom(target);
                    if (existingIdx != i)
                    {
                        Connections.Move(existingIdx, i);
                    }
                }
                else
                {
                    Connections.Insert(i, target);
                }
            }
        }

        var shownCount = rows.Length;
        var totalMatched = orderedAll.Length;
        var measuredTcpCount = rows.Count(r => r.Entry.BytesReceived.HasValue || r.Entry.BytesSent.HasValue);
        var udpCount = rows.Count(r => string.Equals(r.Entry.Transport, "UDP", StringComparison.OrdinalIgnoreCase));
        var openTcpRx = rows.Sum(r => r.Entry.BytesReceived ?? 0L);
        var openTcpTx = rows.Sum(r => r.Entry.BytesSent ?? 0L);

        ulong sessRx, sessTx;
        if (_selectedAdapter.InterfaceLuid is null)
        {
            sessRx = snapshot.AggregatePhysicalBandwidth.SessionRxBytes;
            sessTx = snapshot.AggregatePhysicalBandwidth.SessionTxBytes;
        }
        else
        {
            var nic = snapshot.AllAdapters.FirstOrDefault(a => a.InterfaceLuid == _selectedAdapter.InterfaceLuid.Value);
            sessRx = nic?.SessionRxBytes ?? snapshot.AggregatePhysicalBandwidth.SessionRxBytes;
            sessTx = nic?.SessionTxBytes ?? snapshot.AggregatePhysicalBandwidth.SessionTxBytes;
        }

        var sessRxText = HistoryBarChartControl.FormatBytes((long)Math.Min(long.MaxValue, sessRx));
        var sessTxText = HistoryBarChartControl.FormatBytes((long)Math.Min(long.MaxValue, sessTx));
        var shownLabel = totalMatched > shownCount ? $"{shownCount} of {totalMatched} sockets" : $"{shownCount} sockets";

        ConnectionsSummaryPrimary = _isElevatedFunc()
            ? $"Shown: {shownLabel} ({measuredTcpCount} measured TCP, {udpCount} UDP)  ·  Open TCP Shown: ↓ {HistoryBarChartControl.FormatBytes(openTcpRx)} / ↑ {HistoryBarChartControl.FormatBytes(openTcpTx)}  ·  Session Total: ↓ {sessRxText} / ↑ {sessTxText}"
            : $"Shown: {shownLabel} ({udpCount} UDP)  ·  Per-socket bytes require Admin  ·  Session Total: ↓ {sessRxText} / ↑ {sessTxText}";
    }

    public void UpdateAppPolicy(
        AppRowViewModel row,
        AppDefaultAction? action = null,
        long? downloadLimitBps = null,
        long? uploadLimitBps = null,
        bool? isPriority = null,
        bool? isDistraction = null)
    {
        var updated = new AppPolicy
        {
            AppPath = row.PolicyPath,
            AppName = row.ProcessName,
            Action = action ?? row.Action,
            DownloadLimitBytesPerSec = downloadLimitBps ?? row.DownloadLimitBps,
            UploadLimitBytesPerSec = uploadLimitBps ?? row.UploadLimitBps,
            IsPriorityUnthrottled = isPriority ?? row.IsPriority,
            IsDistractionApp = isDistraction ?? row.IsDistraction,
            UpdatedUtc = DateTimeOffset.UtcNow
        };

        _store.UpsertAppPolicy(updated);
        _policiesCache[SqliteTrafficStore.NormalizeAppPath(updated.AppPath)] = updated;
        _firewallEngine.SetAppPolicy(updated);
        _shaperEngine.ApplyAppPolicy(updated);

        AddAlert($"Policy updated for '{updated.AppName}': {updated.Action}, DL={SpeedLimitPresets.FormatBytesPerSecond(updated.DownloadLimitBytesPerSec)}, UL={SpeedLimitPresets.FormatBytesPerSecond(updated.UploadLimitBytesPerSec)}, Priority={updated.IsPriorityUnthrottled}, Distraction={updated.IsDistractionApp}. ({ModeBadgeText})");
        if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
        {
            ScheduleComFirewallResync(immediate: false);
            StatusToast = $"Saved policy for {updated.AppName} — syncing to Windows Firewall...";
        }
        else if (_operatingMode == EngineOperatingMode.ActiveFilterAndShaper)
        {
            StatusToast = $"Applied policy for {updated.AppName} live in WinDivert engine.";
        }
        else
        {
            StatusToast = $"Saved policy for {updated.AppName} ({(IsDryRunMode ? "Active in DRY-RUN" : "Policy Store only")}).";
        }

        if (_latestSnapshot is not null)
        {
            RefreshApps(_latestSnapshot);
            RefreshTopAppsPreview(_latestSnapshot);
        }

        RefreshLimiterApps();
    }

    public void QuickBlockIp(ConnectionRowViewModel connRow)
    {
        var ip = connRow.Entry.RemoteAddress;
        if (IPAddress.Any.Equals(ip) || IPAddress.IPv6Any.Equals(ip))
        {
            StatusToast = "Cannot block unspecified address (0.0.0.0 / ::).";
            return;
        }

        var risk = CdnWarningCatalog.AssessIpBlockRisk(ip, connRow.Entry.ReverseDns);
        var confirmed = ConfirmBlockIpCallback?.Invoke(ip, connRow.Entry.ReverseDns, risk) ?? true;
        if (!confirmed)
        {
            return;
        }

        var cidr = ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"{ip}/128" : $"{ip}/32";
        var rule = new FirewallRule
        {
            Name = $"Block IP {ip}",
            Action = RuleAction.Block,
            Direction = TrafficDirection.Both,
            Protocol = RuleProtocol.Any,
            Scope = NetworkScope.Any,
            RemoteCidr = cidr,
            Notes = risk.IsSharedCdnOrCritical ? $"User confirmed CDN block ({risk.ProviderName})." : "Added from Connections inspector."
        };

        _store.UpsertFirewallRule(rule);
        ReloadRulesAndPoliciesIntoEngines();
        AddAlert($"Added block rule for {cidr} ({(risk.IsSharedCdnOrCritical ? $"CDN: {risk.ProviderName}" : "Custom IP")}).");
        if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
        {
            ScheduleComFirewallResync(immediate: false);
            StatusToast = $"Saved block rule for {cidr} — syncing to Windows Firewall...";
        }
        else
        {
            StatusToast = $"Saved block rule for {cidr} ({(IsDryRunMode ? "Simulated in DRY-RUN" : "Policy Store only")}).";
        }
    }

    public void QuickBlockApp(ConnectionRowViewModel connRow)
    {
        var policyPath = connRow.Entry.ExecutablePath ?? connRow.Entry.ProcessName;
        var policy = new AppPolicy
        {
            AppPath = policyPath,
            AppName = connRow.Entry.ProcessName,
            Action = AppDefaultAction.Block,
            UpdatedUtc = DateTimeOffset.UtcNow
        };
        _store.UpsertAppPolicy(policy);
        _policiesCache[SqliteTrafficStore.NormalizeAppPath(policy.AppPath)] = policy;
        _firewallEngine.SetAppPolicy(policy);
        AddAlert($"Blocked app '{policy.AppName}' ({ModeBadgeText}).");
        if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
        {
            ScheduleComFirewallResync(immediate: false);
            StatusToast = $"Saved block policy for {policy.AppName} — syncing to Windows Firewall...";
        }
        else
        {
            StatusToast = $"Saved block policy for {policy.AppName} ({(IsDryRunMode ? "Simulated in DRY-RUN" : "Policy Store only")}).";
        }
    }

    public static string FormatConnectionCopyText(ConnectionRowViewModel connRow) =>
        $"{connRow.AppLabel} | Path: {connRow.Entry.DisplayPath} | {connRow.ProtocolLabel} ({connRow.IpVersionLabel}) | {connRow.State} | {connRow.LocalEndpoint} -> {connRow.RemoteEndpoint} | GeoIP: {connRow.GeoIpDisplay} | Bytes: {connRow.BytesDisplay} | rDNS: {connRow.ReverseDnsDisplay}";

    public void CopyConnectionDetails(ConnectionRowViewModel connRow)
    {
        var text = FormatConnectionCopyText(connRow);
        try
        {
            Clipboard.SetText(text);
            StatusToast = "Copied connection details to clipboard.";
        }
        catch (Exception ex)
        {
            _logger.Warn("Clipboard", $"Failed to copy text: {ex.Message}");
        }
    }

    private void TogglePanic()
    {
        if (!_firewallEngine.IsPanicMode)
        {
            _firewallEngine.ActivatePanicBlockInternet();
            IsPanicMode = true;
            AddAlert($"Panic / Block Internet activated ({ModeBadgeText}). DHCP/ICMPv4-PMTUD/ICMPv6/Loopback remain protected.");
            if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
            {
                ScheduleComFirewallResync(immediate: true);
                StatusToast = "PANIC applied immediately to Windows Firewall (Ratewall_Panic_Outbound_Block).";
            }
            else
            {
                StatusToast = IsDryRunMode
                    ? "PANIC active in DRY-RUN simulation. Click Restore to revert."
                    : _operatingMode == EngineOperatingMode.ActiveFilterAndShaper
                        ? "PANIC active live in WinDivert engine. Click Panic again to restore."
                        : "PANIC staged in Policy Engine (OS internet untouched in MONITORING ONLY).";
            }
        }
        else
        {
            _firewallEngine.RestoreFromPanic();
            IsPanicMode = false;
            ActiveProfile = _firewallEngine.ActiveProfile;
            AddAlert("Restored from Panic mode to previous profile.");
            if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
            {
                ScheduleComFirewallResync(immediate: true);
                StatusToast = $"Panic mode cleared on Windows Firewall — restored to {ActiveProfile}.";
            }
            else
            {
                StatusToast = $"Panic mode cleared — restored to {ActiveProfile}.";
            }
        }
    }

    private void AddFirewallRule()
    {
        if (string.IsNullOrWhiteSpace(NewRuleName))
        {
            StatusToast = "Please enter a rule name.";
            return;
        }

        if (!string.IsNullOrWhiteSpace(NewRuleCidr) && !IpCidrPrefix.TryParse(NewRuleCidr, out _))
        {
            StatusToast = $"Invalid IPv4/IPv6 CIDR format: '{NewRuleCidr}'.";
            return;
        }

        var rule = new FirewallRule
        {
            Name = NewRuleName.Trim(),
            Action = NewRuleAction,
            Direction = NewRuleDirection,
            Protocol = NewRuleProtocol,
            Scope = NewRuleScope,
            AppPath = string.IsNullOrWhiteSpace(NewRuleAppPath) ? null : NewRuleAppPath.Trim(),
            RemoteCidr = string.IsNullOrWhiteSpace(NewRuleCidr) ? null : NewRuleCidr.Trim(),
            RemotePorts = string.IsNullOrWhiteSpace(NewRulePorts) ? null : NewRulePorts.Trim(),
            LocalPorts = string.IsNullOrWhiteSpace(NewRuleLocalPorts) ? null : NewRuleLocalPorts.Trim(),
            Priority = 100
        };

        try
        {
            _store.UpsertFirewallRule(rule);
            ReloadRulesAndPoliciesIntoEngines();
            NewRuleName = string.Empty;
            NewRuleAppPath = string.Empty;
            NewRuleCidr = string.Empty;
            NewRulePorts = string.Empty;
            NewRuleLocalPorts = string.Empty;
            AddAlert($"Created rule '{rule.Name}' ({rule.Action}, {rule.Direction}, {rule.Scope}).");
            if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
            {
                ScheduleComFirewallResync(immediate: false);
                StatusToast = $"Saved rule '{rule.Name}' — syncing to Windows Firewall...";
            }
            else
            {
                StatusToast = $"Saved rule '{rule.Name}' ({ModeBadgeText}).";
            }
        }
        catch (Exception ex)
        {
            StatusToast = $"Rule error: {ex.Message}";
            _logger.Warn("Firewall", $"Failed to add rule: {ex.Message}", ex);
        }
    }

    private void DeleteFirewallRule(object? param)
    {
        if (param is not FirewallRuleRowViewModel row)
        {
            return;
        }

        _store.DeleteFirewallRule(row.Rule.Id);
        ReloadRulesAndPoliciesIntoEngines();
        if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
        {
            ScheduleComFirewallResync(immediate: false);
            StatusToast = $"Deleted rule '{row.Rule.Name}' — syncing Windows Firewall...";
        }
        else
        {
            StatusToast = $"Deleted rule '{row.Rule.Name}'.";
        }
    }

    private void ToggleFirewallRule(object? param)
    {
        if (param is not FirewallRuleRowViewModel row)
        {
            return;
        }

        var toggled = row.Rule with { IsEnabled = !row.Rule.IsEnabled };
        _store.UpsertFirewallRule(toggled);
        ReloadRulesAndPoliciesIntoEngines();
        if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
        {
            ScheduleComFirewallResync(immediate: false);
            StatusToast = $"{(toggled.IsEnabled ? "Enabled" : "Disabled")} rule '{toggled.Name}' — syncing Windows Firewall...";
        }
        else
        {
            StatusToast = $"{(toggled.IsEnabled ? "Enabled" : "Disabled")} rule '{toggled.Name}'.";
        }
    }

    private void RefreshExternalBlockRules(NetworkMonitorSnapshot snapshot)
    {
        var list = snapshot.FirewallAudit.ConflictingNonRatewallOutboundBlockRules;
        if (ExternalWindowsBlockRules.Count == list.Count && list.Count > 0)
        {
            return;
        }

        ExternalWindowsBlockRules.Clear();
        foreach (var r in list)
        {
            ExternalWindowsBlockRules.Add(r);
        }
    }

    private void RefreshFirewallAuditNow()
    {
        var snapshot = _monitor.CaptureSnapshot(forceFirewallAuditRefresh: true);
        _latestSnapshot = snapshot;
        RefreshExternalBlockRules(snapshot);
        OrphanedRatewallRuleCount = snapshot.EngineStatus.OrphanedRatewallRuleCount;
        ExternalBlockRuleCount = snapshot.EngineStatus.ConflictingWindowsOutboundBlockRuleCount;
        StatusToast = $"Read-only firewall scan complete: {OrphanedRatewallRuleCount} Ratewall_* rules, {ExternalBlockRuleCount} external outbound blocks.";
    }

    private void SimulateAskPrompt()
    {
        var flow = new PacketFlowMetadata
        {
            ProcessId = 9876,
            AppPath = $@"C:\Temp\SimulatedApp_{Random.Shared.Next(100, 999)}.exe",
            AppName = $"SimApp_{Random.Shared.Next(10, 99)}.exe",
            Direction = TrafficDirection.Outbound,
            IpProtocol = 6,
            LocalAddress = IPAddress.Parse("192.168.1.50"),
            LocalPort = 54321,
            RemoteAddress = IPAddress.Parse("198.51.100.42"),
            RemotePort = 443,
            PayloadBytes = 1024
        };

        _askQueue.GetOrEnqueue(flow, out _);
        RefreshAskPrompts();
        StatusToast = $"Enqueued simulated Ask prompt ({AskTimeoutSeconds}s timeout -> {_askQueue.TimeoutFallbackMode}).";
    }

    public void ResolveAskPrompt(AskPromptRowViewModel row, AskResolution resolution) =>
        ResolveAskPrompt(row.AppPath, row.AppName, resolution);

    public void ResolveAskPrompt(string appPath, string appName, AskResolution resolution)
    {
        _askQueue.ResolvePrompt(appPath, resolution);

        if (resolution is AskResolution.AllowPermanent or AskResolution.BlockPermanent)
        {
            var normalized = SqliteTrafficStore.NormalizeAppPath(appPath);
            _policiesCache.TryGetValue(normalized, out var existing);
            var effectiveName = string.IsNullOrWhiteSpace(appName)
                ? existing?.AppName ?? Path.GetFileName(appPath)
                : appName;
            var policy = new AppPolicy
            {
                AppPath = existing?.AppPath ?? appPath,
                AppName = effectiveName,
                Action = resolution == AskResolution.AllowPermanent ? AppDefaultAction.Allow : AppDefaultAction.Block,
                DownloadLimitBytesPerSec = existing?.DownloadLimitBytesPerSec ?? 0,
                UploadLimitBytesPerSec = existing?.UploadLimitBytesPerSec ?? 0,
                IsPriorityUnthrottled = existing?.IsPriorityUnthrottled ?? false,
                IsDistractionApp = existing?.IsDistractionApp ?? false,
                UpdatedUtc = DateTimeOffset.UtcNow
            };
            _store.UpsertAppPolicy(policy);
            _policiesCache[normalized] = policy;
            _firewallEngine.SetAppPolicy(policy);
            if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
            {
                ScheduleComFirewallResync(immediate: false);
            }
        }

        RefreshAskPrompts();
        if (_latestSnapshot is not null)
        {
            RefreshApps(_latestSnapshot);
        }

        var scopeNote = resolution is AskResolution.AllowPermanent or AskResolution.BlockPermanent
            ? " (saved permanently)"
            : " (this session only)";
        AddAlert($"Resolved Ask prompt '{appName}' -> {resolution}{scopeNote}.", AlertSeverity.Info, AlertCategory.AskQueue);
        StatusToast = $"Ask decision for {appName}: {resolution}{scopeNote}.";
    }

    private void ResolveAsk(object? param)
    {
        if (param is not string spec)
        {
            return;
        }

        var parts = spec.Split('|');
        if (parts.Length != 2 || !Enum.TryParse<AskResolution>(parts[1], out var res))
        {
            return;
        }

        ResolveAskPrompt(parts[0], Path.GetFileName(parts[0]), res);
    }

    private void RefreshAskPrompts()
    {
        var now = DateTimeOffset.UtcNow;
        var pending = _askQueue.GetPendingPrompts();
        PendingAskPrompts.Clear();
        foreach (var item in pending)
        {
            var rem = Math.Max(0, (int)Math.Ceiling((item.ExpiresUtc - now).TotalSeconds));
            PendingAskPrompts.Add(new AskPromptRowViewModel(
                item,
                item.AppName,
                item.AppPath,
                $"{rem}s remaining",
                _askFailClosedOnTimeout
                    ? "Timeout -> TemporarySessionDeny (Fail-Closed)"
                    : "Timeout -> TemporarySessionAllow"));
        }
    }

    private void RunDryRunShapingBurst()
    {
        // [N-05] & [S-08] Execute DRY-RUN burst on an isolated shaper using cached policies so live _shaperEngine
        // is NEVER polluted with C:\Demo\Downloader.exe and lock-free fast-path stays intact.
        var simShaper = new TrafficShaperEngine(_safetyGuard);
        simShaper.SetGlobalLimits(_globalDownloadLimitBps, _globalUploadLimitBps);

        var policies = _policiesCache.Values
            .Where(p => p.DownloadLimitBytesPerSec > 0 || p.UploadLimitBytesPerSec > 0 || p.IsPriorityUnthrottled)
            .ToArray();

        if (policies.Length == 0)
        {
            var demo = new AppPolicy
            {
                AppPath = @"C:\Demo\Downloader.exe",
                AppName = "Downloader (Demo)",
                DownloadLimitBytesPerSec = SpeedLimitPresets.Kb500,
                UploadLimitBytesPerSec = SpeedLimitPresets.Kb100
            };
            policies = [demo];
        }

        var totalDelayed = 0;
        var totalDropped = 0;
        foreach (var policy in policies)
        {
            simShaper.ApplyAppPolicy(policy);
            for (var i = 0; i < 18; i++)
            {
                var decision = simShaper.EvaluatePacket(new PacketFlowMetadata
                {
                    ProcessId = 3100,
                    AppPath = policy.AppPath,
                    AppName = policy.AppName,
                    Direction = TrafficDirection.Inbound,
                    IpProtocol = 6,
                    LocalAddress = IPAddress.Parse("192.168.1.50"),
                    LocalPort = 52000,
                    RemoteAddress = IPAddress.Parse("198.51.100.77"),
                    RemotePort = 443,
                    PayloadBytes = 16_384
                });
                if (decision.Action == ShaperAction.Delay)
                {
                    totalDelayed++;
                    simShaper.CompleteDelayedPacket(TrafficDirection.Inbound);
                }
                else if (decision.Action == ShaperAction.DropCongestion)
                {
                    totalDropped++;
                }
            }
        }

        var simTelemetry = simShaper.GetAppTelemetry()
            .ToDictionary(t => SqliteTrafficStore.NormalizeAppPath(t.AppPath), StringComparer.Ordinal);
        LimiterApps.Clear();
        foreach (var p in policies)
        {
            var key = SqliteTrafficStore.NormalizeAppPath(p.AppPath);
            simTelemetry.TryGetValue(key, out var tel);
            var actualDl = tel?.ActualDownloadBps ?? 0;
            var actualUl = tel?.ActualUploadBps ?? 0;
            var dlPct = p.DownloadLimitBytesPerSec > 0 ? Math.Clamp(actualDl * 100.0 / p.DownloadLimitBytesPerSec, 0, 100) : 0;
            var ulPct = p.UploadLimitBytesPerSec > 0 ? Math.Clamp(actualUl * 100.0 / p.UploadLimitBytesPerSec, 0, 100) : 0;
            LimiterApps.Add(new LimiterAppRowViewModel(
                AppName: p.AppName,
                AppPath: p.AppPath,
                ActualDownloadText: SpeedLimitPresets.FormatLiveRate(actualDl),
                DownloadLimitText: SpeedLimitPresets.FormatBytesPerSecond(p.DownloadLimitBytesPerSec),
                DownloadFillPercent: dlPct,
                ActualUploadText: SpeedLimitPresets.FormatLiveRate(actualUl),
                UploadLimitText: SpeedLimitPresets.FormatBytesPerSecond(p.UploadLimitBytesPerSec),
                UploadFillPercent: ulPct,
                IsPriority: p.IsPriorityUnthrottled,
                PriorityText: p.IsPriorityUnthrottled ? "PRIORITY" : "STANDARD",
                DelayedPackets: tel?.DelayedPackets ?? 0,
                DroppedPackets: tel?.DroppedPackets ?? 0));
        }

        AddAlert($"Executed isolated DRY-RUN shaping burst (delayed={totalDelayed}, dropped={totalDropped}; live shaper untouched).");
        StatusToast = $"Isolated DRY-RUN shaping burst completed (delayed={totalDelayed}, dropped={totalDropped}).";
    }

    private void RunFullDryRunSuite()
    {
        // [F-02] Run simulation strictly on an isolated :memory: SQLite store so user's real DB is never polluted!
        using var isolatedStore = new SqliteTrafficStore(":memory:", _logger);
        var simulator = new DryRunTrafficSimulator();
        var report = simulator.RunAllScenarios(isolatedStore, _logger);
        AddAlert($"Isolated DRY-RUN Suite: {report.TotalScenarios} scenarios, {report.AllowedCount} allowed, {report.BlockedCount} blocked, {report.ExemptCount} exempt, {report.DelayedCount} delayed (real DB untouched).");
        StatusToast = $"Isolated DRY-RUN complete: {report.TotalScenarios} scenarios passed (real DB & rules untouched).";
    }

    private void InitializeLimiterPresets()
    {
        LimiterPresets.Clear();
        LimiterPresets.Add(new LimiterPresetViewModel
        {
            Key = "Unrestricted",
            DisplayName = "Unrestricted",
            Description = "Full line speed (0 = Unlimited)",
            RecommendedDownloadKbPerSec = 0,
            RecommendedUploadKbPerSec = 0,
            OnValuesChanged = OnLimiterPresetValuesChanged
        });
        LimiterPresets.Add(new LimiterPresetViewModel
        {
            Key = "Focus",
            DisplayName = "Focus",
            Description = "Smooth work & HD calls without update spikes",
            RecommendedDownloadKbPerSec = 2048,
            RecommendedUploadKbPerSec = 512,
            OnValuesChanged = OnLimiterPresetValuesChanged
        });
        LimiterPresets.Add(new LimiterPresetViewModel
        {
            Key = "Gaming",
            DisplayName = "Gaming",
            Description = "Caps upload to prevent ping bufferbloat",
            RecommendedDownloadKbPerSec = 0,
            RecommendedUploadKbPerSec = 512,
            OnValuesChanged = OnLimiterPresetValuesChanged
        });
        LimiterPresets.Add(new LimiterPresetViewModel
        {
            Key = "Saver",
            DisplayName = "Metered Saver",
            Description = "Conserves mobile hotspot & metered data",
            RecommendedDownloadKbPerSec = 350,
            RecommendedUploadKbPerSec = 128,
            OnValuesChanged = OnLimiterPresetValuesChanged
        });
    }

    private void OnLimiterPresetValuesChanged(LimiterPresetViewModel preset)
    {
        var keyLower = preset.Key.ToLowerInvariant();
        PersistSetting($"limiter_preset_{keyLower}_dl_kb", preset.DownloadKbPerSec);
        PersistSetting($"limiter_preset_{keyLower}_ul_kb", preset.UploadKbPerSec);

        if (preset.IsActive)
        {
            GlobalDownloadLimitBps = preset.DownloadKbPerSec * 1024L;
            GlobalUploadLimitBps = preset.UploadKbPerSec * 1024L;
        }
    }

    private void SetActiveLimiterPresetKey(string key)
    {
        var matched = LimiterPresets.FirstOrDefault(p => string.Equals(p.Key, key, StringComparison.OrdinalIgnoreCase))
            ?? LimiterPresets.FirstOrDefault();
        if (matched is null)
        {
            return;
        }

        ActiveLimiterPresetKey = matched.Key;
        foreach (var preset in LimiterPresets)
        {
            preset.IsActive = ReferenceEquals(preset, matched);
        }
    }

    private void ApplyLimiterPreset(object? param)
    {
        LimiterPresetViewModel? target = param switch
        {
            LimiterPresetViewModel vm => vm,
            string key => LimiterPresets.FirstOrDefault(p => string.Equals(p.Key, key, StringComparison.OrdinalIgnoreCase)),
            _ => null
        };

        if (target is null)
        {
            return;
        }

        target.NormalizeInputs();
        var keyLower = target.Key.ToLowerInvariant();
        PersistSetting($"limiter_preset_{keyLower}_dl_kb", target.DownloadKbPerSec);
        PersistSetting($"limiter_preset_{keyLower}_ul_kb", target.UploadKbPerSec);

        SetActiveLimiterPresetKey(target.Key);
        PersistSetting("active_limiter_preset", target.Key);

        GlobalDownloadLimitBps = target.DownloadKbPerSec * 1024L;
        GlobalUploadLimitBps = target.UploadKbPerSec * 1024L;
        StatusToast = $"Applied '{target.DisplayName}' preset ({target.SummaryBadge}) — {ModeBadgeText}.";
    }

    private void ResetLimiterPresetsToRecommended()
    {
        foreach (var preset in LimiterPresets)
        {
            preset.SetValuesSilently(preset.RecommendedDownloadKbPerSec, preset.RecommendedUploadKbPerSec);
            var keyLower = preset.Key.ToLowerInvariant();
            PersistSetting($"limiter_preset_{keyLower}_dl_kb", preset.DownloadKbPerSec);
            PersistSetting($"limiter_preset_{keyLower}_ul_kb", preset.UploadKbPerSec);
        }

        var active = LimiterPresets.FirstOrDefault(p => p.IsActive) ?? LimiterPresets.FirstOrDefault();
        if (active is not null)
        {
            GlobalDownloadLimitBps = active.DownloadKbPerSec * 1024L;
            GlobalUploadLimitBps = active.UploadKbPerSec * 1024L;
        }

        StatusToast = "Limiter presets reset to recommended defaults.";
    }

    private void ClearLimiterAppCap(object? param)
    {
        if (param is not LimiterAppRowViewModel row)
        {
            return;
        }

        var key = SqliteTrafficStore.NormalizeAppPath(row.AppPath);
        _policiesCache.TryGetValue(key, out var existing);
        var updated = new AppPolicy
        {
            AppPath = existing?.AppPath ?? row.AppPath,
            AppName = existing?.AppName ?? row.AppName,
            Action = existing?.Action ?? AppDefaultAction.Default,
            DownloadLimitBytesPerSec = 0,
            UploadLimitBytesPerSec = 0,
            IsPriorityUnthrottled = false,
            IsDistractionApp = existing?.IsDistractionApp ?? false,
            UpdatedUtc = DateTimeOffset.UtcNow
        };

        _store.UpsertAppPolicy(updated);
        _policiesCache[key] = updated;
        _shaperEngine.ApplyAppPolicy(updated);
        RefreshLimiterApps();
        if (_latestSnapshot is not null)
        {
            RefreshApps(_latestSnapshot);
        }

        AddAlert($"Cleared speed caps and priority for '{updated.AppName}'.");
        StatusToast = $"Cleared speed caps and priority for {updated.AppName}.";
    }

    private static string FormatCompactCap(long bps)
    {
        if (bps >= 1024 * 1024)
        {
            var mb = bps / (1024.0 * 1024.0);
            return mb % 1 == 0 ? $"{mb:0}M" : $"{mb:0.#}M";
        }

        if (bps >= 1024)
        {
            return $"{bps / 1024.0:0}K";
        }

        return $"{bps}B";
    }

    private void RefreshLimiterApps()
    {
        var telemetry = _shaperEngine.GetAppTelemetry()
            .ToDictionary(t => SqliteTrafficStore.NormalizeAppPath(t.AppPath));
        var policies = _policiesCache.Values
            .Where(p => p.DownloadLimitBytesPerSec > 0 || p.UploadLimitBytesPerSec > 0 || p.IsPriorityUnthrottled)
            .ToArray();

        LimiterApps.Clear();
        foreach (var p in policies)
        {
            var key = SqliteTrafficStore.NormalizeAppPath(p.AppPath);
            telemetry.TryGetValue(key, out var tel);
            var actualDl = tel?.ActualDownloadBps ?? 0;
            var actualUl = tel?.ActualUploadBps ?? 0;
            var dlPct = p.DownloadLimitBytesPerSec > 0 ? Math.Clamp(actualDl * 100.0 / p.DownloadLimitBytesPerSec, 0, 100) : 0;
            var ulPct = p.UploadLimitBytesPerSec > 0 ? Math.Clamp(actualUl * 100.0 / p.UploadLimitBytesPerSec, 0, 100) : 0;

            var showRate = IsDryRunMode || tel is not null || _isElevatedFunc();
            LimiterApps.Add(new LimiterAppRowViewModel(
                AppName: p.AppName,
                AppPath: p.AppPath,
                ActualDownloadText: showRate ? SpeedLimitPresets.FormatLiveRate(actualDl) : "Requires Admin",
                DownloadLimitText: SpeedLimitPresets.FormatBytesPerSecond(p.DownloadLimitBytesPerSec),
                DownloadFillPercent: dlPct,
                ActualUploadText: showRate ? SpeedLimitPresets.FormatLiveRate(actualUl) : "Requires Admin",
                UploadLimitText: SpeedLimitPresets.FormatBytesPerSecond(p.UploadLimitBytesPerSec),
                UploadFillPercent: ulPct,
                IsPriority: p.IsPriorityUnthrottled,
                PriorityText: p.IsPriorityUnthrottled ? "PRIORITY" : "STANDARD",
                DelayedPackets: tel?.DelayedPackets ?? 0,
                DroppedPackets: tel?.DroppedPackets ?? 0));
        }
    }

    private void UpdateLimiterSummary()
    {
        LimiterSummaryText = $"Global Cap — Download: {SpeedLimitPresets.FormatBytesPerSecond(_globalDownloadLimitBps)}   |   Upload: {SpeedLimitPresets.FormatBytesPerSecond(_globalUploadLimitBps)}";
    }

    private void RefreshHistory()
    {
        var now = _timeProvider.GetUtcNow();
        var from = _selectedHistoryPeriod switch
        {
            "24 Hours" => now.AddHours(-24),
            "30 Days" => now.AddDays(-30),
            "90 Days" => now.AddDays(-90),
            _ => now.AddDays(-7)
        };

        var series = _store.GetHourlySeries(from, now);
        _chartBuffer.HydrateFromHourlyHistory(series);

        if (_selectedHistoryPeriod == "24 Hours")
        {
            HistoryBars = series
                .GroupBy(s => s.BucketUtc)
                .OrderBy(g => g.Key)
                .Select(g => new HistoryBarBucket(g.Key.ToLocalTime().ToString("HH:mm"), g.Sum(x => x.RxBytes), g.Sum(x => x.TxBytes)))
                .ToArray();
        }
        else
        {
            HistoryBars = series
                .GroupBy(s => s.BucketUtc.ToLocalTime().Date)
                .OrderBy(g => g.Key)
                .Select(g => new HistoryBarBucket(g.Key.ToString("MM-dd"), g.Sum(x => x.RxBytes), g.Sum(x => x.TxBytes)))
                .ToArray();
        }

        var top = _store.GetTopApps(from, now, 30);
        var grandTotal = Math.Max(1L, top.Sum(t => t.TotalBytes));
        HistoryTopApps.Clear();
        foreach (var app in top)
        {
            HistoryTopApps.Add(new TopAppUsageRowViewModel(
                app.AppName,
                app.AppPath,
                HistoryBarChartControl.FormatBytes(app.RxBytes),
                HistoryBarChartControl.FormatBytes(app.TxBytes),
                HistoryBarChartControl.FormatBytes(app.TotalBytes),
                app.TotalBytes * 100.0 / grandTotal));
        }

        var quotaStatuses = _rollingQuotaMonitor.EvaluateEffectiveStatuses(_store, now, includeDisabled: true);
        Quotas.Clear();
        foreach (var qs in quotaStatuses)
        {
            var levelText = !qs.Quota.IsEnabled
                ? "Paused"
                : qs.Quota.AutoBlockOnExceeded
                    ? $"{qs.Level} · AutoBlk"
                    : qs.Level.ToString();
            Quotas.Add(new QuotaRowViewModel(
                qs.Quota,
                qs.Quota.AppPath is null ? "All Apps" : Path.GetFileName(qs.Quota.AppPath),
                qs.Quota.Period.ToString(),
                $"{HistoryBarChartControl.FormatBytes(qs.UsedBytes)} / {HistoryBarChartControl.FormatBytes(qs.Quota.LimitBytes)}",
                Math.Clamp(qs.PercentUsed, 0, 100),
                qs.Level,
                levelText));
        }

        EvaluateQuotaAlertsAndEnforcement(quotaStatuses);
    }

    public void RehydrateRollingQuotaMonitor()
    {
        try
        {
            _rollingQuotaMonitor.Rehydrate(_store, _timeProvider.GetUtcNow());
        }
        catch (ObjectDisposedException)
        {
            // Ignore during shutdown.
        }
    }

    public QuotaEvaluationOutcome? RecordLiveTrafficAndCheckQuotas(
        DateTimeOffset timestampUtc,
        IEnumerable<(string AppPath, string AppName, long RxBytes, long TxBytes)> deltas)
    {
        foreach (var (appPath, appName, rx, tx) in deltas)
        {
            if (rx > 0 || tx > 0)
            {
                RecordSessionAppTraffic(appPath, appName, rx, tx);
                _rollingQuotaMonitor.RecordLiveTraffic(timestampUtc, appPath, appName, rx, tx);
            }
        }

        QuotaEvaluationOutcome? outcome;
        try
        {
            outcome = _rollingQuotaMonitor.EvaluateIfDue(_store, timestampUtc, includeDisabled: false);
        }
        catch (ObjectDisposedException)
        {
            return null;
        }

        if (outcome is not null)
        {
            var captured = outcome.Statuses;
            _uiPost(() =>
            {
                if (!_disposed)
                {
                    EvaluateQuotaAlertsAndEnforcement(captured);
                }
            });
        }

        return outcome;
    }

    public void EvaluateAndEnforceQuotasNow()
    {
        var statuses = _rollingQuotaMonitor.EvaluateEffectiveStatuses(_store, _timeProvider.GetUtcNow(), includeDisabled: false);
        EvaluateQuotaAlertsAndEnforcement(statuses);
    }

    private void EvaluateQuotaAlertsAndEnforcement(IReadOnlyList<QuotaAlertStatus> statuses)
    {
        foreach (var qs in statuses)
        {
            var q = qs.Quota;
            if (!q.IsEnabled)
            {
                continue;
            }

            if (qs.Level == QuotaAlertLevel.WarningReached && _warnedQuotaIds.Add(q.Id))
            {
                AddAlert(
                    $"Quota '{q.Name}' reached {qs.PercentUsed:0.#}% ({HistoryBarChartControl.FormatBytes(qs.UsedBytes)} / {HistoryBarChartControl.FormatBytes(q.LimitBytes)}).",
                    AlertSeverity.Warning,
                    AlertCategory.Quota);
            }
            else if (qs.Level == QuotaAlertLevel.Exceeded)
            {
                if (!q.AutoBlockOnExceeded)
                {
                    if (_warnedQuotaIds.Add($"{q.Id}:exceeded"))
                    {
                        AddAlert(
                            $"Quota '{q.Name}' exceeded ({HistoryBarChartControl.FormatBytes(qs.UsedBytes)} / {HistoryBarChartControl.FormatBytes(q.LimitBytes)}). Alert-only mode.",
                            AlertSeverity.Warning,
                            AlertCategory.Quota);
                    }

                    continue;
                }

                if (_operatingMode == EngineOperatingMode.MonitoringOnly)
                {
                    if (_warnedQuotaIds.Add($"{q.Id}:mon-only-exceeded"))
                    {
                        AddAlert(
                            $"Quota '{q.Name}' exceeded (Auto-Block armed, but MONITORING ONLY mode does not enforce OS blocks).",
                            AlertSeverity.Warning,
                            AlertCategory.Quota);
                    }

                    continue;
                }

                if (!_enforcedExceededQuotaIds.Add(q.Id))
                {
                    continue;
                }

                if (!string.IsNullOrWhiteSpace(q.AppPath))
                {
                    var normalizedTarget = SqliteTrafficStore.NormalizeAppPath(q.AppPath);
                    var selfNormalized = string.IsNullOrWhiteSpace(_safetyGuard.Options.SelfExecutablePath)
                        ? null
                        : SqliteTrafficStore.NormalizeAppPath(_safetyGuard.Options.SelfExecutablePath);
                    if (selfNormalized is not null && string.Equals(normalizedTarget, selfNormalized, StringComparison.Ordinal))
                    {
                        _logger.Warn("Quota", $"Skipped Auto-Block for quota '{q.Name}' because target is Ratewall itself.");
                        continue;
                    }

                    _policiesCache.TryGetValue(normalizedTarget, out var existing);
                    var blockedPolicy = new AppPolicy
                    {
                        AppPath = existing?.AppPath ?? q.AppPath,
                        AppName = existing?.AppName ?? Path.GetFileName(q.AppPath),
                        Action = AppDefaultAction.Block,
                        DownloadLimitBytesPerSec = existing?.DownloadLimitBytesPerSec ?? 0,
                        UploadLimitBytesPerSec = existing?.UploadLimitBytesPerSec ?? 0,
                        IsPriorityUnthrottled = existing?.IsPriorityUnthrottled ?? false,
                        IsDistractionApp = existing?.IsDistractionApp ?? false,
                        UpdatedUtc = DateTimeOffset.UtcNow
                    };
                    _store.UpsertAppPolicy(blockedPolicy);
                    _policiesCache[normalizedTarget] = blockedPolicy;
                    _firewallEngine.SetAppPolicy(blockedPolicy);
                    if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
                    {
                        ScheduleComFirewallResync(immediate: false);
                    }

                    AddAlert(
                        $"Quota '{q.Name}' exceeded — Auto-Blocked '{blockedPolicy.AppName}' ({ModeBadgeText}).",
                        AlertSeverity.Critical,
                        AlertCategory.Quota);
                    StatusToast = $"Quota '{q.Name}' exceeded — blocked {blockedPolicy.AppName}.";
                    if (_latestSnapshot is not null)
                    {
                        RefreshApps(_latestSnapshot);
                    }
                }
                else
                {
                    // Panic precedence: if Panic is already active, preserve it without weakening or re-logging.
                    if (!IsPanicMode)
                    {
                        _firewallEngine.ActivatePanicBlockInternet();
                        IsPanicMode = true;
                        if (_operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
                        {
                            ScheduleComFirewallResync(immediate: true);
                        }

                        AddAlert(
                            $"Global quota '{q.Name}' exceeded — activated Panic / Block Internet ({ModeBadgeText}; protected exemptions preserved).",
                            AlertSeverity.Critical,
                            AlertCategory.Quota);
                        StatusToast = $"Global quota '{q.Name}' exceeded — Panic activated.";
                    }
                }
            }
        }
    }

    private void AddQuota()
    {
        NormalizeNumericInputs();
        if (string.IsNullOrWhiteSpace(NewQuotaName))
        {
            StatusToast = "Please enter a quota name.";
            return;
        }

        var bytes = (long)(NewQuotaLimitGb * 1024 * 1024 * 1024);
        var quota = new TrafficQuota
        {
            Id = _editingQuotaId ?? Guid.NewGuid().ToString("N"),
            Name = NewQuotaName.Trim(),
            AppPath = string.IsNullOrWhiteSpace(NewQuotaAppPath) ? null : NewQuotaAppPath.Trim(),
            Period = NewQuotaPeriod,
            LimitBytes = Math.Max(1024 * 1024, bytes),
            WarningThresholdPercent = 80,
            IsEnabled = true,
            AutoBlockOnExceeded = NewQuotaAutoBlock
        };
        _store.UpsertQuota(quota);
        _warnedQuotaIds.Remove(quota.Id);
        _warnedQuotaIds.Remove($"{quota.Id}:exceeded");
        _enforcedExceededQuotaIds.Remove(quota.Id);
        _editingQuotaId = null;
        NewQuotaAppPath = string.Empty;
        NewQuotaAutoBlock = false;
        RefreshHistory();
        var autoTag = quota.AutoBlockOnExceeded ? ", Auto-Block" : string.Empty;
        StatusToast = $"Saved quota '{quota.Name}' ({NewQuotaLimitGb:0.#} GB / {quota.Period}, {(quota.AppPath is null ? "All Apps" : Path.GetFileName(quota.AppPath))}{autoTag}).";
    }

    private void DeleteQuota(object? param)
    {
        if (param is not QuotaRowViewModel row)
        {
            return;
        }

        _store.DeleteQuota(row.Quota.Id);
        _warnedQuotaIds.Remove(row.Quota.Id);
        _warnedQuotaIds.Remove($"{row.Quota.Id}:exceeded");
        _enforcedExceededQuotaIds.Remove(row.Quota.Id);
        RefreshHistory();
        StatusToast = $"Deleted quota '{row.Quota.Name}'.";
    }

    private void ToggleQuota(object? param)
    {
        if (param is not QuotaRowViewModel row)
        {
            return;
        }

        var next = !row.Quota.IsEnabled;
        _store.SetQuotaEnabled(row.Quota.Id, next);
        _warnedQuotaIds.Remove(row.Quota.Id);
        _warnedQuotaIds.Remove($"{row.Quota.Id}:exceeded");
        _enforcedExceededQuotaIds.Remove(row.Quota.Id);
        RefreshHistory();
        StatusToast = $"{(next ? "Enabled" : "Paused")} quota '{row.Quota.Name}'.";
    }

    private void EditQuota(object? param)
    {
        if (param is not QuotaRowViewModel row)
        {
            return;
        }

        _editingQuotaId = row.Quota.Id;
        NewQuotaName = row.Quota.Name;
        NewQuotaAppPath = row.Quota.AppPath ?? string.Empty;
        NewQuotaLimitGb = Math.Round(row.Quota.LimitBytes / (1024.0 * 1024 * 1024), 2);
        NewQuotaPeriod = row.Quota.Period;
        NewQuotaAutoBlock = row.Quota.AutoBlockOnExceeded;
        StatusToast = $"Editing quota '{row.Quota.Name}' — adjust values and click Add/Save.";
    }

    private void RunWinDivertSelfTest()
    {
        StatusToast = "Running safe read-only WinDivert self-test...";
        var isElevated = _isElevatedFunc();
        _ = Task.Run(() =>
        {
            var report = WinDivertSelfTestRunner.RunSafeSelfTest(AppContext.BaseDirectory, isElevated, _logger);
            _uiPost(() =>
            {
                WinDivertSelfTestStatus = report.Summary;
                StatusToast = report.Summary;
                AddAlert($"[SelfTest] {report.Summary}");
            });
        });
    }

    private void UpdateWinDivertMetricsText()
    {
        if (_winDivertEngine is null)
        {
            WinDivertMetricsText = "WinDivert engine inactive (safe Monitoring / Dry-Run mode).";
            return;
        }

        var m = _winDivertEngine.GetMetrics();
        WinDivertMetricsText =
            $"Evaluated={m.PacketsEvaluated} | Forwarded={m.PacketsForwardedImmediate} | Delayed={m.PacketsDelayed} | Blocked={m.PacketsBlocked} | OverflowFailOpen={m.PacketsFailOpenOverflow} | Checksums={m.ChecksumsRecalculated} | FlowEvents={m.FlowEventsProcessed} | QueueDepth={m.DelayQueueDepth} | FailOpen={m.IsFailOpenTriggered}";
    }

    public void ScheduleComFirewallResync(bool immediate = false)
    {
        // [N-01] Never Dispose the previous CTS here while its Task.Delay may still hold its token;
        // each Task.Run disposes its own CTS in finally and catches both OperationCanceledException & ObjectDisposedException.
        CancellationTokenSource cts;
        lock (_comResyncLock)
        {
            try
            {
                _comResyncCts?.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Previous worker already completed and disposed its CTS.
            }

            cts = new CancellationTokenSource();
            _comResyncCts = cts;
        }

        var delay = immediate ? TimeSpan.Zero : _comResyncDebounce;
        // [N-02] Always run COM/WMI firewall sync off the UI thread, even for immediate Panic / QuickBlock.
        _ = Task.Run(async () =>
        {
            try
            {
                if (delay > TimeSpan.Zero)
                {
                    await Task.Delay(delay, cts.Token).ConfigureAwait(false);
                }

                if (!cts.IsCancellationRequested && _operatingMode == EngineOperatingMode.NetshFirewall && _comFirewallApplied)
                {
                    ExecuteComFirewallSync();
                }
            }
            catch (OperationCanceledException)
            {
                // Superseded by newer change.
            }
            catch (ObjectDisposedException)
            {
                // Safe guard if CTS was disposed during shutdown.
            }
            finally
            {
                cts.Dispose();
            }
        });
    }

    private void ExecuteComFirewallSync()
    {
        var result = _comFirewallBackend.SyncRules(
            _store.GetFirewallRules(),
            _store.GetAllAppPolicies(),
            IsPanicMode,
            _safetyGuard.Options,
            _isElevatedFunc(),
            activeProfile: ActiveProfile);
        _uiPost(() =>
        {
            AddAlert(result.Message);
            StatusToast = result.Succeeded
                ? $"Applied to Windows Firewall: {result.Message}"
                : $"Windows Firewall sync failed: {result.Message}";
        });
    }

    private void PurgeOldHistory()
    {
        var cutoff = DateTimeOffset.UtcNow.AddDays(-_retentionDays);
        _store.PurgeHistoryOlderThan(cutoff);
        RefreshHistory();
        StatusToast = $"Purged history older than {_retentionDays} days.";
    }

    private bool TryEnterActiveMode(EngineOperatingMode targetMode, out string error)
    {
        var confirmed = ConfirmActiveModeCallback?.Invoke(targetMode) ?? false;
        if (!confirmed)
        {
            error = $"Cancelled switching to {targetMode.ToDisplayBadge()}. Remaining in safe {_operatingMode.ToDisplayBadge()}.";
            return false;
        }

        var isElevated = _isElevatedFunc();
        if (!isElevated)
        {
            error = $"{targetMode.ToDisplayBadge()} requires Administrator privileges. Staying in {_operatingMode.ToDisplayBadge()}.";
            _logger.Warn("Engine", error);
            return false;
        }

        // [F-04] Start and verify the NEW mode FIRST; only tear down the previous mode AFTER the new mode succeeds!
        if (targetMode == EngineOperatingMode.NetshFirewall)
        {
            var result = _comFirewallBackend.SyncRules(
                _store.GetFirewallRules(),
                _store.GetAllAppPolicies(),
                IsPanicMode,
                _safetyGuard.Options,
                isElevated,
                activeProfile: ActiveProfile);
            if (!result.Succeeded)
            {
                error = $"{result.Message} Previous mode '{_operatingMode.ToDisplayBadge()}' remains intact.";
                return false;
            }

            StopWinDivertResourcesOnly();
            _comFirewallApplied = true;
            AddAlert(result.Message);
            error = string.Empty;
            return true;
        }

        // ActiveFilterAndShaper via optional verified WinDivert 2.2.2-A binaries beside Ratewall.exe
        if (!DynamicWinDivertNativeApi.TryLoadFromDirectory(AppContext.BaseDirectory, out var api, out var loadError) || api is null)
        {
            error = $"{loadError} Previous mode '{_operatingMode.ToDisplayBadge()}' remains intact.";
            _logger.Warn("WinDivert", error);
            return false;
        }

        // [N-05] Rehydrate live shaper strictly from persisted user policies before starting WinDivert.
        _shaperEngine.ResetAndRehydrate(_policiesCache.Values, _globalDownloadLimitBps, _globalUploadLimitBps);

        var engine = new WinDivertActiveEngine(api, _firewallEngine, _shaperEngine, _monitor.ProcessCache, _logger);
        engine.FailOpenTriggered += (_, reason) =>
        {
            // [S-16] & [N-04] Detach engine immediately and dispose off the UI thread so Fail-Open never freezes WPF UI.
            _uiPost(() =>
            {
                StopWinDivertResourcesOnly(disposeAsync: true);
                AddAlert($"[CRITICAL FAIL-OPEN] {reason}");
                _operatingMode = EngineOperatingMode.MonitoringOnly;
                RaisePropertyChanged(nameof(OperatingMode));
                RaisePropertyChanged(nameof(ModeBadgeText));
                RaisePropertyChanged(nameof(PanicBadgeText));
                RaisePropertyChanged(nameof(ModeExplanationText));
                RaisePropertyChanged(nameof(AppsPolicyStatusHint));
                UpdateWinDivertMetricsText();
                StatusToast = $"Watchdog Fail-Open activated: {reason}";
            });
        };

        if (!engine.TryStart(isElevated, out var startError))
        {
            engine.Dispose();
            api.Dispose();
            error = $"{startError} Previous mode '{_operatingMode.ToDisplayBadge()}' remains intact.";
            return false;
        }

        var oldEngine = _winDivertEngine;
        var oldApi = _winDivertApi;
        _winDivertEngine = engine;
        _winDivertApi = api;
        oldEngine?.Dispose();
        oldApi?.Dispose();

        if (_comFirewallApplied && isElevated)
        {
            var removed = _comFirewallBackend.CleanupAllRatewallRules();
            _comFirewallApplied = false;
            AddAlert($"Removed {removed} Ratewall_* Windows Firewall rules after switching to WinDivert.");
        }

        error = string.Empty;
        return true;
    }

    private void StopWinDivertResourcesOnly(bool disposeAsync = false)
    {
        var eng = _winDivertEngine;
        var api = _winDivertApi;
        _winDivertEngine = null;
        _winDivertApi = null;
        if (eng is null && api is null)
        {
            return;
        }

        if (disposeAsync)
        {
            _ = Task.Run(() =>
            {
                try
                {
                    eng?.Dispose();
                    api?.Dispose();
                }
                catch
                {
                    // Best-effort background cleanup.
                }
            });
        }
        else
        {
            eng?.Dispose();
            api?.Dispose();
        }
    }

    private void LeaveActiveModes(bool removeComRules)
    {
        StopWinDivertResourcesOnly();

        if (removeComRules && _comFirewallApplied && _isElevatedFunc())
        {
            var removed = _comFirewallBackend.CleanupAllRatewallRules();
            _comFirewallApplied = false;
            AddAlert($"Removed {removed} Ratewall_* Windows Firewall rules.");
        }
    }

    public void CleanupRulesOnAppExit(string exitReason)
    {
        LeaveActiveModes(removeComRules: _removeFirewallRulesOnExit);
        if (_removeFirewallRulesOnExit && _isElevatedFunc() && _orphanedRatewallRuleCount > 0)
        {
            var removed = _comFirewallBackend.CleanupAllRatewallRules();
            _logger.Info("ExitCleanup", $"{exitReason}: Removed {removed} Ratewall_* rules.");
        }
    }

    private void CleanupAndRestoreAll()
    {
        LeaveActiveModes(removeComRules: true);
        if (_isElevatedFunc())
        {
            _comFirewallBackend.CleanupAllRatewallRules();
        }

        _store.ClearAllAppPolicies();
        _policiesCache.Clear();
        _firewallEngine.ReplaceAppPolicies([]);
        _shaperEngine.ResetAndRehydrate([], SpeedLimitPresets.Unlimited, SpeedLimitPresets.Unlimited);

        _firewallEngine.RestoreFromPanic();
        IsPanicMode = false;
        ActiveProfile = FirewallProfileKind.Normal;
        _askQueue.ClearSessionDecisions();
        RefreshAskPrompts();
        OperatingMode = EngineOperatingMode.MonitoringOnly;
        SetActiveLimiterPresetKey("Unrestricted");
        PersistSetting("active_limiter_preset", "Unrestricted");
        GlobalDownloadLimitBps = SpeedLimitPresets.Unlimited;
        GlobalUploadLimitBps = SpeedLimitPresets.Unlimited;
        RefreshLimiterApps();
        if (_latestSnapshot is not null)
        {
            RefreshApps(_latestSnapshot, forceReorder: true);
            RefreshTopAppsPreview(_latestSnapshot);
        }

        RefreshFirewallAuditNow();
        AddAlert("Cleanup / Restore All completed: removed Ratewall_* OS rules, cleared all per-app caps/policies, reset global limits, and returned to MONITORING ONLY.");
        StatusToast = "Cleanup complete: OS rules, per-app caps/policies, and global limits cleared.";
    }

    private void OpenLogFolder()
    {
        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{_logger.LogFilePath}\"")
            {
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            _logger.Warn("Settings", $"Could not open log folder: {ex.Message}");
        }
    }

    private void RefreshRecentLogs()
    {
        var entries = _logger.GetRecentEntries(100);
        RecentLogsText = string.Join(Environment.NewLine, entries.Select(e => e.FormatLine()));
    }

    private void ReloadRulesAndPoliciesIntoEngines()
    {
        var rules = _store.GetFirewallRules();
        _firewallEngine.ReplaceRules(rules);
        var policies = _store.GetAllAppPolicies();
        _policiesCache.Clear();
        _firewallEngine.ReplaceAppPolicies(policies);
        foreach (var p in policies)
        {
            _policiesCache[SqliteTrafficStore.NormalizeAppPath(p.AppPath)] = p;
        }

        _shaperEngine.ResetAndRehydrate(policies, _globalDownloadLimitBps, _globalUploadLimitBps);

        FirewallRules.Clear();
        foreach (var rule in rules)
        {
            FirewallRules.Add(new FirewallRuleRowViewModel(
                Rule: rule,
                ActionText: rule.Action.ToString().ToUpperInvariant(),
                DirectionText: rule.Direction.ToString(),
                ProtocolText: rule.Protocol.ToString(),
                ScopeText: rule.Scope.ToString(),
                TargetAppText: string.IsNullOrWhiteSpace(rule.AppPath) ? "Any App" : Path.GetFileName(rule.AppPath),
                RemoteFilterText: FormatRemoteFilter(rule),
                EnabledText: rule.IsEnabled ? "Active" : "Paused"));
        }

        RefreshLimiterApps();
    }

    private static string FormatRemoteFilter(FirewallRule rule)
    {
        var cidr = string.IsNullOrWhiteSpace(rule.RemoteCidr) ? "Any IP" : rule.RemoteCidr;
        var rPorts = string.IsNullOrWhiteSpace(rule.RemotePorts) ? "Any RPort" : $"RPort {rule.RemotePorts}";
        var lPorts = string.IsNullOrWhiteSpace(rule.LocalPorts) ? string.Empty : $" · LPort {rule.LocalPorts}";
        return $"{cidr} · {rPorts}{lPorts}";
    }

    private void AddAlert(string message, AlertSeverity? severityOverride = null, AlertCategory? categoryOverride = null)
    {
        var line = $"{DateTime.Now:HH:mm:ss}  {message}";
        RecentAlerts.Insert(0, line);
        while (RecentAlerts.Count > 25)
        {
            RecentAlerts.RemoveAt(RecentAlerts.Count - 1);
        }

        var (sev, cat) = InferAlertMetadata(message);
        var entry = new AlertTimelineEntry(
            Id: Guid.NewGuid().ToString("N"),
            TimestampUtc: DateTimeOffset.UtcNow,
            Severity: severityOverride ?? sev,
            Category: categoryOverride ?? cat,
            Title: BuildAlertTitle(categoryOverride ?? cat, message),
            Details: message);

        try
        {
            _store.AppendAlertTimelineEntry(entry);
        }
        catch (Exception ex)
        {
            _logger.Debug("Alerts", $"Failed to persist alert timeline entry: {ex.Message}");
        }

        if (_selectedPage == NavPage.Alerts)
        {
            RefreshAlertTimeline();
        }
    }

    private static (AlertSeverity Severity, AlertCategory Category) InferAlertMetadata(string message)
    {
        if (message.Contains("FAIL-OPEN", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("CRITICAL", StringComparison.OrdinalIgnoreCase))
        {
            return (AlertSeverity.Critical, AlertCategory.FailOpen);
        }

        if (message.Contains("hosts", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("DNS changed", StringComparison.OrdinalIgnoreCase))
        {
            return (AlertSeverity.Warning, AlertCategory.HostsAndDns);
        }

        if (message.Contains("Panic", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("Blocked", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("rule", StringComparison.OrdinalIgnoreCase))
        {
            return (message.Contains("Panic", StringComparison.OrdinalIgnoreCase) ? AlertSeverity.Warning : AlertSeverity.Info, AlertCategory.Firewall);
        }

        if (message.Contains("Ask", StringComparison.OrdinalIgnoreCase))
        {
            return (AlertSeverity.Warning, AlertCategory.AskQueue);
        }

        if (message.Contains("Quota", StringComparison.OrdinalIgnoreCase))
        {
            return (AlertSeverity.Warning, AlertCategory.Quota);
        }

        if (message.Contains("mode", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("DRY-RUN", StringComparison.OrdinalIgnoreCase))
        {
            return (AlertSeverity.Info, AlertCategory.ModeChange);
        }

        if (message.Contains("[WARN]", StringComparison.OrdinalIgnoreCase) ||
            message.Contains("Corrupt SQLite", StringComparison.OrdinalIgnoreCase))
        {
            return (AlertSeverity.Warning, AlertCategory.System);
        }

        return (AlertSeverity.Info, AlertCategory.System);
    }

    private static string BuildAlertTitle(AlertCategory category, string message) => category switch
    {
        AlertCategory.FailOpen => "Watchdog Fail-Open",
        AlertCategory.HostsAndDns => "Hosts / DNS Integrity",
        AlertCategory.Firewall => message.Contains("Panic", StringComparison.OrdinalIgnoreCase) ? "Panic Switch" : "Firewall Event",
        AlertCategory.AskQueue => "Ask Queue",
        AlertCategory.Quota => "Quota Alert",
        AlertCategory.ModeChange => "Mode Change",
        _ => "System Event"
    };

    private void ScanHostsAndDnsNow()
    {
        _ = Task.Run(() =>
        {
            var snap = _hostsDnsMonitor.CheckSnapshot();
            _uiPost(() =>
            {
                ApplyHostsDnsSnapshot(snap);
                StatusToast = snap.HasChanges
                    ? "Hosts / DNS change detected! Review Alerts & Integrity."
                    : "Hosts & DNS integrity check complete — no changes detected.";
            });
        });
    }

    private void ApplyHostsDnsSnapshot(HostsDnsIntegritySnapshot snapshot)
    {
        HostsDnsSummaryText = snapshot.SummaryText;
        HasHostsDnsChanges = snapshot.HasChanges;
        HostsDnsChangeDetails.Clear();
        foreach (var line in snapshot.ChangeDetails)
        {
            HostsDnsChangeDetails.Add(line);
        }

        if (snapshot.HasChanges)
        {
            AddAlert(
                $"{snapshot.SummaryText} {string.Join(" | ", snapshot.ChangeDetails)}",
                AlertSeverity.Warning,
                AlertCategory.HostsAndDns);
        }
        else if (snapshot.IsInitialBaseline)
        {
            AddAlert(snapshot.SummaryText, AlertSeverity.Info, AlertCategory.HostsAndDns);
        }
    }

    public void RefreshAlertTimeline()
    {
        try
        {
            var entries = _store.GetAlertTimelineEntries(300);
            var query = entries.AsEnumerable();

            if (!string.Equals(_selectedAlertCategoryFilter, "All", StringComparison.OrdinalIgnoreCase) &&
                Enum.TryParse<AlertCategory>(_selectedAlertCategoryFilter, ignoreCase: true, out var cat))
            {
                query = query.Where(e => e.Category == cat);
            }

            if (!string.Equals(_selectedAlertSeverityFilter, "All", StringComparison.OrdinalIgnoreCase) &&
                Enum.TryParse<AlertSeverity>(_selectedAlertSeverityFilter, ignoreCase: true, out var sev))
            {
                query = query.Where(e => e.Severity == sev);
            }

            var search = _alertsSearchText.Trim();
            if (!string.IsNullOrEmpty(search))
            {
                query = query.Where(e =>
                    e.Title.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                    e.Details.Contains(search, StringComparison.OrdinalIgnoreCase) ||
                    e.Category.ToString().Contains(search, StringComparison.OrdinalIgnoreCase));
            }

            AlertTimelineRows.Clear();
            foreach (var e in query)
            {
                AlertTimelineRows.Add(new AlertTimelineRowViewModel(
                    Entry: e,
                    TimeText: e.TimestampUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"),
                    SeverityBadge: e.Severity.ToString().ToUpperInvariant(),
                    CategoryText: e.Category.ToString(),
                    Title: e.Title,
                    Details: e.Details));
            }
        }
        catch (Exception ex)
        {
            _logger.Debug("Alerts", $"Failed to read alert timeline: {ex.Message}");
        }
    }

    private void ClearAlertTimeline()
    {
        try
        {
            _store.ClearAlertTimeline();
            AlertTimelineRows.Clear();
            StatusToast = "Alert timeline cleared.";
        }
        catch (Exception ex)
        {
            StatusToast = $"Failed to clear alert timeline: {ex.Message}";
        }
    }

    private void ExportData(object? parameter)
    {
        if (parameter is not string target)
        {
            return;
        }

        var (defaultName, filter, content) = target switch
        {
            "connections-csv" => ("ratewall-connections.csv", "CSV Files (*.csv)|*.csv", RatewallDataExporter.ConnectionsToCsv(BuildConnectionExportRecords())),
            "connections-json" => ("ratewall-connections.json", "JSON Files (*.json)|*.json", RatewallDataExporter.ConnectionsToJson(BuildConnectionExportRecords())),
            "history-csv" => ("ratewall-history.csv", "CSV Files (*.csv)|*.csv", RatewallDataExporter.HistoryToCsv(_store.GetHourlySeries(DateTimeOffset.UtcNow.AddDays(-90), DateTimeOffset.UtcNow))),
            "history-json" => ("ratewall-history.json", "JSON Files (*.json)|*.json", BuildHistoryExportJson()),
            "firewall-csv" => ("ratewall-firewall-rules.csv", "CSV Files (*.csv)|*.csv", RatewallDataExporter.FirewallRulesToCsv(_store.GetFirewallRules())),
            "firewall-json" => ("ratewall-firewall-backup.json", "JSON Files (*.json)|*.json", RatewallDataExporter.FirewallBackupToJson(new FirewallBackupBundle(DateTimeOffset.UtcNow, ActiveProfile.ToString(), _store.GetFirewallRules(), _store.GetAllAppPolicies()))),
            "alerts-csv" => ("ratewall-alerts.csv", "CSV Files (*.csv)|*.csv", RatewallDataExporter.AlertsToCsv(_store.GetAlertTimelineEntries(1000))),
            "alerts-json" => ("ratewall-alerts.json", "JSON Files (*.json)|*.json", RatewallDataExporter.AlertsToJson(_store.GetAlertTimelineEntries(1000))),
            _ => (string.Empty, string.Empty, string.Empty)
        };

        if (string.IsNullOrEmpty(defaultName))
        {
            return;
        }

        var path = SaveExportPathCallback?.Invoke(defaultName, filter);
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            File.WriteAllText(path, content, new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            StatusToast = $"Exported successfully to '{path}'.";
            AddAlert($"Exported {target} -> '{Path.GetFileName(path)}'.", AlertSeverity.Info, AlertCategory.System);
        }
        catch (Exception ex)
        {
            StatusToast = $"Export failed: {ex.Message}";
            _logger.Warn("Export", $"Export '{target}' failed: {ex.Message}", ex);
        }
    }

    private IReadOnlyList<ConnectionExportRecord> BuildConnectionExportRecords()
    {
        var snap = _latestSnapshot;
        if (snap is null)
        {
            return [];
        }

        return snap.Connections.Select(c =>
        {
            var geo = _geoIp.Lookup(c.RemoteAddress);
            return new ConnectionExportRecord(
                ProcessName: c.ProcessName,
                ProcessId: c.ProcessId,
                Transport: c.Transport,
                AppProtocol: c.AppProtocol,
                IpVersion: c.IsIpV6 ? "IPv6" : "IPv4",
                State: c.State,
                LocalEndpoint: $"{c.LocalAddress}:{c.LocalPort}",
                RemoteEndpoint: c.RemotePort > 0 ? $"{c.RemoteAddress}:{c.RemotePort}" : c.RemoteAddress.ToString(),
                GeoIpCode: geo.Code,
                GeoIpRegion: geo.Name,
                ReverseDns: c.ReverseDns ?? string.Empty,
                BytesReceived: c.BytesReceived,
                BytesSent: c.BytesSent,
                Mode: ModeBadgeText);
        }).ToArray();
    }

    private string BuildHistoryExportJson()
    {
        var now = _timeProvider.GetUtcNow();
        var from = _selectedHistoryPeriod switch
        {
            "24 Hours" => now.AddHours(-24),
            "30 Days" => now.AddDays(-30),
            "90 Days" => now.AddDays(-90),
            _ => now.AddDays(-7)
        };
        var bundle = new HistoryExportBundle(
            ExportedUtc: now,
            Period: _selectedHistoryPeriod,
            HourlySeries: _store.GetHourlySeries(from, now),
            TopApps: _store.GetTopApps(from, now, 50),
            Quotas: _store.GetQuotas());
        return RatewallDataExporter.HistoryToJson(bundle);
    }

    private void LoadPersistedState()
    {
        _isDarkTheme = ReadSetting("dark_theme", true);
        _minimizeToTrayOnClose = ReadSetting("minimize_to_tray", true);
        _removeFirewallRulesOnExit = ReadSetting("remove_fw_on_exit", true);
        _enableReverseDns = ReadSetting("enable_rdns", false);
        _askOnNewAppEnabled = ReadSetting("ask_enabled", false);
        _askFailClosedOnTimeout = ReadSetting("ask_fail_closed", false);
        _askTimeoutSeconds = Math.Clamp(ReadSetting("ask_timeout_sec", 20), 5, 120);
        _askTimeoutSecondsText = _askTimeoutSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
        _keepDnsInStrictAndPanic = ReadSetting("keep_dns", true);
        _exemptLanTraffic = ReadSetting("exempt_lan", true);
        _retentionDays = ReadSetting("retention_days", 30);
        _quotaSoftCheckIntervalMinutes = Math.Clamp(
            ReadSetting("quota_soft_interval_min", RollingQuotaMonitor.DefaultSoftCheckIntervalMinutes),
            RollingQuotaMonitor.MinIntervalMinutes,
            RollingQuotaMonitor.MaxIntervalMinutes);
        _quotaSoftCheckIntervalMinutesText = _quotaSoftCheckIntervalMinutes.ToString(System.Globalization.CultureInfo.InvariantCulture);
        _quotaSoftCheckDeltaMb = Math.Clamp(
            ReadSetting("quota_soft_delta_mb", RollingQuotaMonitor.DefaultSoftCheckTrafficDeltaMb),
            RollingQuotaMonitor.MinTrafficDeltaMb,
            RollingQuotaMonitor.MaxTrafficDeltaMb);
        _quotaSoftCheckDeltaMbText = _quotaSoftCheckDeltaMb.ToString(System.Globalization.CultureInfo.InvariantCulture);
        _rollingQuotaMonitor.SoftCheckInterval = TimeSpan.FromMinutes(_quotaSoftCheckIntervalMinutes);
        _rollingQuotaMonitor.SoftCheckTrafficThresholdBytes = _quotaSoftCheckDeltaMb * 1024L * 1024L;
        foreach (var preset in LimiterPresets)
        {
            var keyLower = preset.Key.ToLowerInvariant();
            var dlKb = Math.Max(0, ReadSetting($"limiter_preset_{keyLower}_dl_kb", preset.RecommendedDownloadKbPerSec));
            var ulKb = Math.Max(0, ReadSetting($"limiter_preset_{keyLower}_ul_kb", preset.RecommendedUploadKbPerSec));
            preset.SetValuesSilently(dlKb, ulKb);
        }

        SetActiveLimiterPresetKey(ReadSetting("active_limiter_preset", "Unrestricted"));
        _globalDownloadLimitBps = ReadSetting("global_dl_limit", 0L);
        _globalUploadLimitBps = ReadSetting("global_ul_limit", 0L);
        _isMiniWidgetVisible = ReadSetting("show_mini_widget", false);
        var savedConnSort = ReadSetting("connections_sort_mode", "Traffic (Total)");
        _connectionsSortMode = s_connectionSortModes.Contains(savedConnSort) ? savedConnSort : "Traffic (Total)";
        _startWithWindows = _startupManager.IsEnabled();
        _startElevatedWithWindows = _startupManager.IsElevatedTaskEnabled();
        _startMinimizedToTray = ReadSetting("start_minimized_to_tray", false);
        _checkUpdatesOnStartup = ReadSetting("check_updates_on_startup", true);

        var profileStr = ReadSetting("active_profile", "Normal");
        if (Enum.TryParse<FirewallProfileKind>(profileStr, out var pf))
        {
            _activeProfile = pf;
        }

        _monitor.ReverseDns.IsEnabled = _enableReverseDns;
        _firewallEngine.AskOnNewAppEnabled = _askOnNewAppEnabled;
        _firewallEngine.SetProfile(_activeProfile);
        _askQueue.Timeout = TimeSpan.FromSeconds(_askTimeoutSeconds);
        _askQueue.TimeoutFallbackMode = _askFailClosedOnTimeout
            ? AskTimeoutFallbackMode.TemporarySessionDeny
            : AskTimeoutFallbackMode.TemporarySessionAllow;
        _safetyGuard.Options.KeepDnsInStrictAndPanic = _keepDnsInStrictAndPanic;
        _safetyGuard.Options.ExemptLanTraffic = _exemptLanTraffic;
        _shaperEngine.SetGlobalLimits(_globalDownloadLimitBps, _globalUploadLimitBps);
        UpdateLimiterSummary();

        // Always start in safe MONITORING ONLY per user requirement #5.
        _operatingMode = EngineOperatingMode.MonitoringOnly;
    }

    private T ReadSetting<T>(string key, T fallback)
    {
        try
        {
            var json = _store.GetSettingJson(key);
            return json is null ? fallback : JsonSerializer.Deserialize<T>(json) ?? fallback;
        }
        catch
        {
            return fallback;
        }
    }

    public async Task<UpdateCheckResult?> CheckForUpdatesAsync(bool silent = false)
    {
        if (_disposed || _isCheckingUpdates)
        {
            return _latestUpdateResult;
        }

        _uiPost(() =>
        {
            IsCheckingUpdates = true;
            if (!silent)
            {
                UpdateStatusText = "Checking GitHub Releases for updates...";
                UpdateProgressText = string.Empty;
            }
        });

        try
        {
            var result = await _updater.CheckForUpdateAsync(AppContext.BaseDirectory, _cts.Token).ConfigureAwait(false);
            if (_disposed)
            {
                return result;
            }

            _uiPost(() =>
            {
                _latestUpdateResult = result;
                RaisePropertyChanged(nameof(LatestUpdateResult));

                if (!result.Success)
                {
                    if (!silent)
                    {
                        UpdateStatusText = result.Message;
                        StatusToast = result.Message;
                    }

                    return;
                }

                if (result.HasUpdate)
                {
                    HasUpdateAvailable = true;
                    UpdateBannerTitle = $"New Version Available: v{result.LatestVersion}";
                    var flavorLabel = result.DetectedFlavor == RatewallInstallFlavor.Standalone ? "Standalone" : "Framework-Dependent";
                    UpdateBannerSubtitle = $"Ratewall v{result.LatestVersion} is ready to install (Current: v{result.CurrentVersion} · {flavorLabel}).";
                    UpdateInstallButtonText = $"Update to v{result.LatestVersion}";
                    UpdateReleaseNotes = result.ReleaseNotes;
                    UpdateStatusText = result.Message;
                    RaisePropertyChanged(nameof(ShowUpdateBanner));
                    RaisePropertyChanged(nameof(CanInstallUpdate));

                    AddAlert(
                        $"Update available: Ratewall v{result.LatestVersion} (current v{result.CurrentVersion}).",
                        AlertSeverity.Info,
                        AlertCategory.System);
                    if (!silent)
                    {
                        StatusToast = result.Message;
                    }
                }
                else
                {
                    HasUpdateAvailable = false;
                    UpdateReleaseNotes = string.Empty;
                    UpdateStatusText = result.Message;
                    RaisePropertyChanged(nameof(ShowUpdateBanner));
                    RaisePropertyChanged(nameof(CanInstallUpdate));
                    if (!silent)
                    {
                        StatusToast = result.Message;
                    }
                }
            });

            return result;
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        finally
        {
            if (!_disposed)
            {
                _uiPost(() => IsCheckingUpdates = false);
            }
        }
    }

    public async Task<bool> InstallAvailableUpdateAsync()
    {
        if (_disposed || _isInstallingUpdate)
        {
            return false;
        }

        if (_latestUpdateResult is null || !_latestUpdateResult.HasUpdate || string.IsNullOrWhiteSpace(_latestUpdateResult.DownloadUrl))
        {
            var checkedResult = await CheckForUpdatesAsync(silent: false).ConfigureAwait(false);
            if (checkedResult is null || !checkedResult.HasUpdate || string.IsNullOrWhiteSpace(checkedResult.DownloadUrl))
            {
                return false;
            }
        }

        var target = _latestUpdateResult!;
        _uiPost(() =>
        {
            IsInstallingUpdate = true;
            UpdateProgressText = "Preparing update...";
            UpdateStatusText = $"Downloading and verifying v{target.LatestVersion}...";
        });

        try
        {
            var progress = new Progress<string>(msg => _uiPost(() => UpdateProgressText = msg));
            var prepared = await _updater.DownloadAndStageUpdateAsync(
                target,
                AppContext.BaseDirectory,
                Environment.ProcessId,
                progress,
                _cts.Token).ConfigureAwait(false);

            if (!prepared.Success)
            {
                _uiPost(() =>
                {
                    UpdateProgressText = string.Empty;
                    UpdateStatusText = prepared.Message;
                    StatusToast = prepared.Message;
                });
                return false;
            }

            if (!_updater.TryLaunchApplyScript(prepared, out var launchError))
            {
                var err = $"Update staged, but could not launch installer: {launchError}";
                _uiPost(() =>
                {
                    UpdateProgressText = string.Empty;
                    UpdateStatusText = err;
                    StatusToast = err;
                });
                return false;
            }

            _uiPost(() =>
            {
                UpdateProgressText = prepared.Message;
                UpdateStatusText = prepared.Message;
                StatusToast = prepared.Message;
                AddAlert($"Applying Ratewall update v{target.LatestVersion}; restarting automatically.", AlertSeverity.Info, AlertCategory.System);
            });

            RequestRestartForUpdateCallback?.Invoke();
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        finally
        {
            if (!_disposed)
            {
                _uiPost(() => IsInstallingUpdate = false);
            }
        }
    }

    private void DismissUpdateBanner()
    {
        _dismissedUpdateTag = _latestUpdateResult?.TagName;
        RaisePropertyChanged(nameof(ShowUpdateBanner));
    }

    private void OpenReleasePage()
    {
        var targetUrl = GitHubReleaseUpdater.ResolveSafeReleasesPageUrl(_latestUpdateResult?.HtmlUrl);

        try
        {
            Process.Start(new ProcessStartInfo(targetUrl) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            _logger.Warn("Updater", $"Could not open releases page: {ex.Message}");
            StatusToast = $"Could not open browser: {ex.Message}";
        }
    }

    private void PersistSetting<T>(string key, T value)
    {
        try
        {
            _store.SetSettingJson(key, JsonSerializer.Serialize(value));
        }
        catch (Exception ex)
        {
            _logger.Warn("Settings", $"Failed to persist setting '{key}': {ex.Message}");
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();
        lock (_comResyncLock)
        {
            try
            {
                _comResyncCts?.Cancel();
            }
            catch (ObjectDisposedException)
            {
                // Worker already disposed its CTS.
            }

            _comResyncCts = null;
        }
        try
        {
            _pollTask?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // Ignore cancellation on exit.
        }

        _cts.Dispose();
        try
        {
            _rollingQuotaMonitor.FlushToStore(_store);
        }
        catch (ObjectDisposedException)
        {
            // Store already closed during shutdown.
        }
        LeaveActiveModes(removeComRules: _removeFirewallRulesOnExit);
        _monitor.Dispose();
        if (_updater is IDisposable disposableUpdater)
        {
            disposableUpdater.Dispose();
        }
    }
}
