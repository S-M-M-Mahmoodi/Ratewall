using Microsoft.Win32;
using Ratewall.Core.Engine;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Platform.Windows.Adapters;
using Ratewall.Platform.Windows.Connections;
using Ratewall.Platform.Windows.Diagnostics;
using Ratewall.Platform.Windows.Processes;

namespace Ratewall.Platform.Windows.Monitoring;

public sealed record ObservedAppSnapshot(
    int ProcessId,
    string ProcessName,
    string? ExecutablePath,
    string DisplayPath,
    ProcessAccessStatus AccessStatus,
    int ActiveConnectionCount,
    int EstablishedCount,
    long? DownloadBytesPerSec,
    long? UploadBytesPerSec,
    string FormattedSpeedDisplay,
    ProxyVpnAdvisory ProxyAdvisory,
    byte[]? SmallIconPng);

public sealed record EngineStatusSnapshot(
    EngineOperatingMode Mode,
    string ModeBadge,
    bool IsElevated,
    bool IsUacEnabled,
    bool IsExactPerAppSpeedAvailable,
    string PerAppSpeedStatusMessage,
    int OrphanedRatewallRuleCount,
    int ConflictingWindowsOutboundBlockRuleCount,
    WinDivertPresenceInfo WinDivertStatus,
    IReadOnlyList<ProxyVpnAdvisory> ActiveProxyOrTunAdvisories);

public sealed record NetworkMonitorSnapshot(
    DateTimeOffset CapturedUtc,
    EngineStatusSnapshot EngineStatus,
    AggregateBandwidthSnapshot AggregatePhysicalBandwidth,
    IReadOnlyList<AdapterTrafficSnapshot> UserSelectableAdapters,
    IReadOnlyList<AdapterTrafficSnapshot> AllAdapters,
    IReadOnlyList<LiveConnectionEntry> Connections,
    IReadOnlyList<ObservedAppSnapshot> ObservedApps,
    WindowsFirewallAuditReport FirewallAudit);

public sealed class WindowsNetworkMonitorOptions
{
    public bool EnableElevatedTcpEStats { get; set; }
    public bool EnableReverseDns { get; set; }
    public bool ExtractProcessIcons { get; set; } = true;
}

public sealed class WindowsNetworkMonitorService : IDisposable
{
    private readonly IRatewallLogger? _logger;
    private readonly TimeProvider _timeProvider;
    private readonly WindowsAdapterMonitor _adapterMonitor;
    private readonly ProcessMetadataCache _processCache;
    private readonly ReverseDnsResolver _reverseDns;
    private readonly WindowsConnectionInspector _connectionInspector;
    private readonly WindowsEnvironmentAuditor _auditor;
    private readonly IPerAppTrafficProvider _perAppProvider;
    private readonly FailOpenWatchdog? _attachedWatchdog;
    private readonly bool _isElevated;
    private readonly bool _isUacEnabled;
    private readonly WinDivertPresenceInfo _winDivertStatus;

    private bool _disposed;

    public bool IsElevated => _isElevated;
    public ReverseDnsResolver ReverseDns => _reverseDns;
    public ProcessMetadataCache ProcessCache => _processCache;

    public WindowsNetworkMonitorService(
        WindowsNetworkMonitorOptions? options = null,
        IRatewallLogger? logger = null,
        TimeProvider? timeProvider = null,
        FailOpenWatchdog? watchdogToNotifyOnPowerEvents = null,
        IAdapterSnapshotSource? adapterSource = null)
    {
        var opts = options ?? new WindowsNetworkMonitorOptions();
        _logger = logger;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _attachedWatchdog = watchdogToNotifyOnPowerEvents;

        _isElevated = WindowsEnvironmentAuditor.IsCurrentProcessElevated();
        _isUacEnabled = WindowsEnvironmentAuditor.IsUacEnabled();
        _winDivertStatus = WindowsEnvironmentAuditor.CheckWinDivertFilesReadOnly();

        _adapterMonitor = new WindowsAdapterMonitor(adapterSource, _timeProvider);
        _processCache = new ProcessMetadataCache(timeProvider: _timeProvider, extractIcons: opts.ExtractProcessIcons);
        _reverseDns = new ReverseDnsResolver(_timeProvider, isEnabled: opts.EnableReverseDns);
        _connectionInspector = new WindowsConnectionInspector(_processCache, _reverseDns);
        _auditor = new WindowsEnvironmentAuditor(_logger, _timeProvider);

        _perAppProvider = _isElevated && opts.EnableElevatedTcpEStats
            ? new ElevatedTcpEStatsTrafficProvider(_timeProvider)
            : new NonAdminHonestTrafficProvider();

        SystemEvents.PowerModeChanged += OnPowerModeChanged;

        _logger?.Info(
            "Monitor",
            $"Initialized WindowsNetworkMonitorService (Elevated={_isElevated}, UAC={_isUacEnabled}, ExactPerApp={_perAppProvider.IsExactSpeedAvailable}).");
    }

    public NetworkMonitorSnapshot CaptureSnapshot(
        bool forceFirewallAuditRefresh = false,
        EngineOperatingMode currentMode = EngineOperatingMode.MonitoringOnly)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var adapterReport = _adapterMonitor.Sample();
        var connections = _connectionInspector.SnapshotConnections();
        var perPidSpeeds = _perAppProvider.SamplePerPidSpeeds(connections);
        if (_perAppProvider is ElevatedTcpEStatsTrafficProvider estats && connections.Count > 0)
        {
            var enriched = new List<LiveConnectionEntry>(connections.Count);
            foreach (var conn in connections)
            {
                enriched.Add(estats.TryGetLastConnectionBytes(conn, out var rxBytes, out var txBytes)
                    ? conn with { BytesReceived = rxBytes, BytesSent = txBytes }
                    : conn);
            }

            connections = enriched;
        }

        var fwAudit = forceFirewallAuditRefresh
            ? _auditor.ReadWindowsFirewallAudit(forceRefresh: true)
            : _auditor.ReadWindowsFirewallAuditNonBlocking();

        var appGroups = connections
            .GroupBy(c => c.ProcessId)
            .OrderByDescending(g => g.Count(x => x.State == "ESTABLISHED"))
            .ThenByDescending(g => g.Count())
            .ToArray();

        var apps = new List<ObservedAppSnapshot>(appGroups.Length);
        var advisories = new List<ProxyVpnAdvisory>();
        var seenAdvisoryKinds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var vpn in adapterReport.ActiveVpnOrTunAdapters)
        {
            if (vpn.ProxyAdvisory.IsProxyOrVpn && seenAdvisoryKinds.Add(vpn.ProxyAdvisory.DetectedKind))
            {
                advisories.Add(vpn.ProxyAdvisory);
            }
        }

        foreach (var group in appGroups)
        {
            var sample = group.First();
            var proc = _processCache.Resolve(group.Key);
            perPidSpeeds.TryGetValue(group.Key, out var speedSample);

            long? dl = _perAppProvider.IsExactSpeedAvailable ? speedSample.DownloadBytesPerSec ?? 0 : null;
            long? ul = _perAppProvider.IsExactSpeedAvailable ? speedSample.UploadBytesPerSec ?? 0 : null;

            var speedDisplay = _perAppProvider.IsExactSpeedAvailable && dl.HasValue && ul.HasValue
                ? (dl.Value == 0 && ul.Value == 0
                    ? "0 B/s"
                    : $"↓ {SpeedLimitPresets.FormatLiveRate(dl.Value)}  ↑ {SpeedLimitPresets.FormatLiveRate(ul.Value)}")
                : "Requires Admin";

            if (proc.ProxyAdvisory.IsProxyOrVpn && seenAdvisoryKinds.Add(proc.ProxyAdvisory.DetectedKind))
            {
                advisories.Add(proc.ProxyAdvisory);
            }

            apps.Add(new ObservedAppSnapshot(
                ProcessId: group.Key,
                ProcessName: proc.ProcessName,
                ExecutablePath: proc.ExecutablePath,
                DisplayPath: proc.DisplayPath,
                AccessStatus: proc.AccessStatus,
                ActiveConnectionCount: group.Count(),
                EstablishedCount: group.Count(x => x.State == "ESTABLISHED"),
                DownloadBytesPerSec: dl,
                UploadBytesPerSec: ul,
                FormattedSpeedDisplay: speedDisplay,
                ProxyAdvisory: proc.ProxyAdvisory,
                SmallIconPng: proc.CachedSmallIconPng));
        }

        var status = new EngineStatusSnapshot(
            Mode: currentMode,
            ModeBadge: currentMode.ToDisplayBadge(),
            IsElevated: _isElevated,
            IsUacEnabled: _isUacEnabled,
            IsExactPerAppSpeedAvailable: _perAppProvider.IsExactSpeedAvailable,
            PerAppSpeedStatusMessage: _perAppProvider.StatusMessage,
            OrphanedRatewallRuleCount: fwAudit.OrphanedRatewallRuleNames.Count,
            ConflictingWindowsOutboundBlockRuleCount: fwAudit.ConflictingNonRatewallOutboundBlockRules.Count,
            WinDivertStatus: _winDivertStatus,
            ActiveProxyOrTunAdvisories: advisories);

        return new NetworkMonitorSnapshot(
            CapturedUtc: _timeProvider.GetUtcNow(),
            EngineStatus: status,
            AggregatePhysicalBandwidth: adapterReport.AggregatePhysicalBandwidth,
            UserSelectableAdapters: adapterReport.UserSelectableAdapters,
            AllAdapters: adapterReport.AllAdapters,
            Connections: connections,
            ObservedApps: apps,
            FirewallAudit: fwAudit);
    }

    private void OnPowerModeChanged(object sender, PowerModeChangedEventArgs e)
    {
        if (_attachedWatchdog is null)
        {
            return;
        }

        if (e.Mode == PowerModes.Suspend)
        {
            _attachedWatchdog.NotifySystemSuspending();
        }
        else if (e.Mode == PowerModes.Resume)
        {
            _attachedWatchdog.NotifySystemResumed();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        _processCache.Dispose();
        _reverseDns.Dispose();
    }
}
