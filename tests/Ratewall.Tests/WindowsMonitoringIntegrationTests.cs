using Ratewall.Core.Engine;
using Ratewall.Platform.Windows.Interop;
using Ratewall.Platform.Windows.Monitoring;
using Ratewall.Platform.Windows.Processes;
using Xunit.Abstractions;

namespace Ratewall.Tests;

public sealed class WindowsMonitoringIntegrationTests
{
    private readonly ITestOutputHelper _output;

    public WindowsMonitoringIntegrationTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public void DecodesNetworkByteOrderPortsCorrectly()
    {
        // htons(443) = 0xBB01 (little-endian uint)
        Assert.Equal(443, IpHelperInterop.DecodeNetworkPort(0x0000BB01));
        Assert.Equal(53, IpHelperInterop.DecodeNetworkPort(0x00003500));
        // 10808 = 0x2A38 -> network bytes 0x382A
        Assert.Equal(10808, IpHelperInterop.DecodeNetworkPort(0x0000382A));
    }

    [Fact]
    public void ProcessMetadataCacheProtectsAgainstPidReuseAndReportsAccessDeniedHonestly()
    {
        var clock = new ManualTimeProvider();
        var probe = new FakeProcessProbe();
        var cache = new ProcessMetadataCache(probe, clock, extractIcons: false);

        // PID 1234 -> first executable
        probe.SetProcess(1234, creationTime: 1000, @"C:\Apps\First.exe");
        var first = cache.Resolve(1234);
        Assert.Equal("First.exe", first.ProcessName);
        Assert.Equal(ProcessAccessStatus.FullAccess, first.AccessStatus);

        // Cache hit keeps same result without re-querying path unnecessarily
        var cached = cache.Resolve(1234);
        Assert.Equal("First.exe", cached.ProcessName);

        // PID 1234 reused with a DIFFERENT creation time -> cache MUST return new executable
        probe.SetProcess(1234, creationTime: 2000, @"C:\Apps\Second.exe");
        var reused = cache.Resolve(1234);
        Assert.Equal("Second.exe", reused.ProcessName);

        // Protected process returning ERROR_ACCESS_DENIED (5)
        probe.SetDenied(888, "MsMpEng.exe");
        var denied = cache.Resolve(888);
        Assert.Equal(ProcessAccessStatus.AccessDeniedRequiresAdmin, denied.AccessStatus);
        Assert.Null(denied.ExecutablePath);
        Assert.Equal(ProcessMetadataCache.RequiresAdminText, denied.DisplayPath);
        Assert.Equal("MsMpEng.exe", denied.ProcessName);
    }

    [Fact]
    public async Task LiveReadOnlyWindowsSnapshotReportsHonestStatusAndValidAdapters()
    {
        using var service = new WindowsNetworkMonitorService(new WindowsNetworkMonitorOptions
        {
            EnableElevatedTcpEStats = false,
            EnableReverseDns = false,
            ExtractProcessIcons = false
        });

        var first = service.CaptureSnapshot();
        await Task.Delay(150);
        var second = service.CaptureSnapshot();

        Assert.Equal(EngineOperatingMode.MonitoringOnly, second.EngineStatus.Mode);
        Assert.Equal("MONITORING ONLY", second.EngineStatus.ModeBadge);
        Assert.NotEmpty(second.AllAdapters);
        Assert.NotEmpty(second.UserSelectableAdapters);
        Assert.NotEmpty(second.Connections);
        Assert.All(second.Connections, c => Assert.InRange(c.LocalPort, 0, 65535));
        Assert.All(second.Connections, c => Assert.InRange(c.RemotePort, 0, 65535));

        // Honest Non-Admin check: zero fake or estimated per-app speeds.
        if (!second.EngineStatus.IsElevated)
        {
            Assert.False(second.EngineStatus.IsExactPerAppSpeedAvailable);
            Assert.All(second.ObservedApps, a =>
            {
                Assert.Null(a.DownloadBytesPerSec);
                Assert.Null(a.UploadBytesPerSec);
                Assert.Equal("Requires Admin", a.FormattedSpeedDisplay);
            });
        }

        _output.WriteLine($"ModeBadge={second.EngineStatus.ModeBadge}, Elevated={second.EngineStatus.IsElevated}, UAC={second.EngineStatus.IsUacEnabled}");
        _output.WriteLine($"PhysicalCounted={second.AggregatePhysicalBandwidth.PhysicalAdaptersCounted}, GuestFallback={second.AggregatePhysicalBandwidth.UsedGuestVmFallback}");
        _output.WriteLine($"AggregateSpeed: DL={second.AggregatePhysicalBandwidth.DownloadBytesPerSec} B/s, UL={second.AggregatePhysicalBandwidth.UploadBytesPerSec} B/s");
        _output.WriteLine($"Adapters: All={second.AllAdapters.Count}, Selectable={second.UserSelectableAdapters.Count}, ActiveVPN={second.EngineStatus.ActiveProxyOrTunAdvisories.Count}");
        foreach (var a in second.UserSelectableAdapters)
        {
            _output.WriteLine($"  - [{a.Category}] {a.Alias} ({a.Description}) Up={a.IsUp} InAgg={a.IncludedInPhysicalAggregate}");
        }
        _output.WriteLine($"Connections={second.Connections.Count}, ObservedApps={second.ObservedApps.Count}");
        _output.WriteLine($"FirewallAudit: Succeeded={second.FirewallAudit.AuditSucceeded}, Total={second.FirewallAudit.TotalRuleCount}, OrphanedRatewall={second.FirewallAudit.OrphanedRatewallRuleNames.Count}, ExternalOutboundBlocks={second.FirewallAudit.ConflictingNonRatewallOutboundBlockRules.Count}");
        _output.WriteLine($"WinDivertStatus: {second.EngineStatus.WinDivertStatus.StatusMessage}");

        Assert.Empty(first.FirewallAudit.OrphanedRatewallRuleNames);
        Assert.Empty(second.FirewallAudit.OrphanedRatewallRuleNames);
    }

    private sealed class FakeProcessProbe : IProcessProbe
    {
        private readonly Dictionary<int, (ulong Time, string Path)> _procs = new();
        private readonly Dictionary<int, string> _denied = new();

        public void SetProcess(int pid, ulong creationTime, string path) => _procs[pid] = (creationTime, path);
        public void SetDenied(int pid, string shortName) => _denied[pid] = shortName;

        public bool TryOpenAndReadTimes(int pid, out ulong creationFileTime, out int win32Error, out string? executablePath)
        {
            if (_procs.TryGetValue(pid, out var p))
            {
                creationFileTime = p.Time;
                executablePath = p.Path;
                win32Error = 0;
                return true;
            }

            creationFileTime = 0;
            executablePath = null;
            win32Error = _denied.ContainsKey(pid) ? 5 : 87;
            return false;
        }

        public Dictionary<int, string> SnapshotShortNames() => new(_denied);
        public byte[]? ExtractSmallIconPng(string executablePath) => null;
    }
}
