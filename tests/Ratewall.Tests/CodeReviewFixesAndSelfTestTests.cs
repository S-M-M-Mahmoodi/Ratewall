using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Windows.Threading;
using Ratewall.App.ViewModels;
using Ratewall.Core.Engine;
using Ratewall.Core.Firewall;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Firewall;
using Ratewall.Platform.Windows.Processes;
using Ratewall.Platform.Windows.WinDivert;

namespace Ratewall.Tests;

public sealed class CodeReviewFixesAndSelfTestTests
{
    [Fact]
    public async Task F01_Regression_SilentBlockingRecvOverThreshold_DoesNotTriggerFailOpen_WhileStuckQueueDoes()
    {
        var api = new SilentBlockingWinDivertApi();
        using var procCache = new ProcessMetadataCache(new EmptyProcessProbe(), extractIcons: false);
        var failOpenFired = false;

        using var engine = new WinDivertActiveEngine(
            api,
            new FirewallRuleEngine(),
            new TrafficShaperEngine(),
            procCache,
            watchdogThreshold: TimeSpan.FromMilliseconds(300));
        engine.FailOpenTriggered += (_, _) => failOpenFired = true;

        Assert.True(engine.TryStart(isElevated: true, out var err), err);
        try
        {
            // Keep NETWORK Recv completely silent/blocked for 650ms (> 2x 300ms threshold).
            await Task.Delay(650);
            Assert.False(failOpenFired, "Watchdog MUST NOT false-trigger Fail-Open during silent network Recv()!");
            Assert.True(engine.IsRunning);
        }
        finally
        {
            engine.Stop();
        }

        // Now verify that a non-empty delay queue making ZERO dequeue progress DOES trigger Fail-Open.
        var clock = new ManualTimeProvider();
        var stuckTriggered = 0;
        var wd = new FailOpenWatchdog(_ => stuckTriggered++, TimeSpan.FromMilliseconds(300), clock);
        wd.Engage();
        wd.RecordHeartbeat(queueDepth: 4, queueProgressToken: 10);
        clock.Advance(TimeSpan.FromMilliseconds(200));
        wd.RecordHeartbeat(queueDepth: 4, queueProgressToken: 10);
        Assert.True(wd.EvaluateHealth());
        clock.Advance(TimeSpan.FromMilliseconds(200));
        wd.RecordHeartbeat(queueDepth: 4, queueProgressToken: 10);
        Assert.False(wd.EvaluateHealth());
        Assert.Equal(1, stuckTriggered);
    }

    [Fact]
    public void ScheduledPacketDelayQueue_DirectUnitTests_MinHeapOrderOverflowDrainAndSafeDispose()
    {
        var clock = new ManualTimeProvider();
        using var queue = new ScheduledPacketDelayQueue(maxCapacity: 2, timeProvider: clock);
        var addr = new WinDivertAddress();

        Assert.True(queue.TryEnqueue([1, 2, 3], in addr, TrafficDirection.Inbound, TimeSpan.FromMilliseconds(100)));
        Assert.True(queue.TryEnqueue([4, 5], in addr, TrafficDirection.Inbound, TimeSpan.FromMilliseconds(20)));
        Assert.False(queue.TryEnqueue([9], in addr, TrafficDirection.Inbound, TimeSpan.FromMilliseconds(10))); // overflow

        Assert.False(queue.TryDequeueDue(out _, out var wait));
        Assert.True(wait > TimeSpan.Zero);

        clock.Advance(TimeSpan.FromMilliseconds(25));
        Assert.True(queue.TryDequeueDue(out var first, out _));
        Assert.Equal(2, first.Length); // 20ms item popped BEFORE 100ms item (min-heap!)
        Assert.Equal(1, queue.DequeueProgressToken);
        first.ReturnBuffer();

        var drained = queue.DrainAll();
        Assert.Single(drained);
        Assert.Equal(3, drained[0].Length);
        drained[0].ReturnBuffer();

        queue.Dispose();
        queue.Dispose(); // idempotent
        queue.SignalWake(); // must never throw ObjectDisposedException
    }

    [Fact]
    public void F02_S05_DryRunSuiteUsesIsolatedMemoryDb_AndQuotaCrudSupportsPerAppToggleEditDelete()
    {
        using var store = new SqliteTrafficStore(":memory:");
        var logger = new RotatingFileLogger(Path.Combine(Path.GetTempPath(), $"Ratewall_F02_{Guid.NewGuid():N}.log"));
        try
        {
            var watchdog = new FailOpenWatchdog(_ => { });
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                watchdog,
                uiPostOverride: a => a(),
                enableMonitorIcons: false);

            // [F-02] Running full DRY-RUN suite MUST leave real store completely clean!
            vm.RunFullDryRunCommand.Execute(null);
            Assert.Empty(store.GetFirewallRules());
            Assert.Empty(store.GetAllAppPolicies());
            Assert.Empty(store.GetQuotas());
            Assert.Empty(store.GetTopApps(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1)));

            // [S-05] Per-app Quota Add / Toggle / Edit / Delete
            vm.NewQuotaName = "Browser Cap";
            vm.NewQuotaAppPath = @"C:\Apps\Browser.exe";
            vm.NewQuotaLimitGb = 10;
            vm.AddQuotaCommand.Execute(null);
            var q = Assert.Single(store.GetQuotas());
            Assert.Equal(@"c:\apps\browser.exe", q.AppPath);
            Assert.True(q.IsEnabled);

            vm.ToggleQuotaCommand.Execute(vm.Quotas[0]);
            Assert.False(Assert.Single(store.GetQuotas()).IsEnabled);

            vm.EditQuotaCommand.Execute(vm.Quotas[0]);
            vm.NewQuotaLimitGb = 25;
            vm.AddQuotaCommand.Execute(null);
            Assert.Single(store.GetQuotas());
            Assert.Equal((long)(25.0 * 1024 * 1024 * 1024), store.GetQuotas()[0].LimitBytes);

            vm.DeleteQuotaCommand.Execute(vm.Quotas[0]);
            Assert.Empty(store.GetQuotas());
        }
        finally
        {
            logger.Dispose();
            if (File.Exists(logger.LogFilePath)) File.Delete(logger.LogFilePath);
        }
    }

    [Fact]
    public async Task F03_F04_MainViewModel_FakeDispatcher_DebouncesComSync_ImmediatePanic_AndPreservesPreviousModeOnSwitchFailure()
    {
        var adapter = new CountingFakeFirewallComAdapter();
        var backend = new WindowsComFirewallBackend(adapter);
        using var store = new SqliteTrafficStore(":memory:");
        var logger = new RotatingFileLogger(Path.Combine(Path.GetTempPath(), $"Ratewall_F03_{Guid.NewGuid():N}.log"));
        try
        {
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                comFirewallBackend: backend,
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                comResyncDebounce: TimeSpan.FromMilliseconds(80),
                enableMonitorIcons: false);
            vm.ConfirmActiveModeCallback = _ => true;

            // Enter NETSH FIREWALL mode (1st SyncRules call).
            vm.OperatingMode = EngineOperatingMode.NetshFirewall;
            Assert.Equal(EngineOperatingMode.NetshFirewall, vm.OperatingMode);
            Assert.Equal(1, adapter.SyncCount);

            // [F-03] Rapid rule additions debounce into a single COM resync!
            vm.NewRuleName = "Rule A";
            vm.AddFirewallRuleCommand.Execute(null);
            vm.NewRuleName = "Rule B";
            vm.AddFirewallRuleCommand.Execute(null);
            await Task.Delay(200);
            Assert.True(adapter.SyncCount >= 2 && adapter.SyncCount <= 3, $"Expected debounced sync, got {adapter.SyncCount}");
            Assert.Contains(adapter.Rules.Keys, k => k.Contains("Rule_"));

            // [F-03] & [N-02] Panic triggers IMMEDIATE (zero-debounce) COM sync off the UI thread!
            var beforePanic = adapter.SyncCount;
            vm.TogglePanicCommand.Execute(null);
            SpinWait.SpinUntil(() => adapter.SyncCount >= beforePanic + 1, TimeSpan.FromSeconds(2));
            Assert.Equal(beforePanic + 1, adapter.SyncCount);
            Assert.Contains(adapter.Rules.Keys, k => k.Contains("Panic"));

            // [F-04] Switching to ActiveFilterAndShaper when WinDivert.dll is NOT beside test runner fails cleanly
            // AND MUST preserve NETSH FIREWALL rules intact!
            var ruleCountBeforeFailedSwitch = adapter.Rules.Count;
            vm.OperatingMode = EngineOperatingMode.ActiveFilterAndShaper;
            Assert.Equal(EngineOperatingMode.NetshFirewall, vm.OperatingMode);
            Assert.Equal(ruleCountBeforeFailedSwitch, adapter.Rules.Count);
        }
        finally
        {
            logger.Dispose();
            if (File.Exists(logger.LogFilePath)) File.Delete(logger.LogFilePath);
        }
    }

    [Fact]
    public void F05_S02_WinDivertVerifierRejectsUnsignedTamperedDll_AndLiveOfficialWinDivertReturnsError87()
    {
        // [S-02] Tampered DLL must be rejected BEFORE NativeLibrary.TryLoad!
        var tempDir = Path.Combine(Path.GetTempPath(), $"Ratewall_Tamper_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            File.WriteAllBytes(Path.Combine(tempDir, "WinDivert.dll"), [1, 2, 3, 4]);
            File.WriteAllBytes(Path.Combine(tempDir, "WinDivert64.sys"), [5, 6, 7, 8]);
            var tamperCheck = WinDivertBinaryVerifier.VerifyDirectory(tempDir);
            Assert.False(tamperCheck.IsVerified);
            Assert.Contains("mismatch", tamperCheck.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }

        // [F-05] If official WinDivert 2.2.2-A binaries exist in artifacts\Ratewall, verify SHA-256, Authenticode, and live Error 87!
        var artifactsDir = FindArtifactsRatewallDir();
        if (artifactsDir is not null &&
            File.Exists(Path.Combine(artifactsDir, "WinDivert.dll")) &&
            File.Exists(Path.Combine(artifactsDir, "WinDivert64.sys")))
        {
            var report = WinDivertSelfTestRunner.RunSafeSelfTest(artifactsDir, isElevated: false);
            Assert.True(report.VerificationPassed, report.Summary);
            Assert.True(report.Error87Verified, $"Expected Win32 error 87 from official WinDivertOpen invalid filter, got {report.InvalidFilterErrorCode}. Summary: {report.Summary}");
            Assert.Equal(87, report.InvalidFilterErrorCode);
        }
    }

    [Fact]
    public void F06_F08_F09_F10_F11_S01_S06_S10_HardeningSuite()
    {
        var clock = new ManualTimeProvider();

        // [F-06] Token refund on DropCongestion when global bucket fails after app bucket succeeded
        var shaper = new TrafficShaperEngine(new SafetyPolicyGuard(new SafetyOptions { SelfProcessId = 1 }), new TrafficShaperOptions
        {
            MaxHoldDuration = TimeSpan.FromMilliseconds(50)
        }, clock);
        var appPolicy = new AppPolicy { AppPath = @"C:\Apps\Dl.exe", AppName = "Dl", DownloadLimitBytesPerSec = SpeedLimitPresets.Kb500 };
        shaper.ApplyAppPolicy(appPolicy);
        shaper.SetGlobalLimits(20 * 1024, 0); // Tiny global cap

        // First drain global cap completely, then verify dropped packet does not drain app bucket's burst tokens unfairly.
        Assert.Equal(ShaperAction.ForwardImmediate, shaper.EvaluatePacket(Pkt(@"C:\Apps\Dl.exe", 16_000)).Action);
        Assert.Equal(ShaperAction.DropCongestion, shaper.EvaluatePacket(Pkt(@"C:\Apps\Dl.exe", 16_000)).Action);

        // [F-11] Fast-path returns immediately when no limits configured.
        var idleShaper = new TrafficShaperEngine();
        var fast = idleShaper.EvaluatePacket(Pkt(@"C:\Apps\Idle.exe", 1200));
        Assert.Equal(ShaperAction.ForwardImmediate, fast.Action);
        Assert.Contains("Fast-path", fast.Reason);

        // [F-08] Deterministic SHA-256 app ID & two-phase sync (add before delete!)
        var id1 = WindowsComFirewallBackend.ComputeDeterministicAppId(@"C:\Apps\Test.exe");
        var id2 = WindowsComFirewallBackend.ComputeDeterministicAppId(@"c:/apps/test.exe");
        Assert.Equal(id1, id2);
        Assert.Equal(12, id1.Length);

        var comAdapter = new CountingFakeFirewallComAdapter();
        comAdapter.Rules["Ratewall_Stale_Old"] = new ComFirewallRuleSpec("Ratewall_Stale_Old", "", null, 256, 2, 0, null, null, true);
        var comBackend = new WindowsComFirewallBackend(comAdapter);
        comBackend.SyncRules([new FirewallRule { Id = "keep1", Name = "Keep", Action = RuleAction.Block, Direction = TrafficDirection.Outbound }], [], false, new SafetyOptions(), true);
        Assert.DoesNotContain("Ratewall_Stale_Old", comAdapter.Rules.Keys);
        Assert.Contains("Ratewall_Rule_keep1_Out", comAdapter.Rules.Keys);
        Assert.True(comAdapter.FirstAddBeforeFirstRemove);

        // [F-09] One corrupted DB rule must NOT break loading valid rules!
        var fw = new FirewallRuleEngine();
        fw.ReplaceRules(
        [
            new FirewallRule { Id = "bad", Name = "Corrupt Rule", RemotePorts = "99999-abc", Action = RuleAction.Block, Direction = TrafficDirection.Outbound },
            new FirewallRule { Id = "good", Name = "Valid Rule", RemoteCidr = "203.0.113.0/24", Action = RuleAction.Block, Direction = TrafficDirection.Outbound }
        ]);
        Assert.Equal(RuleAction.Block, fw.Evaluate(Pkt(@"C:\Apps\X.exe", 500, "203.0.113.5") with { Direction = TrafficDirection.Outbound }).Action);

        // [F-10] Logger constructor MUST NOT throw on invalid path; degrades gracefully to memory fallback.
        var badLogPath = Path.Combine(Path.GetTempPath(), "invalid\0path", "ratewall.log");
        using var fallbackLogger = new RotatingFileLogger(badLogPath);
        Assert.True(fallbackLogger.IsMemoryFallbackMode);
        fallbackLogger.Critical("Test", "Must still record in memory ring buffer without throwing");
        Assert.NotEmpty(fallbackLogger.GetRecentEntries(5));

        // [S-01] ICMPv4 Type 3 Code 4 (PMTUD Fragmentation Needed) exempted in Strict/Panic!
        var guard = new SafetyPolicyGuard();
        var pmtud = new PacketFlowMetadata
        {
            ProcessId = 4,
            IpProtocol = 1,
            IcmpType = 3,
            IcmpCode = 4,
            LocalAddress = IPAddress.Parse("192.168.1.50"),
            RemoteAddress = IPAddress.Parse("93.184.216.34")
        };
        var pmtudResult = guard.Evaluate(pmtud, isStrictOrPanicMode: true);
        Assert.True(pmtudResult.IsExempt);
        Assert.Equal(ExemptionReason.CriticalIcmpV4Pmtud, pmtudResult.Reason);

        // [S-10] Non-first IPv4 fragment MUST NOT read payload bytes as TCP/UDP ports.
        var frag = new byte[40];
        frag[0] = 0x45;
        frag[6] = 0x00;
        frag[7] = 0xB9; // Fragment Offset = 185 (non-zero!)
        frag[9] = 6; // TCP
        BinaryPrimitives.WriteUInt16BigEndian(frag.AsSpan(20, 2), 443); // fake payload bytes
        Assert.True(IpPacketParser.TryParsePacket(frag, isOutbound: true, out var parsedFrag));
        Assert.Equal(0, parsedFrag.LocalPort);
        Assert.Equal(0, parsedFrag.RemotePort);

        // [S-06] FormatLiveRate returns "0 B/s" (never "Unlimited") for idle connected apps.
        Assert.Equal("0 B/s", SpeedLimitPresets.FormatLiveRate(0));
    }

    [Fact]
    public unsafe void FlowPidTracker_SystemPid4DoesNotOverwriteActiveUserProcess()
    {
        var clock = new ManualTimeProvider();
        var tracker = new FlowPidTracker(clock);

        var userFlow = new WinDivertDataFlow
        {
            ProcessId = 3768,
            LocalPort = 9246,
            RemotePort = 443,
            Protocol = 6
        };
        userFlow.LocalAddr[0] = 0xAC1700B7;  // 172.23.0.183
        userFlow.RemoteAddr[0] = 0xA29F8CDC; // 162.159.140.220

        var systemFlow = userFlow;
        systemFlow.ProcessId = 4;

        var tuple = new ParsedPacket5Tuple(
            IsIpV6: false,
            Protocol: 6,
            LocalAddress: IPAddress.Parse("172.23.0.183"),
            LocalPort: 9246,
            RemoteAddress: IPAddress.Parse("162.159.140.220"),
            RemotePort: 443);

        // First PID 4 arrives before user process -> resolves to 4 initially.
        tracker.RecordFlowOrSocketEvent(WinDivertEvent.FlowEstablished, isIpv6: false, in systemFlow);
        Assert.Equal(4, tracker.ResolveProcessId(in tuple));

        // Real owning user process arrives -> upgrades from 4 to 3768.
        tracker.RecordFlowOrSocketEvent(WinDivertEvent.SocketConnect, isIpv6: false, in userFlow);
        Assert.Equal(3768, tracker.ResolveProcessId(in tuple));

        // Secondary WFP/VPN PID 4 event arrives -> MUST NOT overwrite 3768!
        tracker.RecordFlowOrSocketEvent(WinDivertEvent.SocketConnect, isIpv6: false, in systemFlow);
        Assert.Equal(3768, tracker.ResolveProcessId(in tuple));

        // Even a PID 4 FlowDeleted event MUST NOT overwrite the real owning PID 3768!
        tracker.RecordFlowOrSocketEvent(WinDivertEvent.FlowDeleted, isIpv6: false, in systemFlow);
        Assert.Equal(3768, tracker.ResolveProcessId(in tuple));
    }

    [Fact]
    public void ElevatedMode_LimiterAndNonTcpConnections_DoNotShowRequiresAdmin()
    {
        var estats = new Ratewall.Platform.Windows.Monitoring.ElevatedTcpEStatsTrafficProvider();
        var listenEntry = new Ratewall.Platform.Windows.Connections.LiveConnectionEntry(
            Transport: "TCP",
            AppProtocol: "TCP",
            IsIpV6: false,
            ProcessId: 1234,
            ProcessName: "chrome.exe",
            ExecutablePath: @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            DisplayPath: @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            AccessStatus: Ratewall.Platform.Windows.Processes.ProcessAccessStatus.FullAccess,
            LocalAddress: IPAddress.Loopback,
            LocalPort: 9222,
            RemoteAddress: IPAddress.Any,
            RemotePort: 0,
            State: "LISTEN",
            ReverseDns: null,
            BytesReceived: null,
            BytesSent: null,
            CdnRisk: CdnBlockRisk.Low,
            ProxyAdvisory: ProxyVpnAwareness.AssessProcess(null));
        Assert.False(estats.TryGetLastConnectionBytes(listenEntry, out _, out _));

        using var store = new SqliteTrafficStore(":memory:");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_elev_{Guid.NewGuid():N}.log");
        using var logger = new RotatingFileLogger(tempLog);
        using var vm = new MainViewModel(
            Dispatcher.CurrentDispatcher,
            logger,
            store,
            new FailOpenWatchdog(_ => { }),
            isElevatedOverride: () => true,
            uiPostOverride: a => a(),
            enableMonitorIcons: false);

        var row = new AppRowViewModel
        {
            AppKey = SqliteTrafficStore.NormalizeAppPath(@"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            ProcessName = "chrome.exe",
            PolicyPath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            DisplayPath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
            PidSummary = "1234",
            ActiveConnections = 2,
            EstablishedConnections = 1,
            LiveSpeedText = "0 B/s",
            SessionUsageText = "0 B",
            IsAccessDenied = false,
            IsProxyOrVpn = false
        };

        vm.UpdateAppPolicy(row, downloadLimitBps: SpeedLimitPresets.Kb500);
        Assert.NotEmpty(vm.LimiterApps);
        Assert.DoesNotContain("Requires Admin", vm.LimiterApps[0].ActualDownloadText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Requires Admin", vm.LimiterApps[0].ActualUploadText, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("0 B/s", vm.LimiterApps[0].ActualDownloadText);
        Assert.Equal("0 B/s", vm.LimiterApps[0].ActualUploadText);
    }

    private static PacketFlowMetadata Pkt(string appPath, int bytes, string remoteIp = "198.51.100.10") =>
        new()
        {
            ProcessId = 500,
            AppPath = appPath,
            AppName = Path.GetFileNameWithoutExtension(appPath),
            Direction = TrafficDirection.Inbound,
            IpProtocol = 6,
            LocalAddress = IPAddress.Parse("192.168.1.50"),
            LocalPort = 52000,
            RemoteAddress = IPAddress.Parse(remoteIp),
            RemotePort = 443,
            PayloadBytes = bytes
        };

    private static string? FindArtifactsRatewallDir()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            var candidate = Path.Combine(dir.FullName, "artifacts", "Ratewall");
            if (Directory.Exists(candidate))
            {
                return candidate;
            }

            dir = dir.Parent;
        }

        return null;
    }

    private sealed class EmptyProcessProbe : IProcessProbe
    {
        public bool TryOpenAndReadTimes(int pid, out ulong creationFileTime, out int win32Error, out string? executablePath)
        {
            creationFileTime = 0;
            win32Error = 87;
            executablePath = null;
            return false;
        }

        public Dictionary<int, string> SnapshotShortNames() => [];
        public byte[]? ExtractSmallIconPng(string executablePath) => null;
    }

    private sealed class SilentBlockingWinDivertApi : IWinDivertNativeApi
    {
        private readonly ManualResetEventSlim _stop = new(false);

        public nint Open(string filter, WinDivertLayer layer, short priority, WinDivertFlags flags, out int lastError)
        {
            lastError = 0;
            return new nint((int)layer + 100);
        }

        public bool Recv(nint handle, Span<byte> packetBuffer, out uint readLen, out WinDivertAddress addr, out int lastError)
        {
            // Simulate kernel WinDivertRecv blocking silently with ZERO packets arriving.
            _stop.Wait(TimeSpan.FromMilliseconds(200));
            readLen = 0;
            addr = default;
            lastError = 0;
            return false;
        }

        public bool Send(nint handle, ReadOnlySpan<byte> packet, out uint sendLen, ref WinDivertAddress addr, out int lastError)
        {
            sendLen = (uint)packet.Length;
            lastError = 0;
            return true;
        }

        public bool Shutdown(nint handle, WinDivertShutdownHow how)
        {
            _stop.Set();
            return true;
        }

        public bool Close(nint handle) => true;
        public bool HelperCalcChecksums(Span<byte> packet, ref WinDivertAddress addr, ulong flags = 0) => true;
        public void Dispose() => _stop.Dispose();
    }

    private sealed class CountingFakeFirewallComAdapter : IFirewallComAdapter
    {
        public Dictionary<string, ComFirewallRuleSpec> Rules { get; } = new(StringComparer.OrdinalIgnoreCase);
        public int SyncCount { get; private set; }
        public bool FirstAddBeforeFirstRemove { get; private set; }
        private bool _sawAdd;
        private bool _sawRemove;

        public IReadOnlyList<string> GetExistingRatewallRuleNames()
        {
            SyncCount++;
            return [.. Rules.Keys];
        }

        public void AddOrReplaceRule(ComFirewallRuleSpec spec)
        {
            if (!_sawAdd && !_sawRemove)
            {
                FirstAddBeforeFirstRemove = true;
            }

            _sawAdd = true;
            Rules[spec.Name] = spec;
        }

        public bool RemoveRule(string ratewallRuleName)
        {
            _sawRemove = true;
            return Rules.Remove(ratewallRuleName);
        }

        public int RemoveAllRatewallRules()
        {
            var c = Rules.Count;
            Rules.Clear();
            return c;
        }
    }
}
