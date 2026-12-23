using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using Ratewall.Core.Firewall;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Firewall;
using Ratewall.Platform.Windows.Processes;
using Ratewall.Platform.Windows.WinDivert;

namespace Ratewall.Tests;

public sealed class Phase4ActiveAdaptersAndStartupTests
{
    [Fact]
    public unsafe void WinDivertInterop_AddressStructIsExact80Bytes_AndDecodesHostOrderIpv4AndIpv6FlowEndpoints()
    {
        Assert.Equal(80, sizeof(WinDivertAddress));

        var addrV4 = new WinDivertAddress();
        addrV4.Flow.LocalAddr[0] = 0x7F000001; // 127.0.0.1 host byte order
        addrV4.Flow.LocalAddr[1] = 0x0000FFFF;
        addrV4.Flow.RemoteAddr[0] = 0x681084E5; // 104.16.132.229 host byte order
        addrV4.Flow.RemoteAddr[1] = 0x0000FFFF;
        Assert.Equal(IPAddress.Parse("127.0.0.1"), addrV4.Flow.DecodeLocalAddress(isIpv6: false));
        Assert.Equal(IPAddress.Parse("104.16.132.229"), addrV4.Flow.DecodeRemoteAddress(isIpv6: false));

        // IPv6 2606:4700::6810:84e5 in WinDivert 2.2 host-word order
        var addrV6 = new WinDivertAddress { Flags = 0x10 }; // IPv6 flag
        addrV6.Flow.RemoteAddr[3] = 0x26064700;
        addrV6.Flow.RemoteAddr[2] = 0x00000000;
        addrV6.Flow.RemoteAddr[1] = 0x00000000;
        addrV6.Flow.RemoteAddr[0] = 0x681084E5;
        Assert.Equal(IPAddress.Parse("2606:4700::6810:84e5"), addrV6.Flow.DecodeRemoteAddress(isIpv6: true));
    }

    [Fact]
    public void TokenBucket_DebtFloor05s_HandlesStandard1500BAndCoalesced64KBPacketsPredictably()
    {
        // Standard ~1500B packets on 100 KB/s (floor = -51,200B, capacity = 25,600B)
        var clock1 = new ManualTimeProvider();
        var stdBucket = new TokenBucket(SpeedLimitPresets.Kb100, clock1, maxDebtSeconds: 0.5);
        Assert.Equal(-51_200, stdBucket.MinTokensFloor);

        var passed = 0;
        while (stdBucket.TryAcquire(1500, out _))
        {
            passed++;
        }

        Assert.InRange(passed, 16, 18);
        Assert.False(stdBucket.TryAcquire(1500, out var stdWait));
        Assert.True(stdWait > TimeSpan.Zero && stdWait < TimeSpan.FromMilliseconds(30));

        // Coalesced 64KB (65,535B) packet on 20 KB/s (floor = -10,240B)
        var clock2 = new ManualTimeProvider();
        var jumboBucket = new TokenBucket(20 * 1024, clock2, maxDebtSeconds: 0.5);
        Assert.Equal(-10_240, jumboBucket.MinTokensFloor);

        Assert.True(jumboBucket.TryAcquire(65_535, out var jumboImmediate));
        Assert.Equal(TimeSpan.Zero, jumboImmediate);
        Assert.Equal(-10_240, jumboBucket.AvailableTokens);

        Assert.False(jumboBucket.TryAcquire(1500, out var recoveryWait));
        Assert.True(recoveryWait < TimeSpan.FromSeconds(0.7), $"Expected < 0.7s recovery, got {recoveryWait.TotalSeconds:0.00}s");
    }

    [Fact]
    public async Task WinDivertActiveEngine_MapsFlowAndSocketPids_ReinjectsSameHandle_RecalculatesChecksums_AndNeverBlocksFastAppsBehindThrottledApp()
    {
        var api = new FakeWinDivertNativeApi();
        var probe = new FakeProcessProbe();
        probe.SetProcess(3001, 100, @"C:\Tools\ThrottledDownloader.exe");
        probe.SetProcess(4002, 200, @"C:\Games\FastGame.exe");

        using var procCache = new ProcessMetadataCache(probe, extractIcons: false);
        var safety = new SafetyPolicyGuard(new SafetyOptions { SelfProcessId = 1, ExemptLanTraffic = false });
        var firewall = new FirewallRuleEngine(safety);
        var shaper = new TrafficShaperEngine(safety, new TrafficShaperOptions
        {
            MaxQueuedPacketsPerDirection = 64,
            MaxHoldDuration = TimeSpan.FromMilliseconds(250)
        });
        shaper.ApplyAppPolicy(new AppPolicy
        {
            AppPath = @"C:\Tools\ThrottledDownloader.exe",
            AppName = "ThrottledDownloader.exe",
            DownloadLimitBytesPerSec = SpeedLimitPresets.Kb100
        });

        using var engine = new WinDivertActiveEngine(api, firewall, shaper, procCache, maxDelayQueueCapacity: 2);
        Assert.True(engine.TryStart(isElevated: true, out var err), err);

        try
        {
            // Verify FLOW & SOCKET handles opened with Sniff | RecvOnly (0x0005).
            Assert.Equal(WinDivertFlags.Sniff | WinDivertFlags.RecvOnly, api.OpenedFlags[WinDivertLayer.Flow]);
            Assert.Equal(WinDivertFlags.Sniff | WinDivertFlags.RecvOnly, api.OpenedFlags[WinDivertLayer.Socket]);

            // Register flow PIDs via FLOW & SOCKET events.
            api.EnqueueFlowEvent(WinDivertLayer.Flow, WinDivertEvent.FlowEstablished, 3001, 6, 0xC0A80132, 50001, 0xC633640A, 443);
            api.EnqueueFlowEvent(WinDivertLayer.Socket, WinDivertEvent.SocketConnect, 4002, 6, 0xC0A80132, 50002, 0xC6336414, 443);
            await WaitUntilAsync(() => engine.PidTracker.TrackedFlowCount >= 2, 1500);

            // Drain ThrottledDownloader's burst with 4x 16KB inbound packets (25.6KB burst + ~250ms max hold):
            // Packet 1 forwards, Packets 2 & 3 enter ScheduledPacketDelayQueue, Packet 4 hits DropCongestion.
            var slowPkt = BuildIpv4TcpPacket(IPAddress.Parse("198.51.100.10"), 443, IPAddress.Parse("192.168.1.50"), 50001, 16_000);
            for (var i = 0; i < 4; i++)
            {
                api.EnqueueNetworkPacket(slowPkt, isOutbound: false);
            }

            // Immediately enqueue FastGame packet -> must be forwarded immediately (no Thread.Sleep head-of-line blocking!).
            var fastPkt = BuildIpv4TcpPacket(IPAddress.Parse("198.51.100.20"), 443, IPAddress.Parse("192.168.1.50"), 50002, 1400);
            api.EnqueueNetworkPacket(fastPkt, isOutbound: false);

            await WaitUntilAsync(() => api.SentPackets.Count >= 4, 2500);

            var metrics = engine.GetMetrics();
            Assert.Equal(5, metrics.PacketsEvaluated);
            Assert.True(metrics.PacketsDelayed > 0, "Expected throttled downloader packets to enter scheduled delay queue.");
            Assert.True(metrics.PacketsForwardedImmediate >= 2, "Expected initial burst packet + FastGame packet to forward immediately.");
            Assert.Equal(api.SentPackets.Count, metrics.ChecksumsRecalculated);

            // Every single reinjected packet MUST use the exact same NETWORK handle AND recalculate checksums!
            Assert.All(api.SentPackets, sent =>
            {
                Assert.Equal(FakeWinDivertNativeApi.NetworkHandle, sent.Handle);
                Assert.True(sent.ChecksumRecalculated);
            });
        }
        finally
        {
            engine.Stop();
        }
    }

    [Fact]
    public void WinDivertActiveEngine_HandlesMissingDllNonAdminAndDefenderBlockedDriverGracefully()
    {
        var emptyDir = Path.Combine(Path.GetTempPath(), $"Ratewall_NoWD_{Guid.NewGuid():N}");
        Directory.CreateDirectory(emptyDir);
        try
        {
            Assert.False(DynamicWinDivertNativeApi.TryLoadFromDirectory(emptyDir, out var api, out var msg));
            Assert.Null(api);
            Assert.Contains("WinDivert.dll", msg);
        }
        finally
        {
            Directory.Delete(emptyDir, recursive: true);
        }

        Assert.Contains("HVCI", WinDivertErrorTranslator.Describe(WinDivertErrorTranslator.ErrorDriverBlocked));
        Assert.Contains("Defender", WinDivertErrorTranslator.Describe(WinDivertErrorTranslator.ErrorVirusInfected));
        Assert.Contains("signature", WinDivertErrorTranslator.Describe(WinDivertErrorTranslator.ErrorInvalidImageHash));
        Assert.Contains("Administrator", WinDivertErrorTranslator.Describe(WinDivertErrorTranslator.ErrorAccessDenied));

        var fakeApi = new FakeWinDivertNativeApi { OpenErrorCode = WinDivertErrorTranslator.ErrorDriverBlocked };
        using var procCache = new ProcessMetadataCache(new FakeProcessProbe(), extractIcons: false);
        using var engine = new WinDivertActiveEngine(fakeApi, new FirewallRuleEngine(), new TrafficShaperEngine(), procCache);

        Assert.False(engine.TryStart(isElevated: false, out var nonAdminErr));
        Assert.Contains("Administrator", nonAdminErr);

        Assert.False(engine.TryStart(isElevated: true, out var blockedErr));
        Assert.Contains("1275", blockedErr);
        Assert.False(engine.IsRunning);
    }

    [Fact]
    public void WinDivertActiveEngine_WatchdogStallImmediatelyClosesNetworkHandleFailOpen()
    {
        var fakeApi = new FakeWinDivertNativeApi();
        using var procCache = new ProcessMetadataCache(new FakeProcessProbe(), extractIcons: false);
        var failOpenFired = false;

        using var engine = new WinDivertActiveEngine(
            fakeApi,
            new FirewallRuleEngine(),
            new TrafficShaperEngine(),
            procCache,
            watchdogThreshold: TimeSpan.FromMilliseconds(200));

        engine.FailOpenTriggered += (_, _) => failOpenFired = true;
        Assert.True(engine.TryStart(isElevated: true, out _));

        engine.EmergencyFailOpen("Simulated stall");
        Assert.True(failOpenFired);
        Assert.False(engine.IsRunning);
        Assert.Contains(FakeWinDivertNativeApi.NetworkHandle, fakeApi.ClosedHandles);
    }

    [Fact]
    public void WindowsComFirewallBackend_EnforcesRatewallPrefix_ProtectsSelf_PreservesExternalRules_AndCleansUpOnExit()
    {
        var adapter = new FakeFirewallComAdapter();
        adapter.ExternalRules.Add("Core Networking - DNS");
        adapter.ExternalRules.Add("Custom Block App");

        var backend = new WindowsComFirewallBackend(adapter);
        var safety = new SafetyOptions
        {
            SelfExecutablePath = @"C:\Program Files\Ratewall\Ratewall.exe",
            ExemptLanTraffic = true
        };

        // Non-admin must fail honestly without touching COM rules.
        var denied = backend.SyncRules([], [], isPanicMode: true, safety, isElevated: false);
        Assert.False(denied.Succeeded);
        Assert.Empty(adapter.RatewallRules);

        var rules = new[]
        {
            new FirewallRule
            {
                Id = "r1",
                Name = "Block Self Attempt",
                AppPath = @"c:\program files\ratewall\ratewall.exe",
                Action = RuleAction.Block,
                Direction = TrafficDirection.Outbound
            },
            new FirewallRule
            {
                Id = "r2",
                Name = "Block IPv6 Tracker",
                RemoteCidr = "2001:db8::/32",
                RemotePorts = "443",
                Protocol = RuleProtocol.Tcp,
                Action = RuleAction.Block,
                Direction = TrafficDirection.Both
            }
        };

        var sync = backend.SyncRules(rules, [], isPanicMode: true, safety, isElevated: true);
        Assert.True(sync.Succeeded);
        Assert.Equal(1, sync.RulesSkippedSafety); // self-block rule skipped!
        Assert.All(adapter.RatewallRules.Keys, k => Assert.StartsWith("Ratewall_", k));
        Assert.Contains(adapter.RatewallRules.Keys, k => k.Contains("Panic"));
        Assert.Contains(adapter.RatewallRules.Keys, k => k.Contains("r2_Out"));
        Assert.Contains(adapter.RatewallRules.Keys, k => k.Contains("r2_In"));

        // External Windows rules MUST remain untouched!
        Assert.Equal(2, adapter.ExternalRules.Count);

        // Exit cleanup removes 100% of Ratewall_* rules and preserves external rules.
        var removed = backend.CleanupAllRatewallRules();
        Assert.Equal(3, removed);
        Assert.Empty(adapter.RatewallRules);
        Assert.Equal(2, adapter.ExternalRules.Count);
    }

    private static byte[] BuildIpv4TcpPacket(IPAddress src, ushort srcPort, IPAddress dst, ushort dstPort, int totalLength)
    {
        var pkt = new byte[Math.Max(40, totalLength)];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(2, 2), (ushort)pkt.Length);
        pkt[9] = 6; // TCP
        src.TryWriteBytes(pkt.AsSpan(12, 4), out _);
        dst.TryWriteBytes(pkt.AsSpan(16, 4), out _);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(20, 2), srcPort);
        BinaryPrimitives.WriteUInt16BigEndian(pkt.AsSpan(22, 2), dstPort);
        return pkt;
    }

    private static async Task WaitUntilAsync(Func<bool> predicate, int timeoutMs)
    {
        var deadline = DateTime.UtcNow.AddMilliseconds(timeoutMs);
        while (!predicate() && DateTime.UtcNow < deadline)
        {
            await Task.Delay(15);
        }
    }

    private sealed class FakeFirewallComAdapter : IFirewallComAdapter
    {
        public List<string> ExternalRules { get; } = [];
        public Dictionary<string, ComFirewallRuleSpec> RatewallRules { get; } = new(StringComparer.OrdinalIgnoreCase);

        public IReadOnlyList<string> GetExistingRatewallRuleNames() => [.. RatewallRules.Keys];

        public void AddOrReplaceRule(ComFirewallRuleSpec spec)
        {
            if (!spec.Name.StartsWith("Ratewall_", StringComparison.Ordinal))
            {
                throw new ArgumentException("Missing Ratewall_ prefix.");
            }

            RatewallRules[spec.Name] = spec;
        }

        public bool RemoveRule(string ratewallRuleName) => RatewallRules.Remove(ratewallRuleName);

        public int RemoveAllRatewallRules()
        {
            var count = RatewallRules.Count;
            RatewallRules.Clear();
            return count;
        }
    }

    private sealed class FakeProcessProbe : IProcessProbe
    {
        private readonly Dictionary<int, (ulong Time, string Path)> _procs = new();
        public void SetProcess(int pid, ulong time, string path) => _procs[pid] = (time, path);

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
            win32Error = 87;
            return false;
        }

        public Dictionary<int, string> SnapshotShortNames() => [];
        public byte[]? ExtractSmallIconPng(string executablePath) => null;
    }

    private sealed class FakeWinDivertNativeApi : IWinDivertNativeApi
    {
        public static readonly nint FlowHandle = new(1001);
        public static readonly nint SocketHandle = new(1002);
        public static readonly nint NetworkHandle = new(1003);

        private readonly BlockingCollection<(WinDivertAddress Addr, byte[] Data)> _flowQueue = new();
        private readonly BlockingCollection<(WinDivertAddress Addr, byte[] Data)> _socketQueue = new();
        private readonly BlockingCollection<(WinDivertAddress Addr, byte[] Data)> _networkQueue = new();
        private readonly ThreadLocal<bool> _lastChecksumCalculated = new();

        public int OpenErrorCode { get; set; }
        public ConcurrentDictionary<WinDivertLayer, WinDivertFlags> OpenedFlags { get; } = new();
        public ConcurrentQueue<(nint Handle, bool ChecksumRecalculated, int Length)> SentPackets { get; } = new();
        public ConcurrentBag<nint> ClosedHandles { get; } = [];

        public unsafe void EnqueueFlowEvent(
            WinDivertLayer layer,
            WinDivertEvent evt,
            uint pid,
            byte proto,
            uint localIpHost,
            ushort localPort,
            uint remoteIpHost,
            ushort remotePort)
        {
            var addr = new WinDivertAddress { Layer = (byte)layer, Event = (byte)evt };
            addr.Flow.ProcessId = pid;
            addr.Flow.Protocol = proto;
            addr.Flow.LocalAddr[0] = localIpHost;
            addr.Flow.LocalAddr[1] = 0x0000FFFF;
            addr.Flow.RemoteAddr[0] = remoteIpHost;
            addr.Flow.RemoteAddr[1] = 0x0000FFFF;
            addr.Flow.LocalPort = localPort;
            addr.Flow.RemotePort = remotePort;
            (layer == WinDivertLayer.Flow ? _flowQueue : _socketQueue).Add((addr, []));
        }

        public void EnqueueNetworkPacket(byte[] packet, bool isOutbound)
        {
            var addr = new WinDivertAddress
            {
                Layer = (byte)WinDivertLayer.Network,
                Flags = isOutbound ? (byte)0x02 : (byte)0x00
            };
            _networkQueue.Add((addr, packet));
        }

        public nint Open(string filter, WinDivertLayer layer, short priority, WinDivertFlags flags, out int lastError)
        {
            if (OpenErrorCode != 0)
            {
                lastError = OpenErrorCode;
                return new nint(-1);
            }

            OpenedFlags[layer] = flags;
            lastError = 0;
            return layer switch
            {
                WinDivertLayer.Flow => FlowHandle,
                WinDivertLayer.Socket => SocketHandle,
                _ => NetworkHandle
            };
        }

        public bool Recv(nint handle, Span<byte> packetBuffer, out uint readLen, out WinDivertAddress addr, out int lastError)
        {
            var queue = handle == FlowHandle ? _flowQueue : handle == SocketHandle ? _socketQueue : _networkQueue;
            if (queue.TryTake(out var item, TimeSpan.FromMilliseconds(30)))
            {
                addr = item.Addr;
                if (item.Data.Length > 0)
                {
                    item.Data.AsSpan().CopyTo(packetBuffer);
                }

                readLen = (uint)item.Data.Length;
                lastError = 0;
                return true;
            }

            addr = default;
            readLen = 0;
            lastError = 0;
            return false;
        }

        public bool Send(nint handle, ReadOnlySpan<byte> packet, out uint sendLen, ref WinDivertAddress addr, out int lastError)
        {
            SentPackets.Enqueue((handle, _lastChecksumCalculated.Value, packet.Length));
            _lastChecksumCalculated.Value = false;
            sendLen = (uint)packet.Length;
            lastError = 0;
            return true;
        }

        public bool Shutdown(nint handle, WinDivertShutdownHow how) => true;

        public bool Close(nint handle)
        {
            ClosedHandles.Add(handle);
            return true;
        }

        public bool HelperCalcChecksums(Span<byte> packet, ref WinDivertAddress addr, ulong flags = 0)
        {
            _lastChecksumCalculated.Value = true;
            return true;
        }

        public void Dispose()
        {
            _lastChecksumCalculated.Dispose();
            _flowQueue.Dispose();
            _socketQueue.Dispose();
            _networkQueue.Dispose();
        }
    }
}
