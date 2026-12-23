using System.Runtime.InteropServices;
using Ratewall.Platform.Windows.Adapters;
using Ratewall.Platform.Windows.Interop;

namespace Ratewall.Tests;

public sealed class WindowsAdapterMonitorTests
{
    [Fact]
    public unsafe void NativeStructLayoutsMatchWindows11Sdk()
    {
        Assert.Equal(1352, sizeof(IpHelperInterop.MibIfRow2));
        Assert.Equal(96, sizeof(IpHelperInterop.TcpEstatsDataRodV0));
        Assert.Equal(1, sizeof(IpHelperInterop.TcpEstatsDataRwV0));
        Assert.Equal(20, sizeof(IpHelperInterop.MibTcpRow));
        Assert.Equal(52, sizeof(IpHelperInterop.MibTcp6Row));
    }

    [Fact]
    public void AggregatePhysicalBandwidthExcludesVpnTunHypervisorWanMiniportAndFilterAdapters()
    {
        var clock = new ManualTimeProvider();
        var source = new FakeAdapterSource();
        var monitor = new WindowsAdapterMonitor(source, clock);

        const ulong mb5 = 5UL * 1024 * 1024;
        const ulong mb2 = 2UL * 1024 * 1024;
        const ulong mb1 = 1UL * 1024 * 1024;

        source.Adapters =
        [
            Adapter(1, "Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz", 71, hw: true, filter: false, inBytes: 0, outBytes: 0),
            Adapter(2, "WireGuard", "Wintun Userspace Tunnel", 131, hw: false, filter: false, inBytes: 0, outBytes: 0),
            Adapter(3, "VMware VMnet8", "VMware Virtual Ethernet Adapter for VMnet8", 6, hw: false, filter: false, inBytes: 0, outBytes: 0),
            Adapter(4, "Local Area Connection* 11", "WAN Miniport (IPv6)", 131, hw: false, filter: false, inBytes: 0, outBytes: 0),
            Adapter(5, "QoS Filter", "Intel Filter Driver", 6, hw: false, filter: true, inBytes: 0, outBytes: 0),
            Adapter(6, "Loopback", "Software Loopback Interface 1", 24, hw: false, filter: false, inBytes: 0, outBytes: 0)
        ];

        var first = monitor.Sample();
        Assert.Equal(0, first.AggregatePhysicalBandwidth.DownloadBytesPerSec);

        // Advance 1 second; simulate identical 5 MB traffic mirroring across Wi-Fi, Wintun, WAN Miniport, and FilterInterface.
        clock.Advance(TimeSpan.FromSeconds(1));
        source.Adapters =
        [
            Adapter(1, "Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz", 71, hw: true, filter: false, inBytes: mb5, outBytes: mb1),
            Adapter(2, "WireGuard", "Wintun Userspace Tunnel", 131, hw: false, filter: false, inBytes: mb5, outBytes: mb1),
            Adapter(3, "VMware VMnet8", "VMware Virtual Ethernet Adapter for VMnet8", 6, hw: false, filter: false, inBytes: mb2, outBytes: 0),
            Adapter(4, "Local Area Connection* 11", "WAN Miniport (IPv6)", 131, hw: false, filter: false, inBytes: mb5, outBytes: mb1),
            Adapter(5, "QoS Filter", "Intel Filter Driver", 6, hw: false, filter: true, inBytes: mb5, outBytes: mb1),
            Adapter(6, "Loopback", "Software Loopback Interface 1", 24, hw: false, filter: false, inBytes: mb1, outBytes: mb1)
        ];

        var second = monitor.Sample();

        // MUST equal exactly 5 MB/s RX and 1 MB/s TX (zero double-counting!)
        Assert.Equal((long)mb5, second.AggregatePhysicalBandwidth.DownloadBytesPerSec);
        Assert.Equal((long)mb1, second.AggregatePhysicalBandwidth.UploadBytesPerSec);
        Assert.Equal(1, second.AggregatePhysicalBandwidth.PhysicalAdaptersCounted);
        Assert.False(second.AggregatePhysicalBandwidth.UsedGuestVmFallback);

        // Active VPN/TUN adapter is surfaced separately for transparent UI advisory.
        var vpn = Assert.Single(second.ActiveVpnOrTunAdapters);
        Assert.Contains("Wintun", vpn.Description);

        // Internal noise (WAN Miniport, Filter, Loopback) excluded from UserSelectableAdapters.
        Assert.DoesNotContain(second.UserSelectableAdapters, a => a.Description.Contains("WAN Miniport"));
        Assert.DoesNotContain(second.UserSelectableAdapters, a => a.Description.Contains("Filter Driver"));
        Assert.DoesNotContain(second.UserSelectableAdapters, a => a.Description.Contains("Loopback"));
    }

    [Fact]
    public void Handles64BitCountersOver4GbAndResetsSafely()
    {
        var clock = new ManualTimeProvider();
        var source = new FakeAdapterSource();
        var monitor = new WindowsAdapterMonitor(source, clock);

        var start = (ulong)uint.MaxValue + 1_000_000UL;
        const ulong delta = 10_000_000UL;

        source.Adapters = [Adapter(1, "Ethernet", "Realtek PCIe GbE", 6, hw: true, filter: false, inBytes: start, outBytes: start)];
        monitor.Sample();

        clock.Advance(TimeSpan.FromSeconds(1));
        source.Adapters = [Adapter(1, "Ethernet", "Realtek PCIe GbE", 6, hw: true, filter: false, inBytes: start + delta, outBytes: start + delta / 2)];
        var s2 = monitor.Sample();
        Assert.Equal((long)delta, s2.AggregatePhysicalBandwidth.DownloadBytesPerSec);
        Assert.Equal((long)(delta / 2), s2.AggregatePhysicalBandwidth.UploadBytesPerSec);

        // Simulate NIC counter reset (new < old): delta must safely clamp to 0 (no unsigned wraparound!).
        clock.Advance(TimeSpan.FromSeconds(1));
        source.Adapters = [Adapter(1, "Ethernet", "Realtek PCIe GbE", 6, hw: true, filter: false, inBytes: 500, outBytes: 100)];
        var s3 = monitor.Sample();
        Assert.Equal(0, s3.AggregatePhysicalBandwidth.DownloadBytesPerSec);
        Assert.Equal(0, s3.AggregatePhysicalBandwidth.UploadBytesPerSec);
    }

    private static RawAdapterCounters Adapter(
        ulong luid,
        string alias,
        string description,
        uint type,
        bool hw,
        bool filter,
        ulong inBytes,
        ulong outBytes) =>
        new(luid, (uint)luid, alias, description, type, hw, filter, IpHelperInterop.IfOperStatusUp, 1_000_000_000, 1_000_000_000, inBytes, outBytes);

    private sealed class FakeAdapterSource : IAdapterSnapshotSource
    {
        public IReadOnlyList<RawAdapterCounters> Adapters { get; set; } = [];
        public IReadOnlyList<RawAdapterCounters> ReadAdapters() => Adapters;
    }
}
