using Ratewall.Core.Networking;
using Ratewall.Platform.Windows.Interop;
using static Ratewall.Platform.Windows.Interop.IpHelperInterop;

namespace Ratewall.Platform.Windows.Adapters;

public enum AdapterCategory
{
    PhysicalHardware = 0,
    VirtualVpnOrTunnel = 1,
    VirtualHypervisorOrLocal = 2,
    InternalOrLoopback = 3
}

public sealed record RawAdapterCounters(
    ulong InterfaceLuid,
    uint InterfaceIndex,
    string Alias,
    string Description,
    uint InterfaceType,
    bool IsHardwareInterface,
    bool IsFilterInterface,
    int OperStatus,
    ulong LinkSpeedRxBps,
    ulong LinkSpeedTxBps,
    ulong InOctets64,
    ulong OutOctets64);

public sealed record AdapterTrafficSnapshot(
    ulong InterfaceLuid,
    uint InterfaceIndex,
    string Alias,
    string Description,
    AdapterCategory Category,
    bool IsUp,
    bool IncludedInPhysicalAggregate,
    ProxyVpnAdvisory ProxyAdvisory,
    ulong LinkSpeedRxBps,
    ulong LinkSpeedTxBps,
    ulong TotalInOctets64,
    ulong TotalOutOctets64,
    long DownloadBytesPerSec,
    long UploadBytesPerSec,
    ulong SessionRxBytes,
    ulong SessionTxBytes,
    long PeakDownloadBytesPerSec,
    long PeakUploadBytesPerSec);

public sealed record AggregateBandwidthSnapshot(
    long DownloadBytesPerSec,
    long UploadBytesPerSec,
    ulong SessionRxBytes,
    ulong SessionTxBytes,
    long PeakDownloadBytesPerSec,
    long PeakUploadBytesPerSec,
    int PhysicalAdaptersCounted,
    bool UsedGuestVmFallback);

public sealed record AdapterMonitorReport(
    AggregateBandwidthSnapshot AggregatePhysicalBandwidth,
    IReadOnlyList<AdapterTrafficSnapshot> AllAdapters,
    IReadOnlyList<AdapterTrafficSnapshot> UserSelectableAdapters,
    IReadOnlyList<AdapterTrafficSnapshot> ActiveVpnOrTunAdapters);

public interface IAdapterSnapshotSource
{
    IReadOnlyList<RawAdapterCounters> ReadAdapters();
}

public sealed unsafe class Win32IfTable2AdapterSource : IAdapterSnapshotSource
{
    public IReadOnlyList<RawAdapterCounters> ReadAdapters()
    {
        var rc = GetIfTable2(out var tablePtr);
        if (rc != NO_ERROR || tablePtr == nint.Zero)
        {
            return [];
        }

        try
        {
            var numEntries = *(uint*)tablePtr;
            // MIB_IF_TABLE2 has uint NumEntries at offset 0 + 4 bytes padding before 8-byte aligned Table[0].
            var rowSize = sizeof(MibIfRow2);
            var basePtr = (byte*)tablePtr + 8;
            var results = new List<RawAdapterCounters>((int)numEntries);

            for (uint i = 0; i < numEntries; i++)
            {
                var row = (MibIfRow2*)(basePtr + i * rowSize);
                results.Add(new RawAdapterCounters(
                    InterfaceLuid: row->InterfaceLuid,
                    InterfaceIndex: row->InterfaceIndex,
                    Alias: ReadFixedUnicode(row->Alias, 257),
                    Description: ReadFixedUnicode(row->Description, 257),
                    InterfaceType: row->Type,
                    IsHardwareInterface: row->IsHardwareInterface,
                    IsFilterInterface: row->IsFilterInterface,
                    OperStatus: row->OperStatus,
                    LinkSpeedRxBps: row->ReceiveLinkSpeed,
                    LinkSpeedTxBps: row->TransmitLinkSpeed,
                    InOctets64: row->InOctets,
                    OutOctets64: row->OutOctets));
            }

            return results;
        }
        finally
        {
            FreeMibTable(tablePtr);
        }
    }
}

public sealed class WindowsAdapterMonitor
{
    private static readonly string[] InternalKeywords =
    [
        "wan miniport",
        "teredo",
        "6to4",
        "ip-https",
        "kernel debug",
        "isatap",
        "loopback pseudo-interface",
        "filter driver",
        "qos packet scheduler"
    ];

    private static readonly string[] VpnOrTunnelKeywords =
    [
        "wintun",
        "wireguard",
        "wiresock",
        "openvpn",
        "tap-windows",
        "dco adapter",
        "sing-tun",
        "mihomo",
        "clash",
        "ssl vpn",
        "tailscale",
        "zerotier",
        "vpn",
        "tun ",
        "nordlynx",
        "protonvpn",
        "cloudflare warp"
    ];

    private static readonly string[] HypervisorOrLocalKeywords =
    [
        "vmware",
        "vmnet",
        "virtualbox",
        "hyper-v",
        "vethernet",
        "wsl",
        "wi-fi direct",
        "bluetooth",
        "personal area network"
    ];

    private readonly Lock _sync = new();
    private readonly IAdapterSnapshotSource _source;
    private readonly TimeProvider _timeProvider;
    private readonly Dictionary<ulong, AdapterState> _states = new();

    private long _aggPeakDownloadBps;
    private long _aggPeakUploadBps;

    public WindowsAdapterMonitor(IAdapterSnapshotSource? source = null, TimeProvider? timeProvider = null)
    {
        _source = source ?? new Win32IfTable2AdapterSource();
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public static AdapterCategory ClassifyAdapter(RawAdapterCounters raw)
    {
        var combined = $"{raw.Alias} {raw.Description}".ToLowerInvariant();

        if (raw.IsFilterInterface || raw.InterfaceType == IfTypeSoftwareLoopback || ContainsAny(combined, InternalKeywords))
        {
            return AdapterCategory.InternalOrLoopback;
        }

        if (raw.InterfaceType is IfTypeTunnel or IfTypePpp ||
            ProxyVpnAwareness.AssessNetworkAdapter(combined).IsProxyOrVpn ||
            ContainsAny(combined, VpnOrTunnelKeywords))
        {
            return AdapterCategory.VirtualVpnOrTunnel;
        }

        if (ContainsAny(combined, HypervisorOrLocalKeywords))
        {
            return AdapterCategory.VirtualHypervisorOrLocal;
        }

        if (raw.IsHardwareInterface)
        {
            return AdapterCategory.PhysicalHardware;
        }

        return AdapterCategory.VirtualHypervisorOrLocal;
    }

    public AdapterMonitorReport Sample()
    {
        var rawAdapters = _source.ReadAdapters();
        var now = _timeProvider.GetTimestamp();

        var classified = new List<(RawAdapterCounters Raw, AdapterCategory Category, ProxyVpnAdvisory Advisory)>(rawAdapters.Count);
        var hasAnyPhysicalAdapter = false;

        foreach (var raw in rawAdapters)
        {
            var category = ClassifyAdapter(raw);
            if (category == AdapterCategory.PhysicalHardware)
            {
                hasAnyPhysicalAdapter = true;
            }

            var advisory = ProxyVpnAwareness.AssessNetworkAdapter($"{raw.Alias} {raw.Description}");
            if (!advisory.IsProxyOrVpn && category == AdapterCategory.VirtualVpnOrTunnel)
            {
                advisory = new ProxyVpnAdvisory(
                    IsProxyOrVpn: true,
                    DetectedKind: string.IsNullOrWhiteSpace(raw.Description) ? raw.Alias : raw.Description,
                    Explanation:
                    "Virtual VPN/TUN interface detected. Excluded from 'All Adapters' physical total to avoid double-counting encrypted tunnel traffic.");
            }

            classified.Add((raw, category, advisory));
        }

        var useGuestVmFallback = !hasAnyPhysicalAdapter;
        var allSnapshots = new List<AdapterTrafficSnapshot>(classified.Count);
        var selectable = new List<AdapterTrafficSnapshot>();
        var activeVpn = new List<AdapterTrafficSnapshot>();

        long aggDlBps = 0;
        long aggUlBps = 0;
        ulong aggSessionRx = 0;
        ulong aggSessionTx = 0;
        var physicalCounted = 0;

        lock (_sync)
        {
            foreach (var (raw, category, advisory) in classified)
            {
                var isUp = raw.OperStatus == IfOperStatusUp;
                var includedInAggregate = isUp && (
                    category == AdapterCategory.PhysicalHardware ||
                    (useGuestVmFallback &&
                     category == AdapterCategory.VirtualHypervisorOrLocal &&
                     raw.InterfaceType == IfTypeEthernetCsmacd));

                if (!_states.TryGetValue(raw.InterfaceLuid, out var state))
                {
                    state = new AdapterState
                    {
                        LastInOctets = raw.InOctets64,
                        LastOutOctets = raw.OutOctets64,
                        LastTimestamp = now
                    };
                    _states[raw.InterfaceLuid] = state;
                }
                else
                {
                    var elapsed = _timeProvider.GetElapsedTime(state.LastTimestamp, now);
                    if (elapsed > TimeSpan.Zero)
                    {
                        // Guard against unsigned underflow on NIC counter reset.
                        var deltaRx = raw.InOctets64 >= state.LastInOctets ? raw.InOctets64 - state.LastInOctets : 0UL;
                        var deltaTx = raw.OutOctets64 >= state.LastOutOctets ? raw.OutOctets64 - state.LastOutOctets : 0UL;

                        state.CurrentDownloadBps = (long)(deltaRx / elapsed.TotalSeconds);
                        state.CurrentUploadBps = (long)(deltaTx / elapsed.TotalSeconds);
                        state.SessionRxBytes += deltaRx;
                        state.SessionTxBytes += deltaTx;

                        if (state.CurrentDownloadBps > state.PeakDownloadBps)
                        {
                            state.PeakDownloadBps = state.CurrentDownloadBps;
                        }

                        if (state.CurrentUploadBps > state.PeakUploadBps)
                        {
                            state.PeakUploadBps = state.CurrentUploadBps;
                        }
                    }

                    state.LastInOctets = raw.InOctets64;
                    state.LastOutOctets = raw.OutOctets64;
                    state.LastTimestamp = now;
                }

                var snap = new AdapterTrafficSnapshot(
                    InterfaceLuid: raw.InterfaceLuid,
                    InterfaceIndex: raw.InterfaceIndex,
                    Alias: raw.Alias,
                    Description: raw.Description,
                    Category: category,
                    IsUp: isUp,
                    IncludedInPhysicalAggregate: includedInAggregate,
                    ProxyAdvisory: advisory,
                    LinkSpeedRxBps: raw.LinkSpeedRxBps,
                    LinkSpeedTxBps: raw.LinkSpeedTxBps,
                    TotalInOctets64: raw.InOctets64,
                    TotalOutOctets64: raw.OutOctets64,
                    DownloadBytesPerSec: state.CurrentDownloadBps,
                    UploadBytesPerSec: state.CurrentUploadBps,
                    SessionRxBytes: state.SessionRxBytes,
                    SessionTxBytes: state.SessionTxBytes,
                    PeakDownloadBytesPerSec: state.PeakDownloadBps,
                    PeakUploadBytesPerSec: state.PeakUploadBps);

                allSnapshots.Add(snap);

                if (category != AdapterCategory.InternalOrLoopback)
                {
                    selectable.Add(snap);
                }

                if (isUp && category == AdapterCategory.VirtualVpnOrTunnel)
                {
                    activeVpn.Add(snap);
                }

                if (includedInAggregate)
                {
                    physicalCounted++;
                    aggDlBps += snap.DownloadBytesPerSec;
                    aggUlBps += snap.UploadBytesPerSec;
                    aggSessionRx += snap.SessionRxBytes;
                    aggSessionTx += snap.SessionTxBytes;
                }
            }

            if (aggDlBps > _aggPeakDownloadBps)
            {
                _aggPeakDownloadBps = aggDlBps;
            }

            if (aggUlBps > _aggPeakUploadBps)
            {
                _aggPeakUploadBps = aggUlBps;
            }

            var aggregate = new AggregateBandwidthSnapshot(
                DownloadBytesPerSec: aggDlBps,
                UploadBytesPerSec: aggUlBps,
                SessionRxBytes: aggSessionRx,
                SessionTxBytes: aggSessionTx,
                PeakDownloadBytesPerSec: _aggPeakDownloadBps,
                PeakUploadBytesPerSec: _aggPeakUploadBps,
                PhysicalAdaptersCounted: physicalCounted,
                UsedGuestVmFallback: useGuestVmFallback);

            return new AdapterMonitorReport(aggregate, allSnapshots, selectable, activeVpn);
        }
    }

    private static bool ContainsAny(string haystack, string[] needles)
    {
        for (var i = 0; i < needles.Length; i++)
        {
            if (haystack.Contains(needles[i], StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private sealed class AdapterState
    {
        public ulong LastInOctets { get; set; }
        public ulong LastOutOctets { get; set; }
        public long LastTimestamp { get; set; }
        public long CurrentDownloadBps { get; set; }
        public long CurrentUploadBps { get; set; }
        public ulong SessionRxBytes { get; set; }
        public ulong SessionTxBytes { get; set; }
        public long PeakDownloadBps { get; set; }
        public long PeakUploadBps { get; set; }
    }
}
