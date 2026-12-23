using System.Net;
using System.Runtime.InteropServices;
using Ratewall.Core.Networking;
using Ratewall.Platform.Windows.Interop;
using Ratewall.Platform.Windows.Processes;
using static Ratewall.Platform.Windows.Interop.IpHelperInterop;

namespace Ratewall.Platform.Windows.Connections;

public sealed record LiveConnectionEntry(
    string Transport,
    string AppProtocol,
    bool IsIpV6,
    int ProcessId,
    string ProcessName,
    string? ExecutablePath,
    string DisplayPath,
    ProcessAccessStatus AccessStatus,
    IPAddress LocalAddress,
    int LocalPort,
    IPAddress RemoteAddress,
    int RemotePort,
    string State,
    string? ReverseDns,
    long? BytesReceived,
    long? BytesSent,
    CdnBlockRisk CdnRisk,
    ProxyVpnAdvisory ProxyAdvisory);

public sealed unsafe class WindowsConnectionInspector
{
    private readonly ProcessMetadataCache _processCache;
    private readonly ReverseDnsResolver _reverseDns;

    public WindowsConnectionInspector(
        ProcessMetadataCache processCache,
        ReverseDnsResolver reverseDns)
    {
        _processCache = processCache ?? throw new ArgumentNullException(nameof(processCache));
        _reverseDns = reverseDns ?? throw new ArgumentNullException(nameof(reverseDns));
    }

    public IReadOnlyList<LiveConnectionEntry> SnapshotConnections()
    {
        var entries = new List<LiveConnectionEntry>(128);
        ReadTcpV4(entries);
        ReadTcpV6(entries);
        ReadUdpV4(entries);
        ReadUdpV6(entries);
        return entries;
    }

    private void ReadTcpV4(List<LiveConnectionEntry> entries)
    {
        var buffer = QueryTable((ptr, ref size) =>
            GetExtendedTcpTable(ptr, ref size, true, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0));
        if (buffer == nint.Zero)
        {
            return;
        }

        try
        {
            var count = *(uint*)buffer;
            var rowPtr = (MibTcpRowOwnerPid*)((byte*)buffer + 4);
            for (uint i = 0; i < count; i++)
            {
                var row = rowPtr[i];
                var localIp = new IPAddress(row.LocalAddr);
                var remoteIp = new IPAddress(row.RemoteAddr);
                var localPort = DecodeNetworkPort(row.LocalPort);
                var remotePort = DecodeNetworkPort(row.RemotePort);
                entries.Add(BuildEntry(
                    "TCP",
                    isIpV6: false,
                    (int)row.OwningPid,
                    localIp,
                    localPort,
                    remoteIp,
                    remotePort,
                    FormatTcpState(row.State)));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private void ReadTcpV6(List<LiveConnectionEntry> entries)
    {
        var buffer = QueryTable((ptr, ref size) =>
            GetExtendedTcpTable(ptr, ref size, true, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0));
        if (buffer == nint.Zero)
        {
            return;
        }

        try
        {
            var count = *(uint*)buffer;
            var rowPtr = (MibTcp6RowOwnerPid*)((byte*)buffer + 4);
            for (uint i = 0; i < count; i++)
            {
                var row = rowPtr[i];
                var localIp = new IPAddress(new ReadOnlySpan<byte>(row.LocalAddr, 16));
                var remoteIp = new IPAddress(new ReadOnlySpan<byte>(row.RemoteAddr, 16));
                var localPort = DecodeNetworkPort(row.LocalPort);
                var remotePort = DecodeNetworkPort(row.RemotePort);
                entries.Add(BuildEntry(
                    "TCP",
                    isIpV6: true,
                    (int)row.OwningPid,
                    localIp,
                    localPort,
                    remoteIp,
                    remotePort,
                    FormatTcpState(row.State)));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private void ReadUdpV4(List<LiveConnectionEntry> entries)
    {
        var buffer = QueryTable((ptr, ref size) =>
            GetExtendedUdpTable(ptr, ref size, true, AF_INET, UDP_TABLE_OWNER_PID, 0));
        if (buffer == nint.Zero)
        {
            return;
        }

        try
        {
            var count = *(uint*)buffer;
            var rowPtr = (MibUdpRowOwnerPid*)((byte*)buffer + 4);
            for (uint i = 0; i < count; i++)
            {
                var row = rowPtr[i];
                var localIp = new IPAddress(row.LocalAddr);
                var localPort = DecodeNetworkPort(row.LocalPort);
                entries.Add(BuildEntry(
                    "UDP",
                    isIpV6: false,
                    (int)row.OwningPid,
                    localIp,
                    localPort,
                    IPAddress.Any,
                    0,
                    "LISTEN"));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private void ReadUdpV6(List<LiveConnectionEntry> entries)
    {
        var buffer = QueryTable((ptr, ref size) =>
            GetExtendedUdpTable(ptr, ref size, true, AF_INET6, UDP_TABLE_OWNER_PID, 0));
        if (buffer == nint.Zero)
        {
            return;
        }

        try
        {
            var count = *(uint*)buffer;
            var rowPtr = (MibUdp6RowOwnerPid*)((byte*)buffer + 4);
            for (uint i = 0; i < count; i++)
            {
                var row = rowPtr[i];
                var localIp = new IPAddress(new ReadOnlySpan<byte>(row.LocalAddr, 16));
                var localPort = DecodeNetworkPort(row.LocalPort);
                entries.Add(BuildEntry(
                    "UDP",
                    isIpV6: true,
                    (int)row.OwningPid,
                    localIp,
                    localPort,
                    IPAddress.IPv6Any,
                    0,
                    "LISTEN"));
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private LiveConnectionEntry BuildEntry(
        string transport,
        bool isIpV6,
        int pid,
        IPAddress localIp,
        int localPort,
        IPAddress remoteIp,
        int remotePort,
        string state)
    {
        var proc = _processCache.Resolve(pid);
        var normalizedRemote = IpCidrPrefix.Normalize(remoteIp);
        var rdns = _reverseDns.GetCachedOrSchedule(normalizedRemote);
        var appProto = ApplicationProtocolHint.Classify(transport, localPort, remotePort);
        var cdnRisk = IPAddress.Any.Equals(normalizedRemote) || IPAddress.IPv6Any.Equals(normalizedRemote)
            ? CdnBlockRisk.Low
            : CdnWarningCatalog.AssessIpBlockRisk(normalizedRemote, rdns);

        return new LiveConnectionEntry(
            Transport: transport,
            AppProtocol: appProto,
            IsIpV6: isIpV6,
            ProcessId: pid,
            ProcessName: proc.ProcessName,
            ExecutablePath: proc.ExecutablePath,
            DisplayPath: proc.DisplayPath,
            AccessStatus: proc.AccessStatus,
            LocalAddress: IpCidrPrefix.Normalize(localIp),
            LocalPort: localPort,
            RemoteAddress: normalizedRemote,
            RemotePort: remotePort,
            State: state,
            ReverseDns: rdns,
            BytesReceived: null,
            BytesSent: null,
            CdnRisk: cdnRisk,
            ProxyAdvisory: proc.ProxyAdvisory);
    }

    private delegate uint TableQueryDelegate(nint buffer, ref uint size);

    private static nint QueryTable(TableQueryDelegate query)
    {
        uint size = 0;
        var rc = query(nint.Zero, ref size);
        if (rc != ERROR_INSUFFICIENT_BUFFER || size == 0)
        {
            return nint.Zero;
        }

        for (var attempt = 0; attempt < 3; attempt++)
        {
            var allocSize = size + 4096;
            var ptr = Marshal.AllocHGlobal((int)allocSize);
            size = allocSize;
            rc = query(ptr, ref size);
            if (rc == NO_ERROR)
            {
                return ptr;
            }

            Marshal.FreeHGlobal(ptr);
            if (rc != ERROR_INSUFFICIENT_BUFFER)
            {
                return nint.Zero;
            }
        }

        return nint.Zero;
    }
}
