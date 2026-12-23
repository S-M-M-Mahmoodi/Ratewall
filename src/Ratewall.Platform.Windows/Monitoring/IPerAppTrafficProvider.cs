using System.Net;
using System.Net.Sockets;
using Ratewall.Platform.Windows.Connections;
using static Ratewall.Platform.Windows.Interop.IpHelperInterop;

namespace Ratewall.Platform.Windows.Monitoring;

public readonly record struct AppSpeedSample(long? DownloadBytesPerSec, long? UploadBytesPerSec);

public interface IPerAppTrafficProvider
{
    bool IsExactSpeedAvailable { get; }
    string StatusMessage { get; }
    IReadOnlyDictionary<int, AppSpeedSample> SamplePerPidSpeeds(IReadOnlyList<LiveConnectionEntry> connections);
}

public sealed class NonAdminHonestTrafficProvider : IPerAppTrafficProvider
{
    public const string DefaultUnavailableMessage =
        "Requires Administrator privileges (Windows restricts per-socket EStats/ETW byte counters in standard user mode).";

    private static readonly IReadOnlyDictionary<int, AppSpeedSample> Empty = new Dictionary<int, AppSpeedSample>();

    public bool IsExactSpeedAvailable => false;
    public string StatusMessage => DefaultUnavailableMessage;

    public IReadOnlyDictionary<int, AppSpeedSample> SamplePerPidSpeeds(IReadOnlyList<LiveConnectionEntry> connections) => Empty;
}

public sealed unsafe class ElevatedTcpEStatsTrafficProvider : IPerAppTrafficProvider
{
    private readonly Lock _sync = new();
    private readonly TimeProvider _timeProvider;
    private readonly Dictionary<TcpTupleKey, SocketCounterState> _counters = new();

    public bool IsExactSpeedAvailable => true;

    public string StatusMessage =>
        "Exact TCP per-app counters active (Elevated TCP EStats). UDP per-app byte counts require ETW or WinDivert.";

    public ElevatedTcpEStatsTrafficProvider(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public IReadOnlyDictionary<int, AppSpeedSample> SamplePerPidSpeeds(IReadOnlyList<LiveConnectionEntry> connections)
    {
        var now = _timeProvider.GetTimestamp();
        var pidRates = new Dictionary<int, (long Rx, long Tx)>();
        var seenKeys = new HashSet<TcpTupleKey>();

        lock (_sync)
        {
            foreach (var conn in connections)
            {
                if (!string.Equals(conn.Transport, "TCP", StringComparison.Ordinal) ||
                    !string.Equals(conn.State, "ESTABLISHED", StringComparison.Ordinal))
                {
                    continue;
                }

                var tupleKey = new TcpTupleKey(
                    conn.LocalAddress,
                    conn.LocalPort,
                    conn.RemoteAddress,
                    conn.RemotePort,
                    conn.ProcessId);
                seenKeys.Add(tupleKey);

                if (!TryReadTcpBytes(conn, out var bytesIn, out var bytesOut))
                {
                    continue;
                }

                if (!_counters.TryGetValue(tupleKey, out var state))
                {
                    _counters[tupleKey] = new SocketCounterState(bytesIn, bytesOut, now);
                    continue;
                }

                var elapsed = _timeProvider.GetElapsedTime(state.Timestamp, now);
                if (elapsed > TimeSpan.Zero)
                {
                    var dIn = bytesIn >= state.BytesIn ? bytesIn - state.BytesIn : 0UL;
                    var dOut = bytesOut >= state.BytesOut ? bytesOut - state.BytesOut : 0UL;
                    var rxRate = (long)(dIn / elapsed.TotalSeconds);
                    var txRate = (long)(dOut / elapsed.TotalSeconds);

                    if (pidRates.TryGetValue(conn.ProcessId, out var current))
                    {
                        pidRates[conn.ProcessId] = (current.Rx + rxRate, current.Tx + txRate);
                    }
                    else
                    {
                        pidRates[conn.ProcessId] = (rxRate, txRate);
                    }
                }

                _counters[tupleKey] = new SocketCounterState(bytesIn, bytesOut, now);
            }

            // Prune closed sockets.
            foreach (var stale in _counters.Keys.Where(k => !seenKeys.Contains(k)).ToArray())
            {
                _counters.Remove(stale);
            }
        }

        var result = new Dictionary<int, AppSpeedSample>(pidRates.Count);
        foreach (var (pid, (rx, tx)) in pidRates)
        {
            result[pid] = new AppSpeedSample(rx, tx);
        }

        return result;
    }

    public bool TryGetLastConnectionBytes(LiveConnectionEntry conn, out long bytesIn, out long bytesOut)
    {
        ArgumentNullException.ThrowIfNull(conn);
        bytesIn = 0;
        bytesOut = 0;

        if (!string.Equals(conn.Transport, "TCP", StringComparison.Ordinal) ||
            !string.Equals(conn.State, "ESTABLISHED", StringComparison.Ordinal))
        {
            return false;
        }

        var tupleKey = new TcpTupleKey(
            conn.LocalAddress,
            conn.LocalPort,
            conn.RemoteAddress,
            conn.RemotePort,
            conn.ProcessId);

        lock (_sync)
        {
            if (!_counters.TryGetValue(tupleKey, out var state))
            {
                return false;
            }

            bytesIn = (long)Math.Min(state.BytesIn, (ulong)long.MaxValue);
            bytesOut = (long)Math.Min(state.BytesOut, (ulong)long.MaxValue);
            return true;
        }
    }

    private static bool TryReadTcpBytes(LiveConnectionEntry conn, out ulong bytesIn, out ulong bytesOut)
    {
        bytesIn = 0;
        bytesOut = 0;

        var rw = new TcpEstatsDataRwV0 { EnableCollection = 1 };
        var rod = new TcpEstatsDataRodV0();

        if (!conn.IsIpV6 &&
            conn.LocalAddress.AddressFamily == AddressFamily.InterNetwork &&
            conn.RemoteAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            var row = new MibTcpRow
            {
                State = 5, // MIB_TCP_STATE_ESTAB
                LocalAddr = BitConverter.ToUInt32(conn.LocalAddress.GetAddressBytes(), 0),
                LocalPort = EncodeNetworkPort((ushort)conn.LocalPort),
                RemoteAddr = BitConverter.ToUInt32(conn.RemoteAddress.GetAddressBytes(), 0),
                RemotePort = EncodeNetworkPort((ushort)conn.RemotePort)
            };

            var rc = GetPerTcpConnectionEStats(
                ref row,
                TcpConnectionEstatsData,
                (byte*)&rw,
                0,
                (uint)sizeof(TcpEstatsDataRwV0),
                null,
                0,
                0,
                (byte*)&rod,
                0,
                (uint)sizeof(TcpEstatsDataRodV0));

            if (rc != NO_ERROR || rw.EnableCollection == 0)
            {
                var enableRw = new TcpEstatsDataRwV0 { EnableCollection = 1 };
                SetPerTcpConnectionEStats(
                    ref row,
                    TcpConnectionEstatsData,
                    (byte*)&enableRw,
                    0,
                    (uint)sizeof(TcpEstatsDataRwV0),
                    0);
                return false;
            }

            bytesIn = rod.DataBytesIn;
            bytesOut = rod.DataBytesOut;
            return true;
        }

        if (conn.IsIpV6)
        {
            var row6 = new MibTcp6Row
            {
                State = 5,
                LocalPort = EncodeNetworkPort((ushort)conn.LocalPort),
                RemotePort = EncodeNetworkPort((ushort)conn.RemotePort)
            };

            var localBytes = conn.LocalAddress.AddressFamily == AddressFamily.InterNetworkV6
                ? conn.LocalAddress.GetAddressBytes()
                : conn.LocalAddress.MapToIPv6().GetAddressBytes();
            var remoteBytes = conn.RemoteAddress.AddressFamily == AddressFamily.InterNetworkV6
                ? conn.RemoteAddress.GetAddressBytes()
                : conn.RemoteAddress.MapToIPv6().GetAddressBytes();

            for (var i = 0; i < 16; i++)
            {
                row6.LocalAddr[i] = localBytes[i];
                row6.RemoteAddr[i] = remoteBytes[i];
            }

            var rc = GetPerTcp6ConnectionEStats(
                ref row6,
                TcpConnectionEstatsData,
                (byte*)&rw,
                0,
                (uint)sizeof(TcpEstatsDataRwV0),
                null,
                0,
                0,
                (byte*)&rod,
                0,
                (uint)sizeof(TcpEstatsDataRodV0));

            if (rc != NO_ERROR || rw.EnableCollection == 0)
            {
                var enableRw = new TcpEstatsDataRwV0 { EnableCollection = 1 };
                SetPerTcp6ConnectionEStats(
                    ref row6,
                    TcpConnectionEstatsData,
                    (byte*)&enableRw,
                    0,
                    (uint)sizeof(TcpEstatsDataRwV0),
                    0);
                return false;
            }

            bytesIn = rod.DataBytesIn;
            bytesOut = rod.DataBytesOut;
            return true;
        }

        return false;
    }

    private static uint EncodeNetworkPort(ushort port) =>
        (uint)(((port & 0xFF) << 8) | ((port >> 8) & 0xFF));

    private readonly record struct TcpTupleKey(
        IPAddress LocalIp,
        int LocalPort,
        IPAddress RemoteIp,
        int RemotePort,
        int ProcessId);

    private readonly record struct SocketCounterState(ulong BytesIn, ulong BytesOut, long Timestamp);
}
