using System.Collections.Concurrent;
using System.Net;
using Ratewall.Core.Networking;

namespace Ratewall.Platform.Windows.WinDivert;

public sealed class FlowPidTracker
{
    private static readonly TimeSpan ClosedFlowLinger = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan PruneRetention = TimeSpan.FromSeconds(30);

    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<Flow5TupleKey, FlowPidEntry> _flows = new();
    private readonly ConcurrentDictionary<LocalSocketKey, FlowPidEntry> _localSockets = new();
    private long _lastPruneTimestamp;

    public FlowPidTracker(TimeProvider? timeProvider = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        _lastPruneTimestamp = _timeProvider.GetTimestamp();
    }

    public int TrackedFlowCount => _flows.Count;

    public void RecordFlowOrSocketEvent(WinDivertEvent evt, bool isIpv6, in WinDivertDataFlow data)
    {
        var pid = (int)data.ProcessId;
        if (pid <= 0)
        {
            return;
        }

        var localIp = IpCidrPrefix.Normalize(data.DecodeLocalAddress(isIpv6));
        var remoteIp = IpCidrPrefix.Normalize(data.DecodeRemoteAddress(isIpv6));
        var now = _timeProvider.GetTimestamp();

        var key = new Flow5TupleKey(data.Protocol, localIp, data.LocalPort, remoteIp, data.RemotePort);
        var isClosing = evt is WinDivertEvent.FlowDeleted or WinDivertEvent.SocketClose;

        var entry = new FlowPidEntry(pid, now, isClosing ? now : 0);
        _flows.AddOrUpdate(
            key,
            entry,
            (_, existing) => MergeEntry(existing, entry, isClosing, now));

        if (data.LocalPort > 0)
        {
            var localKey = new LocalSocketKey(data.Protocol, data.LocalPort);
            _localSockets.AddOrUpdate(
                localKey,
                entry,
                (_, existing) => MergeEntry(existing, entry, isClosing, now));
        }

        MaybePrune(now);
    }

    private FlowPidEntry MergeEntry(FlowPidEntry existing, FlowPidEntry incoming, bool isClosing, long now)
    {
        var existingExpired = existing.ClosedTimestamp != 0 &&
                              _timeProvider.GetElapsedTime(existing.ClosedTimestamp, now) > ClosedFlowLinger;
        if (existingExpired)
        {
            return incoming;
        }

        const int SystemKernelPid = 4;
        var existingIsUserApp = existing.ProcessId > SystemKernelPid;
        var incomingIsSystemKernel = incoming.ProcessId == SystemKernelPid;

        // Windows WFP / VPN (e.g. IKEv2) stacks often emit secondary PID 4 (System) FLOW/SOCKET events
        // on the exact same 5-tuple as the real owning user process. Never let PID 4 overwrite an active user app.
        if (existingIsUserApp && incomingIsSystemKernel)
        {
            return existing;
        }

        if (isClosing)
        {
            // Keep the real owning PID when recording flow teardown.
            return existingIsUserApp && incoming.ProcessId != existing.ProcessId
                ? existing
                : incoming;
        }

        return incoming;
    }

    public int ResolveProcessId(in ParsedPacket5Tuple tuple)
    {
        var localIp = IpCidrPrefix.Normalize(tuple.LocalAddress);
        var remoteIp = IpCidrPrefix.Normalize(tuple.RemoteAddress);
        var key = new Flow5TupleKey(tuple.Protocol, localIp, tuple.LocalPort, remoteIp, tuple.RemotePort);
        var now = _timeProvider.GetTimestamp();

        if (_flows.TryGetValue(key, out var exact))
        {
            if (exact.ClosedTimestamp == 0 ||
                _timeProvider.GetElapsedTime(exact.ClosedTimestamp, now) <= ClosedFlowLinger)
            {
                return exact.ProcessId;
            }
        }

        // Fallback for unconnected UDP datagrams or loopback ephemeral sockets.
        if (tuple.LocalPort > 0 &&
            _localSockets.TryGetValue(new LocalSocketKey(tuple.Protocol, tuple.LocalPort), out var local))
        {
            if (local.ClosedTimestamp == 0 ||
                _timeProvider.GetElapsedTime(local.ClosedTimestamp, now) <= ClosedFlowLinger)
            {
                return local.ProcessId;
            }
        }

        return 0;
    }

    private void MaybePrune(long now)
    {
        if (_timeProvider.GetElapsedTime(_lastPruneTimestamp, now) < PruneRetention)
        {
            return;
        }

        _lastPruneTimestamp = now;
        foreach (var (key, entry) in _flows)
        {
            if (entry.ClosedTimestamp != 0 &&
                _timeProvider.GetElapsedTime(entry.ClosedTimestamp, now) > PruneRetention)
            {
                _flows.TryRemove(key, out _);
            }
        }
    }

    private readonly record struct Flow5TupleKey(
        byte Protocol,
        IPAddress LocalIp,
        ushort LocalPort,
        IPAddress RemoteIp,
        ushort RemotePort);

    private readonly record struct LocalSocketKey(byte Protocol, ushort LocalPort);

    private readonly record struct FlowPidEntry(int ProcessId, long UpdatedTimestamp, long ClosedTimestamp);
}
