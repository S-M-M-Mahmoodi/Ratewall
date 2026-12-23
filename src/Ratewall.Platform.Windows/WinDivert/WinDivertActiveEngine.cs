using System.Net;
using Ratewall.Core.Engine;
using Ratewall.Core.Firewall;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Processes;

namespace Ratewall.Platform.Windows.WinDivert;

public sealed record WinDivertEngineMetrics(
    long PacketsEvaluated,
    long PacketsForwardedImmediate,
    long PacketsDelayed,
    long PacketsBlocked,
    long PacketsFailOpenOverflow,
    long ChecksumsRecalculated,
    long FlowEventsProcessed,
    bool IsRunning,
    bool IsFailOpenTriggered,
    int DelayQueueDepth,
    string? LastError);

public sealed class WinDivertActiveEngine : IDisposable
{
    private const int MaxPacketSize = 65_535;
    private static readonly nint InvalidHandle = new(-1);

    private readonly IWinDivertNativeApi _api;
    private readonly FirewallRuleEngine _firewall;
    private readonly TrafficShaperEngine _shaper;
    private readonly ProcessMetadataCache _processCache;
    private readonly IRatewallLogger? _logger;
    private readonly TimeProvider _timeProvider;
    private readonly FlowPidTracker _pidTracker;
    private readonly ScheduledPacketDelayQueue _delayQueue;
    private readonly FailOpenWatchdog _watchdog;

    private readonly Lock _handleSync = new();
    private nint _flowHandle;
    private nint _socketHandle;
    private nint _networkHandle;

    private volatile bool _running;
    private volatile bool _disposed;
    private CancellationTokenSource? _cts;
    private Thread? _flowThread;
    private Thread? _socketThread;
    private Thread? _networkThread;
    private Thread? _pacerThread;
    private Thread? _watchdogThread;

    private long _packetsEvaluated;
    private long _packetsForwardedImmediate;
    private long _packetsDelayed;
    private long _packetsBlocked;
    private long _packetsShaperDropped;
    private long _packetsFailOpenOverflow;
    private long _checksumsRecalculated;
    private long _flowEventsProcessed;
    private long _packetsPidResolved;
    private long _packetsPidUnresolved;
    private int _diagFlowLogsRemaining;
    private int _diagPacketLogsRemaining;
    private int _diagInboundLargeLogsRemaining;
    private long _packetsOutbound;
    private long _packetsInbound;
    private string? _lastError;

    public bool EnableVerboseFlowDiagnostics { get; set; }
    public long PacketsPidResolved => Interlocked.Read(ref _packetsPidResolved);
    public long PacketsPidUnresolved => Interlocked.Read(ref _packetsPidUnresolved);
    public long PacketsShaperDropped => Interlocked.Read(ref _packetsShaperDropped);
    public long PacketsOutbound => Interlocked.Read(ref _packetsOutbound);
    public long PacketsInbound => Interlocked.Read(ref _packetsInbound);

    public bool IsRunning => _running;
    public bool IsFailOpenTriggered => _watchdog.IsFailOpenTriggered;
    public string? LastError => _lastError;
    public FlowPidTracker PidTracker => _pidTracker;
    public ScheduledPacketDelayQueue DelayQueue => _delayQueue;
    public FailOpenWatchdog Watchdog => _watchdog;

    public event EventHandler<string>? FailOpenTriggered;

    public WinDivertActiveEngine(
        IWinDivertNativeApi api,
        FirewallRuleEngine firewall,
        TrafficShaperEngine shaper,
        ProcessMetadataCache processCache,
        IRatewallLogger? logger = null,
        TimeProvider? timeProvider = null,
        int maxDelayQueueCapacity = ScheduledPacketDelayQueue.DefaultMaxCapacity,
        TimeSpan? watchdogThreshold = null)
    {
        _api = api ?? throw new ArgumentNullException(nameof(api));
        _firewall = firewall ?? throw new ArgumentNullException(nameof(firewall));
        _shaper = shaper ?? throw new ArgumentNullException(nameof(shaper));
        _processCache = processCache ?? throw new ArgumentNullException(nameof(processCache));
        _logger = logger;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _pidTracker = new FlowPidTracker(_timeProvider);
        _delayQueue = new ScheduledPacketDelayQueue(maxDelayQueueCapacity, _timeProvider);
        _watchdog = new FailOpenWatchdog(
            EmergencyFailOpen,
            watchdogThreshold ?? FailOpenWatchdog.DefaultStallThreshold,
            _timeProvider,
            _logger);
    }

    public bool TryStart(bool isElevated, out string errorMessage)
    {
        if (_running)
        {
            errorMessage = string.Empty;
            return true;
        }

        if (!isElevated)
        {
            errorMessage = WinDivertErrorTranslator.Describe(WinDivertErrorTranslator.ErrorAccessDenied);
            _lastError = errorMessage;
            _logger?.Warn("WinDivert", errorMessage);
            return false;
        }

        var flowHandle = _api.Open(
            "true",
            WinDivertLayer.Flow,
            priority: 0,
            WinDivertFlags.Sniff | WinDivertFlags.RecvOnly,
            out var flowErr);

        if (IsInvalid(flowHandle))
        {
            errorMessage = WinDivertErrorTranslator.Describe(flowErr);
            _lastError = errorMessage;
            _logger?.Error("WinDivert", $"Failed to open FLOW layer: {errorMessage}");
            return false;
        }

        // SOCKET layer improves first-packet PID accuracy; continue with FLOW only if restricted.
        var socketHandle = _api.Open(
            "true and (event == CONNECT or event == BIND or event == ACCEPT)",
            WinDivertLayer.Socket,
            priority: 0,
            WinDivertFlags.Sniff | WinDivertFlags.RecvOnly,
            out var socketErr);
        if (IsInvalid(socketHandle))
        {
            socketHandle = nint.Zero;
            _logger?.Warn("WinDivert", $"SOCKET layer unavailable (Error {socketErr}); continuing with FLOW layer.");
        }

        var networkHandle = _api.Open(
            "ip or ipv6",
            WinDivertLayer.Network,
            priority: 0,
            WinDivertFlags.None,
            out var netErr);

        if (IsInvalid(networkHandle))
        {
            if (socketHandle != nint.Zero)
            {
                _api.Shutdown(socketHandle, WinDivertShutdownHow.Both);
                _api.Close(socketHandle);
            }

            _api.Shutdown(flowHandle, WinDivertShutdownHow.Both);
            _api.Close(flowHandle);

            errorMessage = WinDivertErrorTranslator.Describe(netErr);
            _lastError = errorMessage;
            _logger?.Error("WinDivert", $"Failed to open NETWORK layer: {errorMessage}");
            return false;
        }

        lock (_handleSync)
        {
            _flowHandle = flowHandle;
            _socketHandle = socketHandle;
            _networkHandle = networkHandle;
            _running = true;
            _lastError = null;
        }

        _cts = new CancellationTokenSource();
        _diagFlowLogsRemaining = EnableVerboseFlowDiagnostics ? 10 : 0;
        _diagPacketLogsRemaining = EnableVerboseFlowDiagnostics ? 10 : 0;
        _diagInboundLargeLogsRemaining = EnableVerboseFlowDiagnostics ? 20 : 0;
        _shaper.AlwaysRecordPerAppTelemetry = true; // [S-06] Provide real live per-app speeds in Active mode.
        _watchdog.Engage();

        _flowThread = StartWorker("Ratewall.WinDivert.Flow", () => FlowOrSocketLoop(flowHandle, "Flow", _cts.Token));
        if (socketHandle != nint.Zero)
        {
            _socketThread = StartWorker("Ratewall.WinDivert.Socket", () => FlowOrSocketLoop(socketHandle, "Socket", _cts.Token));
        }

        _networkThread = StartWorker("Ratewall.WinDivert.Network", () => NetworkPacketLoop(networkHandle, _cts.Token));
        _pacerThread = StartWorker("Ratewall.WinDivert.Pacer", () => DelayPacerLoop(networkHandle, _cts.Token));
        _watchdogThread = StartWorker("Ratewall.WinDivert.Watchdog", () => WatchdogMonitorLoop(_cts.Token));

        _logger?.Info("WinDivert", "Active filter + shaper engine started (FLOW + SOCKET + NETWORK + scheduled pacer + watchdog).");
        errorMessage = string.Empty;
        return true;
    }

    public void Stop()
    {
        if (!_running)
        {
            return;
        }

        _running = false;
        _watchdog.Disengage();
        _shaper.AlwaysRecordPerAppTelemetry = false;
        _cts?.Cancel();

        // [F-07] Join pacer first, then flush & reinject queued delayed packets BEFORE closing NETWORK handle.
        _delayQueue.SignalWake();
        JoinQuietly(_pacerThread);

        nint netHandleCopy;
        lock (_handleSync)
        {
            netHandleCopy = _networkHandle;
        }

        var remaining = _delayQueue.DrainAll();
        if (remaining.Count > 0 && !IsInvalid(netHandleCopy))
        {
            foreach (var item in remaining)
            {
                try
                {
                    var span = item.RentedBuffer.AsSpan(0, item.Length);
                    var addr = item.Address;
                    _shaper.CompleteDelayedPacket(item.Direction);
                    ReinjectSameHandle(netHandleCopy, span, ref addr);
                }
                catch
                {
                    // Best-effort flush during shutdown.
                }
                finally
                {
                    item.ReturnBuffer();
                }
            }
        }
        else
        {
            foreach (var item in remaining)
            {
                item.ReturnBuffer();
            }
        }

        ShutdownAndCloseHandles();

        JoinQuietly(_flowThread);
        JoinQuietly(_socketThread);
        JoinQuietly(_networkThread);
        JoinQuietly(_watchdogThread);

        _cts?.Dispose();
        _cts = null;

        _logger?.Info("WinDivert", "Active filter + shaper engine stopped cleanly.");
    }

    public WinDivertEngineMetrics GetMetrics() =>
        new(
            PacketsEvaluated: Interlocked.Read(ref _packetsEvaluated),
            PacketsForwardedImmediate: Interlocked.Read(ref _packetsForwardedImmediate),
            PacketsDelayed: Interlocked.Read(ref _packetsDelayed),
            PacketsBlocked: Interlocked.Read(ref _packetsBlocked),
            PacketsFailOpenOverflow: Interlocked.Read(ref _packetsFailOpenOverflow),
            ChecksumsRecalculated: Interlocked.Read(ref _checksumsRecalculated),
            FlowEventsProcessed: Interlocked.Read(ref _flowEventsProcessed),
            IsRunning: _running,
            IsFailOpenTriggered: _watchdog.IsFailOpenTriggered,
            DelayQueueDepth: _delayQueue.Count,
            LastError: _lastError);

    public void EmergencyFailOpen(string reason)
    {
        _lastError = reason;
        _running = false;
        _logger?.Critical("WinDivert", $"EMERGENCY FAIL-OPEN: {reason}");
        _logger?.Flush();
        ShutdownAndCloseHandles();
        FailOpenTriggered?.Invoke(this, reason);
    }

    private void FlowOrSocketLoop(nint handle, string label, CancellationToken ct)
    {
        Span<byte> dummy = stackalloc byte[16];
        while (_running && !ct.IsCancellationRequested)
        {
            if (!_api.Recv(handle, dummy, out _, out var addr, out _))
            {
                if (!_running || ct.IsCancellationRequested)
                {
                    break;
                }

                Thread.Yield();
                continue;
            }

            _pidTracker.RecordFlowOrSocketEvent((WinDivertEvent)addr.Event, addr.IPv6, in addr.Flow);
            if (EnableVerboseFlowDiagnostics && Interlocked.Decrement(ref _diagFlowLogsRemaining) >= 0)
            {
                var localIp = addr.Flow.DecodeLocalAddress(addr.IPv6);
                var remoteIp = addr.Flow.DecodeRemoteAddress(addr.IPv6);
                uint rawLocal0;
                uint rawRemote0;
                unsafe
                {
                    rawLocal0 = addr.Flow.LocalAddr[0];
                    rawRemote0 = addr.Flow.RemoteAddr[0];
                }

                _logger?.Info(
                    "WinDivertDiag",
                    $"{label} evt={(WinDivertEvent)addr.Event} pid={addr.Flow.ProcessId} ipv6={addr.IPv6} proto={addr.Flow.Protocol} {localIp}:{addr.Flow.LocalPort} -> {remoteIp}:{addr.Flow.RemotePort} raw0=0x{rawLocal0:X8},0x{rawRemote0:X8}");
            }

            // [F-11] Pre-warm ProcessMetadataCache on the FLOW/SOCKET listener thread, off the packet hot-path.
            if (addr.Flow.ProcessId > 0)
            {
                _ = _processCache.Resolve((int)addr.Flow.ProcessId);
            }

            Interlocked.Increment(ref _flowEventsProcessed);
        }

        _logger?.Debug("WinDivert", $"{label} listener loop exited.");
    }

    private void NetworkPacketLoop(nint sameNetworkHandle, CancellationToken ct)
    {
        var buffer = new byte[MaxPacketSize];
        while (_running && !ct.IsCancellationRequested)
        {
            if (!_api.Recv(sameNetworkHandle, buffer, out var readLen, out var addr, out _))
            {
                if (!_running || ct.IsCancellationRequested)
                {
                    break;
                }

                Thread.Yield();
                continue;
            }

            var len = (int)Math.Min(readLen, (uint)buffer.Length);
            if (len <= 0)
            {
                continue;
            }

            // [F-01] Only mark inside handler AFTER blocking Recv() returns so idle network silence never false-triggers Fail-Open.
            _watchdog.ReportPacketHandlerState(true);
            try
            {
                var packetSpan = buffer.AsSpan(0, len);
                Interlocked.Increment(ref _packetsEvaluated);

                // Never intercept impostor packets re-injected by ourselves or another driver.
                if (addr.Impostor || addr.Sniffed)
                {
                    ReinjectSameHandle(sameNetworkHandle, packetSpan, ref addr);
                    Interlocked.Increment(ref _packetsForwardedImmediate);
                    continue;
                }

                var direction = addr.Outbound ? TrafficDirection.Outbound : TrafficDirection.Inbound;
                if (addr.Outbound)
                {
                    Interlocked.Increment(ref _packetsOutbound);
                }
                else
                {
                    Interlocked.Increment(ref _packetsInbound);
                }

                var flowMeta = BuildPacketMetadata(packetSpan, addr.Outbound, direction, out var parsedOk, out var hasTuple);

                if (flowMeta.ProcessId > 0)
                {
                    Interlocked.Increment(ref _packetsPidResolved);
                }
                else
                {
                    Interlocked.Increment(ref _packetsPidUnresolved);
                }

                var fwDecision = _firewall.Evaluate(flowMeta);
                if (fwDecision.Action == RuleAction.Block)
                {
                    Interlocked.Increment(ref _packetsBlocked);
                    continue;
                }

                var strictOrPanic = _firewall.IsPanicMode || _firewall.ActiveProfile == FirewallProfileKind.Strict;
                var shaperDecision = _shaper.EvaluatePacket(flowMeta, strictOrPanic);

                if (EnableVerboseFlowDiagnostics && hasTuple)
                {
                    var isInboundLarge = !addr.Outbound && flowMeta.PayloadBytes >= 400;
                    if (isInboundLarge && Interlocked.Decrement(ref _diagInboundLargeLogsRemaining) >= 0)
                    {
                        _logger?.Info(
                            "WinDivertDiag",
                            $"IN_LARGE if={addr.Network.IfIdx} proto={flowMeta.IpProtocol} {flowMeta.LocalAddress}:{flowMeta.LocalPort} <- {flowMeta.RemoteAddress}:{flowMeta.RemotePort} len={flowMeta.PayloadBytes} pid={flowMeta.ProcessId} app='{flowMeta.AppName}' shaper={shaperDecision.Action} exempt={shaperDecision.IsBypassed} reason='{shaperDecision.Reason}'");
                    }
                    else if (!isInboundLarge &&
                             (flowMeta.RemotePort == 443 || flowMeta.LocalPort == 443) &&
                             Interlocked.Decrement(ref _diagPacketLogsRemaining) >= 0)
                    {
                        _logger?.Info(
                            "WinDivertDiag",
                            $"PKT parsed={parsedOk} out={addr.Outbound} if={addr.Network.IfIdx} proto={flowMeta.IpProtocol} {flowMeta.LocalAddress}:{flowMeta.LocalPort} <-> {flowMeta.RemoteAddress}:{flowMeta.RemotePort} len={flowMeta.PayloadBytes} pid={flowMeta.ProcessId} app='{flowMeta.AppName}' shaper={shaperDecision.Action}");
                    }
                }

                switch (shaperDecision.Action)
                {
                    case ShaperAction.ForwardImmediate:
                        ReinjectSameHandle(sameNetworkHandle, packetSpan, ref addr);
                        Interlocked.Increment(ref _packetsForwardedImmediate);
                        break;

                    case ShaperAction.Delay:
                        // CRITICAL: Never call Thread.Sleep on the receive loop!
                        if (_delayQueue.TryEnqueue(packetSpan, in addr, direction, shaperDecision.Delay))
                        {
                            Interlocked.Increment(ref _packetsDelayed);
                        }
                        else
                        {
                            // Bounded delay queue overflow -> Fail-Open forward immediately.
                            _shaper.CompleteDelayedPacket(direction);
                            ReinjectSameHandle(sameNetworkHandle, packetSpan, ref addr);
                            Interlocked.Increment(ref _packetsFailOpenOverflow);
                        }
                        break;

                    case ShaperAction.DropCongestion:
                        Interlocked.Increment(ref _packetsShaperDropped);
                        break;
                }
            }
            finally
            {
                _watchdog.ReportPacketHandlerState(false);
            }
        }
    }

    private void DelayPacerLoop(nint sameNetworkHandle, CancellationToken ct)
    {
        while (_running && !ct.IsCancellationRequested)
        {
            // [F-01] Heartbeat from pacer loop (ticks every <=50ms even when network is 100% silent).
            _watchdog.RecordHeartbeat(_delayQueue.Count, _delayQueue.DequeueProgressToken);

            if (_delayQueue.TryDequeueDue(out var item, out var waitUntilNext))
            {
                try
                {
                    var span = item.RentedBuffer.AsSpan(0, item.Length);
                    var addr = item.Address;
                    _shaper.CompleteDelayedPacket(item.Direction);
                    ReinjectSameHandle(sameNetworkHandle, span, ref addr);
                }
                finally
                {
                    item.ReturnBuffer();
                }

                continue;
            }

            try
            {
                _delayQueue.WakeSignal.WaitOne(waitUntilNext);
            }
            catch (ObjectDisposedException)
            {
                // [F-07] Clean exit if Dispose() races with WaitOne during teardown.
                break;
            }
        }
    }

    private void WatchdogMonitorLoop(CancellationToken ct)
    {
        while (_running && !ct.IsCancellationRequested)
        {
            if (!_watchdog.EvaluateHealth())
            {
                break;
            }

            Thread.Sleep(200);
        }
    }

    private void ReinjectSameHandle(nint sameNetworkHandle, Span<byte> packet, ref WinDivertAddress addr)
    {
        // Classic WinDivert bug fix #2: ALWAYS recalculate checksums before reinjection (hardware offload).
        _api.HelperCalcChecksums(packet, ref addr, flags: 0);
        Interlocked.Increment(ref _checksumsRecalculated);

        // Classic WinDivert bug fix #1: ALWAYS reinject on the exact same handle used to receive.
        _api.Send(sameNetworkHandle, packet, out _, ref addr, out _);
    }

    private PacketFlowMetadata BuildPacketMetadata(
        ReadOnlySpan<byte> packet,
        bool isOutbound,
        TrafficDirection direction,
        out bool parsedOk,
        out bool hasTuple)
    {
        if (!IpPacketParser.TryParsePacket(packet, isOutbound, out var tuple))
        {
            parsedOk = false;
            hasTuple = false;
            return new PacketFlowMetadata
            {
                Direction = direction,
                LocalAddress = IPAddress.Any,
                RemoteAddress = IPAddress.Any,
                PayloadBytes = packet.Length
            };
        }

        parsedOk = true;
        hasTuple = true;

        var pid = _pidTracker.ResolveProcessId(in tuple);
        CachedProcessInfo? proc = null;
        if (pid > 0 && !_processCache.TryGetCachedFast(pid, out proc))
        {
            proc = _processCache.Resolve(pid);
        }

        return new PacketFlowMetadata
        {
            ProcessId = pid,
            AppPath = proc?.ExecutablePath ?? proc?.ProcessName ?? string.Empty,
            AppName = proc?.ProcessName ?? string.Empty,
            Direction = direction,
            IpProtocol = tuple.Protocol,
            LocalAddress = tuple.LocalAddress,
            LocalPort = tuple.LocalPort,
            RemoteAddress = tuple.RemoteAddress,
            RemotePort = tuple.RemotePort,
            IcmpType = tuple.IcmpType,
            IcmpCode = tuple.IcmpCode,
            PayloadBytes = packet.Length
        };
    }

    private void ShutdownAndCloseHandles()
    {
        nint flow, socket, net;
        lock (_handleSync)
        {
            flow = _flowHandle;
            socket = _socketHandle;
            net = _networkHandle;
            _flowHandle = nint.Zero;
            _socketHandle = nint.Zero;
            _networkHandle = nint.Zero;
        }

        CloseHandleSafely(net);
        CloseHandleSafely(socket);
        CloseHandleSafely(flow);
    }

    private void CloseHandleSafely(nint handle)
    {
        if (handle == nint.Zero || IsInvalid(handle))
        {
            return;
        }

        try
        {
            _api.Shutdown(handle, WinDivertShutdownHow.Both);
            _api.Close(handle);
        }
        catch
        {
            // Best-effort teardown during shutdown/fail-open.
        }
    }

    private static bool IsInvalid(nint handle) => handle == nint.Zero || handle == InvalidHandle;

    private static Thread StartWorker(string name, ThreadStart entry)
    {
        var thread = new Thread(entry)
        {
            IsBackground = true,
            Name = name
        };
        thread.Start();
        return thread;
    }

    private static void JoinQuietly(Thread? thread)
    {
        if (thread is null)
        {
            return;
        }

        try
        {
            thread.Join(TimeSpan.FromMilliseconds(500));
        }
        catch
        {
            // Ignore shutdown join interruption.
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Stop();
        _delayQueue.Dispose();
    }
}
