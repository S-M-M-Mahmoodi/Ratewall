using Ratewall.Core.Logging;

namespace Ratewall.Core.Engine;

public sealed class FailOpenWatchdog
{
    public static readonly TimeSpan DefaultStallThreshold = TimeSpan.FromSeconds(3);
    public static readonly TimeSpan DefaultWakeGracePeriod = TimeSpan.FromSeconds(5);

    private readonly Lock _sync = new();
    private readonly TimeProvider _timeProvider;
    private readonly IRatewallLogger? _logger;
    private readonly Action<string> _onFailOpen;

    private long _lastHeartbeatTimestamp;
    private long _lastEvaluationTimestamp;
    private long _wakeGraceUntilTimestamp;
    private bool _hasQueueStuckSince;
    private long _queueStuckSinceTimestamp;
    private long _lastQueueProgressToken;
    private bool _isInsidePacketHandler;
    private long _packetHandlerStartTimestamp;
    private bool _isSystemSuspended;
    private bool _isActiveFiltering;
    private bool _failOpenTriggered;
    private int _currentQueueDepth;

    public TimeSpan StallThreshold { get; }

    public bool IsSystemSuspended
    {
        get
        {
            lock (_sync)
            {
                return _isSystemSuspended;
            }
        }
    }

    public bool IsFailOpenTriggered
    {
        get
        {
            lock (_sync)
            {
                return _failOpenTriggered;
            }
        }
    }

    public int CurrentQueueDepth
    {
        get
        {
            lock (_sync)
            {
                return _currentQueueDepth;
            }
        }
    }

    public FailOpenWatchdog(
        Action<string> onFailOpen,
        TimeSpan? stallThreshold = null,
        TimeProvider? timeProvider = null,
        IRatewallLogger? logger = null)
    {
        _onFailOpen = onFailOpen ?? throw new ArgumentNullException(nameof(onFailOpen));
        StallThreshold = stallThreshold ?? DefaultStallThreshold;
        if (StallThreshold <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(stallThreshold), "Stall threshold must be positive.");
        }

        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger;
        var now = _timeProvider.GetTimestamp();
        _lastHeartbeatTimestamp = now;
        _lastEvaluationTimestamp = now;
        _wakeGraceUntilTimestamp = long.MinValue;
    }

    public void Engage()
    {
        lock (_sync)
        {
            var now = _timeProvider.GetTimestamp();
            _isActiveFiltering = true;
            _failOpenTriggered = false;
            _isSystemSuspended = false;
            _currentQueueDepth = 0;
            _hasQueueStuckSince = false;
            _queueStuckSinceTimestamp = 0;
            _lastQueueProgressToken = 0;
            _isInsidePacketHandler = false;
            _packetHandlerStartTimestamp = 0;
            _lastHeartbeatTimestamp = now;
            _lastEvaluationTimestamp = now;
            _wakeGraceUntilTimestamp = long.MinValue;
        }

        _logger?.Info("Watchdog", $"Fail-open watchdog engaged (stall threshold={StallThreshold.TotalMilliseconds:0}ms).");
    }

    public void Disengage()
    {
        lock (_sync)
        {
            _isActiveFiltering = false;
            _isSystemSuspended = false;
            _currentQueueDepth = 0;
            _hasQueueStuckSince = false;
            _queueStuckSinceTimestamp = 0;
            _isInsidePacketHandler = false;
        }
    }

    public void NotifySystemSuspending()
    {
        lock (_sync)
        {
            _isSystemSuspended = true;
        }

        _logger?.Info("Watchdog", "System suspending; pausing stall detection.");
    }

    public void NotifySystemResumed(TimeSpan? gracePeriod = null)
    {
        var grace = gracePeriod ?? DefaultWakeGracePeriod;
        if (grace < TimeSpan.Zero)
        {
            grace = TimeSpan.Zero;
        }

        lock (_sync)
        {
            var now = _timeProvider.GetTimestamp();
            _isSystemSuspended = false;
            _lastHeartbeatTimestamp = now;
            _lastEvaluationTimestamp = now;
            _queueStuckSinceTimestamp = _hasQueueStuckSince ? now : 0;
            _packetHandlerStartTimestamp = _isInsidePacketHandler ? now : 0;
            _wakeGraceUntilTimestamp = now + (long)(grace.TotalSeconds * _timeProvider.TimestampFrequency);
        }

        _logger?.Info("Watchdog", $"System resumed from sleep; applied post-wake grace window ({grace.TotalMilliseconds:0}ms).");
    }

    /// <summary>
    /// [F-01] Called regularly by the pacer loop (<=50ms even when network is idle) so silent Recv() never false-triggers Fail-Open.
    /// When queueDepth > 0, queueProgressToken must advance within StallThreshold or Fail-Open triggers.
    /// </summary>
    public void RecordHeartbeat(int queueDepth = 0, long queueProgressToken = 0)
    {
        lock (_sync)
        {
            var now = _timeProvider.GetTimestamp();
            _lastHeartbeatTimestamp = now;
            _currentQueueDepth = Math.Max(0, queueDepth);

            if (_currentQueueDepth == 0)
            {
                _hasQueueStuckSince = false;
                _queueStuckSinceTimestamp = 0;
                _lastQueueProgressToken = queueProgressToken;
            }
            else if (!_hasQueueStuckSince || queueProgressToken != _lastQueueProgressToken)
            {
                _lastQueueProgressToken = queueProgressToken;
                _queueStuckSinceTimestamp = now;
                _hasQueueStuckSince = true;
            }
        }
    }

    /// <summary>
    /// Tracks whether NetworkPacketLoop is actively inside user-mode packet handling (outside blocking WinDivertRecv).
    /// </summary>
    public void ReportPacketHandlerState(bool isInsideHandler)
    {
        lock (_sync)
        {
            _isInsidePacketHandler = isInsideHandler;
            _packetHandlerStartTimestamp = isInsideHandler ? _timeProvider.GetTimestamp() : 0;
        }
    }

    public bool EvaluateHealth()
    {
        string? triggerReason = null;
        string? sleepJumpMessage = null;

        lock (_sync)
        {
            if (!_isActiveFiltering || _failOpenTriggered)
            {
                return !_failOpenTriggered;
            }

            var now = _timeProvider.GetTimestamp();

            if (_isSystemSuspended || now < _wakeGraceUntilTimestamp)
            {
                _lastHeartbeatTimestamp = now;
                _lastEvaluationTimestamp = now;
                if (_hasQueueStuckSince) _queueStuckSinceTimestamp = now;
                if (_isInsidePacketHandler) _packetHandlerStartTimestamp = now;
                return true;
            }

            var evalGap = _timeProvider.GetElapsedTime(_lastEvaluationTimestamp, now);
            _lastEvaluationTimestamp = now;

            var maxExpectedEvalGap = TimeSpan.FromMilliseconds(Math.Max(StallThreshold.TotalMilliseconds * 2.0, 6000));
            if (evalGap > maxExpectedEvalGap)
            {
                _lastHeartbeatTimestamp = now;
                if (_hasQueueStuckSince) _queueStuckSinceTimestamp = now;
                if (_isInsidePacketHandler) _packetHandlerStartTimestamp = now;
                sleepJumpMessage =
                    $"Detected OS sleep/suspension time jump ({evalGap.TotalMilliseconds:0}ms); resetting heartbeat baseline without triggering Fail-Open.";
            }
            else
            {
                var heartbeatElapsed = _timeProvider.GetElapsedTime(_lastHeartbeatTimestamp, now);
                if (heartbeatElapsed > StallThreshold)
                {
                    _failOpenTriggered = true;
                    _isActiveFiltering = false;
                    triggerReason =
                        $"Engine heartbeat stalled for {heartbeatElapsed.TotalMilliseconds:0}ms (threshold={StallThreshold.TotalMilliseconds:0}ms, queueDepth={_currentQueueDepth}). Releasing traffic via Fail-Open.";
                }
                else if (_currentQueueDepth > 0 && _hasQueueStuckSince)
                {
                    var stuckElapsed = _timeProvider.GetElapsedTime(_queueStuckSinceTimestamp, now);
                    if (stuckElapsed > StallThreshold)
                    {
                        _failOpenTriggered = true;
                        _isActiveFiltering = false;
                        triggerReason =
                            $"Delay queue ({_currentQueueDepth} packets) made zero progress for {stuckElapsed.TotalMilliseconds:0}ms (threshold={StallThreshold.TotalMilliseconds:0}ms). Releasing traffic via Fail-Open.";
                    }
                }
                else if (_isInsidePacketHandler && _packetHandlerStartTimestamp > 0)
                {
                    var handlerElapsed = _timeProvider.GetElapsedTime(_packetHandlerStartTimestamp, now);
                    if (handlerElapsed > StallThreshold)
                    {
                        _failOpenTriggered = true;
                        _isActiveFiltering = false;
                        triggerReason =
                            $"Packet handler froze for {handlerElapsed.TotalMilliseconds:0}ms (threshold={StallThreshold.TotalMilliseconds:0}ms). Releasing traffic via Fail-Open.";
                    }
                }
            }
        }

        if (sleepJumpMessage is not null)
        {
            _logger?.Info("Watchdog", sleepJumpMessage);
            return true;
        }

        if (triggerReason is not null)
        {
            _logger?.Critical("Watchdog", triggerReason);
            _logger?.Flush();
            _onFailOpen(triggerReason);
            return false;
        }

        return true;
    }
}
