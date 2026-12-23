using Ratewall.Core.Networking;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Core.Shaping;

public enum ShaperAction
{
    ForwardImmediate = 0,
    Delay = 1,
    DropCongestion = 2
}

public sealed record ShaperDecision(
    ShaperAction Action,
    TimeSpan Delay,
    bool IsBypassed,
    string Reason);

public sealed record AppShaperTelemetry(
    string AppPath,
    string AppName,
    long ActualDownloadBps,
    long ActualUploadBps,
    long DownloadLimitBps,
    long UploadLimitBps,
    bool IsPriorityUnthrottled,
    long DelayedPackets,
    long DroppedPackets);

public sealed class TrafficShaperOptions
{
    public int MaxQueuedPacketsPerDirection { get; set; } = 256;
    public TimeSpan MaxHoldDuration { get; set; } = TimeSpan.FromMilliseconds(250);
    public long GlobalDownloadLimitBytesPerSec { get; set; }
    public long GlobalUploadLimitBytesPerSec { get; set; }
}

public sealed class TrafficShaperEngine
{
    private readonly Lock _sync = new();
    private readonly SafetyPolicyGuard _safetyGuard;
    private readonly TimeProvider _timeProvider;
    private readonly TrafficShaperOptions _options;

    private readonly TokenBucket _globalDownloadBucket;
    private readonly TokenBucket _globalUploadBucket;
    private readonly Dictionary<string, AppShaperState> _apps = new(StringComparer.Ordinal);

    private static readonly ShaperDecision FastPathNoLimitsDecision =
        new(ShaperAction.ForwardImmediate, TimeSpan.Zero, false, "Fast-path: no active speed limits.");

    private int _queuedDownloadPackets;
    private int _queuedUploadPackets;
    private volatile int _configuredAppCount;
    private long _globalDlBpsVolatile;
    private long _globalUlBpsVolatile;
    private long _lastPruneTimestamp;

    public TrafficShaperOptions Options => _options;

    /// <summary>
    /// [S-06] When true (e.g. active WinDivert mode), records per-app 1s sliding speed even for uncapped apps.
    /// </summary>
    public bool AlwaysRecordPerAppTelemetry { get; set; }

    public TrafficShaperEngine(
        SafetyPolicyGuard? safetyGuard = null,
        TrafficShaperOptions? options = null,
        TimeProvider? timeProvider = null)
    {
        _safetyGuard = safetyGuard ?? new SafetyPolicyGuard();
        _options = options ?? new TrafficShaperOptions();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _globalDownloadBucket = new TokenBucket(_options.GlobalDownloadLimitBytesPerSec, _timeProvider);
        _globalUploadBucket = new TokenBucket(_options.GlobalUploadLimitBytesPerSec, _timeProvider);
        _globalDlBpsVolatile = _options.GlobalDownloadLimitBytesPerSec;
        _globalUlBpsVolatile = _options.GlobalUploadLimitBytesPerSec;
        _lastPruneTimestamp = _timeProvider.GetTimestamp();
    }

    public void SetGlobalLimits(long downloadBytesPerSec, long uploadBytesPerSec)
    {
        SpeedLimitPresets.ValidateCustomLimit(downloadBytesPerSec);
        SpeedLimitPresets.ValidateCustomLimit(uploadBytesPerSec);

        lock (_sync)
        {
            _options.GlobalDownloadLimitBytesPerSec = downloadBytesPerSec;
            _options.GlobalUploadLimitBytesPerSec = uploadBytesPerSec;
            _globalDownloadBucket.UpdateRate(downloadBytesPerSec);
            _globalUploadBucket.UpdateRate(uploadBytesPerSec);
            Interlocked.Exchange(ref _globalDlBpsVolatile, downloadBytesPerSec);
            Interlocked.Exchange(ref _globalUlBpsVolatile, uploadBytesPerSec);
        }
    }

    public void ApplyAppPolicy(AppPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var key = SqliteTrafficStore.NormalizeAppPath(policy.AppPath);

        lock (_sync)
        {
            var state = GetOrCreateAppLocked(key, policy.AppName);
            state.AppName = string.IsNullOrWhiteSpace(policy.AppName) ? state.AppName : policy.AppName;
            state.IsPriorityUnthrottled = policy.IsPriorityUnthrottled;
            state.DownloadLimitBps = Math.Max(0, policy.DownloadLimitBytesPerSec);
            state.UploadLimitBps = Math.Max(0, policy.UploadLimitBytesPerSec);
            state.DownloadBucket.UpdateRate(state.DownloadLimitBps);
            state.UploadBucket.UpdateRate(state.UploadLimitBps);
            RecomputeConfiguredAppCountLocked();
        }
    }

    /// <summary>
    /// [N-05] Clears all transient/demo app states and rehydrates strictly from persisted user policies,
    /// restoring the lock-free fast-path whenever no limits are active.
    /// </summary>
    public void ResetAndRehydrate(
        IEnumerable<AppPolicy> policies,
        long globalDownloadBytesPerSec,
        long globalUploadBytesPerSec)
    {
        ArgumentNullException.ThrowIfNull(policies);
        SpeedLimitPresets.ValidateCustomLimit(globalDownloadBytesPerSec);
        SpeedLimitPresets.ValidateCustomLimit(globalUploadBytesPerSec);

        lock (_sync)
        {
            _apps.Clear();
            _queuedDownloadPackets = 0;
            _queuedUploadPackets = 0;

            _options.GlobalDownloadLimitBytesPerSec = globalDownloadBytesPerSec;
            _options.GlobalUploadLimitBytesPerSec = globalUploadBytesPerSec;
            _globalDownloadBucket.UpdateRate(globalDownloadBytesPerSec);
            _globalUploadBucket.UpdateRate(globalUploadBytesPerSec);
            Interlocked.Exchange(ref _globalDlBpsVolatile, globalDownloadBytesPerSec);
            Interlocked.Exchange(ref _globalUlBpsVolatile, globalUploadBytesPerSec);

            foreach (var policy in policies)
            {
                if (policy is null || string.IsNullOrWhiteSpace(policy.AppPath))
                {
                    continue;
                }

                var key = SqliteTrafficStore.NormalizeAppPath(policy.AppPath);
                var state = GetOrCreateAppLocked(key, policy.AppName);
                state.AppName = string.IsNullOrWhiteSpace(policy.AppName) ? state.AppName : policy.AppName;
                state.IsPriorityUnthrottled = policy.IsPriorityUnthrottled;
                state.DownloadLimitBps = Math.Max(0, policy.DownloadLimitBytesPerSec);
                state.UploadLimitBps = Math.Max(0, policy.UploadLimitBytesPerSec);
                state.DownloadBucket.UpdateRate(state.DownloadLimitBps);
                state.UploadBucket.UpdateRate(state.UploadLimitBps);
            }

            RecomputeConfiguredAppCountLocked();
        }
    }

    public ShaperDecision EvaluatePacket(PacketFlowMetadata packet, bool isStrictOrPanicMode = false)
    {
        ArgumentNullException.ThrowIfNull(packet);

        var exemption = _safetyGuard.Evaluate(packet, isStrictOrPanicMode);
        if (exemption.IsExempt)
        {
            return new ShaperDecision(ShaperAction.ForwardImmediate, TimeSpan.Zero, true, exemption.Description);
        }

        // [F-11] Lock-free fast-path when no limits are configured and telemetry is not requested.
        if (!AlwaysRecordPerAppTelemetry &&
            _configuredAppCount == 0 &&
            Interlocked.Read(ref _globalDlBpsVolatile) == 0 &&
            Interlocked.Read(ref _globalUlBpsVolatile) == 0)
        {
            return FastPathNoLimitsDecision;
        }

        var key = SqliteTrafficStore.NormalizeAppPath(packet.AppPath);
        var isDownload = packet.Direction == TrafficDirection.Inbound;
        var bytes = Math.Max(0, packet.PayloadBytes);

        lock (_sync)
        {
            var now = _timeProvider.GetTimestamp();
            MaybePruneIdleAppsLocked(now);
            var state = GetOrCreateAppLocked(key, packet.AppName);
            state.LastSeenTimestamp = now;

            if (state.IsPriorityUnthrottled)
            {
                state.RecordBytes(bytes, isDownload, now, _timeProvider);
                return new ShaperDecision(ShaperAction.ForwardImmediate, TimeSpan.Zero, true, "Priority / Unthrottled app.");
            }

            var appBucket = isDownload ? state.DownloadBucket : state.UploadBucket;
            var globalBucket = isDownload ? _globalDownloadBucket : _globalUploadBucket;

            var appLimitActive = appBucket.RateBytesPerSec > 0;
            var globalLimitActive = globalBucket.RateBytesPerSec > 0;

            if (!appLimitActive && !globalLimitActive)
            {
                state.RecordBytes(bytes, isDownload, now, _timeProvider);
                return new ShaperDecision(ShaperAction.ForwardImmediate, TimeSpan.Zero, false, "No active speed limit.");
            }

            var appFits = appBucket.TryReserveWithDelay(bytes, _options.MaxHoldDuration, out var appDelay);
            var globalFits = globalBucket.TryReserveWithDelay(bytes, _options.MaxHoldDuration, out var globalDelay);

            if (!appFits || !globalFits)
            {
                // [F-06] Refund tokens reserved from the bucket that DID succeed so dropped packets don't steal quota.
                if (appFits && appLimitActive)
                {
                    appBucket.Refund(bytes);
                }

                if (globalFits && globalLimitActive)
                {
                    globalBucket.Refund(bytes);
                }

                state.DroppedPackets++;
                var cause = !appFits ? "Per-app rate limit exceeded max hold window." : "Global system rate limit exceeded max hold window.";
                return new ShaperDecision(ShaperAction.DropCongestion, TimeSpan.Zero, false, cause);
            }

            var assignedDelay = appDelay >= globalDelay ? appDelay : globalDelay;
            if (assignedDelay <= TimeSpan.Zero)
            {
                state.RecordBytes(bytes, isDownload, now, _timeProvider);
                return new ShaperDecision(ShaperAction.ForwardImmediate, TimeSpan.Zero, false, "Within rate limit.");
            }

            ref var queuedRef = ref isDownload ? ref _queuedDownloadPackets : ref _queuedUploadPackets;
            if (queuedRef >= _options.MaxQueuedPacketsPerDirection)
            {
                // [F-06] Refund reserved tokens on bounded queue drop as well.
                if (appLimitActive)
                {
                    appBucket.Refund(bytes);
                }

                if (globalLimitActive)
                {
                    globalBucket.Refund(bytes);
                }

                state.DroppedPackets++;
                return new ShaperDecision(ShaperAction.DropCongestion, TimeSpan.Zero, false, "Bounded hold queue full.");
            }

            queuedRef++;
            state.DelayedPackets++;
            state.RecordBytes(bytes, isDownload, now, _timeProvider);
            return new ShaperDecision(
                ShaperAction.Delay,
                assignedDelay,
                false,
                !appDelay.Equals(TimeSpan.Zero) && appDelay >= globalDelay
                    ? "Delayed by per-app token bucket."
                    : "Delayed by global system token bucket.");
        }
    }

    public void CompleteDelayedPacket(TrafficDirection direction)
    {
        lock (_sync)
        {
            if (direction == TrafficDirection.Inbound && _queuedDownloadPackets > 0)
            {
                _queuedDownloadPackets--;
            }
            else if (direction != TrafficDirection.Inbound && _queuedUploadPackets > 0)
            {
                _queuedUploadPackets--;
            }
        }
    }

    public int GetQueuedPacketCount(TrafficDirection direction)
    {
        lock (_sync)
        {
            return direction == TrafficDirection.Inbound ? _queuedDownloadPackets : _queuedUploadPackets;
        }
    }

    public IReadOnlyList<AppShaperTelemetry> GetAppTelemetry()
    {
        lock (_sync)
        {
            var now = _timeProvider.GetTimestamp();
            var list = new List<AppShaperTelemetry>(_apps.Count);
            foreach (var state in _apps.Values)
            {
                var (dlBps, ulBps) = state.ComputeWindowBps(now, _timeProvider);
                list.Add(new AppShaperTelemetry(
                    state.AppPath,
                    state.AppName,
                    dlBps,
                    ulBps,
                    state.DownloadLimitBps,
                    state.UploadLimitBps,
                    state.IsPriorityUnthrottled,
                    state.DelayedPackets,
                    state.DroppedPackets));
            }

            return list;
        }
    }

    private AppShaperState GetOrCreateAppLocked(string normalizedPath, string appName)
    {
        if (!_apps.TryGetValue(normalizedPath, out var state))
        {
            state = new AppShaperState(
                normalizedPath,
                string.IsNullOrWhiteSpace(appName) ? Path.GetFileName(normalizedPath) : appName,
                _timeProvider);
            _apps[normalizedPath] = state;
        }
        else if (!string.IsNullOrWhiteSpace(appName) && string.IsNullOrWhiteSpace(state.AppName))
        {
            state.AppName = appName;
        }

        return state;
    }

    private void RecomputeConfiguredAppCountLocked()
    {
        var count = 0;
        foreach (var s in _apps.Values)
        {
            if (s.DownloadLimitBps > 0 || s.UploadLimitBps > 0 || s.IsPriorityUnthrottled)
            {
                count++;
            }
        }

        _configuredAppCount = count;
    }

    private void MaybePruneIdleAppsLocked(long now)
    {
        if (_apps.Count <= 256 || _timeProvider.GetElapsedTime(_lastPruneTimestamp, now) < TimeSpan.FromMinutes(2))
        {
            return;
        }

        _lastPruneTimestamp = now;
        var idleCutoff = TimeSpan.FromMinutes(5);
        List<string>? toRemove = null;
        foreach (var (key, state) in _apps)
        {
            if (state.DownloadLimitBps == 0 &&
                state.UploadLimitBps == 0 &&
                !state.IsPriorityUnthrottled &&
                _timeProvider.GetElapsedTime(state.LastSeenTimestamp, now) > idleCutoff)
            {
                toRemove ??= [];
                toRemove.Add(key);
            }
        }

        if (toRemove is not null)
        {
            foreach (var k in toRemove)
            {
                _apps.Remove(k);
            }
        }
    }

    private sealed class AppShaperState
    {
        private readonly Queue<(long Timestamp, int Bytes)> _rxWindow = new();
        private readonly Queue<(long Timestamp, int Bytes)> _txWindow = new();
        private long _rxWindowBytes;
        private long _txWindowBytes;

        public string AppPath { get; }
        public string AppName { get; set; }
        public long DownloadLimitBps { get; set; }
        public long UploadLimitBps { get; set; }
        public bool IsPriorityUnthrottled { get; set; }
        public long DelayedPackets { get; set; }
        public long DroppedPackets { get; set; }
        public long LastSeenTimestamp { get; set; }
        public TokenBucket DownloadBucket { get; }
        public TokenBucket UploadBucket { get; }

        public AppShaperState(string appPath, string appName, TimeProvider timeProvider)
        {
            AppPath = appPath;
            AppName = appName;
            DownloadBucket = new TokenBucket(0, timeProvider);
            UploadBucket = new TokenBucket(0, timeProvider);
        }

        public void RecordBytes(int bytes, bool isDownload, long now, TimeProvider timeProvider)
        {
            if (bytes <= 0)
            {
                return;
            }

            if (isDownload)
            {
                _rxWindow.Enqueue((now, bytes));
                _rxWindowBytes += bytes;
                Prune(_rxWindow, ref _rxWindowBytes, now, timeProvider);
            }
            else
            {
                _txWindow.Enqueue((now, bytes));
                _txWindowBytes += bytes;
                Prune(_txWindow, ref _txWindowBytes, now, timeProvider);
            }
        }

        public (long DownloadBps, long UploadBps) ComputeWindowBps(long now, TimeProvider timeProvider)
        {
            Prune(_rxWindow, ref _rxWindowBytes, now, timeProvider);
            Prune(_txWindow, ref _txWindowBytes, now, timeProvider);
            return (_rxWindowBytes, _txWindowBytes);
        }

        private static void Prune(Queue<(long Timestamp, int Bytes)> queue, ref long sum, long now, TimeProvider timeProvider)
        {
            var oneSecond = TimeSpan.FromSeconds(1);
            while (queue.Count > 0 && timeProvider.GetElapsedTime(queue.Peek().Timestamp, now) > oneSecond)
            {
                sum -= queue.Dequeue().Bytes;
            }

            if (sum < 0)
            {
                sum = 0;
            }
        }
    }
}
