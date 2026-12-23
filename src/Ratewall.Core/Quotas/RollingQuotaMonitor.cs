using Ratewall.Core.Logging;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Core.Quotas;

public enum QuotaEvaluationTrigger
{
    None = 0,
    SoftTimeInterval = 1,
    SoftTrafficThreshold = 2,
    HourlyBoundaryHardCheck = 3,
    Manual = 4
}

public sealed record QuotaEvaluationOutcome(
    QuotaEvaluationTrigger Trigger,
    bool FlushedToDatabase,
    IReadOnlyList<QuotaAlertStatus> Statuses);

/// <summary>
/// In-memory rolling traffic counter for the active UTC hour bucket that eliminates the up-to-1-hour
/// quota enforcement gap without adding sub-hourly buckets or extra writes to SQLite.
///
/// Design & safety guarantees:
/// - Tracks only *unflushed* live bytes in memory; effective usage is always DB + unflushed (zero double-counting).
/// - Two configurable soft triggers fire whichever arrives first: elapsed interval (default 5 min) or
///   new traffic delta (default 100 MB).
/// - The authoritative hourly-bucket hard check flushes the completed hour to SQLite and re-evaluates from DB.
/// - Cold-start / post-restart before <see cref="Rehydrate"/> completes safely falls back to the hourly boundary check.
/// </summary>
public sealed class RollingQuotaMonitor
{
    public const int DefaultSoftCheckIntervalMinutes = 5;
    public const long DefaultSoftCheckTrafficDeltaMb = 100;
    public const int MinIntervalMinutes = 1;
    public const int MaxIntervalMinutes = 60;
    public const long MinTrafficDeltaMb = 1;
    public const long MaxTrafficDeltaMb = 10_240;

    private readonly Lock _sync = new();
    private readonly TimeProvider _timeProvider;
    private readonly IRatewallLogger? _logger;
    private readonly Dictionary<string, (string AppName, long RxBytes, long TxBytes)> _unflushedByApp =
        new(StringComparer.Ordinal);

    private long _activeHourBucketUnix;
    private DateTimeOffset _lastSoftCheckUtc;
    private long _bytesSinceLastSoftCheck;
    private TimeSpan _softCheckInterval;
    private long _softCheckTrafficThresholdBytes;
    private bool _isRehydrated;

    public RollingQuotaMonitor(
        TimeProvider? timeProvider = null,
        TimeSpan? softCheckInterval = null,
        long? softCheckTrafficThresholdBytes = null,
        IRatewallLogger? logger = null)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger;

        var now = _timeProvider.GetUtcNow().ToUniversalTime();
        _activeHourBucketUnix = ToUtcHourBucket(now);
        _lastSoftCheckUtc = now;
        _softCheckInterval = ClampInterval(softCheckInterval ?? TimeSpan.FromMinutes(DefaultSoftCheckIntervalMinutes));
        _softCheckTrafficThresholdBytes = ClampThresholdBytes(
            softCheckTrafficThresholdBytes ?? (DefaultSoftCheckTrafficDeltaMb * 1024L * 1024L));
        _isRehydrated = false;
    }

    public bool IsRehydrated
    {
        get
        {
            lock (_sync)
            {
                return _isRehydrated;
            }
        }
    }

    public TimeSpan SoftCheckInterval
    {
        get
        {
            lock (_sync)
            {
                return _softCheckInterval;
            }
        }
        set
        {
            lock (_sync)
            {
                _softCheckInterval = ClampInterval(value);
            }
        }
    }

    public long SoftCheckTrafficThresholdBytes
    {
        get
        {
            lock (_sync)
            {
                return _softCheckTrafficThresholdBytes;
            }
        }
        set
        {
            lock (_sync)
            {
                _softCheckTrafficThresholdBytes = ClampThresholdBytes(value);
            }
        }
    }

    public long UnflushedTotalBytes
    {
        get
        {
            lock (_sync)
            {
                var sum = 0L;
                foreach (var entry in _unflushedByApp.Values)
                {
                    sum += entry.RxBytes + entry.TxBytes;
                }

                return sum;
            }
        }
    }

    /// <summary>
    /// Warms up the rolling monitor after startup/restart by verifying access to the current DB hour bucket
    /// and enabling mid-hour soft checks combining DB truth with live in-memory counters.
    /// </summary>
    public void Rehydrate(SqliteTrafficStore store, DateTimeOffset? nowUtc = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        var now = (nowUtc ?? _timeProvider.GetUtcNow()).ToUniversalTime();
        var currentBucket = ToUtcHourBucket(now);

        // Flush any bytes captured under a prior bucket before aligning to the current hour.
        bool needFlush;
        lock (_sync)
        {
            needFlush = _activeHourBucketUnix != currentBucket && _unflushedByApp.Count > 0;
        }

        if (needFlush)
        {
            FlushToStore(store, now);
        }

        // Probe the current hour bucket in SQLite so we confirm DB readability (DB remains source of truth).
        var bucketStart = DateTimeOffset.FromUnixTimeSeconds(currentBucket);
        var dbBucketSamples = store.GetHourlySeries(bucketStart, now);
        var dbBucketBytes = 0L;
        foreach (var sample in dbBucketSamples)
        {
            dbBucketBytes += sample.TotalBytes;
        }

        lock (_sync)
        {
            _activeHourBucketUnix = currentBucket;
            _lastSoftCheckUtc = now;
            _isRehydrated = true;
        }

        _logger?.Info(
            "RollingQuota",
            $"Rehydrated rolling quota monitor (bucket={bucketStart:O}, dbBucketBytes={dbBucketBytes}, unflushedBytes={UnflushedTotalBytes}, interval={SoftCheckInterval.TotalMinutes:0}m, deltaThreshold={SoftCheckTrafficThresholdBytes / (1024 * 1024)}MB).");
    }

    public void RecordLiveTraffic(
        DateTimeOffset timestampUtc,
        string appPath,
        string appName,
        long rxBytes,
        long txBytes)
    {
        if (rxBytes < 0 || txBytes < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(rxBytes), "Traffic byte deltas cannot be negative.");
        }

        if (rxBytes == 0 && txBytes == 0)
        {
            return;
        }

        var key = SqliteTrafficStore.NormalizeAppPath(appPath);
        var effectiveName = string.IsNullOrWhiteSpace(appName) ? Path.GetFileName(appPath) : appName.Trim();

        lock (_sync)
        {
            if (_unflushedByApp.TryGetValue(key, out var existing))
            {
                _unflushedByApp[key] = (
                    effectiveName,
                    existing.RxBytes + rxBytes,
                    existing.TxBytes + txBytes);
            }
            else
            {
                _unflushedByApp[key] = (effectiveName, rxBytes, txBytes);
            }

            _bytesSinceLastSoftCheck += rxBytes + txBytes;
        }
    }

    public QuotaEvaluationTrigger CheckPendingTrigger(DateTimeOffset? nowUtc = null)
    {
        var now = (nowUtc ?? _timeProvider.GetUtcNow()).ToUniversalTime();
        var currentBucket = ToUtcHourBucket(now);

        lock (_sync)
        {
            if (currentBucket != _activeHourBucketUnix)
            {
                return QuotaEvaluationTrigger.HourlyBoundaryHardCheck;
            }

            // Until Rehydrate completes after a restart, safely fall back to hourly-boundary checks.
            if (!_isRehydrated)
            {
                return QuotaEvaluationTrigger.None;
            }

            if (_bytesSinceLastSoftCheck >= _softCheckTrafficThresholdBytes)
            {
                return QuotaEvaluationTrigger.SoftTrafficThreshold;
            }

            if (now - _lastSoftCheckUtc >= _softCheckInterval)
            {
                return QuotaEvaluationTrigger.SoftTimeInterval;
            }

            return QuotaEvaluationTrigger.None;
        }
    }

    public int FlushToStore(SqliteTrafficStore store, DateTimeOffset? nextBucketTimeUtc = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        List<(string AppPath, string AppName, long RxBytes, long TxBytes)> batch;
        long flushBucketUnix;

        lock (_sync)
        {
            flushBucketUnix = _activeHourBucketUnix;
            if (nextBucketTimeUtc.HasValue)
            {
                _activeHourBucketUnix = ToUtcHourBucket(nextBucketTimeUtc.Value.ToUniversalTime());
            }

            if (_unflushedByApp.Count == 0)
            {
                return 0;
            }

            batch = new List<(string, string, long, long)>(_unflushedByApp.Count);
            foreach (var (path, data) in _unflushedByApp)
            {
                batch.Add((path, data.AppName, data.RxBytes, data.TxBytes));
            }

            _unflushedByApp.Clear();
        }

        var bucketTimestamp = DateTimeOffset.FromUnixTimeSeconds(flushBucketUnix);
        foreach (var entry in batch)
        {
            store.RecordTrafficDelta(bucketTimestamp, entry.AppPath, entry.AppName, entry.RxBytes, entry.TxBytes);
        }

        return batch.Count;
    }

    public QuotaEvaluationOutcome? EvaluateIfDue(
        SqliteTrafficStore store,
        DateTimeOffset? nowUtc = null,
        bool includeDisabled = false)
    {
        ArgumentNullException.ThrowIfNull(store);
        var now = (nowUtc ?? _timeProvider.GetUtcNow()).ToUniversalTime();
        var trigger = CheckPendingTrigger(now);
        if (trigger == QuotaEvaluationTrigger.None)
        {
            return null;
        }

        if (trigger == QuotaEvaluationTrigger.HourlyBoundaryHardCheck)
        {
            var flushed = FlushToStore(store, now);
            lock (_sync)
            {
                _activeHourBucketUnix = ToUtcHourBucket(now);
                _lastSoftCheckUtc = now;
                _bytesSinceLastSoftCheck = 0;
                _isRehydrated = true;
            }

            // Authoritative hard check directly from SQLite source of truth.
            var hardStatuses = store.EvaluateQuotas(now, includeDisabled);
            _logger?.Debug(
                "RollingQuota",
                $"Hourly boundary hard check complete (flushedApps={flushed}, quotas={hardStatuses.Count}).");
            return new QuotaEvaluationOutcome(trigger, FlushedToDatabase: flushed > 0, hardStatuses);
        }

        lock (_sync)
        {
            _lastSoftCheckUtc = now;
            _bytesSinceLastSoftCheck = 0;
        }

        var softStatuses = EvaluateEffectiveStatuses(store, now, includeDisabled);
        return new QuotaEvaluationOutcome(trigger, FlushedToDatabase: false, softStatuses);
    }

    public IReadOnlyList<QuotaAlertStatus> EvaluateEffectiveStatuses(
        SqliteTrafficStore store,
        DateTimeOffset? nowUtc = null,
        bool includeDisabled = false)
    {
        ArgumentNullException.ThrowIfNull(store);
        var now = (nowUtc ?? _timeProvider.GetUtcNow()).ToUniversalTime();
        var dbStatuses = store.EvaluateQuotas(now, includeDisabled);

        Dictionary<string, long>? unflushedByApp = null;
        long totalUnflushed = 0;
        DateTimeOffset activeBucketStart;

        lock (_sync)
        {
            activeBucketStart = DateTimeOffset.FromUnixTimeSeconds(_activeHourBucketUnix);
            if (_unflushedByApp.Count > 0)
            {
                unflushedByApp = new Dictionary<string, long>(_unflushedByApp.Count, StringComparer.Ordinal);
                foreach (var (path, data) in _unflushedByApp)
                {
                    var total = data.RxBytes + data.TxBytes;
                    unflushedByApp[path] = total;
                    totalUnflushed += total;
                }
            }
        }

        if (unflushedByApp is null || totalUnflushed == 0)
        {
            return dbStatuses;
        }

        var merged = new List<QuotaAlertStatus>(dbStatuses.Count);
        foreach (var status in dbStatuses)
        {
            var quota = status.Quota;
            var activeBucketInWindow =
                ToUtcHourBucket(activeBucketStart) >= ToUtcHourBucket(status.WindowStartUtc) &&
                ToUtcHourBucket(activeBucketStart) <= ToUtcHourBucket(status.WindowEndUtc);

            var extraBytes = 0L;
            if (activeBucketInWindow)
            {
                if (string.IsNullOrWhiteSpace(quota.AppPath))
                {
                    extraBytes = totalUnflushed;
                }
                else if (unflushedByApp.TryGetValue(SqliteTrafficStore.NormalizeAppPath(quota.AppPath), out var appBytes))
                {
                    extraBytes = appBytes;
                }
            }

            if (extraBytes <= 0)
            {
                merged.Add(status);
                continue;
            }

            // Effective usage is monotonically >= dbUsedBytes so existing caps/quotas are never relaxed.
            var effectiveUsed = status.UsedBytes + extraBytes;
            var pct = quota.LimitBytes > 0 ? effectiveUsed * 100.0 / quota.LimitBytes : 0.0;
            var level = pct >= 100.0
                ? QuotaAlertLevel.Exceeded
                : pct >= quota.WarningThresholdPercent
                    ? QuotaAlertLevel.WarningReached
                    : QuotaAlertLevel.Healthy;

            merged.Add(status with
            {
                UsedBytes = effectiveUsed,
                PercentUsed = pct,
                Level = level
            });
        }

        return merged;
    }

    private static TimeSpan ClampInterval(TimeSpan interval)
    {
        var minutes = Math.Clamp(interval.TotalMinutes, MinIntervalMinutes, MaxIntervalMinutes);
        return TimeSpan.FromMinutes(minutes);
    }

    private static long ClampThresholdBytes(long bytes)
    {
        const long minBytes = MinTrafficDeltaMb * 1024L * 1024L;
        const long maxBytes = MaxTrafficDeltaMb * 1024L * 1024L;
        return Math.Clamp(bytes, minBytes, maxBytes);
    }

    private static long ToUtcHourBucket(DateTimeOffset timestampUtc)
    {
        var unixSeconds = timestampUtc.ToUnixTimeSeconds();
        return unixSeconds - (unixSeconds >= 0 ? unixSeconds % 3600 : (3600 + (unixSeconds % 3600)) % 3600);
    }
}
