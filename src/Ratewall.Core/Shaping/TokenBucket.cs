namespace Ratewall.Core.Shaping;

public sealed class TokenBucket
{
    public const long DefaultMinMtuBurstBytes = 16_384;
    public const double DefaultBurstSeconds = 0.25;
    public const double DefaultMaxDebtSeconds = 0.5;

    private readonly Lock _sync = new();
    private readonly TimeProvider _timeProvider;
    private readonly long _minMtuBurstBytes;
    private readonly double _burstSeconds;
    private readonly double _maxDebtSeconds;

    private long _rateBytesPerSec;
    private double _capacityBytes;
    private double _minTokensFloor;
    private double _availableTokens;
    private long _lastTimestamp;

    public long RateBytesPerSec
    {
        get
        {
            lock (_sync)
            {
                return _rateBytesPerSec;
            }
        }
    }

    public long CapacityBytes
    {
        get
        {
            lock (_sync)
            {
                return (long)_capacityBytes;
            }
        }
    }

    public double AvailableTokens
    {
        get
        {
            lock (_sync)
            {
                return _availableTokens;
            }
        }
    }

    public double MinTokensFloor
    {
        get
        {
            lock (_sync)
            {
                return _minTokensFloor;
            }
        }
    }

    public TokenBucket(
        long rateBytesPerSec,
        TimeProvider? timeProvider = null,
        double burstSeconds = DefaultBurstSeconds,
        long minMtuBurstBytes = DefaultMinMtuBurstBytes,
        double maxDebtSeconds = DefaultMaxDebtSeconds)
    {
        if (rateBytesPerSec < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(rateBytesPerSec), "Rate cannot be negative.");
        }

        if (burstSeconds <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(burstSeconds), "Burst window must be positive.");
        }

        if (minMtuBurstBytes < 1500)
        {
            throw new ArgumentOutOfRangeException(nameof(minMtuBurstBytes), "Minimum MTU burst must be at least 1500 bytes.");
        }

        if (maxDebtSeconds is < 0.1 or > 2.0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxDebtSeconds), "Max debt seconds must be between 0.1 and 2.0 seconds.");
        }

        _timeProvider = timeProvider ?? TimeProvider.System;
        _burstSeconds = burstSeconds;
        _minMtuBurstBytes = minMtuBurstBytes;
        _maxDebtSeconds = maxDebtSeconds;
        _lastTimestamp = _timeProvider.GetTimestamp();

        UpdateRate(rateBytesPerSec);
    }

    public void UpdateRate(long rateBytesPerSec)
    {
        if (rateBytesPerSec < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(rateBytesPerSec), "Rate cannot be negative.");
        }

        lock (_sync)
        {
            RefillLocked();
            _rateBytesPerSec = rateBytesPerSec;
            if (rateBytesPerSec == 0)
            {
                _capacityBytes = 0;
                _minTokensFloor = 0;
                _availableTokens = 0;
                return;
            }

            _capacityBytes = Math.Max(rateBytesPerSec * _burstSeconds, _minMtuBurstBytes);
            _minTokensFloor = -(rateBytesPerSec * _maxDebtSeconds);
            _availableTokens = _availableTokens == 0
                ? _capacityBytes
                : Math.Clamp(_availableTokens, _minTokensFloor, _capacityBytes);
        }
    }

    public bool TryAcquire(int bytes, out TimeSpan waitDelay)
    {
        if (bytes < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(bytes), "Byte count cannot be negative.");
        }

        if (bytes == 0)
        {
            waitDelay = TimeSpan.Zero;
            return true;
        }

        lock (_sync)
        {
            if (_rateBytesPerSec == 0)
            {
                waitDelay = TimeSpan.Zero;
                return true;
            }

            RefillLocked();

            if (_availableTokens >= bytes)
            {
                _availableTokens = Math.Max(_availableTokens - bytes, _minTokensFloor);
                waitDelay = TimeSpan.Zero;
                return true;
            }

            // Bounded Token Debt: prevent deadlock for jumbo/LSO packets without multi-second stalls.
            if (bytes > _capacityBytes && _availableTokens >= _capacityBytes)
            {
                _availableTokens = Math.Max(_availableTokens - bytes, _minTokensFloor);
                waitDelay = TimeSpan.Zero;
                return true;
            }

            var targetTokens = Math.Min((double)bytes, _capacityBytes);
            var deficit = Math.Max(0.0, targetTokens - _availableTokens);
            var waitSeconds = deficit / _rateBytesPerSec;
            waitDelay = TimeSpan.FromSeconds(waitSeconds);
            return false;
        }
    }

    public bool TryReserveWithDelay(int bytes, TimeSpan maxHoldDuration, out TimeSpan assignedDelay)
    {
        if (bytes <= 0)
        {
            assignedDelay = TimeSpan.Zero;
            return true;
        }

        lock (_sync)
        {
            if (_rateBytesPerSec == 0)
            {
                assignedDelay = TimeSpan.Zero;
                return true;
            }

            RefillLocked();

            if (_availableTokens >= bytes)
            {
                _availableTokens = Math.Max(_availableTokens - bytes, _minTokensFloor);
                assignedDelay = TimeSpan.Zero;
                return true;
            }

            var requiredThreshold = bytes <= _capacityBytes ? (double)bytes : _capacityBytes;
            var deficit = Math.Max(0.0, requiredThreshold - _availableTokens);
            var waitSeconds = deficit / _rateBytesPerSec;
            var wait = TimeSpan.FromSeconds(waitSeconds);
            if (wait > maxHoldDuration)
            {
                assignedDelay = wait;
                return false;
            }

            _availableTokens = Math.Max(_availableTokens - bytes, _minTokensFloor);
            assignedDelay = wait;
            return true;
        }
    }

    /// <summary>
    /// [F-06] Refunds reserved tokens when a packet is subsequently dropped by the other bucket or queue overflow.
    /// </summary>
    public void Refund(int bytes)
    {
        if (bytes <= 0)
        {
            return;
        }

        lock (_sync)
        {
            if (_rateBytesPerSec == 0)
            {
                return;
            }

            _availableTokens = Math.Min(_capacityBytes, _availableTokens + bytes);
        }
    }

    private void RefillLocked()
    {
        var now = _timeProvider.GetTimestamp();
        var elapsed = _timeProvider.GetElapsedTime(_lastTimestamp, now);
        _lastTimestamp = now;

        if (_rateBytesPerSec == 0 || elapsed <= TimeSpan.Zero)
        {
            return;
        }

        var added = elapsed.TotalSeconds * _rateBytesPerSec;
        _availableTokens = Math.Min(_capacityBytes, _availableTokens + added);
    }
}
