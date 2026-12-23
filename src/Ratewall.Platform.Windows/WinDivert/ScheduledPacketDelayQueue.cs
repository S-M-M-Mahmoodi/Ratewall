using System.Buffers;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Platform.Windows.WinDivert;

public readonly record struct ScheduledPacket(
    byte[] RentedBuffer,
    int Length,
    WinDivertAddress Address,
    TrafficDirection Direction,
    long DueTimestamp)
{
    public void ReturnBuffer()
    {
        if (RentedBuffer is not null)
        {
            ArrayPool<byte>.Shared.Return(RentedBuffer);
        }
    }
}

/// <summary>
/// Bounded non-blocking scheduled delay queue for Token Bucket pacing.
/// Prevents calling Thread.Sleep on the main WinDivert packet receive thread.
/// </summary>
public sealed class ScheduledPacketDelayQueue : IDisposable
{
    public const int DefaultMaxCapacity = 512;

    private readonly Lock _sync = new();
    private readonly PriorityQueue<ScheduledPacket, long> _heap = new();
    private readonly AutoResetEvent _wakeSignal = new(initialState: false);
    private readonly TimeProvider _timeProvider;
    private long _dequeueProgressToken;
    private bool _disposed;

    public int MaxCapacity { get; }
    public long DequeueProgressToken => Interlocked.Read(ref _dequeueProgressToken);

    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _heap.Count;
            }
        }
    }

    public WaitHandle WakeSignal => _wakeSignal;

    public void SignalWake()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }
        }

        try
        {
            _wakeSignal.Set();
        }
        catch (ObjectDisposedException)
        {
            // Ignore race during Dispose().
        }
    }

    public ScheduledPacketDelayQueue(int maxCapacity = DefaultMaxCapacity, TimeProvider? timeProvider = null)
    {
        if (maxCapacity < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxCapacity), "Queue capacity must be at least 1.");
        }

        MaxCapacity = maxCapacity;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public bool TryEnqueue(
        ReadOnlySpan<byte> packet,
        in WinDivertAddress address,
        TrafficDirection direction,
        TimeSpan delay)
    {
        var dueTimestamp = _timeProvider.GetTimestamp() + (long)(Math.Max(0, delay.TotalSeconds) * _timeProvider.TimestampFrequency);
        bool shouldSignal;

        lock (_sync)
        {
            if (_disposed || _heap.Count >= MaxCapacity)
            {
                return false;
            }

            var rented = ArrayPool<byte>.Shared.Rent(packet.Length);
            packet.CopyTo(rented);

            var hadHead = _heap.TryPeek(out _, out var prevHeadDue);
            _heap.Enqueue(new ScheduledPacket(rented, packet.Length, address, direction, dueTimestamp), dueTimestamp);
            shouldSignal = !hadHead || dueTimestamp < prevHeadDue;
        }

        if (shouldSignal)
        {
            _wakeSignal.Set();
        }

        return true;
    }

    public bool TryDequeueDue(out ScheduledPacket item, out TimeSpan waitUntilNext)
    {
        var now = _timeProvider.GetTimestamp();
        lock (_sync)
        {
            if (!_heap.TryPeek(out _, out var headDue))
            {
                item = default;
                waitUntilNext = TimeSpan.FromMilliseconds(50);
                return false;
            }

            if (now >= headDue)
            {
                item = _heap.Dequeue();
                Interlocked.Increment(ref _dequeueProgressToken);
                waitUntilNext = TimeSpan.Zero;
                return true;
            }

            var remainingTicks = headDue - now;
            waitUntilNext = TimeSpan.FromSeconds(Math.Clamp(remainingTicks / (double)_timeProvider.TimestampFrequency, 0.001, 0.05));
            item = default;
            return false;
        }
    }

    public List<ScheduledPacket> DrainAll()
    {
        var drained = new List<ScheduledPacket>();
        lock (_sync)
        {
            while (_heap.TryDequeue(out var item, out _))
            {
                Interlocked.Increment(ref _dequeueProgressToken);
                drained.Add(item);
            }
        }

        return drained;
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            while (_heap.TryDequeue(out var item, out _))
            {
                item.ReturnBuffer();
            }
        }

        _wakeSignal.Set();
        _wakeSignal.Dispose();
    }
}
