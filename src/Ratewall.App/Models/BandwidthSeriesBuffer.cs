using Ratewall.Core.Storage.Models;

namespace Ratewall.App.Models;

public enum ChartRange
{
    OneMinute = 0,
    FiveMinutes = 1,
    OneHour = 2,
    TwentyFourHours = 3
}

public readonly record struct BandwidthPoint(DateTimeOffset Timestamp, long DownloadBps, long UploadBps);

public sealed class BandwidthSeriesBuffer
{
    public const int Capacity1m = 60;   // 1s samples
    public const int Capacity5m = 300;  // 1s samples
    public const int Capacity1h = 360;  // 10s averaged buckets
    public const int Capacity24h = 288; // 5m averaged buckets

    private readonly Lock _sync = new();
    private readonly RingBuffer _buf1m = new(Capacity1m);
    private readonly RingBuffer _buf5m = new(Capacity5m);
    private readonly BucketAggregator _agg1h = new(Capacity1h, 10);
    private readonly BucketAggregator _agg24h = new(Capacity24h, 300);

    public void AddSample(DateTimeOffset timestamp, long downloadBps, long uploadBps)
    {
        var dl = Math.Max(0, downloadBps);
        var ul = Math.Max(0, uploadBps);
        var point = new BandwidthPoint(timestamp, dl, ul);

        lock (_sync)
        {
            _buf1m.Push(point);
            _buf5m.Push(point);
            _agg1h.Push(point);
            _agg24h.Push(point);
        }
    }

    public void Clear()
    {
        lock (_sync)
        {
            _buf1m.Clear();
            _buf5m.Clear();
            _agg1h.Clear();
            _agg24h.Clear();
        }
    }

    public void HydrateFromHourlyHistory(IReadOnlyList<TrafficSample> samples)
    {
        ArgumentNullException.ThrowIfNull(samples);
        var grouped = samples
            .GroupBy(s => s.BucketUtc)
            .OrderBy(g => g.Key)
            .TakeLast(24);

        lock (_sync)
        {
            foreach (var group in grouped)
            {
                var avgRx = group.Sum(x => x.RxBytes) / 3600;
                var avgTx = group.Sum(x => x.TxBytes) / 3600;
                _agg24h.Push(new BandwidthPoint(group.Key, Math.Max(0, avgRx), Math.Max(0, avgTx)));
            }
        }
    }

    public BandwidthPoint[] GetSeries(ChartRange range)
    {
        lock (_sync)
        {
            return range switch
            {
                ChartRange.OneMinute => _buf1m.ToArray(),
                ChartRange.FiveMinutes => _buf5m.ToArray(),
                ChartRange.OneHour => _agg1h.ToArray(),
                ChartRange.TwentyFourHours => _agg24h.ToArray(),
                _ => _buf1m.ToArray()
            };
        }
    }

    private sealed class RingBuffer
    {
        private readonly BandwidthPoint[] _items;
        private int _head;
        private int _count;

        public RingBuffer(int capacity)
        {
            _items = new BandwidthPoint[capacity];
        }

        public void Push(BandwidthPoint point)
        {
            _items[_head] = point;
            _head = (_head + 1) % _items.Length;
            if (_count < _items.Length)
            {
                _count++;
            }
        }

        public void Clear()
        {
            _head = 0;
            _count = 0;
        }

        public BandwidthPoint[] ToArray()
        {
            var result = new BandwidthPoint[_count];
            var start = (_head - _count + _items.Length) % _items.Length;
            for (var i = 0; i < _count; i++)
            {
                result[i] = _items[(start + i) % _items.Length];
            }

            return result;
        }
    }

    private sealed class BucketAggregator
    {
        private readonly RingBuffer _ring;
        private readonly int _samplesPerBucket;
        private int _accumCount;
        private long _accumDl;
        private long _accumUl;
        private DateTimeOffset _lastTimestamp;

        public BucketAggregator(int capacity, int samplesPerBucket)
        {
            _ring = new RingBuffer(capacity);
            _samplesPerBucket = samplesPerBucket;
        }

        public void Push(BandwidthPoint point)
        {
            _accumDl += point.DownloadBps;
            _accumUl += point.UploadBps;
            _accumCount++;
            _lastTimestamp = point.Timestamp;

            if (_accumCount >= _samplesPerBucket)
            {
                _ring.Push(new BandwidthPoint(
                    _lastTimestamp,
                    _accumDl / _accumCount,
                    _accumUl / _accumCount));
                _accumDl = 0;
                _accumUl = 0;
                _accumCount = 0;
            }
        }

        public void Clear()
        {
            _ring.Clear();
            _accumCount = 0;
            _accumDl = 0;
            _accumUl = 0;
        }

        public BandwidthPoint[] ToArray()
        {
            var existing = _ring.ToArray();
            if (_accumCount == 0)
            {
                return existing;
            }

            var extended = new BandwidthPoint[existing.Length + 1];
            Array.Copy(existing, extended, existing.Length);
            extended[^1] = new BandwidthPoint(
                _lastTimestamp,
                _accumDl / _accumCount,
                _accumUl / _accumCount);
            return extended;
        }
    }
}
