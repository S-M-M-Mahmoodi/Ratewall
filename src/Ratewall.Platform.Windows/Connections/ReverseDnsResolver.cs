using System.Net;
using Ratewall.Core.Networking;

namespace Ratewall.Platform.Windows.Connections;

public sealed class ReverseDnsResolver : IDisposable
{
    private const int MaxCacheEntries = 1024;
    private readonly Lock _sync = new();
    private readonly TimeProvider _timeProvider;
    private readonly SemaphoreSlim _concurrency = new(2, 2);
    private readonly Dictionary<IPAddress, CacheEntry> _cache = new();
    private readonly HashSet<IPAddress> _inFlight = new();

    private bool _disposed;

    public bool IsEnabled { get; set; }
    public TimeSpan PositiveTtl { get; } = TimeSpan.FromMinutes(15);
    public TimeSpan NegativeTtl { get; } = TimeSpan.FromMinutes(5);

    public ReverseDnsResolver(TimeProvider? timeProvider = null, bool isEnabled = false)
    {
        _timeProvider = timeProvider ?? TimeProvider.System;
        IsEnabled = isEnabled;
    }

    public string? GetCachedOrSchedule(IPAddress address)
    {
        var normalized = IpCidrPrefix.Normalize(address);
        if (IPAddress.Any.Equals(normalized) ||
            IPAddress.IPv6Any.Equals(normalized) ||
            SafetyPolicyGuard.IsLoopback(normalized) ||
            SafetyPolicyGuard.IsMulticastOrBroadcast(normalized))
        {
            return null;
        }

        var now = _timeProvider.GetTimestamp();
        lock (_sync)
        {
            if (_cache.TryGetValue(normalized, out var entry))
            {
                if (now < entry.ExpiresTimestamp)
                {
                    return entry.HostName;
                }

                _cache.Remove(normalized);
            }

            if (!IsEnabled || _disposed || !_inFlight.Add(normalized))
            {
                return null;
            }
        }

        _ = ResolveInBackgroundAsync(normalized);
        return null;
    }

    private async Task ResolveInBackgroundAsync(IPAddress address)
    {
        var acquired = false;
        string? resolved = null;
        try
        {
            await _concurrency.WaitAsync().ConfigureAwait(false);
            acquired = true;
            if (_disposed)
            {
                return;
            }

            var entry = await Dns.GetHostEntryAsync(address).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(entry.HostName))
            {
                resolved = entry.HostName;
            }
        }
        catch
        {
            resolved = null;
        }
        finally
        {
            if (acquired)
            {
                _concurrency.Release();
            }

            var ttl = resolved is not null ? PositiveTtl : NegativeTtl;
            var expires = _timeProvider.GetTimestamp() + (long)(ttl.TotalSeconds * _timeProvider.TimestampFrequency);
            lock (_sync)
            {
                _inFlight.Remove(address);
                if (_cache.Count >= MaxCacheEntries)
                {
                    _cache.Clear();
                }

                _cache[address] = new CacheEntry(resolved, expires);
            }
        }
    }

    public void Dispose()
    {
        _disposed = true;
        _concurrency.Dispose();
    }

    private readonly record struct CacheEntry(string? HostName, long ExpiresTimestamp);
}
