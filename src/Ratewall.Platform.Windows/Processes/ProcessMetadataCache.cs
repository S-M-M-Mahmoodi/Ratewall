using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Threading.Channels;
using Ratewall.Core.Networking;
using Ratewall.Core.Storage;
using Ratewall.Platform.Windows.Interop;
using static Ratewall.Platform.Windows.Interop.ProcessWin32Interop;

namespace Ratewall.Platform.Windows.Processes;

public enum ProcessAccessStatus
{
    FullAccess = 0,
    AccessDeniedRequiresAdmin = 1,
    SystemKernel = 2,
    ExitedOrNotFound = 3
}

public sealed record CachedProcessInfo(
    int ProcessId,
    string ProcessName,
    string? ExecutablePath,
    string DisplayPath,
    ProcessAccessStatus AccessStatus,
    ProxyVpnAdvisory ProxyAdvisory,
    byte[]? CachedSmallIconPng);

public interface IProcessProbe
{
    bool TryOpenAndReadTimes(int pid, out ulong creationFileTime, out int win32Error, out string? executablePath);
    Dictionary<int, string> SnapshotShortNames();
    byte[]? ExtractSmallIconPng(string executablePath);
}

internal sealed unsafe class Win32ProcessProbe : IProcessProbe
{
    public bool TryOpenAndReadTimes(int pid, out ulong creationFileTime, out int win32Error, out string? executablePath)
    {
        creationFileTime = 0;
        executablePath = null;
        win32Error = 0;

        var handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == nint.Zero)
        {
            win32Error = Marshal.GetLastWin32Error();
            return false;
        }

        try
        {
            if (!GetProcessTimes(handle, out creationFileTime, out _, out _, out _))
            {
                win32Error = Marshal.GetLastWin32Error();
                return false;
            }

            var buf = new char[1024];
            var size = (uint)buf.Length;
            fixed (char* ptr = buf)
            {
                if (QueryFullProcessImageNameW(handle, 0, ptr, ref size))
                {
                    executablePath = new string(ptr, 0, (int)size);
                }
                else
                {
                    win32Error = Marshal.GetLastWin32Error();
                }
            }

            return true;
        }
        finally
        {
            CloseHandle(handle);
        }
    }

    public Dictionary<int, string> SnapshotShortNames()
    {
        var map = new Dictionary<int, string>();
        var snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshot == INVALID_HANDLE_VALUE || snapshot == nint.Zero)
        {
            return map;
        }

        try
        {
            var entry = new ProcessEntry32W
            {
                dwSize = (uint)Marshal.SizeOf<ProcessEntry32W>()
            };

            if (!Process32FirstW(snapshot, ref entry))
            {
                return map;
            }

            do
            {
                var name = IpHelperInterop.ReadFixedUnicode(entry.szExeFile, 260);
                if (!string.IsNullOrEmpty(name))
                {
                    map[(int)entry.th32ProcessID] = name;
                }
            }
            while (Process32NextW(snapshot, ref entry));
        }
        finally
        {
            CloseHandle(snapshot);
        }

        return map;
    }

    public byte[]? ExtractSmallIconPng(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath) || !File.Exists(executablePath))
        {
            return null;
        }

        var shfi = new ShFileInfoW();
        var result = SHGetFileInfoW(
            executablePath,
            0,
            ref shfi,
            (uint)Marshal.SizeOf<ShFileInfoW>(),
            SHGFI_ICON | SHGFI_SMALLICON);

        if (result == nint.Zero || shfi.hIcon == nint.Zero)
        {
            return null;
        }

        try
        {
            using var icon = Icon.FromHandle(shfi.hIcon);
            using var bitmap = icon.ToBitmap();
            using var ms = new MemoryStream();
            bitmap.Save(ms, ImageFormat.Png);
            return ms.ToArray();
        }
        catch
        {
            return null;
        }
        finally
        {
            DestroyIcon(shfi.hIcon);
        }
    }
}

public sealed class ProcessMetadataCache : IDisposable
{
    public const string RequiresAdminText = "Requires Administrator";
    public const int MaxCacheEntries = 2048;

    private readonly Lock _sync = new();
    private readonly IProcessProbe _probe;
    private readonly TimeProvider _timeProvider;
    private readonly bool _extractIcons;
    private readonly Channel<(string NormalizedPath, string ExecutablePath)>? _iconQueue;
    private readonly CancellationTokenSource _iconCts = new();
    private readonly Thread? _iconWorker;

    private readonly Dictionary<(int Pid, ulong CreationTime), CachedProcessInfo> _accessibleCache = new();
    private readonly Dictionary<int, CachedProcessInfo> _latestByPid = new();
    private readonly Dictionary<int, (CachedProcessInfo Info, long ExpiresTimestamp)> _deniedCache = new();
    private readonly Dictionary<string, byte[]?> _iconByPathCache = new(StringComparer.Ordinal);

    private Dictionary<int, string> _shortNames = new();
    private long _lastShortNameSnapshotTimestamp = long.MinValue;
    private bool _disposed;

    public TimeSpan DeniedCacheTtl { get; } = TimeSpan.FromSeconds(10);
    public TimeSpan ShortNameRefreshInterval { get; } = TimeSpan.FromSeconds(3);

    public ProcessMetadataCache(
        IProcessProbe? probe = null,
        TimeProvider? timeProvider = null,
        bool extractIcons = true)
    {
        _probe = probe ?? new Win32ProcessProbe();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _extractIcons = extractIcons;

        if (_extractIcons)
        {
            _iconQueue = Channel.CreateBounded<(string, string)>(new BoundedChannelOptions(256)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.DropWrite
            });

            _iconWorker = new Thread(IconWorkerLoop)
            {
                IsBackground = true,
                Priority = ThreadPriority.BelowNormal,
                Name = "Ratewall.IconExtractor"
            };
            _iconWorker.Start();
        }
    }

    /// <summary>
    /// [F-11] Fast lock-light lookup for the packet hot-path (zero OpenProcess syscalls).
    /// Relies on FLOW/SOCKET listener thread pre-warming Resolve(pid).
    /// </summary>
    public bool TryGetCachedFast(int pid, out CachedProcessInfo? info)
    {
        if (pid == 0)
        {
            info = new CachedProcessInfo(0, "System Idle Process", null, "System Kernel", ProcessAccessStatus.SystemKernel, ProxyVpnAwareness.AssessProcess(null), null);
            return true;
        }

        if (pid == 4)
        {
            info = new CachedProcessInfo(4, "System", null, "System Kernel", ProcessAccessStatus.SystemKernel, ProxyVpnAwareness.AssessProcess(null), null);
            return true;
        }

        var now = _timeProvider.GetTimestamp();
        lock (_sync)
        {
            if (_latestByPid.TryGetValue(pid, out info))
            {
                return true;
            }

            if (_deniedCache.TryGetValue(pid, out var denied) && now < denied.ExpiresTimestamp)
            {
                info = denied.Info;
                return true;
            }
        }

        info = null;
        return false;
    }

    public CachedProcessInfo Resolve(int pid)
    {
        if (pid == 0)
        {
            return new CachedProcessInfo(
                0,
                "System Idle Process",
                null,
                "System Kernel",
                ProcessAccessStatus.SystemKernel,
                ProxyVpnAwareness.AssessProcess(null),
                null);
        }

        if (pid == 4)
        {
            return new CachedProcessInfo(
                4,
                "System",
                null,
                "System Kernel",
                ProcessAccessStatus.SystemKernel,
                ProxyVpnAwareness.AssessProcess(null),
                null);
        }

        var now = _timeProvider.GetTimestamp();

        lock (_sync)
        {
            if (_deniedCache.TryGetValue(pid, out var deniedEntry) && now < deniedEntry.ExpiresTimestamp)
            {
                return deniedEntry.Info;
            }
        }

        var ok = _probe.TryOpenAndReadTimes(pid, out var creationTime, out var win32Error, out var exePath);
        if (ok && creationTime > 0)
        {
            var key = (pid, creationTime);
            lock (_sync)
            {
                if (_accessibleCache.TryGetValue(key, out var cached))
                {
                    if (cached.CachedSmallIconPng is null && _extractIcons && cached.ExecutablePath is not null)
                    {
                        var norm = SqliteTrafficStore.NormalizeAppPath(cached.ExecutablePath);
                        if (_iconByPathCache.TryGetValue(norm, out var readyIcon) && readyIcon is not null)
                        {
                            cached = cached with { CachedSmallIconPng = readyIcon };
                            _accessibleCache[key] = cached;
                        }
                    }

                    return cached;
                }
            }

            if (!string.IsNullOrWhiteSpace(exePath))
            {
                var name = Path.GetFileName(exePath);
                var iconPng = GetCachedIconOrEnqueue(exePath);
                var info = new CachedProcessInfo(
                    pid,
                    name,
                    exePath,
                    exePath,
                    ProcessAccessStatus.FullAccess,
                    ProxyVpnAwareness.AssessProcess(exePath),
                    iconPng);

                lock (_sync)
                {
                    PruneIfOversizedLocked();
                    _accessibleCache[key] = info;
                    _latestByPid[pid] = info;
                    _deniedCache.Remove(pid);
                }

                return info;
            }
        }

        if (win32Error == ERROR_ACCESS_DENIED || ok)
        {
            var shortName = GetShortName(pid, now) ?? $"PID {pid}";
            var deniedInfo = new CachedProcessInfo(
                pid,
                shortName,
                null,
                RequiresAdminText,
                ProcessAccessStatus.AccessDeniedRequiresAdmin,
                ProxyVpnAwareness.AssessProcess(shortName),
                null);

            lock (_sync)
            {
                PruneIfOversizedLocked();
                _deniedCache[pid] = (deniedInfo, now + (long)(DeniedCacheTtl.TotalSeconds * _timeProvider.TimestampFrequency));
            }

            return deniedInfo;
        }

        var fallbackName = GetShortName(pid, now) ?? $"PID {pid}";
        return new CachedProcessInfo(
            pid,
            fallbackName,
            null,
            "Exited",
            ProcessAccessStatus.ExitedOrNotFound,
            ProxyVpnAwareness.AssessProcess(fallbackName),
            null);
    }

    public int AccessibleCacheCount
    {
        get
        {
            lock (_sync)
            {
                return _accessibleCache.Count;
            }
        }
    }

    private byte[]? GetCachedIconOrEnqueue(string executablePath)
    {
        if (!_extractIcons || _iconQueue is null || _disposed)
        {
            return null;
        }

        var normalized = SqliteTrafficStore.NormalizeAppPath(executablePath);
        lock (_sync)
        {
            if (_iconByPathCache.TryGetValue(normalized, out var cachedIcon))
            {
                return cachedIcon;
            }

            if (_iconByPathCache.Count >= MaxCacheEntries)
            {
                _iconByPathCache.Clear();
            }

            // Placeholder prevents duplicate queueing while extracting off-thread.
            _iconByPathCache[normalized] = null;
        }

        _iconQueue.Writer.TryWrite((normalized, executablePath));
        return null;
    }

    private void IconWorkerLoop()
    {
        if (_iconQueue is null)
        {
            return;
        }

        var reader = _iconQueue.Reader;
        var ct = _iconCts.Token;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                if (!reader.WaitToReadAsync(ct).AsTask().GetAwaiter().GetResult())
                {
                    break;
                }

                while (reader.TryRead(out var item))
                {
                    if (ct.IsCancellationRequested)
                    {
                        break;
                    }

                    var png = _probe.ExtractSmallIconPng(item.ExecutablePath);
                    if (png is not null)
                    {
                        lock (_sync)
                        {
                            _iconByPathCache[item.NormalizedPath] = png;
                        }
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown.
        }
        catch
        {
            // Icon extraction is strictly best-effort and must never crash the process.
        }
    }

    private string? GetShortName(int pid, long now)
    {
        bool needsRefresh;
        lock (_sync)
        {
            if (_lastShortNameSnapshotTimestamp == long.MinValue)
            {
                needsRefresh = true;
            }
            else
            {
                var elapsed = _timeProvider.GetElapsedTime(_lastShortNameSnapshotTimestamp, now);
                needsRefresh = elapsed >= ShortNameRefreshInterval && !_shortNames.ContainsKey(pid);
            }
        }

        if (needsRefresh)
        {
            var fresh = _probe.SnapshotShortNames();
            lock (_sync)
            {
                _shortNames = fresh;
                _lastShortNameSnapshotTimestamp = now;
            }
        }

        lock (_sync)
        {
            return _shortNames.TryGetValue(pid, out var name) ? name : null;
        }
    }

    private void PruneIfOversizedLocked()
    {
        if (_accessibleCache.Count > MaxCacheEntries)
        {
            _accessibleCache.Clear();
            _latestByPid.Clear();
        }

        if (_deniedCache.Count > MaxCacheEntries)
        {
            _deniedCache.Clear();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _iconQueue?.Writer.TryComplete();
        _iconCts.Cancel();
        try
        {
            _iconWorker?.Join(TimeSpan.FromMilliseconds(300));
        }
        catch
        {
            // Ignore shutdown join interruption.
        }

        _iconCts.Dispose();
    }
}
