using System.Text;

namespace Ratewall.Core.Logging;

public sealed class RotatingFileLogger : IRatewallLogger, IDisposable
{
    public const long DefaultMaxFileSizeBytes = 5 * 1024 * 1024;
    public const int DefaultMaxArchiveFiles = 5;
    public const int DefaultRingBufferCapacity = 500;

    private readonly Lock _sync = new();
    private readonly TimeProvider _timeProvider;
    private readonly long _maxFileSizeBytes;
    private readonly int _maxArchiveFiles;
    private readonly int _ringBufferCapacity;
    private readonly LogLevel _minimumLevel;
    private readonly Queue<LogEntry> _recentEntries;
    private readonly UTF8Encoding _utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private FileStream? _fileStream;
    private long _currentFileLength;
    private bool _disposed;

    public string LogFilePath { get; }
    public bool IsMemoryFallbackMode { get; private set; }
    public string? FallbackReason { get; private set; }

    public static string GetDefaultLogFilePath()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(localAppData, "Ratewall", "logs", "ratewall.log");
    }

    public RotatingFileLogger(
        string? logFilePath = null,
        long maxFileSizeBytes = DefaultMaxFileSizeBytes,
        int maxArchiveFiles = DefaultMaxArchiveFiles,
        int ringBufferCapacity = DefaultRingBufferCapacity,
        LogLevel minimumLevel = LogLevel.Trace,
        TimeProvider? timeProvider = null)
    {
        if (maxFileSizeBytes < 256)
        {
            throw new ArgumentOutOfRangeException(nameof(maxFileSizeBytes), "Max file size must be at least 256 bytes.");
        }

        if (maxArchiveFiles < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(maxArchiveFiles), "Max archive files must be at least 1.");
        }

        if (ringBufferCapacity < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(ringBufferCapacity), "Ring buffer capacity must be at least 1.");
        }

        LogFilePath = string.IsNullOrWhiteSpace(logFilePath) ? GetDefaultLogFilePath() : logFilePath;
        _maxFileSizeBytes = maxFileSizeBytes;
        _maxArchiveFiles = maxArchiveFiles;
        _ringBufferCapacity = ringBufferCapacity;
        _minimumLevel = minimumLevel;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _recentEntries = new Queue<LogEntry>(Math.Min(ringBufferCapacity, 64));

        // [F-10] Never prevent app startup if log path/folder is invalid or unwritable; degrade to memory ring buffer.
        try
        {
            LogFilePath = Path.GetFullPath(LogFilePath);
            var dir = Path.GetDirectoryName(LogFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            OpenActiveStreamLocked();
        }
        catch (Exception ex)
        {
            EnterMemoryFallbackLocked($"File logger unavailable ({LogFilePath}): {ex.Message}");
        }
    }

    public void Trace(string category, string message) => Log(LogLevel.Trace, category, message);

    public void Debug(string category, string message) => Log(LogLevel.Debug, category, message);

    public void Info(string category, string message) => Log(LogLevel.Info, category, message);

    public void Warn(string category, string message, Exception? exception = null) => Log(LogLevel.Warn, category, message, exception);

    public void Error(string category, string message, Exception? exception = null) => Log(LogLevel.Error, category, message, exception);

    public void Critical(string category, string message, Exception? exception = null) => Log(LogLevel.Critical, category, message, exception);

    public void Log(LogLevel level, string category, string message, Exception? exception = null)
    {
        if (level < _minimumLevel)
        {
            return;
        }

        var entry = new LogEntry(
            Timestamp: _timeProvider.GetUtcNow(),
            Level: level,
            ThreadId: Environment.CurrentManagedThreadId,
            Category: string.IsNullOrWhiteSpace(category) ? "General" : category,
            Message: message ?? string.Empty,
            ExceptionDetail: exception?.ToString());

        var lineBytes = _utf8NoBom.GetBytes(entry.FormatLine() + Environment.NewLine);

        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            EnqueueRingBufferLocked(entry);

            if (IsMemoryFallbackMode)
            {
                return;
            }

            // [F-10] Log() must NEVER throw to callers (especially EmergencyFailOpen / crash paths).
            try
            {
                if (_fileStream is null)
                {
                    OpenActiveStreamLocked();
                }

                if (_currentFileLength > 0 && _currentFileLength + lineBytes.Length > _maxFileSizeBytes)
                {
                    RotateFilesLocked();
                }

                _fileStream!.Write(lineBytes, 0, lineBytes.Length);
                _currentFileLength += lineBytes.Length;

                if (level >= LogLevel.Error)
                {
                    _fileStream.Flush(flushToDisk: true);
                }
                else
                {
                    _fileStream.Flush();
                }
            }
            catch (Exception ex)
            {
                EnterMemoryFallbackLocked($"Log write/rotation failed: {ex.Message}");
            }
        }
    }

    public IReadOnlyList<LogEntry> GetRecentEntries(int maxCount = 100)
    {
        if (maxCount <= 0)
        {
            return [];
        }

        lock (_sync)
        {
            var all = _recentEntries.ToArray();
            if (all.Length <= maxCount)
            {
                return all;
            }

            var slice = new LogEntry[maxCount];
            Array.Copy(all, all.Length - maxCount, slice, 0, maxCount);
            return slice;
        }
    }

    public void Flush()
    {
        lock (_sync)
        {
            try
            {
                _fileStream?.Flush(flushToDisk: true);
            }
            catch (Exception ex)
            {
                EnterMemoryFallbackLocked($"Log flush failed: {ex.Message}");
            }
        }
    }

    public string GetArchiveFilePath(int index)
    {
        var dir = Path.GetDirectoryName(LogFilePath) ?? ".";
        var nameWithoutExt = Path.GetFileNameWithoutExtension(LogFilePath);
        var ext = Path.GetExtension(LogFilePath);
        return Path.Combine(dir, $"{nameWithoutExt}.{index}{ext}");
    }

    private void EnqueueRingBufferLocked(LogEntry entry)
    {
        if (_recentEntries.Count >= _ringBufferCapacity)
        {
            _recentEntries.Dequeue();
        }

        _recentEntries.Enqueue(entry);
    }

    private void EnterMemoryFallbackLocked(string reason)
    {
        if (!IsMemoryFallbackMode)
        {
            IsMemoryFallbackMode = true;
            FallbackReason = reason;
            EnqueueRingBufferLocked(new LogEntry(
                Timestamp: _timeProvider.GetUtcNow(),
                Level: LogLevel.Warn,
                ThreadId: Environment.CurrentManagedThreadId,
                Category: "Logger",
                Message: $"Degraded to in-memory ring-buffer logging: {reason}"));
        }

        try
        {
            _fileStream?.Dispose();
        }
        catch
        {
            // Ignore disposal error during fallback transition.
        }

        _fileStream = null;
    }

    private void OpenActiveStreamLocked()
    {
        _fileStream = new FileStream(
            LogFilePath,
            FileMode.Append,
            FileAccess.Write,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 4096,
            useAsync: false);
        _currentFileLength = _fileStream.Length;
    }

    private void RotateFilesLocked()
    {
        try
        {
            _fileStream?.Flush(flushToDisk: true);
            _fileStream?.Dispose();
            _fileStream = null;

            var oldestPath = GetArchiveFilePath(_maxArchiveFiles);
            if (File.Exists(oldestPath))
            {
                File.Delete(oldestPath);
            }

            for (var i = _maxArchiveFiles - 1; i >= 1; i--)
            {
                var src = GetArchiveFilePath(i);
                var dst = GetArchiveFilePath(i + 1);
                if (File.Exists(src))
                {
                    File.Move(src, dst, overwrite: true);
                }
            }

            if (File.Exists(LogFilePath))
            {
                var firstArchive = GetArchiveFilePath(1);
                File.Move(LogFilePath, firstArchive, overwrite: true);
            }
        }
        catch (Exception ex)
        {
            // [F-10] If an archive is locked by an editor/antivirus, continue appending to active file without crashing.
            EnqueueRingBufferLocked(new LogEntry(
                Timestamp: _timeProvider.GetUtcNow(),
                Level: LogLevel.Warn,
                ThreadId: Environment.CurrentManagedThreadId,
                Category: "Logger",
                Message: $"Log rotation skipped due to file lock/error: {ex.Message}"));
        }

        OpenActiveStreamLocked();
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
            try
            {
                _fileStream?.Flush(flushToDisk: true);
            }
            catch
            {
                // Best-effort flush on exit.
            }

            try
            {
                _fileStream?.Dispose();
            }
            catch
            {
                // Best-effort close on exit.
            }

            _fileStream = null;
        }
    }
}
