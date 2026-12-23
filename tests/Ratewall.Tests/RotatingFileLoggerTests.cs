using Ratewall.Core.Logging;

namespace Ratewall.Tests;

public sealed class RotatingFileLoggerTests : IDisposable
{
    private readonly string _tempDir;

    public RotatingFileLoggerTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"Ratewall_LogTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    [Fact]
    public void LogsAndRotatesAcrossArchives()
    {
        var logPath = Path.Combine(_tempDir, "ratewall.log");
        var clock = new ManualTimeProvider();

        using (var logger = new RotatingFileLogger(
                   logFilePath: logPath,
                   maxFileSizeBytes: 512,
                   maxArchiveFiles: 3,
                   ringBufferCapacity: 20,
                   timeProvider: clock))
        {
            for (var i = 0; i < 40; i++)
            {
                logger.Info("Test", $"Entry #{i:D2}: {new string('x', 60)}");
            }

            Assert.True(File.Exists(logPath));
            Assert.True(File.Exists(logger.GetArchiveFilePath(1)));
            Assert.True(File.Exists(logger.GetArchiveFilePath(2)));
            Assert.True(File.Exists(logger.GetArchiveFilePath(3)));
            Assert.False(File.Exists(logger.GetArchiveFilePath(4)));

            var recent = logger.GetRecentEntries(5);
            Assert.Equal(5, recent.Count);
            Assert.Contains("Entry #39", recent[^1].Message);
        }
    }

    [Fact]
    public void ConcurrentWritesFromMultipleThreadsDoNotLoseEntries()
    {
        var logPath = Path.Combine(_tempDir, "concurrent.log");
        using var logger = new RotatingFileLogger(
            logFilePath: logPath,
            maxFileSizeBytes: 1024 * 1024,
            maxArchiveFiles: 2,
            ringBufferCapacity: 500);

        const int threads = 8;
        const int perThread = 50;

        Parallel.For(0, threads, t =>
        {
            for (var i = 0; i < perThread; i++)
            {
                logger.Info("Worker", $"T{t}-M{i}");
            }
        });

        logger.Flush();
        var content = ReadAllTextShared(logPath);
        var lineCount = content.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries).Length;
        Assert.Equal(threads * perThread, lineCount);
    }

    [Fact]
    public void UnhandledExceptionGuardRecordsDispatcherAndBackgroundExceptions()
    {
        var logPath = Path.Combine(_tempDir, "exceptions.log");
        using var logger = new RotatingFileLogger(logFilePath: logPath);
        using var guard = new UnhandledExceptionGuard(logger);
        guard.Attach();

        guard.RecordUiDispatcherException(new InvalidOperationException("Simulated UI boom"));
        guard.RecordBackgroundException(new TimeoutException("Simulated background stall"), "PacketLoop");

        var content = ReadAllTextShared(logPath);
        Assert.Contains("CRITICAL", content);
        Assert.Contains("Simulated UI boom", content);
        Assert.Contains("Simulated background stall", content);
    }

    internal static string ReadAllTextShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var sr = new StreamReader(fs);
        return sr.ReadToEnd();
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
