namespace Ratewall.Core.Logging;

public interface IRatewallLogger
{
    string LogFilePath { get; }

    void Log(LogLevel level, string category, string message, Exception? exception = null);

    void Trace(string category, string message) => Log(LogLevel.Trace, category, message);

    void Debug(string category, string message) => Log(LogLevel.Debug, category, message);

    void Info(string category, string message) => Log(LogLevel.Info, category, message);

    void Warn(string category, string message, Exception? exception = null) => Log(LogLevel.Warn, category, message, exception);

    void Error(string category, string message, Exception? exception = null) => Log(LogLevel.Error, category, message, exception);

    void Critical(string category, string message, Exception? exception = null) => Log(LogLevel.Critical, category, message, exception);

    IReadOnlyList<LogEntry> GetRecentEntries(int maxCount = 100);

    void Flush();
}
