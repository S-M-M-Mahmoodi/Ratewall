namespace Ratewall.Core.Logging;

public sealed record LogEntry(
    DateTimeOffset Timestamp,
    LogLevel Level,
    int ThreadId,
    string Category,
    string Message,
    string? ExceptionDetail = null)
{
    public string FormatLine()
    {
        var ts = Timestamp.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ");
        var level = Level.ToString().ToUpperInvariant().PadRight(8);
        var baseLine = $"{ts} [{level}] [T{ThreadId:D3}] [{Category}] {Message}";
        return string.IsNullOrEmpty(ExceptionDetail)
            ? baseLine
            : $"{baseLine}{Environment.NewLine}{ExceptionDetail}";
    }
}
