namespace Ratewall.Core.Storage.Models;

public enum AppDefaultAction
{
    Default = 0,
    Allow = 1,
    Block = 2
}

public sealed record AppPolicy
{
    public required string AppPath { get; init; }
    public string AppName { get; init; } = string.Empty;
    public AppDefaultAction Action { get; init; } = AppDefaultAction.Default;
    public long DownloadLimitBytesPerSec { get; init; }
    public long UploadLimitBytesPerSec { get; init; }
    public bool IsPriorityUnthrottled { get; init; }
    public bool IsDistractionApp { get; init; }
    public DateTimeOffset UpdatedUtc { get; init; } = DateTimeOffset.UtcNow;
}
