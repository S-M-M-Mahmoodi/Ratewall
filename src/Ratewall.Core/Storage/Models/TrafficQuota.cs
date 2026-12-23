namespace Ratewall.Core.Storage.Models;

public enum QuotaPeriod
{
    Daily = 0,
    Weekly = 1,
    Monthly = 2
}

public sealed record TrafficQuota
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public string Name { get; init; } = string.Empty;
    public string? AppPath { get; init; }
    public QuotaPeriod Period { get; init; } = QuotaPeriod.Monthly;
    public long LimitBytes { get; init; }
    public double WarningThresholdPercent { get; init; } = 80.0;
    public bool IsEnabled { get; init; } = true;
    public bool AutoBlockOnExceeded { get; init; }
}
