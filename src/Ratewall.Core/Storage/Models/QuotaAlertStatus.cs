namespace Ratewall.Core.Storage.Models;

public enum QuotaAlertLevel
{
    Healthy = 0,
    WarningReached = 1,
    Exceeded = 2
}

public sealed record QuotaAlertStatus(
    TrafficQuota Quota,
    long UsedBytes,
    double PercentUsed,
    QuotaAlertLevel Level,
    DateTimeOffset WindowStartUtc,
    DateTimeOffset WindowEndUtc);
