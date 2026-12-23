namespace Ratewall.Core.Storage.Models;

public sealed record AppUsageSummary(
    string AppPath,
    string AppName,
    long RxBytes,
    long TxBytes)
{
    public long TotalBytes => RxBytes + TxBytes;
}
