namespace Ratewall.Core.Shaping;

public static class SpeedLimitPresets
{
    public const long Unlimited = 0;
    public const long Kb100 = 100 * 1024;
    public const long Kb500 = 500 * 1024;
    public const long Mb1 = 1 * 1024 * 1024;
    public const long Mb5 = 5 * 1024 * 1024;

    public static readonly IReadOnlyList<(string Label, long BytesPerSecond)> Presets =
    [
        ("Unlimited", Unlimited),
        ("100 KB/s", Kb100),
        ("500 KB/s", Kb500),
        ("1 MB/s", Mb1),
        ("5 MB/s", Mb5)
    ];

    public static long ValidateCustomLimit(long bytesPerSecond)
    {
        if (bytesPerSecond < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(bytesPerSecond), "Speed limit cannot be negative.");
        }

        return bytesPerSecond;
    }

    public static string FormatBytesPerSecond(long bytesPerSecond)
    {
        if (bytesPerSecond <= 0)
        {
            return "Unlimited";
        }

        return FormatPositiveRate(bytesPerSecond);
    }

    public static string FormatLiveRate(long bytesPerSecond)
    {
        if (bytesPerSecond <= 0)
        {
            return "0 B/s";
        }

        return FormatPositiveRate(bytesPerSecond);
    }

    private static string FormatPositiveRate(long bytesPerSecond)
    {
        if (bytesPerSecond >= 1024L * 1024 * 1024)
        {
            return $"{bytesPerSecond / (1024.0 * 1024 * 1024):0.##} GB/s";
        }

        if (bytesPerSecond >= 1024L * 1024)
        {
            return $"{bytesPerSecond / (1024.0 * 1024):0.##} MB/s";
        }

        if (bytesPerSecond >= 1024L)
        {
            return $"{bytesPerSecond / 1024.0:0.##} KB/s";
        }

        return $"{bytesPerSecond} B/s";
    }
}
