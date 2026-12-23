namespace Ratewall.Core.Alerts;

public enum AlertSeverity
{
    Info = 0,
    Warning = 1,
    Critical = 2
}

public enum AlertCategory
{
    System = 0,
    ModeChange = 1,
    Firewall = 2,
    AskQueue = 3,
    Quota = 4,
    HostsAndDns = 5,
    FailOpen = 6
}

public sealed record AlertTimelineEntry(
    string Id,
    DateTimeOffset TimestampUtc,
    AlertSeverity Severity,
    AlertCategory Category,
    string Title,
    string Details);
