namespace Ratewall.Core.Engine;

public enum EngineOperatingMode
{
    MonitoringOnly = 0,
    DryRun = 1,
    NetshFirewall = 2,
    ActiveFilterAndShaper = 3
}

public static class EngineOperatingModeExtensions
{
    public static string ToDisplayBadge(this EngineOperatingMode mode) => mode switch
    {
        EngineOperatingMode.MonitoringOnly => "MONITORING ONLY",
        EngineOperatingMode.DryRun => "DRY-RUN",
        EngineOperatingMode.NetshFirewall => "WINDOWS FIREWALL",
        EngineOperatingMode.ActiveFilterAndShaper => "ACTIVE FILTER + SHAPER",
        _ => "MONITORING ONLY"
    };
}
