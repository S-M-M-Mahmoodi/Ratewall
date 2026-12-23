namespace Ratewall.Core.Networking;

public sealed class SafetyOptions
{
    public static readonly int[] DefaultProtectedLocalProxyPorts =
        [1080, 10808, 10809, 2080, 2081, 7890, 7891, 9090];

    public int SelfProcessId { get; set; } = Environment.ProcessId;
    public string? SelfExecutablePath { get; set; } = Environment.ProcessPath;

    /// <summary>Exempt RFC1918, link-local, and IPv6 ULA/link-local LAN subnets.</summary>
    public bool ExemptLanTraffic { get; set; } = true;

    /// <summary>Preserve DNS (port 53 and optional 853) even in Strict and Panic modes.</summary>
    public bool KeepDnsInStrictAndPanic { get; set; } = true;

    /// <summary>Include DNS-over-TLS (port 853) when DNS preservation is enabled.</summary>
    public bool IncludeDnsOverTls { get; set; } = true;

    /// <summary>Keep loopback traffic targeting known local proxy ports protected.</summary>
    public bool ProtectLocalProxyPorts { get; set; } = true;

    public HashSet<int> ProtectedLocalProxyPorts { get; } = [.. DefaultProtectedLocalProxyPorts];
}
