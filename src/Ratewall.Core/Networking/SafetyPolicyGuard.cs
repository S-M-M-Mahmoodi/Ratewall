using System.Net;
using Ratewall.Core.Storage;

namespace Ratewall.Core.Networking;

public enum ExemptionReason
{
    None = 0,
    SelfProcess = 1,
    Loopback = 2,
    CriticalDhcp = 3,
    CriticalIcmpV6 = 4,
    LocalMulticastOrBroadcast = 5,
    LocalProxyPort = 6,
    PrivateLan = 7,
    ProtectedDns = 8,
    CriticalIcmpV4Pmtud = 9
}

public sealed record SafetyExemptionResult(bool IsExempt, ExemptionReason Reason, string Description)
{
    public static readonly SafetyExemptionResult NotExempt = new(false, ExemptionReason.None, string.Empty);
}

public sealed class SafetyPolicyGuard
{
    public static readonly IpCidrPrefix[] LoopbackPrefixes =
    [
        IpCidrPrefix.Parse("127.0.0.0/8"),
        IpCidrPrefix.Parse("::1/128")
    ];

    public static readonly IpCidrPrefix[] LanPrefixes =
    [
        IpCidrPrefix.Parse("10.0.0.0/8"),
        IpCidrPrefix.Parse("172.16.0.0/12"),
        IpCidrPrefix.Parse("192.168.0.0/16"),
        IpCidrPrefix.Parse("169.254.0.0/16"),
        IpCidrPrefix.Parse("fe80::/10"),
        IpCidrPrefix.Parse("fc00::/7")
    ];

    public static readonly IpCidrPrefix[] MulticastAndBroadcastPrefixes =
    [
        IpCidrPrefix.Parse("224.0.0.0/4"),
        IpCidrPrefix.Parse("ff00::/8"),
        IpCidrPrefix.Parse("255.255.255.255/32")
    ];

    public SafetyOptions Options { get; }

    public SafetyPolicyGuard(SafetyOptions? options = null)
    {
        Options = options ?? new SafetyOptions();
    }

    public SafetyExemptionResult Evaluate(PacketFlowMetadata packet, bool isStrictOrPanicMode = false)
    {
        ArgumentNullException.ThrowIfNull(packet);

        // 1. Self-protection: Ratewall must never block or throttle itself.
        if (IsSelfProcess(packet))
        {
            return new SafetyExemptionResult(true, ExemptionReason.SelfProcess, "Ratewall self-protection.");
        }

        // 2. Critical base protocols (exempt even in Strict and Panic modes).
        if (IsCriticalDhcp(packet))
        {
            return new SafetyExemptionResult(true, ExemptionReason.CriticalDhcp, "DHCPv4/DHCPv6 lease protocol.");
        }

        if (packet.IpProtocol == 58)
        {
            return new SafetyExemptionResult(true, ExemptionReason.CriticalIcmpV6, "ICMPv6 neighbor/router discovery and PMTU.");
        }

        // [S-01] Preserve ICMPv4 Type 3 (Destination Unreachable / Code 4 Fragmentation Needed) for IPv4 Path MTU Discovery.
        if (packet.IpProtocol == 1 && packet.IcmpType == 3)
        {
            return new SafetyExemptionResult(true, ExemptionReason.CriticalIcmpV4Pmtud, "ICMPv4 Destination Unreachable / PMTUD.");
        }

        var remoteIp = IpCidrPrefix.Normalize(packet.RemoteAddress);
        var localIp = IpCidrPrefix.Normalize(packet.LocalAddress);

        // 3. Protected local proxy ports STRICTLY on loopback (never Internet or LAN destinations).
        if (Options.ProtectLocalProxyPorts &&
            MatchesAny(remoteIp, LoopbackPrefixes) &&
            (MatchesAny(localIp, LoopbackPrefixes) || IPAddress.Any.Equals(localIp) || IPAddress.IPv6Any.Equals(localIp)) &&
            (Options.ProtectedLocalProxyPorts.Contains(packet.RemotePort) ||
             Options.ProtectedLocalProxyPorts.Contains(packet.LocalPort)))
        {
            return new SafetyExemptionResult(true, ExemptionReason.LocalProxyPort, "Protected local proxy loopback port.");
        }

        // 4. Loopback (always exempt).
        if (MatchesAny(remoteIp, LoopbackPrefixes))
        {
            return new SafetyExemptionResult(true, ExemptionReason.Loopback, "Loopback address (127.0.0.0/8 or ::1).");
        }

        // 5. Local multicast & broadcast (mDNS, SSDP, LAN discovery).
        if (MatchesAny(remoteIp, MulticastAndBroadcastPrefixes))
        {
            return new SafetyExemptionResult(true, ExemptionReason.LocalMulticastOrBroadcast, "Local multicast/broadcast discovery traffic.");
        }

        // 6. Optional LAN exemption.
        if (Options.ExemptLanTraffic && MatchesAny(remoteIp, LanPrefixes))
        {
            return new SafetyExemptionResult(true, ExemptionReason.PrivateLan, "Private LAN/link-local subnet.");
        }

        // 7. Optional DNS preservation during Strict / Panic mode.
        if (isStrictOrPanicMode && Options.KeepDnsInStrictAndPanic && IsDnsPacket(packet))
        {
            return new SafetyExemptionResult(true, ExemptionReason.ProtectedDns, "DNS resolution preserved in Strict/Panic mode.");
        }

        return SafetyExemptionResult.NotExempt;
    }

    public static bool IsLoopback(IPAddress address) => MatchesAny(IpCidrPrefix.Normalize(address), LoopbackPrefixes);

    public static bool IsMulticastOrBroadcast(IPAddress address) =>
        MatchesAny(IpCidrPrefix.Normalize(address), MulticastAndBroadcastPrefixes);

    public static bool IsLanOrLocalAddress(IPAddress address)
    {
        var normalized = IpCidrPrefix.Normalize(address);
        return MatchesAny(normalized, LoopbackPrefixes) ||
               MatchesAny(normalized, LanPrefixes) ||
               MatchesAny(normalized, MulticastAndBroadcastPrefixes);
    }

    public static bool IsDnsPacket(PacketFlowMetadata packet, bool includeDot = true)
    {
        if (packet.IpProtocol is not (6 or 17))
        {
            return false;
        }

        if (packet.RemotePort == 53 || packet.LocalPort == 53)
        {
            return true;
        }

        return includeDot && packet.IpProtocol == 6 && (packet.RemotePort == 853 || packet.LocalPort == 853);
    }

    private bool IsDnsPacket(PacketFlowMetadata packet) => IsDnsPacket(packet, Options.IncludeDnsOverTls);

    private bool IsSelfProcess(PacketFlowMetadata packet)
    {
        if (Options.SelfProcessId > 0 && packet.ProcessId == Options.SelfProcessId)
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(Options.SelfExecutablePath) &&
            !string.IsNullOrWhiteSpace(packet.AppPath))
        {
            return string.Equals(
                SqliteTrafficStore.NormalizeAppPath(packet.AppPath),
                SqliteTrafficStore.NormalizeAppPath(Options.SelfExecutablePath),
                StringComparison.Ordinal);
        }

        return false;
    }

    private static bool IsCriticalDhcp(PacketFlowMetadata packet)
    {
        if (packet.IpProtocol != 17) // UDP
        {
            return false;
        }

        var isDhcpV4 = (packet.LocalPort == 68 && packet.RemotePort == 67) ||
                       (packet.LocalPort == 67 && packet.RemotePort == 68);
        var isDhcpV6 = (packet.LocalPort == 546 && packet.RemotePort == 547) ||
                       (packet.LocalPort == 547 && packet.RemotePort == 546);
        return isDhcpV4 || isDhcpV6;
    }

    private static bool MatchesAny(IPAddress ip, IpCidrPrefix[] prefixes)
    {
        for (var i = 0; i < prefixes.Length; i++)
        {
            if (prefixes[i].Contains(ip))
            {
                return true;
            }
        }

        return false;
    }
}
