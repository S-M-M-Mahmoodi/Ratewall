using System.Net;
using Ratewall.Core.Networking;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Tests;

public sealed class NetworkingAndSafetyGuardTests
{
    [Fact]
    public void IpCidrPrefixMatchesIpv4Ipv6AndNormalizesIpv4MappedIpv6()
    {
        var lanV4 = IpCidrPrefix.Parse("192.168.0.0/16");
        Assert.True(lanV4.Contains(IPAddress.Parse("192.168.10.25")));
        Assert.False(lanV4.Contains(IPAddress.Parse("104.16.132.229")));

        // IPv4-mapped IPv6 socket address must match IPv4 CIDR to prevent bypass/leak!
        Assert.True(lanV4.Contains(IPAddress.Parse("::ffff:192.168.1.5")));

        var ulaV6 = IpCidrPrefix.Parse("fc00::/7");
        Assert.True(ulaV6.Contains(IPAddress.Parse("fd12:3456:789a::1")));
        Assert.False(ulaV6.Contains(IPAddress.Parse("2606:4700::6810:84e5")));
    }

    [Fact]
    public void SafetyGuardProtectsSelfDhcpIcmpV6LoopbackMulticastLanAndProxyPorts()
    {
        var guard = new SafetyPolicyGuard(new SafetyOptions
        {
            SelfProcessId = 777,
            SelfExecutablePath = @"C:\Apps\Ratewall\Ratewall.exe",
            ExemptLanTraffic = true,
            KeepDnsInStrictAndPanic = true
        });

        // Self-protection by PID
        var selfResult = guard.Evaluate(Flow(777, @"C:\Other.exe", "8.8.8.8", 443, 6), isStrictOrPanicMode: true);
        Assert.True(selfResult.IsExempt);
        Assert.Equal(ExemptionReason.SelfProcess, selfResult.Reason);

        // DHCPv4 & DHCPv6 survive Strict/Panic
        var dhcpV4 = guard.Evaluate(Flow(4, "svchost.exe", "255.255.255.255", 67, 17, localPort: 68), isStrictOrPanicMode: true);
        Assert.True(dhcpV4.IsExempt);
        Assert.Equal(ExemptionReason.CriticalDhcp, dhcpV4.Reason);

        var dhcpV6 = guard.Evaluate(Flow(4, "svchost.exe", "ff02::1:2", 547, 17, localIp: "fe80::1", localPort: 546), isStrictOrPanicMode: true);
        Assert.True(dhcpV6.IsExempt);
        Assert.Equal(ExemptionReason.CriticalDhcp, dhcpV6.Reason);

        // ICMPv6 survives Strict/Panic
        var icmpV6 = guard.Evaluate(Flow(4, "System", "ff02::1", 0, 58, localIp: "fe80::1"), isStrictOrPanicMode: true);
        Assert.True(icmpV6.IsExempt);
        Assert.Equal(ExemptionReason.CriticalIcmpV6, icmpV6.Reason);

        // Local proxy port (v2rayN 10808) protected
        var proxyFlow = guard.Evaluate(Flow(1234, "browser.exe", "127.0.0.1", 10808, 6, localIp: "127.0.0.1", localPort: 50000), isStrictOrPanicMode: true);
        Assert.True(proxyFlow.IsExempt);
        Assert.Equal(ExemptionReason.LocalProxyPort, proxyFlow.Reason);

        // Multicast mDNS & Broadcast
        var mdns = guard.Evaluate(Flow(4, "svchost.exe", "224.0.0.251", 5353, 17), isStrictOrPanicMode: true);
        Assert.True(mdns.IsExempt);
        Assert.Equal(ExemptionReason.LocalMulticastOrBroadcast, mdns.Reason);

        // LAN IPv4 & IPv6 link-local
        Assert.True(guard.Evaluate(Flow(100, "app.exe", "10.0.0.12", 8080, 6), true).IsExempt);
        Assert.True(guard.Evaluate(Flow(100, "app.exe", "fe80::abcd", 445, 6), true).IsExempt);

        // DNS toggle in Strict/Panic
        Assert.True(guard.Evaluate(Flow(100, "app.exe", "1.1.1.1", 53, 17), isStrictOrPanicMode: true).IsExempt);
        guard.Options.KeepDnsInStrictAndPanic = false;
        Assert.False(guard.Evaluate(Flow(100, "app.exe", "1.1.1.1", 53, 17), isStrictOrPanicMode: true).IsExempt);
    }

    [Fact]
    public void ProxyVpnAwarenessAndCdnWarningWorkOffline()
    {
        var v2ray = ProxyVpnAwareness.AssessProcess(@"C:\Tools\v2rayN\v2rayN.exe");
        Assert.True(v2ray.IsProxyOrVpn);
        Assert.Contains("proxy", v2ray.Explanation, StringComparison.OrdinalIgnoreCase);

        var tun = ProxyVpnAwareness.AssessNetworkAdapter("Wintun Userspace Tunnel");
        Assert.True(tun.IsProxyOrVpn);

        var normalApp = ProxyVpnAwareness.AssessProcess(@"C:\Windows\System32\notepad.exe");
        Assert.False(normalApp.IsProxyOrVpn);

        var cfV4 = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("104.16.132.229"));
        Assert.True(cfV4.IsSharedCdnOrCritical);
        Assert.Equal("Cloudflare", cfV4.ProviderName);

        var cfV6 = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("2606:4700::6810:84e5"));
        Assert.True(cfV6.IsSharedCdnOrCritical);
        Assert.Equal("Cloudflare", cfV6.ProviderName);

        var rdns = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("203.0.113.10"), "server-1.cloudfront.net");
        Assert.True(rdns.IsSharedCdnOrCritical);
        Assert.Equal("Amazon CloudFront", rdns.ProviderName);

        var privateIp = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("192.168.1.1"));
        Assert.False(privateIp.IsSharedCdnOrCritical);
    }

    private static PacketFlowMetadata Flow(
        int pid,
        string appPath,
        string remoteIp,
        int remotePort,
        int protocol,
        string localIp = "192.168.1.50",
        int localPort = 51000) =>
        new()
        {
            ProcessId = pid,
            AppPath = appPath,
            AppName = Path.GetFileNameWithoutExtension(appPath),
            Direction = TrafficDirection.Outbound,
            IpProtocol = protocol,
            LocalAddress = IPAddress.Parse(localIp),
            LocalPort = localPort,
            RemoteAddress = IPAddress.Parse(remoteIp),
            RemotePort = remotePort,
            PayloadBytes = 100
        };
}
