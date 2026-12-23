namespace Ratewall.Core.Networking;

public sealed record ProxyVpnAdvisory(
    bool IsProxyOrVpn,
    string DetectedKind,
    string Explanation);

public static class ProxyVpnAwareness
{
    private static readonly (string Token, string Label)[] KnownProcessPatterns =
    [
        ("v2rayn", "v2rayN Local Proxy"),
        ("v2ray", "v2ray Core Proxy"),
        ("xray", "Xray Core Proxy"),
        ("clash-verge", "Clash Verge Proxy"),
        ("clash", "Clash Proxy"),
        ("mihomo", "Mihomo (Clash Meta) Proxy"),
        ("sing-box", "sing-box Proxy / TUN"),
        ("nekobox", "NekoBox Proxy"),
        ("nekoray", "NekoRay Proxy"),
        ("hiddify", "Hiddify Proxy / TUN"),
        ("wireguard", "WireGuard VPN / TUN"),
        ("openvpn", "OpenVPN Tunnel"),
        ("windscribe", "Windscribe VPN")
    ];

    private static readonly (string Token, string Label)[] KnownTunAdapterHints =
    [
        ("wintun", "Wintun Virtual TUN"),
        ("sing-tun", "sing-box TUN"),
        ("mihomo", "Mihomo TUN"),
        ("clash", "Clash TUN"),
        ("wireguard", "WireGuard Tunnel"),
        ("tap-windows", "OpenVPN TAP Adapter"),
        ("windscribe", "Windscribe VPN"),
        ("ikev2", "IKEv2 VPN Tunnel")
    ];

    public static ProxyVpnAdvisory AssessProcess(string? appNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(appNameOrPath))
        {
            return new ProxyVpnAdvisory(false, string.Empty, string.Empty);
        }

        var lower = Path.GetFileNameWithoutExtension(appNameOrPath).ToLowerInvariant();
        foreach (var (token, label) in KnownProcessPatterns)
        {
            if (lower.Contains(token, StringComparison.Ordinal))
            {
                return new ProxyVpnAdvisory(
                    IsProxyOrVpn: true,
                    DetectedKind: label,
                    Explanation:
                    $"Windows attributes proxied/TUN traffic to '{label}' instead of the original browser or app. Blocking or throttling this executable affects every app routed through it.");
            }
        }

        return new ProxyVpnAdvisory(false, string.Empty, string.Empty);
    }

    public static ProxyVpnAdvisory AssessNetworkAdapter(string? adapterNameOrDescription)
    {
        if (string.IsNullOrWhiteSpace(adapterNameOrDescription))
        {
            return new ProxyVpnAdvisory(false, string.Empty, string.Empty);
        }

        var lower = adapterNameOrDescription.ToLowerInvariant();
        foreach (var (token, label) in KnownTunAdapterHints)
        {
            if (lower.Contains(token, StringComparison.Ordinal))
            {
                return new ProxyVpnAdvisory(
                    IsProxyOrVpn: true,
                    DetectedKind: label,
                    Explanation:
                    $"Virtual tunnel interface '{label}' detected. Per-app traffic routed into this tunnel may appear under the VPN/proxy client executable.");
            }
        }

        return new ProxyVpnAdvisory(false, string.Empty, string.Empty);
    }
}
