using System.Net;

namespace Ratewall.Core.Networking;

public sealed record CdnBlockRisk(
    bool IsSharedCdnOrCritical,
    string ProviderName,
    string WarningMessage)
{
    public static readonly CdnBlockRisk Low = new(false, string.Empty, string.Empty);
}

public sealed class CdnWarningCatalog
{
    private static readonly (IpCidrPrefix Prefix, string Provider)[] KnownCdnPrefixes =
    [
        // Cloudflare IPv4
        (IpCidrPrefix.Parse("1.1.1.0/24"), "Cloudflare"),
        (IpCidrPrefix.Parse("1.0.0.0/24"), "Cloudflare"),
        (IpCidrPrefix.Parse("104.16.0.0/12"), "Cloudflare"),
        (IpCidrPrefix.Parse("172.64.0.0/13"), "Cloudflare"),
        (IpCidrPrefix.Parse("162.158.0.0/15"), "Cloudflare"),
        (IpCidrPrefix.Parse("108.162.192.0/18"), "Cloudflare"),
        (IpCidrPrefix.Parse("188.114.96.0/20"), "Cloudflare"),
        (IpCidrPrefix.Parse("190.93.240.0/20"), "Cloudflare"),
        // Cloudflare IPv6
        (IpCidrPrefix.Parse("2606:4700::/32"), "Cloudflare"),
        (IpCidrPrefix.Parse("2803:f800::/32"), "Cloudflare"),
        (IpCidrPrefix.Parse("2400:cb00::/32"), "Cloudflare"),
        // Fastly
        (IpCidrPrefix.Parse("151.101.0.0/16"), "Fastly"),
        (IpCidrPrefix.Parse("146.75.0.0/16"), "Fastly"),
        (IpCidrPrefix.Parse("2a04:4e40::/32"), "Fastly"),
        (IpCidrPrefix.Parse("2a04:4e42::/32"), "Fastly"),
        // Akamai
        (IpCidrPrefix.Parse("23.0.0.0/12"), "Akamai"),
        (IpCidrPrefix.Parse("104.64.0.0/10"), "Akamai"),
        (IpCidrPrefix.Parse("2600:1400::/24"), "Akamai"),
        // Google / GStatic / DNS
        (IpCidrPrefix.Parse("8.8.8.0/24"), "Google"),
        (IpCidrPrefix.Parse("8.8.4.0/24"), "Google"),
        (IpCidrPrefix.Parse("142.250.0.0/15"), "Google"),
        (IpCidrPrefix.Parse("172.217.0.0/16"), "Google"),
        (IpCidrPrefix.Parse("2001:4860:4860::/48"), "Google"),
        (IpCidrPrefix.Parse("2607:f8b0::/32"), "Google"),
        // Amazon CloudFront
        (IpCidrPrefix.Parse("13.32.0.0/15"), "Amazon CloudFront"),
        (IpCidrPrefix.Parse("13.224.0.0/14"), "Amazon CloudFront"),
        (IpCidrPrefix.Parse("52.84.0.0/15"), "Amazon CloudFront"),
        (IpCidrPrefix.Parse("54.230.0.0/16"), "Amazon CloudFront"),
        (IpCidrPrefix.Parse("99.84.0.0/16"), "Amazon CloudFront")
    ];

    private static readonly (string Suffix, string Provider)[] KnownHostnameSuffixes =
    [
        (".cloudflare.com", "Cloudflare"),
        (".cloudflare.net", "Cloudflare"),
        (".cloudfront.net", "Amazon CloudFront"),
        (".fastly.net", "Fastly"),
        (".akamaitechnologies.com", "Akamai"),
        (".akamaiedge.net", "Akamai"),
        (".1e100.net", "Google"),
        (".azureedge.net", "Microsoft Azure CDN")
    ];

    public static CdnBlockRisk AssessIpBlockRisk(IPAddress address, string? reverseDns = null)
    {
        ArgumentNullException.ThrowIfNull(address);
        var normalized = IpCidrPrefix.Normalize(address);

        foreach (var (prefix, provider) in KnownCdnPrefixes)
        {
            if (prefix.Contains(normalized))
            {
                return BuildWarning(normalized, provider);
            }
        }

        if (!string.IsNullOrWhiteSpace(reverseDns))
        {
            var host = reverseDns.Trim().TrimEnd('.').ToLowerInvariant();
            foreach (var (suffix, provider) in KnownHostnameSuffixes)
            {
                if (host.EndsWith(suffix, StringComparison.Ordinal))
                {
                    return BuildWarning(normalized, provider);
                }
            }
        }

        return CdnBlockRisk.Low;
    }

    private static CdnBlockRisk BuildWarning(IPAddress ip, string provider) =>
        new(
            IsSharedCdnOrCritical: true,
            ProviderName: provider,
            WarningMessage:
            $"IP {ip} belongs to {provider} shared infrastructure. Blocking this IP may unintentionally break dozens of unrelated websites and services. Consider blocking the specific app instead.");
}
