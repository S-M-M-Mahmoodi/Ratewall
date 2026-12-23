using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Ratewall.Core.Networking;

public sealed record GeoIpInfo(
    string Code,
    string Name,
    string DisplayBadge,
    string Tooltip,
    bool IsPublicInternet);

/// <summary>
/// 100% offline GeoIP catalog using longest-prefix CIDR matching, optional local CSV overrides,
/// and honest IANA RIR regional fallback (never sends IPs over the network and never fabricates exact countries).
/// </summary>
public sealed class OfflineGeoIpCatalog
{
    private static readonly IpCidrPrefix CgnatPrefix = IpCidrPrefix.Parse("100.64.0.0/10");
    private static readonly IpCidrPrefix[] DocumentationPrefixes =
    [
        IpCidrPrefix.Parse("192.0.2.0/24"),
        IpCidrPrefix.Parse("198.51.100.0/24"),
        IpCidrPrefix.Parse("203.0.113.0/24"),
        IpCidrPrefix.Parse("2001:db8::/32")
    ];

    private static readonly (string Cidr, string Code, string Name)[] BuiltInSeeds =
    [
        // Major global Anycast CDNs (honestly labeled ANY instead of pretending single-country)
        ("1.1.1.0/24", "ANY", "Cloudflare Anycast CDN"),
        ("1.0.0.0/24", "ANY", "Cloudflare Anycast CDN"),
        ("104.16.0.0/12", "ANY", "Cloudflare Anycast CDN"),
        ("162.158.0.0/15", "ANY", "Cloudflare Anycast CDN"),
        ("172.64.0.0/13", "ANY", "Cloudflare Anycast CDN"),
        ("108.162.192.0/18", "ANY", "Cloudflare Anycast CDN"),
        ("188.114.96.0/20", "ANY", "Cloudflare Anycast CDN"),
        ("190.93.240.0/20", "ANY", "Cloudflare Anycast CDN"),
        ("2606:4700::/32", "ANY", "Cloudflare Anycast CDN"),
        ("151.101.0.0/16", "ANY", "Fastly Anycast CDN"),
        ("2a04:4e40::/32", "ANY", "Fastly Anycast CDN"),

        // United States (US)
        ("8.8.8.0/24", "US", "United States (Google DNS)"),
        ("8.8.4.0/24", "US", "United States (Google DNS)"),
        ("142.250.0.0/15", "US", "United States (Google)"),
        ("172.217.0.0/16", "US", "United States (Google)"),
        ("2001:4860::/32", "US", "United States (Google)"),
        ("20.0.0.0/10", "US", "United States (Microsoft Azure)"),
        ("13.64.0.0/11", "US", "United States (Microsoft Azure)"),
        ("140.82.112.0/20", "US", "United States (GitHub)"),
        ("185.199.108.0/22", "US", "United States (GitHub)"),
        ("34.0.0.0/9", "US", "United States (Google Cloud)"),
        ("35.184.0.0/13", "US", "United States (Google Cloud)"),
        ("52.0.0.0/11", "US", "United States (AWS)"),
        ("54.144.0.0/12", "US", "United States (AWS)"),
        ("93.184.216.0/24", "US", "United States (Edgecast)"),

        // Germany (DE) & Finland (FI)
        ("88.198.0.0/16", "DE", "Germany (Hetzner)"),
        ("138.201.0.0/16", "DE", "Germany (Hetzner)"),
        ("2a01:4f8::/32", "DE", "Germany (Hetzner)"),
        ("194.25.0.0/16", "DE", "Germany"),
        ("95.216.0.0/16", "FI", "Finland (Hetzner)"),

        // Netherlands (NL)
        ("185.107.56.0/24", "NL", "Netherlands"),
        ("95.211.0.0/16", "NL", "Netherlands (Leaseweb)"),
        ("145.97.0.0/16", "NL", "Netherlands"),
        ("194.109.0.0/16", "NL", "Netherlands"),

        // United Kingdom (GB) & France (FR) & Canada (CA)
        ("212.58.224.0/19", "GB", "United Kingdom"),
        ("195.59.0.0/16", "GB", "United Kingdom"),
        ("51.38.0.0/16", "FR", "France (OVH)"),
        ("51.68.0.0/16", "FR", "France (OVH)"),
        ("2001:41d0::/32", "FR", "France (OVH)"),
        ("142.112.0.0/12", "CA", "Canada"),

        // Singapore (SG) & Japan (JP)
        ("103.21.244.0/22", "SG", "Singapore"),
        ("133.242.0.0/16", "JP", "Japan"),
        ("202.12.0.0/16", "JP", "Japan"),

        // Iran (IR)
        ("5.160.0.0/14", "IR", "Iran"),
        ("2.176.0.0/12", "IR", "Iran"),
        ("78.38.0.0/15", "IR", "Iran"),
        ("91.98.0.0/15", "IR", "Iran"),
        ("151.232.0.0/13", "IR", "Iran"),
        ("188.158.0.0/15", "IR", "Iran"),
        ("2a01:5ec0::/32", "IR", "Iran")
    ];

    private static readonly GeoIpInfo LocalAny = new("ANY", "Unspecified / Any", "LOCAL", "Local unspecified socket address (0.0.0.0 / ::).", false);
    private static readonly GeoIpInfo LocalLoopback = new("LO", "Loopback", "LOCAL", "Local machine loopback address (127.0.0.0/8 or ::1).", false);
    private static readonly GeoIpInfo PrivateLan = new("LAN", "Private LAN / Link-Local", "LAN", "Private local subnet (RFC1918, APIPA, fe80::/10, or ULA).", false);
    private static readonly GeoIpInfo Multicast = new("MC", "Multicast / Broadcast", "MCAST", "Local multicast or broadcast discovery address.", false);
    private static readonly GeoIpInfo Cgnat = new("CGN", "Carrier-Grade NAT", "CGNAT", "Shared carrier-grade NAT address (100.64.0.0/10).", false);
    private static readonly GeoIpInfo Documentation = new("DOC", "Documentation / Test", "TEST-NET", "Reserved RFC documentation/test address range.", false);

    private readonly Lock _tableLock = new();
    private GeoIpEntry[] _entries;
    private readonly ConcurrentDictionary<IPAddress, GeoIpInfo> _cache = new();

    public int CustomEntryCount { get; private set; }
    public int TotalEntryCount => _entries.Length;

    public OfflineGeoIpCatalog()
    {
        var builtIn = new List<GeoIpEntry>(BuiltInSeeds.Length);
        foreach (var (cidr, code, name) in BuiltInSeeds)
        {
            builtIn.Add(new GeoIpEntry(IpCidrPrefix.Parse(cidr), code, name, IsCustom: false));
        }

        _entries = SortLongestPrefixFirst(builtIn);
    }

    public static OfflineGeoIpCatalog CreateWithDefaultLocalCsv()
    {
        var catalog = new OfflineGeoIpCatalog();
        var candidates = new[]
        {
            Path.Combine(AppContext.BaseDirectory, "geoip.csv"),
            Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "Ratewall",
                "geoip",
                "custom_geoip.csv")
        };

        foreach (var path in candidates)
        {
            if (File.Exists(path))
            {
                try
                {
                    catalog.LoadCustomCsvLines(File.ReadLines(path));
                }
                catch
                {
                    // Non-fatal optional override.
                }
            }
        }

        return catalog;
    }

    /// <summary>
    /// Loads optional offline CIDR overrides in CSV format: <c>cidr,code,name</c>.
    /// Lines starting with '#' and malformed rows are skipped safely.
    /// </summary>
    public int LoadCustomCsvLines(IEnumerable<string> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);
        var added = new List<GeoIpEntry>();

        foreach (var raw in lines)
        {
            var line = raw.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#'))
            {
                continue;
            }

            var parts = line.Split(',', 3, StringSplitOptions.TrimEntries);
            if (parts.Length < 2 || !IpCidrPrefix.TryParse(parts[0], out var prefix))
            {
                continue;
            }

            var code = parts[1].ToUpperInvariant();
            if (code.Length is < 2 or > 6)
            {
                continue;
            }

            var name = parts.Length >= 3 && !string.IsNullOrWhiteSpace(parts[2]) ? parts[2] : code;
            added.Add(new GeoIpEntry(prefix, code, name, IsCustom: true));
        }

        if (added.Count == 0)
        {
            return 0;
        }

        lock (_tableLock)
        {
            var merged = new List<GeoIpEntry>(_entries.Length + added.Count);
            merged.AddRange(_entries);
            merged.AddRange(added);
            _entries = SortLongestPrefixFirst(merged);
            CustomEntryCount += added.Count;
            _cache.Clear();
        }

        return added.Count;
    }

    public GeoIpInfo Lookup(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        var normalized = IpCidrPrefix.Normalize(address);

        if (_cache.TryGetValue(normalized, out var cached))
        {
            return cached;
        }

        var info = ResolveCore(normalized);
        if (_cache.Count < 4096)
        {
            _cache[normalized] = info;
        }

        return info;
    }

    private GeoIpInfo ResolveCore(IPAddress ip)
    {
        if (IPAddress.Any.Equals(ip) || IPAddress.IPv6Any.Equals(ip))
        {
            return LocalAny;
        }

        if (SafetyPolicyGuard.IsLoopback(ip))
        {
            return LocalLoopback;
        }

        if (SafetyPolicyGuard.IsMulticastOrBroadcast(ip))
        {
            return Multicast;
        }

        if (CgnatPrefix.Contains(ip))
        {
            return Cgnat;
        }

        for (var i = 0; i < DocumentationPrefixes.Length; i++)
        {
            if (DocumentationPrefixes[i].Contains(ip))
            {
                return Documentation;
            }
        }

        if (SafetyPolicyGuard.IsLanOrLocalAddress(ip))
        {
            return PrivateLan;
        }

        var entries = _entries;
        for (var i = 0; i < entries.Length; i++)
        {
            var entry = entries[i];
            if (entry.Prefix.Contains(ip))
            {
                var badge = entry.Code == "ANY" ? "ANY · CDN" : $"{entry.Code} · {entry.Name}";
                var tooltip = entry.IsCustom
                    ? $"{entry.Name} ({entry.Code}) — Custom offline GeoIP CSV"
                    : $"{entry.Name} ({entry.Code}) — Built-in offline GeoIP database";
                return new GeoIpInfo(entry.Code, entry.Name, badge, tooltip, IsPublicInternet: true);
            }
        }

        return ResolveRirRegionFallback(ip);
    }

    private static GeoIpInfo ResolveRirRegionFallback(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            var firstOctet = ip.GetAddressBytes()[0];
            if (IsRipeIpv4Octet(firstOctet))
            {
                return new GeoIpInfo("EU", "RIPE Region", "EU · RIPE", "Offline RIR fallback (RIPE NCC: Europe / Middle East / Central Asia). Add a local geoip.csv for exact country.", true);
            }

            if (IsApnicIpv4Octet(firstOctet))
            {
                return new GeoIpInfo("AP", "APNIC Region", "AP · APNIC", "Offline RIR fallback (APNIC: Asia-Pacific). Add a local geoip.csv for exact country.", true);
            }

            if (IsLacnicIpv4Octet(firstOctet))
            {
                return new GeoIpInfo("SA", "LACNIC Region", "SA · LACNIC", "Offline RIR fallback (LACNIC: Latin America & Caribbean). Add a local geoip.csv for exact country.", true);
            }

            if (IsAfrinicIpv4Octet(firstOctet))
            {
                return new GeoIpInfo("AF", "AFRINIC Region", "AF · AFRINIC", "Offline RIR fallback (AFRINIC: Africa). Add a local geoip.csv for exact country.", true);
            }

            return new GeoIpInfo("NA", "ARIN Region", "NA · ARIN", "Offline RIR fallback (ARIN: North America / Global). Add a local geoip.csv for exact country.", true);
        }

        var b = ip.GetAddressBytes();
        var top16 = (ushort)((b[0] << 8) | b[1]);
        return (top16 & 0xFFF0) switch
        {
            0x2400 => new GeoIpInfo("AP", "APNIC Region", "AP · APNIC", "Offline IPv6 RIR fallback (APNIC: Asia-Pacific).", true),
            0x2600 => new GeoIpInfo("NA", "ARIN Region", "NA · ARIN", "Offline IPv6 RIR fallback (ARIN: North America).", true),
            0x2800 => new GeoIpInfo("SA", "LACNIC Region", "SA · LACNIC", "Offline IPv6 RIR fallback (LACNIC: Latin America).", true),
            0x2A00 => new GeoIpInfo("EU", "RIPE Region", "EU · RIPE", "Offline IPv6 RIR fallback (RIPE NCC: Europe / Middle East).", true),
            0x2C00 => new GeoIpInfo("AF", "AFRINIC Region", "AF · AFRINIC", "Offline IPv6 RIR fallback (AFRINIC: Africa).", true),
            _ => new GeoIpInfo("GL", "Global IPv6", "GL · IPv6", "Public IPv6 address (no specific country entry in offline catalog).", true)
        };
    }

    private static bool IsRipeIpv4Octet(byte o) =>
        o is 2 or 5 or 31 or 37 or 46 or 62 or 109 or 141 or 145 or 151 or 176 or 178 or 185 or 188 or 193 or 194 or 195 or 212 or 213 or 217 ||
        (o >= 77 && o <= 95);

    private static bool IsApnicIpv4Octet(byte o) =>
        o is 1 or 14 or 27 or 36 or 39 or 42 or 43 or 49 or 101 or 103 or 106 or 133 or 150 or 153 or 163 or 175 or 180 or 182 or 183 or 202 or 203 or 210 or 211 ||
        (o >= 58 && o <= 61) ||
        (o >= 110 && o <= 126) ||
        (o >= 218 && o <= 223);

    private static bool IsLacnicIpv4Octet(byte o) =>
        o is 177 or 179 or 181 or 186 or 187 or 189 or 190 or 191 or 200 or 201;

    private static bool IsAfrinicIpv4Octet(byte o) =>
        o is 41 or 102 or 105 or 154 or 196 or 197;

    private static GeoIpEntry[] SortLongestPrefixFirst(List<GeoIpEntry> entries) =>
        entries
            .OrderByDescending(e => e.IsCustom)
            .ThenByDescending(e => e.Prefix.PrefixLength)
            .ToArray();

    private readonly record struct GeoIpEntry(IpCidrPrefix Prefix, string Code, string Name, bool IsCustom);
}
