using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Text;

namespace Ratewall.Platform.Windows.Diagnostics;

public sealed record HostsDnsIntegritySnapshot(
    bool IsInitialBaseline,
    bool HasChanges,
    bool HostsChanged,
    bool DnsChanged,
    bool HostsFileAccessible,
    string HostsSha256Short,
    int ActiveHostsEntryCount,
    int ActiveDnsAdapterCount,
    string SummaryText,
    IReadOnlyList<string> ChangeDetails);

/// <summary>
/// Strictly read-only watcher that computes SHA-256 + parsed mapping diffs for the Windows hosts file
/// and per-adapter DNS server addresses. Never modifies hosts or network settings.
/// </summary>
public sealed class HostsAndDnsChangeMonitor
{
    private const int MaxReportedDiffLines = 8;

    private readonly string _hostsFilePath;
    private readonly Func<IReadOnlyDictionary<string, IReadOnlyList<string>>> _dnsSnapshotProvider;
    private readonly Lock _sync = new();

    private bool _hasBaseline;
    private string _lastHostsHash = string.Empty;
    private Dictionary<string, string> _lastHostsEntries = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, string> _lastDnsByAdapter = new(StringComparer.OrdinalIgnoreCase);

    public string HostsFilePath => _hostsFilePath;

    public HostsAndDnsChangeMonitor(
        string? hostsFilePath = null,
        Func<IReadOnlyDictionary<string, IReadOnlyList<string>>>? dnsSnapshotProvider = null)
    {
        _hostsFilePath = string.IsNullOrWhiteSpace(hostsFilePath)
            ? Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts")
            : hostsFilePath;
        _dnsSnapshotProvider = dnsSnapshotProvider ?? ReadSystemDnsServers;
    }

    public HostsDnsIntegritySnapshot CheckSnapshot()
    {
        var (accessible, hashShort, hostsEntries) = ReadHostsFileReadOnly(_hostsFilePath);
        var dnsRaw = _dnsSnapshotProvider();
        var dnsNormalized = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var (adapter, servers) in dnsRaw)
        {
            var joined = string.Join(", ", servers.Where(s => !string.IsNullOrWhiteSpace(s)).OrderBy(s => s, StringComparer.OrdinalIgnoreCase));
            if (!string.IsNullOrEmpty(joined))
            {
                dnsNormalized[adapter] = joined;
            }
        }

        lock (_sync)
        {
            if (!_hasBaseline)
            {
                _hasBaseline = true;
                _lastHostsHash = hashShort;
                _lastHostsEntries = hostsEntries;
                _lastDnsByAdapter = dnsNormalized;

                var baselineSummary = accessible
                    ? $"Baseline locked — hosts SHA-256: {hashShort} ({hostsEntries.Count} active entries) · {dnsNormalized.Count} DNS-configured adapter(s)."
                    : $"Baseline locked — hosts file inaccessible · {dnsNormalized.Count} DNS-configured adapter(s).";

                return new HostsDnsIntegritySnapshot(
                    IsInitialBaseline: true,
                    HasChanges: false,
                    HostsChanged: false,
                    DnsChanged: false,
                    HostsFileAccessible: accessible,
                    HostsSha256Short: hashShort,
                    ActiveHostsEntryCount: hostsEntries.Count,
                    ActiveDnsAdapterCount: dnsNormalized.Count,
                    SummaryText: baselineSummary,
                    ChangeDetails: []);
            }

            var diffs = new List<string>();
            var totalDeltas = 0;

            var hostsChanged = accessible && !string.Equals(_lastHostsHash, hashShort, StringComparison.Ordinal);
            if (hostsChanged)
            {
                foreach (var (host, ip) in hostsEntries)
                {
                    if (!_lastHostsEntries.TryGetValue(host, out var oldIp))
                    {
                        totalDeltas++;
                        if (diffs.Count < MaxReportedDiffLines)
                        {
                            diffs.Add($"hosts added: {host} -> {ip}");
                        }
                    }
                    else if (!string.Equals(oldIp, ip, StringComparison.OrdinalIgnoreCase))
                    {
                        totalDeltas++;
                        if (diffs.Count < MaxReportedDiffLines)
                        {
                            diffs.Add($"hosts changed: {host} ({oldIp} -> {ip})");
                        }
                    }
                }

                foreach (var (host, oldIp) in _lastHostsEntries)
                {
                    if (!hostsEntries.ContainsKey(host))
                    {
                        totalDeltas++;
                        if (diffs.Count < MaxReportedDiffLines)
                        {
                            diffs.Add($"hosts removed: {host} (was {oldIp})");
                        }
                    }
                }

                if (totalDeltas == 0)
                {
                    diffs.Add($"hosts content changed (comments/formatting; SHA-256 {hashShort})");
                }
            }

            var dnsChanged = false;
            foreach (var (adapter, servers) in dnsNormalized)
            {
                if (!_lastDnsByAdapter.TryGetValue(adapter, out var oldServers))
                {
                    dnsChanged = true;
                    totalDeltas++;
                    if (diffs.Count < MaxReportedDiffLines)
                    {
                        diffs.Add($"DNS added on '{adapter}': [{servers}]");
                    }
                }
                else if (!string.Equals(oldServers, servers, StringComparison.OrdinalIgnoreCase))
                {
                    dnsChanged = true;
                    totalDeltas++;
                    if (diffs.Count < MaxReportedDiffLines)
                    {
                        diffs.Add($"DNS changed on '{adapter}': [{oldServers}] -> [{servers}]");
                    }
                }
            }

            foreach (var (adapter, oldServers) in _lastDnsByAdapter)
            {
                if (!dnsNormalized.ContainsKey(adapter))
                {
                    dnsChanged = true;
                    totalDeltas++;
                    if (diffs.Count < MaxReportedDiffLines)
                    {
                        diffs.Add($"DNS removed on '{adapter}' (was [{oldServers}])");
                    }
                }
            }

            if (totalDeltas > MaxReportedDiffLines)
            {
                diffs.Add($"... and {totalDeltas - MaxReportedDiffLines} more change(s).");
            }

            _lastHostsHash = hashShort;
            _lastHostsEntries = hostsEntries;
            _lastDnsByAdapter = dnsNormalized;

            var hasChanges = hostsChanged || dnsChanged;
            var summary = hasChanges
                ? $"Change detected! hosts={(hostsChanged ? "MODIFIED" : "unchanged")} ({hashShort}, {hostsEntries.Count} entries) · DNS={(dnsChanged ? "MODIFIED" : "unchanged")} ({dnsNormalized.Count} adapter(s))."
                : $"Clean — no changes since baseline. hosts SHA-256: {hashShort} ({hostsEntries.Count} entries) · {dnsNormalized.Count} DNS-configured adapter(s).";

            return new HostsDnsIntegritySnapshot(
                IsInitialBaseline: false,
                HasChanges: hasChanges,
                HostsChanged: hostsChanged,
                DnsChanged: dnsChanged,
                HostsFileAccessible: accessible,
                HostsSha256Short: hashShort,
                ActiveHostsEntryCount: hostsEntries.Count,
                ActiveDnsAdapterCount: dnsNormalized.Count,
                SummaryText: summary,
                ChangeDetails: diffs);
        }
    }

    private static (bool Accessible, string Sha256Short, Dictionary<string, string> Entries) ReadHostsFileReadOnly(string path)
    {
        var entries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            if (!File.Exists(path))
            {
                return (true, "MISSING", entries);
            }

            byte[] bytes;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                using var ms = new MemoryStream();
                fs.CopyTo(ms);
                bytes = ms.ToArray();
            }

            var hashHex = Convert.ToHexString(SHA256.HashData(bytes))[..12];
            var text = Encoding.UTF8.GetString(bytes);
            foreach (var rawLine in text.Split('\n'))
            {
                var line = rawLine;
                var hashIdx = line.IndexOf('#');
                if (hashIdx >= 0)
                {
                    line = line[..hashIdx];
                }

                line = line.Trim();
                if (string.IsNullOrEmpty(line))
                {
                    continue;
                }

                var tokens = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                if (tokens.Length < 2)
                {
                    continue;
                }

                var ip = tokens[0];
                for (var i = 1; i < tokens.Length; i++)
                {
                    entries[tokens[i]] = ip;
                }
            }

            return (true, hashHex, entries);
        }
        catch
        {
            return (false, "UNREADABLE", entries);
        }
    }

    private static IReadOnlyDictionary<string, IReadOnlyList<string>> ReadSystemDnsServers()
    {
        var map = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                var dns = nic.GetIPProperties().DnsAddresses;
                if (dns.Count == 0)
                {
                    continue;
                }

                map[nic.Name] = dns.Select(d => d.ToString()).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            }
        }
        catch
        {
            // Non-fatal fallback.
        }

        return map;
    }
}
