using System.Text;
using System.Text.Json;
using Ratewall.Core.Alerts;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Core.Export;

public sealed record ConnectionExportRecord(
    string ProcessName,
    int ProcessId,
    string Transport,
    string AppProtocol,
    string IpVersion,
    string State,
    string LocalEndpoint,
    string RemoteEndpoint,
    string GeoIpCode,
    string GeoIpRegion,
    string ReverseDns,
    long? BytesReceived,
    long? BytesSent,
    string Mode);

public sealed record HistoryExportBundle(
    DateTimeOffset ExportedUtc,
    string Period,
    IReadOnlyList<TrafficSample> HourlySeries,
    IReadOnlyList<AppUsageSummary> TopApps,
    IReadOnlyList<TrafficQuota> Quotas);

public sealed record FirewallBackupBundle(
    DateTimeOffset ExportedUtc,
    string ActiveProfile,
    IReadOnlyList<FirewallRule> Rules,
    IReadOnlyList<AppPolicy> AppPolicies);

/// <summary>
/// Exports Ratewall data strictly to local CSV (RFC-4180 + spreadsheet formula-injection guard)
/// or indented JSON files.
/// </summary>
public static class RatewallDataExporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    public static string ConnectionsToCsv(IEnumerable<ConnectionExportRecord> connections)
    {
        ArgumentNullException.ThrowIfNull(connections);
        var sb = new StringBuilder();
        sb.AppendLine("ProcessName,ProcessId,Transport,Protocol,IpVersion,State,LocalEndpoint,RemoteEndpoint,GeoIpCode,GeoIpRegion,ReverseDns,BytesReceived,BytesSent,Mode");
        foreach (var c in connections)
        {
            sb.Append(CsvCell(c.ProcessName)).Append(',')
              .Append(c.ProcessId).Append(',')
              .Append(CsvCell(c.Transport)).Append(',')
              .Append(CsvCell(c.AppProtocol)).Append(',')
              .Append(CsvCell(c.IpVersion)).Append(',')
              .Append(CsvCell(c.State)).Append(',')
              .Append(CsvCell(c.LocalEndpoint)).Append(',')
              .Append(CsvCell(c.RemoteEndpoint)).Append(',')
              .Append(CsvCell(c.GeoIpCode)).Append(',')
              .Append(CsvCell(c.GeoIpRegion)).Append(',')
              .Append(CsvCell(c.ReverseDns)).Append(',')
              .Append(c.BytesReceived?.ToString() ?? string.Empty).Append(',')
              .Append(c.BytesSent?.ToString() ?? string.Empty).Append(',')
              .AppendLine(CsvCell(c.Mode));
        }

        return sb.ToString();
    }

    public static string ConnectionsToJson(IEnumerable<ConnectionExportRecord> connections)
    {
        ArgumentNullException.ThrowIfNull(connections);
        return JsonSerializer.Serialize(connections.ToArray(), JsonOptions);
    }

    public static string HistoryToCsv(IEnumerable<TrafficSample> samples)
    {
        ArgumentNullException.ThrowIfNull(samples);
        var sb = new StringBuilder();
        sb.AppendLine("BucketUtc,AppName,AppPath,RxBytes,TxBytes,TotalBytes");
        foreach (var s in samples)
        {
            sb.Append(CsvCell(s.BucketUtc.ToString("O"))).Append(',')
              .Append(CsvCell(s.AppName)).Append(',')
              .Append(CsvCell(s.AppPath)).Append(',')
              .Append(s.RxBytes).Append(',')
              .Append(s.TxBytes).Append(',')
              .AppendLine((s.RxBytes + s.TxBytes).ToString());
        }

        return sb.ToString();
    }

    public static string HistoryToJson(HistoryExportBundle bundle)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        return JsonSerializer.Serialize(bundle, JsonOptions);
    }

    public static string FirewallRulesToCsv(IEnumerable<FirewallRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var sb = new StringBuilder();
        sb.AppendLine("Id,Name,Enabled,Priority,Action,Direction,Protocol,Scope,AppPath,RemoteCidr,RemotePorts,LocalPorts,Notes,CreatedUtc");
        foreach (var r in rules)
        {
            sb.Append(CsvCell(r.Id)).Append(',')
              .Append(CsvCell(r.Name)).Append(',')
              .Append(r.IsEnabled ? "true" : "false").Append(',')
              .Append(r.Priority).Append(',')
              .Append(CsvCell(r.Action.ToString())).Append(',')
              .Append(CsvCell(r.Direction.ToString())).Append(',')
              .Append(CsvCell(r.Protocol.ToString())).Append(',')
              .Append(CsvCell(r.Scope.ToString())).Append(',')
              .Append(CsvCell(r.AppPath ?? string.Empty)).Append(',')
              .Append(CsvCell(r.RemoteCidr ?? string.Empty)).Append(',')
              .Append(CsvCell(r.RemotePorts ?? string.Empty)).Append(',')
              .Append(CsvCell(r.LocalPorts ?? string.Empty)).Append(',')
              .Append(CsvCell(r.Notes ?? string.Empty)).Append(',')
              .AppendLine(CsvCell(r.CreatedUtc.ToString("O")));
        }

        return sb.ToString();
    }

    public static string FirewallBackupToJson(FirewallBackupBundle bundle)
    {
        ArgumentNullException.ThrowIfNull(bundle);
        return JsonSerializer.Serialize(bundle, JsonOptions);
    }

    public static string AlertsToCsv(IEnumerable<AlertTimelineEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var sb = new StringBuilder();
        sb.AppendLine("Id,TimestampUtc,Severity,Category,Title,Details");
        foreach (var e in entries)
        {
            sb.Append(CsvCell(e.Id)).Append(',')
              .Append(CsvCell(e.TimestampUtc.ToString("O"))).Append(',')
              .Append(CsvCell(e.Severity.ToString())).Append(',')
              .Append(CsvCell(e.Category.ToString())).Append(',')
              .Append(CsvCell(e.Title)).Append(',')
              .AppendLine(CsvCell(e.Details));
        }

        return sb.ToString();
    }

    public static string AlertsToJson(IEnumerable<AlertTimelineEntry> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        return JsonSerializer.Serialize(entries.ToArray(), JsonOptions);
    }

    private static string CsvCell(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return "\"\"";
        }

        // Neutralize spreadsheet formula injection on text cells starting with =, +, -, or @.
        var safe = value;
        if (safe[0] is '=' or '+' or '@' || (safe[0] == '-' && safe.Length > 1 && !char.IsDigit(safe[1])))
        {
            safe = "'" + safe;
        }

        return "\"" + safe.Replace("\"", "\"\"", StringComparison.Ordinal) + "\"";
    }
}
