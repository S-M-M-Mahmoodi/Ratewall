using System.Runtime.InteropServices;
using Ratewall.Core.Alerts;
using Ratewall.Core.Logging;
using Ratewall.Core.Storage.Models;
using static Ratewall.Core.Storage.WinSqliteInterop;

namespace Ratewall.Core.Storage;

/// <summary>
/// [V3-01] Carries the raw SQLite result code alongside the diagnostic message so corruption detection
/// checks numeric SQLite codes (SQLITE_CORRUPT=11, SQLITE_NOTADB=26, SQLITE_FORMAT=24) instead of relying
/// solely on English error-message strings.
/// </summary>
public sealed class SqliteInteropException : InvalidOperationException
{
    public int SqliteErrorCode { get; }
    public int PrimaryErrorCode => SqliteErrorCode & 0xFF;
    public bool IsQuickCheckFailure { get; }

    public SqliteInteropException(int sqliteErrorCode, string message, bool isQuickCheckFailure = false)
        : base(message)
    {
        SqliteErrorCode = sqliteErrorCode;
        IsQuickCheckFailure = isQuickCheckFailure;
    }
}

public sealed class SqliteTrafficStore : IDisposable
{
    public const int CurrentSchemaVersion = 4;

    private readonly Lock _sync = new();
    private readonly IRatewallLogger? _logger;
    private SafeSqliteDbHandle? _dbHandle;
    private bool _disposed;

    public string DatabasePath { get; }
    public bool RecoveredFromCorruption { get; private set; }
    public string? CorruptBackupPath { get; private set; }
    public int SchemaVersion { get; private set; }

    public bool IsDisposed
    {
        get
        {
            lock (_sync)
            {
                return _disposed;
            }
        }
    }

    public static string GetDefaultDatabasePath()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(localAppData, "Ratewall", "data", "ratewall.db");
    }

    public SqliteTrafficStore(string? databasePath = null, IRatewallLogger? logger = null)
    {
        _logger = logger;
        var isMemory = string.Equals(databasePath?.Trim(), ":memory:", StringComparison.Ordinal);
        DatabasePath = isMemory
            ? ":memory:"
            : string.IsNullOrWhiteSpace(databasePath)
                ? GetDefaultDatabasePath()
                : Path.GetFullPath(databasePath);

        if (!isMemory)
        {
            var dir = Path.GetDirectoryName(DatabasePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
        }

        OpenAndInitialize();
    }

    public static string NormalizeAppPath(string appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath))
        {
            return "unknown";
        }

        return appPath.Trim().Replace('/', '\\').ToLowerInvariant();
    }

    public string GetJournalMode()
    {
        lock (_sync)
        {
            ThrowIfDisposed();
            using var stmt = Prepare("PRAGMA journal_mode;");
            return sqlite3_step(stmt) == SQLITE_ROW
                ? ReadColumnString(stmt, 0) ?? string.Empty
                : string.Empty;
        }
    }

    public void RecordTrafficDelta(
        DateTimeOffset timestampUtc,
        string appPath,
        string appName,
        long rxBytes,
        long txBytes)
    {
        if (rxBytes < 0 || txBytes < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(rxBytes), "Traffic byte deltas cannot be negative.");
        }

        if (rxBytes == 0 && txBytes == 0)
        {
            return;
        }

        var bucketUnixHour = ToUtcHourBucket(timestampUtc);
        var normalizedPath = NormalizeAppPath(appPath);
        var effectiveName = string.IsNullOrWhiteSpace(appName) ? Path.GetFileName(appPath) : appName.Trim();

        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                INSERT INTO traffic_hourly (bucket_unix_hour, app_path, app_name, rx_bytes, tx_bytes)
                VALUES (?1, ?2, ?3, ?4, ?5)
                ON CONFLICT(bucket_unix_hour, app_path) DO UPDATE SET
                    rx_bytes = rx_bytes + excluded.rx_bytes,
                    tx_bytes = tx_bytes + excluded.tx_bytes,
                    app_name = excluded.app_name;
                """;

            using var stmt = Prepare(sql);
            CheckOk(sqlite3_bind_int64(stmt, 1, bucketUnixHour));
            BindNullableText(stmt, 2, normalizedPath);
            BindNullableText(stmt, 3, effectiveName);
            CheckOk(sqlite3_bind_int64(stmt, 4, rxBytes));
            CheckOk(sqlite3_bind_int64(stmt, 5, txBytes));
            StepDone(stmt);
        }
    }

    public IReadOnlyList<TrafficSample> GetHourlySeries(
        DateTimeOffset fromUtc,
        DateTimeOffset toUtc,
        string? appPath = null)
    {
        var fromBucket = ToUtcHourBucket(fromUtc);
        var toBucket = ToUtcHourBucket(toUtc);
        var results = new List<TrafficSample>();

        lock (_sync)
        {
            ThrowIfDisposed();
            var hasFilter = !string.IsNullOrWhiteSpace(appPath);
            var sql = hasFilter
                ? """
                  SELECT bucket_unix_hour, app_path, app_name, rx_bytes, tx_bytes
                  FROM traffic_hourly
                  WHERE bucket_unix_hour >= ?1 AND bucket_unix_hour <= ?2 AND app_path = ?3
                  ORDER BY bucket_unix_hour ASC;
                  """
                : """
                  SELECT bucket_unix_hour, app_path, app_name, rx_bytes, tx_bytes
                  FROM traffic_hourly
                  WHERE bucket_unix_hour >= ?1 AND bucket_unix_hour <= ?2
                  ORDER BY bucket_unix_hour ASC, app_path ASC;
                  """;

            using var stmt = Prepare(sql);
            CheckOk(sqlite3_bind_int64(stmt, 1, fromBucket));
            CheckOk(sqlite3_bind_int64(stmt, 2, toBucket));
            if (hasFilter)
            {
                BindNullableText(stmt, 3, NormalizeAppPath(appPath!));
            }

            while (sqlite3_step(stmt) == SQLITE_ROW)
            {
                var bucket = DateTimeOffset.FromUnixTimeSeconds(sqlite3_column_int64(stmt, 0));
                var path = ReadColumnString(stmt, 1) ?? string.Empty;
                var name = ReadColumnString(stmt, 2) ?? string.Empty;
                var rx = sqlite3_column_int64(stmt, 3);
                var tx = sqlite3_column_int64(stmt, 4);
                results.Add(new TrafficSample(bucket, path, name, rx, tx));
            }
        }

        return results;
    }

    public IReadOnlyList<AppUsageSummary> GetTopApps(
        DateTimeOffset fromUtc,
        DateTimeOffset toUtc,
        int limit = 50)
    {
        if (limit <= 0)
        {
            return [];
        }

        var fromBucket = ToUtcHourBucket(fromUtc);
        var toBucket = ToUtcHourBucket(toUtc);
        var results = new List<AppUsageSummary>();

        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                SELECT app_path, MAX(app_name) AS app_name, SUM(rx_bytes) AS rx_sum, SUM(tx_bytes) AS tx_sum
                FROM traffic_hourly
                WHERE bucket_unix_hour >= ?1 AND bucket_unix_hour <= ?2
                GROUP BY app_path
                ORDER BY (SUM(rx_bytes) + SUM(tx_bytes)) DESC
                LIMIT ?3;
                """;

            using var stmt = Prepare(sql);
            CheckOk(sqlite3_bind_int64(stmt, 1, fromBucket));
            CheckOk(sqlite3_bind_int64(stmt, 2, toBucket));
            CheckOk(sqlite3_bind_int(stmt, 3, limit));

            while (sqlite3_step(stmt) == SQLITE_ROW)
            {
                results.Add(new AppUsageSummary(
                    AppPath: ReadColumnString(stmt, 0) ?? string.Empty,
                    AppName: ReadColumnString(stmt, 1) ?? string.Empty,
                    RxBytes: sqlite3_column_int64(stmt, 2),
                    TxBytes: sqlite3_column_int64(stmt, 3)));
            }
        }

        return results;
    }

    public void UpsertFirewallRule(FirewallRule rule)
    {
        ArgumentNullException.ThrowIfNull(rule);

        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                INSERT INTO firewall_rules (
                    id, name, is_enabled, priority, action, direction, protocol, scope,
                    app_path, remote_cidr, remote_ports, local_ports, notes, created_unix
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    is_enabled = excluded.is_enabled,
                    priority = excluded.priority,
                    action = excluded.action,
                    direction = excluded.direction,
                    protocol = excluded.protocol,
                    scope = excluded.scope,
                    app_path = excluded.app_path,
                    remote_cidr = excluded.remote_cidr,
                    remote_ports = excluded.remote_ports,
                    local_ports = excluded.local_ports,
                    notes = excluded.notes;
                """;

            using var stmt = Prepare(sql);
            BindNullableText(stmt, 1, rule.Id);
            BindNullableText(stmt, 2, rule.Name);
            CheckOk(sqlite3_bind_int(stmt, 3, rule.IsEnabled ? 1 : 0));
            CheckOk(sqlite3_bind_int(stmt, 4, rule.Priority));
            CheckOk(sqlite3_bind_int(stmt, 5, (int)rule.Action));
            CheckOk(sqlite3_bind_int(stmt, 6, (int)rule.Direction));
            CheckOk(sqlite3_bind_int(stmt, 7, (int)rule.Protocol));
            CheckOk(sqlite3_bind_int(stmt, 8, (int)rule.Scope));
            BindNullableText(stmt, 9, rule.AppPath is null ? null : NormalizeAppPath(rule.AppPath));
            BindNullableText(stmt, 10, rule.RemoteCidr);
            BindNullableText(stmt, 11, rule.RemotePorts);
            BindNullableText(stmt, 12, rule.LocalPorts);
            BindNullableText(stmt, 13, rule.Notes);
            CheckOk(sqlite3_bind_int64(stmt, 14, rule.CreatedUtc.ToUnixTimeSeconds()));
            StepDone(stmt);
        }
    }

    public IReadOnlyList<FirewallRule> GetFirewallRules()
    {
        var results = new List<FirewallRule>();
        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                SELECT id, name, is_enabled, priority, action, direction, protocol, scope,
                       app_path, remote_cidr, remote_ports, local_ports, notes, created_unix
                FROM firewall_rules
                ORDER BY priority ASC, created_unix ASC;
                """;

            using var stmt = Prepare(sql);
            while (sqlite3_step(stmt) == SQLITE_ROW)
            {
                results.Add(new FirewallRule
                {
                    Id = ReadColumnString(stmt, 0) ?? string.Empty,
                    Name = ReadColumnString(stmt, 1) ?? string.Empty,
                    IsEnabled = sqlite3_column_int(stmt, 2) != 0,
                    Priority = sqlite3_column_int(stmt, 3),
                    Action = ParseDefinedEnum(sqlite3_column_int(stmt, 4), RuleAction.Block, "firewall_rules.action"),
                    Direction = ParseDefinedEnum(sqlite3_column_int(stmt, 5), TrafficDirection.Outbound, "firewall_rules.direction"),
                    Protocol = ParseDefinedEnum(sqlite3_column_int(stmt, 6), RuleProtocol.Any, "firewall_rules.protocol"),
                    Scope = ParseDefinedEnum(sqlite3_column_int(stmt, 7), NetworkScope.Any, "firewall_rules.scope"),
                    AppPath = ReadColumnString(stmt, 8),
                    RemoteCidr = ReadColumnString(stmt, 9),
                    RemotePorts = ReadColumnString(stmt, 10),
                    LocalPorts = ReadColumnString(stmt, 11),
                    Notes = ReadColumnString(stmt, 12),
                    CreatedUtc = DateTimeOffset.FromUnixTimeSeconds(sqlite3_column_int64(stmt, 13))
                });
            }
        }

        return results;
    }

    public bool DeleteFirewallRule(string id)
    {
        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = "DELETE FROM firewall_rules WHERE id = ?1;";
            using var stmt = Prepare(sql);
            BindNullableText(stmt, 1, id);
            StepDone(stmt);
            return true;
        }
    }

    public void UpsertAppPolicy(AppPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var normalized = NormalizeAppPath(policy.AppPath);

        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                INSERT INTO app_policies (
                    app_path, app_name, action, dl_limit_bps, ul_limit_bps,
                    is_priority, is_distraction, updated_unix
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                ON CONFLICT(app_path) DO UPDATE SET
                    app_name = excluded.app_name,
                    action = excluded.action,
                    dl_limit_bps = excluded.dl_limit_bps,
                    ul_limit_bps = excluded.ul_limit_bps,
                    is_priority = excluded.is_priority,
                    is_distraction = excluded.is_distraction,
                    updated_unix = excluded.updated_unix;
                """;

            using var stmt = Prepare(sql);
            BindNullableText(stmt, 1, normalized);
            BindNullableText(stmt, 2, policy.AppName);
            CheckOk(sqlite3_bind_int(stmt, 3, (int)policy.Action));
            CheckOk(sqlite3_bind_int64(stmt, 4, Math.Max(0, policy.DownloadLimitBytesPerSec)));
            CheckOk(sqlite3_bind_int64(stmt, 5, Math.Max(0, policy.UploadLimitBytesPerSec)));
            CheckOk(sqlite3_bind_int(stmt, 6, policy.IsPriorityUnthrottled ? 1 : 0));
            CheckOk(sqlite3_bind_int(stmt, 7, policy.IsDistractionApp ? 1 : 0));
            CheckOk(sqlite3_bind_int64(stmt, 8, policy.UpdatedUtc.ToUnixTimeSeconds()));
            StepDone(stmt);
        }
    }

    public AppPolicy? GetAppPolicy(string appPath)
    {
        var normalized = NormalizeAppPath(appPath);
        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                SELECT app_path, app_name, action, dl_limit_bps, ul_limit_bps,
                       is_priority, is_distraction, updated_unix
                FROM app_policies
                WHERE app_path = ?1;
                """;

            using var stmt = Prepare(sql);
            BindNullableText(stmt, 1, normalized);
            return sqlite3_step(stmt) == SQLITE_ROW ? ReadAppPolicy(stmt) : null;
        }
    }

    public void ClearAllAppPolicies()
    {
        lock (_sync)
        {
            ThrowIfDisposed();
            Exec("DELETE FROM app_policies;");
        }
    }

    public IReadOnlyList<AppPolicy> GetAllAppPolicies()
    {
        var results = new List<AppPolicy>();
        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                SELECT app_path, app_name, action, dl_limit_bps, ul_limit_bps,
                       is_priority, is_distraction, updated_unix
                FROM app_policies
                ORDER BY app_name ASC, app_path ASC;
                """;

            using var stmt = Prepare(sql);
            while (sqlite3_step(stmt) == SQLITE_ROW)
            {
                results.Add(ReadAppPolicy(stmt));
            }
        }

        return results;
    }

    public void UpsertQuota(TrafficQuota quota)
    {
        ArgumentNullException.ThrowIfNull(quota);
        if (quota.LimitBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(quota), "Quota limit bytes must be greater than zero.");
        }

        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                INSERT INTO quotas (id, name, app_path, period, limit_bytes, warning_pct, is_enabled, auto_block_on_exceeded)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    app_path = excluded.app_path,
                    period = excluded.period,
                    limit_bytes = excluded.limit_bytes,
                    warning_pct = excluded.warning_pct,
                    is_enabled = excluded.is_enabled,
                    auto_block_on_exceeded = excluded.auto_block_on_exceeded;
                """;

            using var stmt = Prepare(sql);
            BindNullableText(stmt, 1, quota.Id);
            BindNullableText(stmt, 2, quota.Name);
            BindNullableText(stmt, 3, quota.AppPath is null ? null : NormalizeAppPath(quota.AppPath));
            CheckOk(sqlite3_bind_int(stmt, 4, (int)quota.Period));
            CheckOk(sqlite3_bind_int64(stmt, 5, quota.LimitBytes));
            CheckOk(sqlite3_bind_double(stmt, 6, quota.WarningThresholdPercent));
            CheckOk(sqlite3_bind_int(stmt, 7, quota.IsEnabled ? 1 : 0));
            CheckOk(sqlite3_bind_int(stmt, 8, quota.AutoBlockOnExceeded ? 1 : 0));
            StepDone(stmt);
        }
    }

    public IReadOnlyList<TrafficQuota> GetQuotas()
    {
        var results = new List<TrafficQuota>();
        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                SELECT id, name, app_path, period, limit_bytes, warning_pct, is_enabled, auto_block_on_exceeded
                FROM quotas
                ORDER BY name ASC;
                """;

            using var stmt = Prepare(sql);
            while (sqlite3_step(stmt) == SQLITE_ROW)
            {
                results.Add(new TrafficQuota
                {
                    Id = ReadColumnString(stmt, 0) ?? string.Empty,
                    Name = ReadColumnString(stmt, 1) ?? string.Empty,
                    AppPath = ReadColumnString(stmt, 2),
                    Period = ParseDefinedEnum(sqlite3_column_int(stmt, 3), QuotaPeriod.Monthly, "quotas.period"),
                    LimitBytes = sqlite3_column_int64(stmt, 4),
                    WarningThresholdPercent = sqlite3_column_double(stmt, 5),
                    IsEnabled = sqlite3_column_int(stmt, 6) != 0,
                    AutoBlockOnExceeded = sqlite3_column_int(stmt, 7) != 0
                });
            }
        }

        return results;
    }

    public bool DeleteQuota(string id)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return false;
        }

        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = "DELETE FROM quotas WHERE id = ?1;";
            using var stmt = Prepare(sql);
            BindNullableText(stmt, 1, id);
            StepDone(stmt);
            return true;
        }
    }

    public void SetQuotaEnabled(string id, bool isEnabled)
    {
        if (string.IsNullOrWhiteSpace(id))
        {
            return;
        }

        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = "UPDATE quotas SET is_enabled = ?2 WHERE id = ?1;";
            using var stmt = Prepare(sql);
            BindNullableText(stmt, 1, id);
            CheckOk(sqlite3_bind_int(stmt, 2, isEnabled ? 1 : 0));
            StepDone(stmt);
        }
    }

    public IReadOnlyList<QuotaAlertStatus> EvaluateQuotas(DateTimeOffset nowUtc, bool includeDisabled = false)
    {
        var quotas = GetQuotas();
        var statuses = new List<QuotaAlertStatus>(quotas.Count);

        foreach (var quota in quotas)
        {
            if (!quota.IsEnabled && !includeDisabled)
            {
                continue;
            }

            var (windowStart, windowEnd) = GetQuotaWindow(nowUtc.ToUniversalTime(), quota.Period);
            var usedBytes = QueryTotalBytes(windowStart, windowEnd, quota.AppPath);
            var pct = quota.LimitBytes > 0 ? usedBytes * 100.0 / quota.LimitBytes : 0.0;

            var level = pct >= 100.0
                ? QuotaAlertLevel.Exceeded
                : pct >= quota.WarningThresholdPercent
                    ? QuotaAlertLevel.WarningReached
                    : QuotaAlertLevel.Healthy;

            statuses.Add(new QuotaAlertStatus(quota, usedBytes, pct, level, windowStart, windowEnd));
        }

        return statuses;
    }

    public void PurgeHistoryOlderThan(DateTimeOffset cutoffUtc)
    {
        var cutoffBucket = ToUtcHourBucket(cutoffUtc);
        var cutoffMs = cutoffUtc.ToUnixTimeMilliseconds();
        lock (_sync)
        {
            ThrowIfDisposed();
            using (var stmt = Prepare("DELETE FROM traffic_hourly WHERE bucket_unix_hour < ?1;"))
            {
                CheckOk(sqlite3_bind_int64(stmt, 1, cutoffBucket));
                StepDone(stmt);
            }

            using (var alertStmt = Prepare("DELETE FROM alert_timeline WHERE timestamp_unix_ms < ?1;"))
            {
                CheckOk(sqlite3_bind_int64(alertStmt, 1, cutoffMs));
                StepDone(alertStmt);
            }
        }
    }

    public void AppendAlertTimelineEntry(AlertTimelineEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                INSERT OR REPLACE INTO alert_timeline (id, timestamp_unix_ms, severity, category, title, details)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6);
                """;
            using var stmt = Prepare(sql);
            BindNullableText(stmt, 1, string.IsNullOrWhiteSpace(entry.Id) ? Guid.NewGuid().ToString("N") : entry.Id);
            CheckOk(sqlite3_bind_int64(stmt, 2, entry.TimestampUtc.ToUnixTimeMilliseconds()));
            CheckOk(sqlite3_bind_int(stmt, 3, (int)entry.Severity));
            CheckOk(sqlite3_bind_int(stmt, 4, (int)entry.Category));
            BindNullableText(stmt, 5, entry.Title);
            BindNullableText(stmt, 6, entry.Details);
            StepDone(stmt);
        }
    }

    public IReadOnlyList<AlertTimelineEntry> GetAlertTimelineEntries(int limit = 250)
    {
        var effectiveLimit = Math.Clamp(limit, 1, 2000);
        var results = new List<AlertTimelineEntry>();
        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                SELECT id, timestamp_unix_ms, severity, category, title, details
                FROM alert_timeline
                ORDER BY timestamp_unix_ms DESC
                LIMIT ?1;
                """;
            using var stmt = Prepare(sql);
            CheckOk(sqlite3_bind_int(stmt, 1, effectiveLimit));
            while (sqlite3_step(stmt) == SQLITE_ROW)
            {
                results.Add(new AlertTimelineEntry(
                    Id: ReadColumnString(stmt, 0) ?? string.Empty,
                    TimestampUtc: DateTimeOffset.FromUnixTimeMilliseconds(sqlite3_column_int64(stmt, 1)),
                    Severity: ParseDefinedEnum(sqlite3_column_int(stmt, 2), AlertSeverity.Info, "alert_timeline.severity"),
                    Category: ParseDefinedEnum(sqlite3_column_int(stmt, 3), AlertCategory.System, "alert_timeline.category"),
                    Title: ReadColumnString(stmt, 4) ?? string.Empty,
                    Details: ReadColumnString(stmt, 5) ?? string.Empty));
            }
        }

        return results;
    }

    public void ClearAlertTimeline()
    {
        lock (_sync)
        {
            ThrowIfDisposed();
            Exec("DELETE FROM alert_timeline;");
        }
    }

    public void SetSettingJson(string key, string jsonValue)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        ArgumentNullException.ThrowIfNull(jsonValue);

        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = """
                INSERT INTO app_settings (key, value_json) VALUES (?1, ?2)
                ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json;
                """;

            using var stmt = Prepare(sql);
            BindNullableText(stmt, 1, key);
            BindNullableText(stmt, 2, jsonValue);
            StepDone(stmt);
        }
    }

    public string? GetSettingJson(string key)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(key);
        lock (_sync)
        {
            ThrowIfDisposed();
            const string sql = "SELECT value_json FROM app_settings WHERE key = ?1;";
            using var stmt = Prepare(sql);
            BindNullableText(stmt, 1, key);
            return sqlite3_step(stmt) == SQLITE_ROW ? ReadColumnString(stmt, 0) : null;
        }
    }

    private long QueryTotalBytes(DateTimeOffset fromUtc, DateTimeOffset toUtc, string? appPath)
    {
        var fromBucket = ToUtcHourBucket(fromUtc);
        var toBucket = ToUtcHourBucket(toUtc);

        lock (_sync)
        {
            ThrowIfDisposed();
            var hasFilter = !string.IsNullOrWhiteSpace(appPath);
            var sql = hasFilter
                ? "SELECT COALESCE(SUM(rx_bytes + tx_bytes), 0) FROM traffic_hourly WHERE bucket_unix_hour >= ?1 AND bucket_unix_hour <= ?2 AND app_path = ?3;"
                : "SELECT COALESCE(SUM(rx_bytes + tx_bytes), 0) FROM traffic_hourly WHERE bucket_unix_hour >= ?1 AND bucket_unix_hour <= ?2;";

            using var stmt = Prepare(sql);
            CheckOk(sqlite3_bind_int64(stmt, 1, fromBucket));
            CheckOk(sqlite3_bind_int64(stmt, 2, toBucket));
            if (hasFilter)
            {
                BindNullableText(stmt, 3, NormalizeAppPath(appPath!));
            }

            return sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int64(stmt, 0) : 0L;
        }
    }

    private static (DateTimeOffset Start, DateTimeOffset End) GetQuotaWindow(DateTimeOffset nowUtc, QuotaPeriod period)
    {
        return period switch
        {
            QuotaPeriod.Daily => (
                new DateTimeOffset(nowUtc.Year, nowUtc.Month, nowUtc.Day, 0, 0, 0, TimeSpan.Zero),
                nowUtc),
            QuotaPeriod.Weekly => (
                new DateTimeOffset(nowUtc.Year, nowUtc.Month, nowUtc.Day, 0, 0, 0, TimeSpan.Zero)
                    .AddDays(-(((int)nowUtc.DayOfWeek + 6) % 7)),
                nowUtc),
            QuotaPeriod.Monthly => (
                new DateTimeOffset(nowUtc.Year, nowUtc.Month, 1, 0, 0, 0, TimeSpan.Zero),
                nowUtc),
            _ => (nowUtc.AddDays(-1), nowUtc)
        };
    }

    private static long ToUtcHourBucket(DateTimeOffset timestampUtc)
    {
        var unixSeconds = timestampUtc.ToUnixTimeSeconds();
        return unixSeconds - (unixSeconds >= 0 ? unixSeconds % 3600 : (3600 + (unixSeconds % 3600)) % 3600);
    }

    private AppPolicy ReadAppPolicy(SafeSqliteStmtHandle stmt)
    {
        return new AppPolicy
        {
            AppPath = ReadColumnString(stmt, 0) ?? string.Empty,
            AppName = ReadColumnString(stmt, 1) ?? string.Empty,
            Action = ParseDefinedEnum(sqlite3_column_int(stmt, 2), AppDefaultAction.Default, "app_policies.action"),
            DownloadLimitBytesPerSec = sqlite3_column_int64(stmt, 3),
            UploadLimitBytesPerSec = sqlite3_column_int64(stmt, 4),
            IsPriorityUnthrottled = sqlite3_column_int(stmt, 5) != 0,
            IsDistractionApp = sqlite3_column_int(stmt, 6) != 0,
            UpdatedUtc = DateTimeOffset.FromUnixTimeSeconds(sqlite3_column_int64(stmt, 7))
        };
    }

    /// <summary>
    /// [V6-03] Defensively validates integer enum columns read from SQLite so corrupted or unknown future values
    /// fall back to safe defaults instead of propagating undefined enum values into UI or policy logic.
    /// </summary>
    private TEnum ParseDefinedEnum<TEnum>(int rawValue, TEnum fallback, string columnName)
        where TEnum : struct, Enum
    {
        var candidate = (TEnum)(object)rawValue;
        if (Enum.IsDefined(candidate))
        {
            return candidate;
        }

        _logger?.Warn(
            "SQLite",
            $"Undefined enum value {rawValue} read from '{columnName}' for {typeof(TEnum).Name}; falling back to '{fallback}'.");
        return fallback;
    }

    private void OpenAndInitialize()
    {
        // [S-03] Verify inbox winsqlite3.dll availability with a clear diagnostic message.
        EnsureWinSqliteAvailable();

        var isMemory = string.Equals(DatabasePath, ":memory:", StringComparison.Ordinal);
        try
        {
            OpenRawHandleAndInitializeSchema(verifyIntegrity: !isMemory);
        }
        catch (Exception ex) when (!isMemory && IsLikelyCorruptionOrSchemaError(ex))
        {
            // [S-14] Recover gracefully from corrupt DB file (e.g., power loss mid-write) by backing it up and recreating.
            CloseHandleQuietly();
            var backupPath = QuarantineCorruptDatabaseFiles(DatabasePath);
            RecoveredFromCorruption = true;
            CorruptBackupPath = backupPath;
            _logger?.Error(
                "SQLite",
                $"Detected corrupt SQLite database '{DatabasePath}' ({ex.Message}). Moved corrupt file to '{backupPath}' and recreating a clean store.",
                ex);

            OpenRawHandleAndInitializeSchema(verifyIntegrity: false);
        }
    }

    private void OpenRawHandleAndInitializeSchema(bool verifyIntegrity)
    {
        var pathBytes = ToNullTerminatedUtf8(DatabasePath);
        var flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
        var rc = sqlite3_open_v2(pathBytes, out var rawDb, flags, nint.Zero);
        if (rc != SQLITE_OK)
        {
            var err = ReadErrorMessage(rawDb);
            if (rawDb != nint.Zero)
            {
                sqlite3_close_v2(rawDb);
            }

            throw new SqliteInteropException(rc, $"Failed to open SQLite database '{DatabasePath}': ({rc}) {err}");
        }

        _dbHandle = new SafeSqliteDbHandle(rawDb);
        sqlite3_busy_timeout(_dbHandle, 5000);

        if (verifyIntegrity)
        {
            using var checkStmt = Prepare("PRAGMA quick_check(1);");
            var checkResult = sqlite3_step(checkStmt) == SQLITE_ROW
                ? ReadColumnString(checkStmt, 0)
                : null;
            if (!string.Equals(checkResult, "ok", StringComparison.OrdinalIgnoreCase))
            {
                throw new SqliteInteropException(
                    SQLITE_CORRUPT,
                    $"SQLite quick_check failed: '{checkResult ?? "unknown"}'",
                    isQuickCheckFailure: true);
            }
        }

        Exec("PRAGMA journal_mode=WAL;");
        Exec("PRAGMA synchronous=NORMAL;");
        Exec("PRAGMA foreign_keys=ON;");

        RunStepwiseMigrations();

        _logger?.Info(
            "SQLite",
            $"Initialized SQLite store at '{DatabasePath}' (journal_mode={GetJournalMode()}, schema=v{SchemaVersion}).");
    }

    /// <summary>
    /// [S-13] Stepwise, idempotent SQLite schema migration runner.
    /// </summary>
    private void RunStepwiseMigrations()
    {
        Exec("""
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_unix INTEGER NOT NULL
            );
            """);

        var currentVersion = ReadCurrentSchemaVersion();

        if (currentVersion < 1)
        {
            const string v1Sql = """
                CREATE TABLE IF NOT EXISTS traffic_hourly (
                    bucket_unix_hour INTEGER NOT NULL,
                    app_path TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    rx_bytes INTEGER NOT NULL DEFAULT 0,
                    tx_bytes INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (bucket_unix_hour, app_path)
                );
                CREATE INDEX IF NOT EXISTS idx_traffic_hourly_bucket ON traffic_hourly (bucket_unix_hour);

                CREATE TABLE IF NOT EXISTS firewall_rules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    is_enabled INTEGER NOT NULL DEFAULT 1,
                    priority INTEGER NOT NULL DEFAULT 100,
                    action INTEGER NOT NULL,
                    direction INTEGER NOT NULL,
                    protocol INTEGER NOT NULL,
                    scope INTEGER NOT NULL,
                    app_path TEXT,
                    remote_cidr TEXT,
                    remote_ports TEXT,
                    local_ports TEXT,
                    notes TEXT,
                    created_unix INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS app_policies (
                    app_path TEXT PRIMARY KEY,
                    app_name TEXT NOT NULL,
                    action INTEGER NOT NULL DEFAULT 0,
                    dl_limit_bps INTEGER NOT NULL DEFAULT 0,
                    ul_limit_bps INTEGER NOT NULL DEFAULT 0,
                    is_priority INTEGER NOT NULL DEFAULT 0,
                    is_distraction INTEGER NOT NULL DEFAULT 0,
                    updated_unix INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS quotas (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    app_path TEXT,
                    period INTEGER NOT NULL,
                    limit_bytes INTEGER NOT NULL,
                    warning_pct REAL NOT NULL DEFAULT 80.0,
                    is_enabled INTEGER NOT NULL DEFAULT 1,
                    auto_block_on_exceeded INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS app_settings (
                    key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alert_timeline (
                    id TEXT PRIMARY KEY,
                    timestamp_unix_ms INTEGER NOT NULL,
                    severity INTEGER NOT NULL,
                    category INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    details TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_alert_timeline_ts ON alert_timeline (timestamp_unix_ms DESC);
                """;

            Exec("BEGIN IMMEDIATE;");
            try
            {
                Exec(v1Sql);
                RecordMigrationVersion(1);
                RecordMigrationVersion(2);
                RecordMigrationVersion(3);
                RecordMigrationVersion(4);
                Exec("COMMIT;");
                currentVersion = 4;
            }
            catch
            {
                TryExecIgnoreError("ROLLBACK;");
                throw;
            }
        }

        if (currentVersion < 2)
        {
            // [S-04] & [S-13]: Migrate existing v1 databases by adding local_ports to firewall_rules.
            Exec("BEGIN IMMEDIATE;");
            try
            {
                if (!TableHasColumn("firewall_rules", "local_ports"))
                {
                    Exec("ALTER TABLE firewall_rules ADD COLUMN local_ports TEXT;");
                }

                RecordMigrationVersion(2);
                Exec("COMMIT;");
                currentVersion = 2;
                _logger?.Info("SQLite", "Migrated SQLite schema from v1 to v2 (added firewall_rules.local_ports).");
            }
            catch
            {
                TryExecIgnoreError("ROLLBACK;");
                throw;
            }
        }

        if (currentVersion < 3)
        {
            // Phase 5: Persistent alert_timeline table.
            Exec("BEGIN IMMEDIATE;");
            try
            {
                Exec("""
                    CREATE TABLE IF NOT EXISTS alert_timeline (
                        id TEXT PRIMARY KEY,
                        timestamp_unix_ms INTEGER NOT NULL,
                        severity INTEGER NOT NULL,
                        category INTEGER NOT NULL,
                        title TEXT NOT NULL,
                        details TEXT NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_alert_timeline_ts ON alert_timeline (timestamp_unix_ms DESC);
                    """);
                RecordMigrationVersion(3);
                Exec("COMMIT;");
                currentVersion = 3;
                _logger?.Info("SQLite", "Migrated SQLite schema from v2 to v3 (added alert_timeline).");
            }
            catch
            {
                TryExecIgnoreError("ROLLBACK;");
                throw;
            }
        }

        if (currentVersion < 4)
        {
            // Optional Auto-Block enforcement flag for Bandwidth Quotas.
            Exec("BEGIN IMMEDIATE;");
            try
            {
                if (!TableHasColumn("quotas", "auto_block_on_exceeded"))
                {
                    Exec("ALTER TABLE quotas ADD COLUMN auto_block_on_exceeded INTEGER NOT NULL DEFAULT 0;");
                }

                RecordMigrationVersion(4);
                Exec("COMMIT;");
                currentVersion = 4;
                _logger?.Info("SQLite", "Migrated SQLite schema from v3 to v4 (added quotas.auto_block_on_exceeded).");
            }
            catch
            {
                TryExecIgnoreError("ROLLBACK;");
                throw;
            }
        }

        SchemaVersion = currentVersion;
    }

    private int ReadCurrentSchemaVersion()
    {
        using var stmt = Prepare("SELECT COALESCE(MAX(version), 0) FROM schema_migrations;");
        return sqlite3_step(stmt) == SQLITE_ROW ? sqlite3_column_int(stmt, 0) : 0;
    }

    private void RecordMigrationVersion(int version)
    {
        using var stmt = Prepare("INSERT OR IGNORE INTO schema_migrations (version, applied_unix) VALUES (?1, ?2);");
        CheckOk(sqlite3_bind_int(stmt, 1, version));
        CheckOk(sqlite3_bind_int64(stmt, 2, DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        StepDone(stmt);
    }

    private bool TableHasColumn(string tableName, string columnName)
    {
        using var stmt = Prepare($"PRAGMA table_info({tableName});");
        while (sqlite3_step(stmt) == SQLITE_ROW)
        {
            var name = ReadColumnString(stmt, 1);
            if (string.Equals(name, columnName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private void CloseHandleQuietly()
    {
        if (_dbHandle is not null)
        {
            try
            {
                _dbHandle.Dispose();
            }
            catch
            {
                // Ignore close failures on corrupt handle.
            }

            _dbHandle = null;
        }
    }

    internal static bool IsLikelyCorruptionOrSchemaError(Exception ex)
    {
        // [V3-01] Prefer exact raw SQLite primary error code or explicit quick_check failure.
        if (ex is SqliteInteropException sqlEx)
        {
            if (sqlEx.IsQuickCheckFailure ||
                sqlEx.PrimaryErrorCode is SQLITE_CORRUPT or SQLITE_NOTADB or SQLITE_FORMAT)
            {
                return true;
            }
        }

        var msg = ex.Message;
        return msg.Contains("not a database", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("malformed", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("corrupt", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("quick_check", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("(26)", StringComparison.Ordinal) ||
               msg.Contains("(11)", StringComparison.Ordinal);
    }

    private static string QuarantineCorruptDatabaseFiles(string dbPath)
    {
        var stamp = DateTimeOffset.UtcNow.ToString("yyyyMMddHHmmss");
        var backupPath = $"{dbPath}.corrupt.{stamp}.bak";
        MoveFileIfExists(dbPath, backupPath);
        MoveFileIfExists(dbPath + "-wal", backupPath + "-wal");
        MoveFileIfExists(dbPath + "-shm", backupPath + "-shm");
        return backupPath;
    }

    private static void MoveFileIfExists(string source, string destination)
    {
        if (!File.Exists(source))
        {
            return;
        }

        try
        {
            File.Move(source, destination, overwrite: true);
        }
        catch
        {
            try
            {
                File.Delete(source);
            }
            catch
            {
                // Best-effort quarantine.
            }
        }
    }

    private SafeSqliteDbHandle Db => _dbHandle ?? throw new ObjectDisposedException(nameof(SqliteTrafficStore));

    private void Exec(string sql)
    {
        var rc = sqlite3_exec(Db, ToNullTerminatedUtf8(sql), nint.Zero, nint.Zero, out var errmsgPtr);
        if (rc != SQLITE_OK)
        {
            var err = errmsgPtr != nint.Zero ? Marshal.PtrToStringUTF8(errmsgPtr) : ReadErrorMessage(Db);
            if (errmsgPtr != nint.Zero)
            {
                sqlite3_free(errmsgPtr);
            }

            throw new SqliteInteropException(rc, $"SQLite exec failed ({rc}): {err}");
        }
    }

    private void TryExecIgnoreError(string sql)
    {
        if (_dbHandle is null || _dbHandle.IsInvalid || _dbHandle.IsClosed)
        {
            return;
        }

        var rc = sqlite3_exec(_dbHandle, ToNullTerminatedUtf8(sql), nint.Zero, nint.Zero, out var errmsgPtr);
        if (errmsgPtr != nint.Zero)
        {
            sqlite3_free(errmsgPtr);
        }

        if (rc != SQLITE_OK)
        {
            _logger?.Debug("SQLite", $"Non-fatal shutdown pragma returned {rc}: {sql}");
        }
    }

    private SafeSqliteStmtHandle Prepare(string sql)
    {
        var sqlBytes = ToNullTerminatedUtf8(sql);
        var rc = sqlite3_prepare_v2(Db, sqlBytes, sqlBytes.Length, out var stmt, nint.Zero);
        if (rc != SQLITE_OK)
        {
            if (stmt != nint.Zero)
            {
                sqlite3_finalize(stmt);
            }

            throw new SqliteInteropException(rc, $"SQLite prepare failed ({rc}): {ReadErrorMessage(Db)}");
        }

        return new SafeSqliteStmtHandle(stmt);
    }

    private void StepDone(SafeSqliteStmtHandle stmt)
    {
        var rc = sqlite3_step(stmt);
        if (rc != SQLITE_DONE)
        {
            throw new SqliteInteropException(rc, $"SQLite step failed ({rc}): {ReadErrorMessage(Db)}");
        }
    }

    private void CheckOk(int rc)
    {
        if (rc != SQLITE_OK)
        {
            throw new SqliteInteropException(rc, $"SQLite operation failed ({rc}): {ReadErrorMessage(Db)}");
        }
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            if (_dbHandle is not null)
            {
                TryExecIgnoreError("PRAGMA wal_checkpoint(TRUNCATE);");
                _dbHandle.Dispose();
                _dbHandle = null;
            }
        }
    }
}
