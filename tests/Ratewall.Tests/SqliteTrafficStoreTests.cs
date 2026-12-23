using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Tests;

public sealed class SqliteTrafficStoreTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _dbPath;

    public SqliteTrafficStoreTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"Ratewall_DbTests_{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
        _dbPath = Path.Combine(_tempDir, "ratewall.db");
    }

    [Fact]
    public void InitializesWalModeAndAggregatesHourlyTraffic()
    {
        using var store = new SqliteTrafficStore(_dbPath);
        Assert.Equal("wal", store.GetJournalMode(), ignoreCase: true);

        var t0 = new DateTimeOffset(2026, 12, 20, 10, 15, 0, TimeSpan.Zero);
        var t1 = new DateTimeOffset(2026, 12, 20, 10, 45, 0, TimeSpan.Zero);
        var t2 = new DateTimeOffset(2026, 12, 20, 11, 5, 0, TimeSpan.Zero);

        store.RecordTrafficDelta(t0, @"C:\Apps\Chrome.exe", "Chrome", 1000, 200);
        store.RecordTrafficDelta(t1, @"c:/apps/chrome.exe", "Chrome", 500, 300);
        store.RecordTrafficDelta(t2, @"C:\Apps\Code.exe", "VS Code", 4000, 1000);

        var series = store.GetHourlySeries(t0.AddHours(-1), t2.AddHours(1));
        Assert.Equal(2, series.Count);

        var top = store.GetTopApps(t0.AddHours(-1), t2.AddHours(1));
        Assert.Equal(2, top.Count);
        Assert.Equal("VS Code", top[0].AppName);
        Assert.Equal(5000, top[0].TotalBytes);
        Assert.Equal("Chrome", top[1].AppName);
        Assert.Equal(1500, top[1].RxBytes);
        Assert.Equal(500, top[1].TxBytes);
    }

    [Fact]
    public void PersistsRulesPoliciesSettingsAndPurgesOldHistory()
    {
        using var store = new SqliteTrafficStore(_dbPath);
        var now = new DateTimeOffset(2026, 12, 20, 12, 0, 0, TimeSpan.Zero);

        var rule = new FirewallRule
        {
            Id = "rule-1",
            Name = "Block Sample IPv6",
            Action = RuleAction.Block,
            Direction = TrafficDirection.Outbound,
            Protocol = RuleProtocol.Tcp,
            Scope = NetworkScope.InternetOnly,
            RemoteCidr = "2001:db8::/32",
            RemotePorts = "443"
        };
        store.UpsertFirewallRule(rule);

        var rules = store.GetFirewallRules();
        Assert.Single(rules);
        Assert.Equal("Block Sample IPv6", rules[0].Name);
        Assert.Equal("2001:db8::/32", rules[0].RemoteCidr);

        store.DeleteFirewallRule("rule-1");
        Assert.Empty(store.GetFirewallRules());

        store.UpsertAppPolicy(new AppPolicy
        {
            AppPath = @"C:\Tools\Aria2.exe",
            AppName = "aria2",
            Action = AppDefaultAction.Allow,
            DownloadLimitBytesPerSec = 512_000,
            UploadLimitBytesPerSec = 102_400,
            IsPriorityUnthrottled = false
        });

        var loadedPolicy = store.GetAppPolicy(@"c:\tools\aria2.exe");
        Assert.NotNull(loadedPolicy);
        Assert.Equal(512_000, loadedPolicy!.DownloadLimitBytesPerSec);

        store.SetSettingJson("theme", "\"dark\"");
        Assert.Equal("\"dark\"", store.GetSettingJson("theme"));

        store.RecordTrafficDelta(now.AddDays(-40), @"C:\Old.exe", "Old", 10_000, 0);
        store.RecordTrafficDelta(now.AddHours(-1), @"C:\New.exe", "New", 20_000, 0);
        store.PurgeHistoryOlderThan(now.AddDays(-30));

        var remaining = store.GetTopApps(now.AddDays(-60), now.AddHours(1));
        Assert.Single(remaining);
        Assert.Equal("New", remaining[0].AppName);
    }

    [Fact]
    public void EvaluatesQuotaWarningAndExceededThresholds()
    {
        using var store = new SqliteTrafficStore(_dbPath);
        var now = new DateTimeOffset(2026, 12, 20, 14, 0, 0, TimeSpan.Zero);

        store.UpsertQuota(new TrafficQuota
        {
            Id = "q-daily",
            Name = "Daily Cap",
            Period = QuotaPeriod.Daily,
            LimitBytes = 1000,
            WarningThresholdPercent = 80
        });

        store.RecordTrafficDelta(now, @"C:\App.exe", "App", 850, 0);
        var warningStatus = Assert.Single(store.EvaluateQuotas(now));
        Assert.Equal(QuotaAlertLevel.WarningReached, warningStatus.Level);

        store.RecordTrafficDelta(now, @"C:\App.exe", "App", 200, 0);
        var exceededStatus = Assert.Single(store.EvaluateQuotas(now));
        Assert.Equal(QuotaAlertLevel.Exceeded, exceededStatus.Level);

        // Authoritative hourly boundary rollover (14:59:59 -> 15:00:00) keeps both hourly buckets summed in Daily window.
        var justBeforeBoundary = new DateTimeOffset(2026, 12, 20, 14, 59, 59, TimeSpan.Zero);
        var exactBoundary = new DateTimeOffset(2026, 12, 20, 15, 0, 0, TimeSpan.Zero);
        store.RecordTrafficDelta(justBeforeBoundary, @"C:\App.exe", "App", 150, 0);
        store.RecordTrafficDelta(exactBoundary, @"C:\App.exe", "App", 300, 0);
        var boundaryStatus = Assert.Single(store.EvaluateQuotas(exactBoundary));
        Assert.Equal(1500, boundaryStatus.UsedBytes);
        Assert.Equal(QuotaAlertLevel.Exceeded, boundaryStatus.Level);
    }

    public void Dispose()
    {
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }
}
