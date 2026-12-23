using System.Net;
using System.Text.Json;
using System.Windows;
using System.Windows.Markup;
using System.Windows.Threading;
using Ratewall.App.Services;
using Ratewall.App.ViewModels;
using Ratewall.App.Views;
using Ratewall.Core.Alerts;
using Ratewall.Core.Engine;
using Ratewall.Core.Export;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Diagnostics;

namespace Ratewall.Tests;

public sealed class Phase5FeaturesTests
{
    [Fact]
    public void OfflineGeoIpCatalog_ResolvesSpecialAnycastCountriesCustomCsvAndRirFallback()
    {
        var catalog = new OfflineGeoIpCatalog();

        Assert.Equal("LO", catalog.Lookup(IPAddress.Loopback).Code);
        Assert.Equal("LO", catalog.Lookup(IPAddress.IPv6Loopback).Code);
        Assert.Equal("LAN", catalog.Lookup(IPAddress.Parse("192.168.1.10")).Code);
        Assert.Equal("LAN", catalog.Lookup(IPAddress.Parse("fe80::1")).Code);
        Assert.Equal("MC", catalog.Lookup(IPAddress.Parse("224.0.0.251")).Code);
        Assert.Equal("CGN", catalog.Lookup(IPAddress.Parse("100.64.5.10")).Code);
        Assert.Equal("DOC", catalog.Lookup(IPAddress.Parse("203.0.113.5")).Code);

        // Anycast CDN & curated country blocks
        Assert.Equal("ANY", catalog.Lookup(IPAddress.Parse("1.1.1.1")).Code);
        Assert.Equal("ANY", catalog.Lookup(IPAddress.Parse("2606:4700:4700::1111")).Code);
        Assert.Equal("US", catalog.Lookup(IPAddress.Parse("142.250.27.188")).Code);
        Assert.Equal("DE", catalog.Lookup(IPAddress.Parse("88.198.10.20")).Code);
        Assert.Equal("NL", catalog.Lookup(IPAddress.Parse("185.107.56.10")).Code);
        Assert.Equal("IR", catalog.Lookup(IPAddress.Parse("5.160.10.10")).Code);

        // Honest IANA RIR regional fallback
        Assert.Equal("EU", catalog.Lookup(IPAddress.Parse("185.12.34.56")).Code);
        Assert.Equal("AP", catalog.Lookup(IPAddress.Parse("202.50.60.70")).Code);

        // Custom CSV override takes precedence over built-in & fallback
        var added = catalog.LoadCustomCsvLines(
        [
            "# comment line",
            "invalid-row",
            "185.12.34.0/24,SE,Sweden Custom Lab"
        ]);
        Assert.Equal(1, added);
        var custom = catalog.Lookup(IPAddress.Parse("185.12.34.56"));
        Assert.Equal("SE", custom.Code);
        Assert.Contains("Sweden", custom.Name, StringComparison.Ordinal);

        // Windscribe IKEv2 VPN awareness
        Assert.True(ProxyVpnAwareness.AssessProcess(@"C:\Program Files\Windscribe\Windscribe.exe").IsProxyOrVpn);
        Assert.True(ProxyVpnAwareness.AssessNetworkAdapter("Windscribe IKEv2").IsProxyOrVpn);
        Assert.True(ProxyVpnAwareness.AssessNetworkAdapter("VPNNederland IKEv2 Connection").IsProxyOrVpn);
    }

    [Fact]
    public void HostsAndDnsChangeMonitor_DetectsAddedModifiedRemovedEntriesAndDnsChanges()
    {
        var tempHosts = Path.Combine(Path.GetTempPath(), $"rw_hosts_{Guid.NewGuid():N}.txt");
        IReadOnlyDictionary<string, IReadOnlyList<string>> currentDns =
            new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
            {
                ["Wi-Fi"] = ["1.1.1.1", "8.8.8.8"]
            };

        try
        {
            File.WriteAllText(tempHosts, "# comment\n127.0.0.1 localhost\n10.0.0.5 internal.lab # inline comment\n");
            var monitor = new HostsAndDnsChangeMonitor(tempHosts, () => currentDns);

            var baseline = monitor.CheckSnapshot();
            Assert.True(baseline.IsInitialBaseline);
            Assert.False(baseline.HasChanges);
            Assert.Equal(2, baseline.ActiveHostsEntryCount);
            Assert.Equal(1, baseline.ActiveDnsAdapterCount);

            var clean = monitor.CheckSnapshot();
            Assert.False(clean.HasChanges);

            // Modify hosts (add, change, remove) and modify DNS
            File.WriteAllText(tempHosts, "127.0.0.1 localhost\n192.0.2.99 hijack.example\n");
            currentDns = new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
            {
                ["Wi-Fi"] = ["9.9.9.9"]
            };

            var changed = monitor.CheckSnapshot();
            Assert.True(changed.HasChanges);
            Assert.True(changed.HostsChanged);
            Assert.True(changed.DnsChanged);
            Assert.Contains(changed.ChangeDetails, d => d.Contains("hijack.example", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(changed.ChangeDetails, d => d.Contains("internal.lab", StringComparison.OrdinalIgnoreCase));
            Assert.Contains(changed.ChangeDetails, d => d.Contains("9.9.9.9", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            try { if (File.Exists(tempHosts)) File.Delete(tempHosts); } catch { }
        }
    }

    [Fact]
    public void SqliteTrafficStore_MigratesV2ToV3_AndPersistsFiltersPurgesAlertTimeline()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_v3mig_{Guid.NewGuid():N}.db");
        try
        {
            using (var initial = new SqliteTrafficStore(tempDb))
            {
                Assert.Equal(SqliteTrafficStore.CurrentSchemaVersion, initial.SchemaVersion);
            }

            // Simulate an older v2 DB (drop alert_timeline & remove version 3 marker)
            var pathBytes = System.Text.Encoding.UTF8.GetBytes(tempDb + "\0");
            Assert.Equal(0, WinSqliteInterop.sqlite3_open_v2(pathBytes, out var rawDb, WinSqliteInterop.SQLITE_OPEN_READWRITE, nint.Zero));
            using (var safeDb = new SafeSqliteDbHandle(rawDb))
            {
                const string downgradeSql = "DROP TABLE IF EXISTS alert_timeline; DELETE FROM schema_migrations WHERE version >= 3;";
                var sqlBytes = System.Text.Encoding.UTF8.GetBytes(downgradeSql + "\0");
                Assert.Equal(0, WinSqliteInterop.sqlite3_exec(safeDb, sqlBytes, nint.Zero, nint.Zero, out _));
            }

            using var store = new SqliteTrafficStore(tempDb);
            Assert.Equal(SqliteTrafficStore.CurrentSchemaVersion, store.SchemaVersion);
            Assert.False(store.RecoveredFromCorruption);

            var oldTs = DateTimeOffset.UtcNow.AddDays(-40);
            var newTs = DateTimeOffset.UtcNow;
            store.AppendAlertTimelineEntry(new AlertTimelineEntry("a1", oldTs, AlertSeverity.Info, AlertCategory.System, "Old", "Old detail"));
            store.AppendAlertTimelineEntry(new AlertTimelineEntry("a2", newTs, AlertSeverity.Warning, AlertCategory.HostsAndDns, "Hosts Modified", "Added example.com"));

            Assert.Equal(2, store.GetAlertTimelineEntries(10).Count);
            Assert.Equal("a2", store.GetAlertTimelineEntries(10)[0].Id);

            store.PurgeHistoryOlderThan(DateTimeOffset.UtcNow.AddDays(-10));
            var afterPurge = store.GetAlertTimelineEntries(10);
            Assert.Single(afterPurge);
            Assert.Equal("a2", afterPurge[0].Id);

            store.ClearAlertTimeline();
            Assert.Empty(store.GetAlertTimelineEntries(10));
        }
        finally
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
            {
                try { if (File.Exists(tempDb + suffix)) File.Delete(tempDb + suffix); } catch { }
            }
        }
    }

    [Fact]
    public void RatewallDataExporter_ExportsCsvWithFormulaProtectionAndRoundTripJson()
    {
        var conns = new[]
        {
            new ConnectionExportRecord(
                "=CMD|'/C calc'!A0", 1234, "TCP", "TLS", "IPv4", "ESTABLISHED",
                "192.168.1.10:50000", "142.250.27.188:443", "US", "United States (Google)",
                "dns.google", 2048, 512, "MONITORING ONLY")
        };

        var connCsv = RatewallDataExporter.ConnectionsToCsv(conns);
        Assert.Contains("\"'=CMD", connCsv, StringComparison.Ordinal);
        Assert.Contains("\"US\"", connCsv, StringComparison.Ordinal);

        var connJson = RatewallDataExporter.ConnectionsToJson(conns);
        var roundTripConns = JsonSerializer.Deserialize<ConnectionExportRecord[]>(connJson);
        Assert.NotNull(roundTripConns);
        Assert.Single(roundTripConns);
        Assert.Equal("142.250.27.188:443", roundTripConns[0].RemoteEndpoint);

        var rule = new FirewallRule
        {
            Id = "r1",
            Name = "Block \"RDP\", inbound",
            Action = RuleAction.Block,
            Direction = TrafficDirection.Inbound,
            Protocol = RuleProtocol.Tcp,
            LocalPorts = "3389"
        };
        var rulesCsv = RatewallDataExporter.FirewallRulesToCsv([rule]);
        Assert.Contains("\"Block \"\"RDP\"\", inbound\"", rulesCsv, StringComparison.Ordinal);
        Assert.Contains("\"3389\"", rulesCsv, StringComparison.Ordinal);

        var backupJson = RatewallDataExporter.FirewallBackupToJson(new FirewallBackupBundle(DateTimeOffset.UtcNow, "Normal", [rule], []));
        var parsedBackup = JsonSerializer.Deserialize<FirewallBackupBundle>(backupJson);
        Assert.NotNull(parsedBackup);
        Assert.Equal("3389", parsedBackup.Rules[0].LocalPorts);

        var historyJson = RatewallDataExporter.HistoryToJson(new HistoryExportBundle(
            DateTimeOffset.UtcNow, "7 Days",
            [new TrafficSample(DateTimeOffset.UtcNow, "chrome.exe", "chrome", 1024, 256)],
            [new AppUsageSummary("chrome.exe", "chrome", 1024, 256)],
            []));
        Assert.Contains("chrome.exe", historyJson, StringComparison.Ordinal);

        var alertsCsv = RatewallDataExporter.AlertsToCsv(
            [new AlertTimelineEntry("1", DateTimeOffset.UtcNow, AlertSeverity.Warning, AlertCategory.HostsAndDns, "Title", "+formula")]);
        Assert.Contains("\"'+formula\"", alertsCsv, StringComparison.Ordinal);
    }

    [Fact]
    public void MiniSpeedWidgetWindow_RendersWithRealSizeAndClosesCleanly()
    {
        var root = FindRepoRoot();
        var darkThemePath = Path.Combine(root, "src", "Ratewall.App", "Themes", "DarkTheme.xaml");
        var iconsPath = Path.Combine(root, "src", "Ratewall.App", "Themes", "Icons.xaml");
        var controlsPath = Path.Combine(root, "src", "Ratewall.App", "Themes", "Controls.xaml");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_widget_{Guid.NewGuid():N}.log");

        Exception? staException = null;
        var thread = new Thread(() =>
        {
            var dispatcher = Dispatcher.CurrentDispatcher;
            try
            {
                using var dark = File.OpenRead(darkThemePath);
                using var icons = File.OpenRead(iconsPath);
                using var controls = File.OpenRead(controlsPath);
                var app = Application.Current ?? new Application();
                app.Resources.MergedDictionaries.Add((ResourceDictionary)XamlReader.Load(dark));
                app.Resources.MergedDictionaries.Add((ResourceDictionary)XamlReader.Load(icons));
                app.Resources.MergedDictionaries.Add((ResourceDictionary)XamlReader.Load(controls));

                using var store = new SqliteTrafficStore(":memory:");
                using var logger = new RotatingFileLogger(tempLog);
                using var vm = new MainViewModel(
                    dispatcher,
                    logger,
                    store,
                    new FailOpenWatchdog(_ => { }),
                    uiPostOverride: a => a(),
                    enableMonitorIcons: false);

                var widget = new MiniSpeedWidgetWindow(vm)
                {
                    Left = -20000,
                    Top = -20000
                };
                widget.Show();
                widget.UpdateLayout();

                Assert.True(widget.ActualWidth > 180, $"Expected widget width > 180, got {widget.ActualWidth}");
                Assert.True(widget.ActualHeight > 60, $"Expected widget height > 60, got {widget.ActualHeight}");

                widget.PrepareForExplicitExit();
                widget.Close();
            }
            catch (Exception ex)
            {
                staException = ex;
            }
            finally
            {
                dispatcher.InvokeShutdown();
                try { if (File.Exists(tempLog)) File.Delete(tempLog); } catch { }
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(15)), "STA MiniSpeedWidgetWindow test timed out.");

        if (staException is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(staException).Throw();
        }
    }

    [Fact]
    public void V6_02_CliDiagnosticOptions_ParsesAllFlagsCaseInsensitivelyInSinglePlace()
    {
        var empty = CliDiagnosticOptions.Parse(null);
        Assert.False(empty.IsAnyDiagnosticRun);

        var none = CliDiagnosticOptions.Parse(["--unknown", "positional"]);
        Assert.False(none.IsAnyDiagnosticRun);

        var allUpper = CliDiagnosticOptions.Parse(CliDiagnosticOptions.AllFlags.Select(f => f.ToUpperInvariant()));
        Assert.True(allUpper.IsAnyDiagnosticRun);
        Assert.True(allUpper.SmokeTest);
        Assert.True(allUpper.WinDivertSelfTest);
        Assert.True(allUpper.ControlledLiveTest);
        Assert.True(allUpper.Phase5SelfTest);
        Assert.True(allUpper.FullLiveTest);

        var single = CliDiagnosticOptions.Parse(["--FULL-LIVE-TEST"]);
        Assert.True(single.IsAnyDiagnosticRun);
        Assert.True(single.FullLiveTest);
        Assert.False(single.SmokeTest);
        Assert.False(single.WinDivertSelfTest);
        Assert.False(single.ControlledLiveTest);
        Assert.False(single.Phase5SelfTest);
    }

    [Fact]
    public void V6_03_SqliteTrafficStore_ClampsUndefinedEnumValuesFromDatabaseSafely()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_v6enum_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_v6enum_{Guid.NewGuid():N}.log");
        try
        {
            using (var init = new SqliteTrafficStore(tempDb))
            {
                Assert.Equal(SqliteTrafficStore.CurrentSchemaVersion, init.SchemaVersion);
            }

            var pathBytes = System.Text.Encoding.UTF8.GetBytes(tempDb + "\0");
            Assert.Equal(0, WinSqliteInterop.sqlite3_open_v2(pathBytes, out var rawDb, WinSqliteInterop.SQLITE_OPEN_READWRITE, nint.Zero));
            using (var safeDb = new SafeSqliteDbHandle(rawDb))
            {
                const string insertSql = """
                    INSERT INTO firewall_rules (
                        id, name, is_enabled, priority, action, direction, protocol, scope, created_unix
                    ) VALUES ('bad-rule', 'Bad Enum Rule', 1, 100, 999, 999, 999, 999, 1700000000);
                    INSERT INTO app_policies (
                        app_path, app_name, action, dl_limit_bps, ul_limit_bps, is_priority, is_distraction, updated_unix
                    ) VALUES ('c:\bad\app.exe', 'app.exe', 999, 0, 0, 0, 0, 1700000000);
                    INSERT INTO quotas (
                        id, name, app_path, period, limit_bytes, warning_pct, is_enabled
                    ) VALUES ('bad-quota', 'Bad Quota', NULL, 999, 1048576, 80.0, 1);
                    INSERT INTO alert_timeline (
                        id, timestamp_unix_ms, severity, category, title, details
                    ) VALUES ('bad-alert', 1700000000000, 999, 999, 'Bad Alert', 'Corrupt enum values');
                    """;
                var sqlBytes = System.Text.Encoding.UTF8.GetBytes(insertSql + "\0");
                Assert.Equal(0, WinSqliteInterop.sqlite3_exec(safeDb, sqlBytes, nint.Zero, nint.Zero, out _));
            }

            using var logger = new RotatingFileLogger(tempLog);
            using var store = new SqliteTrafficStore(tempDb, logger);

            var rule = Assert.Single(store.GetFirewallRules());
            Assert.Equal(RuleAction.Block, rule.Action);
            Assert.Equal(TrafficDirection.Outbound, rule.Direction);
            Assert.Equal(RuleProtocol.Any, rule.Protocol);
            Assert.Equal(NetworkScope.Any, rule.Scope);

            var policy = Assert.Single(store.GetAllAppPolicies());
            Assert.Equal(AppDefaultAction.Default, policy.Action);

            var quota = Assert.Single(store.GetQuotas());
            Assert.Equal(QuotaPeriod.Monthly, quota.Period);

            var alert = Assert.Single(store.GetAlertTimelineEntries(10));
            Assert.Equal(AlertSeverity.Info, alert.Severity);
            Assert.Equal(AlertCategory.System, alert.Category);
        }
        finally
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
            {
                try { if (File.Exists(tempDb + suffix)) File.Delete(tempDb + suffix); } catch { }
            }

            try { if (File.Exists(tempLog)) File.Delete(tempLog); } catch { }
        }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Ratewall.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new DirectoryNotFoundException("Could not locate Ratewall.sln root directory.");
    }
}
