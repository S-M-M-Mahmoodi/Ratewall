using System.Net;
using System.Windows.Threading;
using Ratewall.App.ViewModels;
using Ratewall.Core.Engine;
using Ratewall.Core.Firewall;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Firewall;

namespace Ratewall.Tests;

public sealed class V2VerificationFixesTests
{
    [Fact]
    public void S04_FirewallRuleEngine_MatchesLocalPorts_AndComBackendForwardsLocalPorts()
    {
        var fw = new FirewallRuleEngine();
        var rdpRule = new FirewallRule
        {
            Id = "block-rdp-in",
            Name = "Block Inbound RDP",
            Action = RuleAction.Block,
            Direction = TrafficDirection.Inbound,
            Protocol = RuleProtocol.Tcp,
            Scope = NetworkScope.Any,
            LocalPorts = "3389"
        };
        fw.ReplaceRules([rdpRule]);

        var rdpPacket = new PacketFlowMetadata
        {
            ProcessId = 4,
            AppPath = "System",
            AppName = "System",
            Direction = TrafficDirection.Inbound,
            IpProtocol = 6,
            LocalAddress = IPAddress.Parse("192.168.1.10"),
            LocalPort = 3389,
            RemoteAddress = IPAddress.Parse("198.51.100.5"),
            RemotePort = 51000,
            PayloadBytes = 64
        };
        var httpsPacket = rdpPacket with { LocalPort = 443 };

        Assert.Equal(RuleAction.Block, fw.Evaluate(rdpPacket).Action);
        Assert.Equal(RuleAction.Allow, fw.Evaluate(httpsPacket).Action);

        // Verify SQLite round-trip of LocalPorts
        using var store = new SqliteTrafficStore(":memory:");
        store.UpsertFirewallRule(rdpRule);
        var loaded = store.GetFirewallRules().Single();
        Assert.Equal("3389", loaded.LocalPorts);

        // Verify COM backend passes LocalPorts to ComFirewallRuleSpec
        var adapter = new RecordingFirewallAdapter();
        var com = new WindowsComFirewallBackend(adapter);
        var sync = com.SyncRules([rdpRule], [], false, new SafetyOptions(), isElevated: true);
        Assert.True(sync.Succeeded);
        Assert.Single(adapter.Specs);
        Assert.Equal("3389", adapter.Specs[0].LocalPorts);
    }

    [Fact]
    public void S11_AskNewAppQueue_SupportsFailClosedTemporarySessionDenyOnTimeout()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 22, 12, 0, 0, TimeSpan.Zero));
        var queue = new AskNewAppQueue(TimeSpan.FromSeconds(10), clock)
        {
            TimeoutFallbackMode = AskTimeoutFallbackMode.TemporarySessionDeny
        };
        var fw = new FirewallRuleEngine(askQueue: queue) { AskOnNewAppEnabled = true };

        var flow = new PacketFlowMetadata
        {
            ProcessId = 4040,
            AppPath = @"C:\Apps\Unknown.exe",
            AppName = "Unknown.exe",
            Direction = TrafficDirection.Outbound,
            IpProtocol = 6,
            LocalAddress = IPAddress.Parse("192.168.1.50"),
            LocalPort = 52001,
            RemoteAddress = IPAddress.Parse("198.51.100.20"),
            RemotePort = 443,
            PayloadBytes = 128
        };

        // Initially pending (bounded timeout window)
        var initial = fw.Evaluate(flow);
        Assert.Equal(DecisionSource.AskQueue, initial.Source);

        // Advance past timeout -> fail-closed TemporarySessionDeny -> Block!
        clock.Advance(TimeSpan.FromSeconds(12));
        var afterTimeout = fw.Evaluate(flow);
        Assert.Equal(RuleAction.Block, afterTimeout.Action);
        Assert.Equal(DecisionSource.AskQueue, afterTimeout.Source);
        Assert.Contains("fail-closed", afterTimeout.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void S13_SqliteTrafficStore_MigratesV1SchemaToV2AndPreservesRules()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_mig_{Guid.NewGuid():N}.db");
        try
        {
            // Seed a real v1 database (without local_ports column in firewall_rules) via SqliteTrafficStore?
            // Build v1 schema directly via WinSqliteInterop? Even simpler: create DB, downgrade table to v1 schema, reopen!
            using (var initial = new SqliteTrafficStore(tempDb))
            {
                Assert.Equal(SqliteTrafficStore.CurrentSchemaVersion, initial.SchemaVersion);
            }

            // Rewrite firewall_rules to v1 layout (no local_ports column) and set schema_migrations to 1.
            var pathBytes = System.Text.Encoding.UTF8.GetBytes(tempDb + "\0");
            Assert.Equal(0, WinSqliteInterop.sqlite3_open_v2(pathBytes, out var rawDb, WinSqliteInterop.SQLITE_OPEN_READWRITE, nint.Zero));
            using (var safeDb = new SafeSqliteDbHandle(rawDb))
            {
                const string downgradeSql = """
                    DROP TABLE firewall_rules;
                    CREATE TABLE firewall_rules (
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
                        notes TEXT,
                        created_unix INTEGER NOT NULL
                    );
                    INSERT INTO firewall_rules VALUES ('v1-rule', 'Legacy V1 Rule', 1, 50, 1, 2, 6, 2, 'c:\apps\legacy.exe', '203.0.113.0/24', '443', NULL, 1700000000);
                    DELETE FROM schema_migrations WHERE version > 1;
                    """;
                var sqlBytes = System.Text.Encoding.UTF8.GetBytes(downgradeSql + "\0");
                Assert.Equal(0, WinSqliteInterop.sqlite3_exec(safeDb, sqlBytes, nint.Zero, nint.Zero, out _));
            }

            // Reopen -> stepwise migration v1 -> v2 must add local_ports and preserve 'v1-rule'!
            using var migrated = new SqliteTrafficStore(tempDb);
            Assert.Equal(SqliteTrafficStore.CurrentSchemaVersion, migrated.SchemaVersion);
            Assert.False(migrated.RecoveredFromCorruption);

            var rules = migrated.GetFirewallRules();
            var legacy = Assert.Single(rules);
            Assert.Equal("v1-rule", legacy.Id);
            Assert.Equal("Legacy V1 Rule", legacy.Name);
            Assert.Null(legacy.LocalPorts);

            migrated.UpsertFirewallRule(legacy with { LocalPorts = "3389" });
            Assert.Equal("3389", migrated.GetFirewallRules().Single().LocalPorts);
        }
        finally
        {
            TryDeleteFiles(tempDb);
        }
    }

    [Fact]
    public void S14_SqliteTrafficStore_RecoversGracefullyFromCorruptDatabaseFile()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_corrupt_{Guid.NewGuid():N}.db");
        try
        {
            File.WriteAllBytes(tempDb, "THIS_IS_NOT_A_VALID_SQLITE_DATABASE_HEADER_CORRUPT_DATA!!!"u8.ToArray());

            using var store = new SqliteTrafficStore(tempDb);
            Assert.True(store.RecoveredFromCorruption);
            Assert.False(string.IsNullOrWhiteSpace(store.CorruptBackupPath));
            Assert.True(File.Exists(store.CorruptBackupPath));
            Assert.Equal(SqliteTrafficStore.CurrentSchemaVersion, store.SchemaVersion);

            // Fresh recreated store must be fully operational.
            store.SetSettingJson("recovered_ok", "true");
            Assert.Equal("true", store.GetSettingJson("recovered_ok"));

            if (store.CorruptBackupPath is not null && File.Exists(store.CorruptBackupPath))
            {
                File.Delete(store.CorruptBackupPath);
            }
        }
        finally
        {
            TryDeleteFiles(tempDb);
        }
    }

    [Fact]
    public void N01_N02_N05_RapidResyncNoOde_AndIsolatedDryRunBurstDoesNotPolluteLiveShaper()
    {
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_v2_{Guid.NewGuid():N}.log");
        try
        {
            using var store = new SqliteTrafficStore(":memory:");
            using var logger = new RotatingFileLogger(tempLog);
            var adapter = new RecordingFirewallAdapter();
            var backend = new WindowsComFirewallBackend(adapter);

            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                comFirewallBackend: backend,
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                comResyncDebounce: TimeSpan.FromMilliseconds(40),
                enableMonitorIcons: false);

            // [N-05] Dry-Run shaping burst must NOT pollute real store or live shaper with DemoDownloader.exe.
            vm.RunShapingBurstCommand.Execute(null);
            Assert.Empty(store.GetAllAppPolicies());

            // [N-01] & [N-02] Rapid ScheduleComFirewallResync + immediate Panic must never throw ObjectDisposedException
            // and must run COM sync off the calling thread.
            vm.ConfirmActiveModeCallback = _ => true;
            vm.OperatingMode = EngineOperatingMode.NetshFirewall;

            for (var i = 0; i < 25; i++)
            {
                vm.ScheduleComFirewallResync(immediate: false);
            }

            var callingThreadId = Environment.CurrentManagedThreadId;
            var syncsBeforePanic = adapter.SyncCallCount;
            vm.TogglePanicCommand.Execute(null);

            SpinWait.SpinUntil(() => adapter.SyncCallCount > syncsBeforePanic, TimeSpan.FromSeconds(2));
            Assert.True(adapter.SyncCallCount > syncsBeforePanic);
            Assert.NotEqual(callingThreadId, adapter.LastSyncThreadId);
        }
        finally
        {
            try { if (File.Exists(tempLog)) File.Delete(tempLog); } catch { }
        }
    }

    [Fact]
    public void V3_01_SqliteCorruptionDetection_UsesRawSqliteErrorCodesRegardlessOfMessageText()
    {
        Assert.True(SqliteTrafficStore.IsLikelyCorruptionOrSchemaError(
            new SqliteInteropException(WinSqliteInterop.SQLITE_CORRUPT, "localized message without keywords")));
        Assert.True(SqliteTrafficStore.IsLikelyCorruptionOrSchemaError(
            new SqliteInteropException(WinSqliteInterop.SQLITE_NOTADB, "خطای باز کردن فایل")));
        Assert.True(SqliteTrafficStore.IsLikelyCorruptionOrSchemaError(
            new SqliteInteropException(WinSqliteInterop.SQLITE_FORMAT, "opaque format failure")));
        // Extended code SQLITE_CORRUPT_VTAB = 11 | (1 << 8) = 267
        Assert.True(SqliteTrafficStore.IsLikelyCorruptionOrSchemaError(
            new SqliteInteropException(267, "extended error")));
        Assert.True(SqliteTrafficStore.IsLikelyCorruptionOrSchemaError(
            new SqliteInteropException(0, "custom check", isQuickCheckFailure: true)));

        // Non-corruption SQLite code (e.g. SQLITE_BUSY = 5) must NOT trigger quarantine/recreation.
        Assert.False(SqliteTrafficStore.IsLikelyCorruptionOrSchemaError(
            new SqliteInteropException(5, "database is locked")));
    }

    [Fact]
    public void V3_02_MainViewModel_BindsDatabaseRecoveryBannerAndEmitsToastAfterStart()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_v302_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_v302_{Guid.NewGuid():N}.log");
        try
        {
            File.WriteAllBytes(tempDb, "CORRUPT_V302_DATABASE_HEADER_DATA_XYZ"u8.ToArray());
            using var logger = new RotatingFileLogger(tempLog);
            using var store = new SqliteTrafficStore(tempDb, logger);
            Assert.True(store.RecoveredFromCorruption);

            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                uiPostOverride: a => a(),
                enableMonitorIcons: false);

            Assert.True(vm.HasDatabaseRecoveryWarning);
            Assert.Contains(store.CorruptBackupPath!, vm.DatabaseRecoveryBannerText, StringComparison.Ordinal);

            // Toast/alert is deferred until post-binding notification (invoked from Start()).
            vm.NotifyDatabaseRecoveryIfNeeded();
            Assert.Contains("Recovered", vm.StatusToast, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(vm.RecentAlerts, a => a.Contains("Corrupt SQLite", StringComparison.OrdinalIgnoreCase));

            // Idempotent notification: calling again must not duplicate the alert.
            var alertCount = vm.RecentAlerts.Count;
            vm.NotifyDatabaseRecoveryIfNeeded();
            Assert.Equal(alertCount, vm.RecentAlerts.Count);

            // Dismiss hides the banner cleanly.
            vm.DismissDatabaseRecoveryWarningCommand.Execute(null);
            Assert.False(vm.HasDatabaseRecoveryWarning);

            if (store.CorruptBackupPath is not null && File.Exists(store.CorruptBackupPath))
            {
                File.Delete(store.CorruptBackupPath);
            }
        }
        finally
        {
            TryDeleteFiles(tempDb);
            try { if (File.Exists(tempLog)) File.Delete(tempLog); } catch { }
        }
    }

    private static void TryDeleteFiles(string basePath)
    {
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            try
            {
                if (File.Exists(basePath + suffix))
                {
                    File.Delete(basePath + suffix);
                }
            }
            catch
            {
                // Best effort temp cleanup.
            }
        }
    }

    private sealed class RecordingFirewallAdapter : IFirewallComAdapter
    {
        private readonly Lock _sync = new();
        public List<ComFirewallRuleSpec> Specs { get; } = [];
        public int SyncCallCount { get; private set; }
        public int LastSyncThreadId { get; private set; }

        public IReadOnlyList<string> GetExistingRatewallRuleNames()
        {
            lock (_sync)
            {
                SyncCallCount++;
                LastSyncThreadId = Environment.CurrentManagedThreadId;
                return Specs.Select(s => s.Name).ToArray();
            }
        }

        public void AddOrReplaceRule(ComFirewallRuleSpec spec)
        {
            lock (_sync)
            {
                Specs.RemoveAll(s => string.Equals(s.Name, spec.Name, StringComparison.OrdinalIgnoreCase));
                Specs.Add(spec);
            }
        }

        public bool RemoveRule(string ratewallRuleName)
        {
            lock (_sync)
            {
                return Specs.RemoveAll(s => string.Equals(s.Name, ratewallRuleName, StringComparison.OrdinalIgnoreCase)) > 0;
            }
        }

        public int RemoveAllRatewallRules()
        {
            lock (_sync)
            {
                var c = Specs.Count;
                Specs.Clear();
                return c;
            }
        }
    }
}
