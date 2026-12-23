using System.Windows.Threading;
using Ratewall.App.ViewModels;
using Ratewall.Core.Engine;
using Ratewall.Core.Logging;
using Ratewall.Core.Quotas;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Tests;

public sealed class RollingQuotaMonitorTests
{
    private const long Mb = 1024L * 1024L;

    [Fact]
    public void MidHourCrossing_ByTrafficThreshold_EnforcesWithoutWaitingForHourlyBoundary()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_rqm_delta_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_rqm_delta_{Guid.NewGuid():N}.log");
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 23, 14, 2, 0, TimeSpan.Zero));
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            const string appPath = @"C:\Apps\HeavyApp.exe";

            // Existing download cap must NEVER be relaxed when quota auto-blocks.
            store.UpsertAppPolicy(new AppPolicy
            {
                AppPath = appPath,
                AppName = "HeavyApp.exe",
                Action = AppDefaultAction.Allow,
                DownloadLimitBytesPerSec = 512_000,
                UpdatedUtc = clock.GetUtcNow()
            });

            store.UpsertQuota(new TrafficQuota
            {
                Id = "q-delta",
                Name = "HeavyApp 150MB",
                AppPath = appPath,
                Period = QuotaPeriod.Monthly,
                LimitBytes = 150 * Mb,
                AutoBlockOnExceeded = true,
                IsEnabled = true
            });

            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                enableMonitorIcons: false,
                timeProvider: clock);

            vm.OperatingMode = EngineOperatingMode.DryRun;
            vm.QuotaSoftCheckIntervalMinutes = 5;
            vm.QuotaSoftCheckDeltaMb = 100;
            vm.RehydrateRollingQuotaMonitor();

            // 80 MB mid-hour: below both 100 MB trigger and 150 MB quota -> no trigger yet.
            var first = vm.RecordLiveTrafficAndCheckQuotas(
                clock.GetUtcNow().AddSeconds(10),
                [(appPath, "HeavyApp.exe", 80 * Mb, 0)]);
            Assert.Null(first);
            Assert.Equal(AppDefaultAction.Allow, store.GetAppPolicy(appPath)!.Action);

            // Another 80 MB (160 MB total, delta since last check = 160 MB >= 100 MB) -> immediate soft trigger & block!
            clock.Advance(TimeSpan.FromSeconds(10));
            var second = vm.RecordLiveTrafficAndCheckQuotas(
                clock.GetUtcNow(),
                [(appPath, "HeavyApp.exe", 80 * Mb, 0)]);
            Assert.NotNull(second);
            Assert.Equal(QuotaEvaluationTrigger.SoftTrafficThreshold, second.Trigger);
            Assert.False(second.FlushedToDatabase); // zero sub-hourly DB writes!

            var blocked = store.GetAppPolicy(appPath);
            Assert.NotNull(blocked);
            Assert.Equal(AppDefaultAction.Block, blocked.Action);
            Assert.Equal(512_000, blocked.DownloadLimitBytesPerSec); // existing cap preserved (never relaxed)
            Assert.Empty(store.GetHourlySeries(clock.GetUtcNow().AddHours(-1), clock.GetUtcNow()));
        }
        finally
        {
            CleanupFiles(tempDb, tempLog);
        }
    }

    [Fact]
    public void MidHourCrossing_ByTimeInterval_EnforcesWithoutWaitingForHourlyBoundary()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_rqm_time_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_rqm_time_{Guid.NewGuid():N}.log");
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 23, 14, 0, 0, TimeSpan.Zero));
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            const string appPath = @"C:\Apps\SlowLeak.exe";

            // Seed 140 MB already in DB; quota is 150 MB.
            store.RecordTrafficDelta(clock.GetUtcNow(), appPath, "SlowLeak.exe", 140 * Mb, 0);
            store.UpsertQuota(new TrafficQuota
            {
                Id = "q-time",
                Name = "SlowLeak 150MB",
                AppPath = appPath,
                Period = QuotaPeriod.Daily,
                LimitBytes = 150 * Mb,
                AutoBlockOnExceeded = true,
                IsEnabled = true
            });

            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                enableMonitorIcons: false,
                timeProvider: clock);

            vm.OperatingMode = EngineOperatingMode.DryRun;
            vm.QuotaSoftCheckIntervalMinutes = 5;
            vm.QuotaSoftCheckDeltaMb = 100;
            vm.RehydrateRollingQuotaMonitor();

            // Only 20 MB new traffic (< 100 MB delta threshold), but crosses 150 MB quota (140 + 20 = 160 MB).
            clock.Advance(TimeSpan.FromMinutes(2));
            Assert.Null(vm.RecordLiveTrafficAndCheckQuotas(
                clock.GetUtcNow(),
                [(appPath, "SlowLeak.exe", 20 * Mb, 0)]));
            Assert.Null(store.GetAppPolicy(appPath));

            // Advance past 5-minute soft interval -> triggers SoftTimeInterval and enforces immediately!
            clock.Advance(TimeSpan.FromMinutes(3));
            var outcome = vm.RecordLiveTrafficAndCheckQuotas(clock.GetUtcNow(), []);
            Assert.NotNull(outcome);
            Assert.Equal(QuotaEvaluationTrigger.SoftTimeInterval, outcome.Trigger);
            Assert.False(outcome.FlushedToDatabase);
            Assert.Equal(AppDefaultAction.Block, store.GetAppPolicy(appPath)?.Action);
        }
        finally
        {
            CleanupFiles(tempDb, tempLog);
        }
    }

    [Fact]
    public void MidHourRestart_BeforeRehydration_FallsBackToHourlyBoundaryCheck_AndRehydrateCombinesDbPlusLive()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_rqm_cold_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_rqm_cold_{Guid.NewGuid():N}.log");
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 23, 14, 15, 0, TimeSpan.Zero));
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            const string appPath = @"C:\Apps\ColdApp.exe";

            // Simulate pre-restart usage already saved in DB for the 14:00 hour bucket.
            store.RecordTrafficDelta(new DateTimeOffset(2026, 12, 23, 14, 5, 0, TimeSpan.Zero), appPath, "ColdApp.exe", 60 * Mb, 0);
            store.UpsertQuota(new TrafficQuota
            {
                Id = "q-cold",
                Name = "ColdApp 150MB",
                AppPath = appPath,
                Period = QuotaPeriod.Daily,
                LimitBytes = 150 * Mb,
                AutoBlockOnExceeded = true,
                IsEnabled = true
            });

            // Cold monitor (simulating post-restart before Rehydrate finishes).
            var monitor = new RollingQuotaMonitor(
                clock,
                softCheckInterval: TimeSpan.FromMinutes(5),
                softCheckTrafficThresholdBytes: 100 * Mb,
                logger: logger);
            Assert.False(monitor.IsRehydrated);

            // Even with 120 MB live bytes and +10 minutes elapsed, soft triggers stay silent before Rehydrate.
            clock.Advance(TimeSpan.FromMinutes(10));
            monitor.RecordLiveTraffic(clock.GetUtcNow(), appPath, "ColdApp.exe", 120 * Mb, 0);
            Assert.Null(monitor.EvaluateIfDue(store, clock.GetUtcNow()));

            // Reaching the exact hourly boundary (15:00:00) runs authoritative hard check & warms monitor.
            var boundary = new DateTimeOffset(2026, 12, 23, 15, 0, 0, TimeSpan.Zero);
            clock.Advance(boundary - clock.GetUtcNow());
            var hard = monitor.EvaluateIfDue(store, boundary);
            Assert.NotNull(hard);
            Assert.Equal(QuotaEvaluationTrigger.HourlyBoundaryHardCheck, hard.Trigger);
            Assert.True(hard.FlushedToDatabase);
            Assert.True(monitor.IsRehydrated);
            var hardStatus = Assert.Single(hard.Statuses);
            Assert.Equal(180 * Mb, hardStatus.UsedBytes); // 60 MB DB + 120 MB flushed live, zero double-count
            Assert.Equal(QuotaAlertLevel.Exceeded, hardStatus.Level);

            // Now verify Rehydrate mid-hour combines DB current bucket + live bytes without double-counting.
            var monitor2 = new RollingQuotaMonitor(clock, TimeSpan.FromMinutes(5), 100 * Mb, logger);
            store.RecordTrafficDelta(new DateTimeOffset(2026, 12, 23, 15, 5, 0, TimeSpan.Zero), appPath, "ColdApp.exe", 10 * Mb, 0);
            monitor2.RecordLiveTraffic(new DateTimeOffset(2026, 12, 23, 15, 6, 0, TimeSpan.Zero), appPath, "ColdApp.exe", 15 * Mb, 0);
            monitor2.Rehydrate(store, new DateTimeOffset(2026, 12, 23, 15, 7, 0, TimeSpan.Zero));
            var merged = Assert.Single(monitor2.EvaluateEffectiveStatuses(store, new DateTimeOffset(2026, 12, 23, 15, 7, 0, TimeSpan.Zero)));
            Assert.Equal(205 * Mb, merged.UsedBytes); // 180 + 10 (DB) + 15 (unflushed live) = 205 MB exact
        }
        finally
        {
            CleanupFiles(tempDb, tempLog);
        }
    }

    [Fact]
    public void MonitoringOnly_MidHourQuotaCrossing_LogsOnlyAndNeverEnforces()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_rqm_mon_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_rqm_mon_{Guid.NewGuid():N}.log");
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 23, 14, 10, 0, TimeSpan.Zero));
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            const string appPath = @"C:\Apps\Observer.exe";

            store.UpsertQuota(new TrafficQuota
            {
                Id = "q-mon",
                Name = "Observer 50MB",
                AppPath = appPath,
                Period = QuotaPeriod.Monthly,
                LimitBytes = 50 * Mb,
                AutoBlockOnExceeded = true,
                IsEnabled = true
            });

            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                enableMonitorIcons: false,
                timeProvider: clock);

            Assert.Equal(EngineOperatingMode.MonitoringOnly, vm.OperatingMode);
            vm.RehydrateRollingQuotaMonitor();

            var outcome = vm.RecordLiveTrafficAndCheckQuotas(
                clock.GetUtcNow().AddSeconds(5),
                [(appPath, "Observer.exe", 120 * Mb, 0)]);
            Assert.NotNull(outcome);
            Assert.Equal(QuotaEvaluationTrigger.SoftTrafficThreshold, outcome.Trigger);

            // Non-negotiable invariant: MonitoringOnly MUST NEVER block apps or activate Panic.
            Assert.Null(store.GetAppPolicy(appPath));
            Assert.False(vm.IsPanicMode);
            Assert.Contains(vm.RecentAlerts, a => a.Contains("MONITORING ONLY", StringComparison.OrdinalIgnoreCase) && a.Contains("Observer 50MB", StringComparison.Ordinal));
            Assert.Contains(store.GetAlertTimelineEntries(20), a => a.Details.Contains("MONITORING ONLY", StringComparison.OrdinalIgnoreCase) && a.Details.Contains("Observer 50MB", StringComparison.Ordinal));
        }
        finally
        {
            CleanupFiles(tempDb, tempLog);
        }
    }

    [Fact]
    public void ExactHourlyBoundaryCrossing_PreservesAuthoritativeBehaviorAndSafetyPrecedence()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_rqm_bound_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_rqm_bound_{Guid.NewGuid():N}.log");
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 23, 14, 55, 0, TimeSpan.Zero));
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            const string appPath = @"C:\Apps\BoundaryApp.exe";

            store.UpsertQuota(new TrafficQuota
            {
                Id = "q-global-bound",
                Name = "Global 80MB",
                AppPath = null,
                Period = QuotaPeriod.Daily,
                LimitBytes = 80 * Mb,
                AutoBlockOnExceeded = true,
                IsEnabled = true
            });

            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                enableMonitorIcons: false,
                timeProvider: clock);

            vm.OperatingMode = EngineOperatingMode.DryRun;
            vm.RehydrateRollingQuotaMonitor();

            // Record 90 MB right before boundary, without triggering the 100 MB soft delta or 5-min soft interval yet.
            vm.RecordLiveTrafficAndCheckQuotas(
                new DateTimeOffset(2026, 12, 23, 14, 59, 0, TimeSpan.Zero),
                [(appPath, "BoundaryApp.exe", 90 * Mb, 0)]);
            Assert.False(vm.IsPanicMode);

            // Roll over to exact 15:00:00 hourly boundary -> hard check flushes 90 MB to DB and activates Panic once.
            var exactBoundary = new DateTimeOffset(2026, 12, 23, 15, 0, 0, TimeSpan.Zero);
            clock.Advance(exactBoundary - clock.GetUtcNow());
            var outcome = vm.RecordLiveTrafficAndCheckQuotas(exactBoundary, []);
            Assert.NotNull(outcome);
            Assert.Equal(QuotaEvaluationTrigger.HourlyBoundaryHardCheck, outcome.Trigger);
            Assert.True(outcome.FlushedToDatabase);
            Assert.True(vm.IsPanicMode);

            // Authoritative DB check matches byte-for-byte.
            var dbStatus = Assert.Single(store.EvaluateQuotas(exactBoundary));
            Assert.Equal(90 * Mb, dbStatus.UsedBytes);
            Assert.Equal(QuotaAlertLevel.Exceeded, dbStatus.Level);

            // Ratewall self-protection guard: self-targeting Auto-Block quota never creates a Block policy.
            var selfPath = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(selfPath))
            {
                store.UpsertQuota(new TrafficQuota
                {
                    Id = "q-self",
                    Name = "Self Guard",
                    AppPath = selfPath,
                    Period = QuotaPeriod.Daily,
                    LimitBytes = 1024,
                    AutoBlockOnExceeded = true,
                    IsEnabled = true
                });
                store.RecordTrafficDelta(exactBoundary, selfPath, "Self", 4096, 0);
                vm.EvaluateAndEnforceQuotasNow();
                Assert.Null(store.GetAppPolicy(selfPath));
            }
        }
        finally
        {
            CleanupFiles(tempDb, tempLog);
        }
    }

    private static void CleanupFiles(string dbPath, string logPath)
    {
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            try { if (File.Exists(dbPath + suffix)) File.Delete(dbPath + suffix); } catch { }
        }

        try { if (File.Exists(logPath)) File.Delete(logPath); } catch { }
    }
}
