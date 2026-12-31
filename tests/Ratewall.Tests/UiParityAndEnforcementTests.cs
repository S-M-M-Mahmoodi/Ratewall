using System.Net;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Threading;
using Ratewall.App.ViewModels;
using Ratewall.App.Views;
using Ratewall.Core.Engine;
using Ratewall.Core.Firewall;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Adapters;
using Ratewall.Platform.Windows.Connections;
using Ratewall.Platform.Windows.Diagnostics;
using Ratewall.Platform.Windows.Firewall;
using Ratewall.Platform.Windows.Monitoring;
using Ratewall.Platform.Windows.Processes;

namespace Ratewall.Tests;

public sealed class UiParityAndEnforcementTests
{
    private sealed class FakeFirewallComAdapter : IFirewallComAdapter
    {
        public Dictionary<string, ComFirewallRuleSpec> Rules { get; } = new(StringComparer.OrdinalIgnoreCase);

        public IReadOnlyList<string> GetExistingRatewallRuleNames() => [.. Rules.Keys];

        public void AddOrReplaceRule(ComFirewallRuleSpec spec) => Rules[spec.Name] = spec;

        public bool RemoveRule(string ratewallRuleName) => Rules.Remove(ratewallRuleName);

        public int RemoveAllRatewallRules()
        {
            var count = Rules.Count;
            Rules.Clear();
            return count;
        }
    }

    [Fact]
    public void PerAppUploadCapAndFocusDistraction_PersistAndEnforceInComAndFirewallEngine()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_uipar_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_uipar_{Guid.NewGuid():N}.log");
        try
        {
            var fakeCom = new FakeFirewallComAdapter();
            var comBackend = new WindowsComFirewallBackend(fakeCom);
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                comFirewallBackend: comBackend,
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                comResyncDebounce: TimeSpan.FromMilliseconds(10),
                enableMonitorIcons: false);

            var row = new AppRowViewModel
            {
                AppKey = @"c:\apps\social.exe",
                ProcessName = "social.exe",
                PolicyPath = @"C:\Apps\social.exe",
                DisplayPath = @"C:\Apps\social.exe",
                PidSummary = "PID 4242",
                ActiveConnections = 2,
                EstablishedConnections = 2,
                LiveSpeedText = "0 B/s",
                SessionUsageText = "0 B",
                IsAccessDenied = false,
                IsProxyOrVpn = false
            };

            // Set Upload cap AND Focus Distraction tag
            vm.UpdateAppPolicy(row, uploadLimitBps: 150 * 1024L, isDistraction: true);

            var stored = store.GetAppPolicy(@"C:\Apps\social.exe");
            Assert.NotNull(stored);
            Assert.Equal(150 * 1024L, stored.UploadLimitBytesPerSec);
            Assert.True(stored.IsDistractionApp);

            // Subsequent download cap edit from refreshed row must preserve IsDistractionApp & UploadLimitBytesPerSec
            var refreshedRow = new AppRowViewModel
            {
                AppKey = row.AppKey,
                ProcessName = row.ProcessName,
                PolicyPath = row.PolicyPath,
                DisplayPath = row.DisplayPath,
                PidSummary = row.PidSummary,
                ActiveConnections = row.ActiveConnections,
                EstablishedConnections = row.EstablishedConnections,
                LiveSpeedText = row.LiveSpeedText,
                SessionUsageText = row.SessionUsageText,
                IsAccessDenied = false,
                IsProxyOrVpn = false,
                UploadLimitBps = stored.UploadLimitBytesPerSec,
                IsDistraction = stored.IsDistractionApp
            };
            vm.UpdateAppPolicy(refreshedRow, downloadLimitBps: 250 * 1024L);

            stored = store.GetAppPolicy(@"C:\Apps\social.exe");
            Assert.NotNull(stored);
            Assert.Equal(250 * 1024L, stored.DownloadLimitBytesPerSec);
            Assert.Equal(150 * 1024L, stored.UploadLimitBytesPerSec);
            Assert.True(stored.IsDistractionApp);

            // Verify COM backend enforces distraction blocking ONLY when ActiveProfile == Focus
            var safety = new SafetyOptions { ExemptLanTraffic = true };
            var normalSync = comBackend.SyncRules([], [stored], isPanicMode: false, safety, isElevated: true, activeProfile: FirewallProfileKind.Normal);
            Assert.True(normalSync.Succeeded);
            Assert.Empty(fakeCom.Rules);

            var focusSync = comBackend.SyncRules([], [stored], isPanicMode: false, safety, isElevated: true, activeProfile: FirewallProfileKind.Focus);
            Assert.True(focusSync.Succeeded);
            var focusRule = Assert.Single(fakeCom.Rules.Values);
            Assert.Contains("Focus-blocked", focusRule.Description, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(0, focusRule.Action); // Block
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

    [Fact]
    public void AskQueue_ResolveAskPrompt_PersistsPermanentAndAppliesSessionDecisions()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_askres_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_askres_{Guid.NewGuid():N}.log");
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                uiPostOverride: a => a(),
                enableMonitorIcons: false);

            // Permanent Block decision persists AppPolicy & clears pending prompt
            vm.SimulateAskPromptCommand.Execute(null);
            var permItem = Assert.Single(vm.PendingAskPrompts);
            vm.ResolveAskPrompt(permItem, AskResolution.BlockPermanent);
            Assert.Empty(vm.PendingAskPrompts);

            var permPolicy = store.GetAppPolicy(permItem.AppPath);
            Assert.NotNull(permPolicy);
            Assert.Equal(AppDefaultAction.Block, permPolicy.Action);

            // Session-only Allow resolves without persisting a permanent policy
            vm.SimulateAskPromptCommand.Execute(null);
            var sessionItem = Assert.Single(vm.PendingAskPrompts);
            vm.ResolveAskPrompt(sessionItem, AskResolution.AllowSessionOnly);
            Assert.Empty(vm.PendingAskPrompts);
            Assert.Null(store.GetAppPolicy(sessionItem.AppPath));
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

    [Fact]
    public void QuotaAutoBlock_MigratesV3ToV4_AndBlocksExceededPerAppOrActivatesPanicInActiveModesOnly()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_qv4_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_qv4_{Guid.NewGuid():N}.log");
        try
        {
            using (var initial = new SqliteTrafficStore(tempDb))
            {
                Assert.Equal(4, initial.SchemaVersion);
            }

            // Downgrade DB marker to simulate an older v3 schema (without auto_block_on_exceeded column)
            var pathBytes = System.Text.Encoding.UTF8.GetBytes(tempDb + "\0");
            Assert.Equal(0, WinSqliteInterop.sqlite3_open_v2(pathBytes, out var rawDb, WinSqliteInterop.SQLITE_OPEN_READWRITE, nint.Zero));
            using (var safeDb = new SafeSqliteDbHandle(rawDb))
            {
                const string downgradeSql = """
                    CREATE TABLE quotas_v3 (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        app_path TEXT,
                        period INTEGER NOT NULL,
                        limit_bytes INTEGER NOT NULL,
                        warning_pct REAL NOT NULL DEFAULT 80.0,
                        is_enabled INTEGER NOT NULL DEFAULT 1
                    );
                    DROP TABLE quotas;
                    ALTER TABLE quotas_v3 RENAME TO quotas;
                    DELETE FROM schema_migrations WHERE version >= 4;
                    """;
                var sqlBytes = System.Text.Encoding.UTF8.GetBytes(downgradeSql + "\0");
                Assert.Equal(0, WinSqliteInterop.sqlite3_exec(safeDb, sqlBytes, nint.Zero, nint.Zero, out _));
            }

            using var store = new SqliteTrafficStore(tempDb);
            Assert.Equal(SqliteTrafficStore.CurrentSchemaVersion, store.SchemaVersion);
            Assert.False(store.RecoveredFromCorruption);

            var now = DateTimeOffset.UtcNow;
            var appPath = @"C:\Apps\HeavyDownloader.exe";
            store.RecordTrafficDelta(now, appPath, "HeavyDownloader.exe", 5_000_000, 0);
            store.UpsertQuota(new TrafficQuota
            {
                Id = "q-app",
                Name = "Heavy DL Cap",
                AppPath = appPath,
                Period = QuotaPeriod.Monthly,
                LimitBytes = 2_000_000,
                AutoBlockOnExceeded = true,
                IsEnabled = true
            });

            var loaded = Assert.Single(store.GetQuotas());
            Assert.True(loaded.AutoBlockOnExceeded);

            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                uiPostOverride: a => a(),
                enableMonitorIcons: false);

            // In MonitoringOnly, Auto-Block must NEVER modify policies or activate Panic
            vm.EvaluateAndEnforceQuotasNow();
            Assert.Null(store.GetAppPolicy(appPath));
            Assert.False(vm.IsPanicMode);

            // Switch to DRY-RUN (non-Monitoring mode): per-app exceeded quota must auto-block target app automatically
            vm.OperatingMode = EngineOperatingMode.DryRun;
            vm.EvaluateAndEnforceQuotasNow();

            var blocked = store.GetAppPolicy(appPath);
            Assert.NotNull(blocked);
            Assert.Equal(AppDefaultAction.Block, blocked.Action);

            // Global All-Apps exceeded quota activates Panic in active/Dry-Run mode
            store.UpsertQuota(new TrafficQuota
            {
                Id = "q-global",
                Name = "Global Cap",
                AppPath = null,
                Period = QuotaPeriod.Monthly,
                LimitBytes = 1_000_000,
                AutoBlockOnExceeded = true,
                IsEnabled = true
            });
            vm.EvaluateAndEnforceQuotasNow();
            Assert.True(vm.IsPanicMode);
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

    [Fact]
    public void StalePhaseCopyRemoved_ConfirmBlockIpDialogReflectsOperatingMode()
    {
        var root = FindRepoRoot();
        var darkThemePath = Path.Combine(root, "src", "Ratewall.App", "Themes", "DarkTheme.xaml");
        var iconsPath = Path.Combine(root, "src", "Ratewall.App", "Themes", "Icons.xaml");
        var controlsPath = Path.Combine(root, "src", "Ratewall.App", "Themes", "Controls.xaml");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_dlg_{Guid.NewGuid():N}.log");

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

                var risk = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("1.1.1.1"), null);
                foreach (var mode in Enum.GetValues<EngineOperatingMode>())
                {
                    var dlg = new ConfirmBlockIpDialog(IPAddress.Parse("1.1.1.1"), null, risk, mode);
                    var noteText = ((TextBlock)dlg.FindName("ModeNoteText")).Text;
                    Assert.False(string.IsNullOrWhiteSpace(noteText));
                    Assert.DoesNotContain("Phase 3", noteText, StringComparison.OrdinalIgnoreCase);
                    Assert.DoesNotContain("Phase 4", noteText, StringComparison.OrdinalIgnoreCase);
                }

                using var store = new SqliteTrafficStore(":memory:");
                using var logger = new RotatingFileLogger(tempLog);
                using var vm = new MainViewModel(
                    dispatcher,
                    logger,
                    store,
                    new FailOpenWatchdog(_ => { }),
                    uiPostOverride: a => a(),
                    enableMonitorIcons: false);

                Assert.DoesNotContain("Phase 4", vm.AppsPolicyStatusHint, StringComparison.OrdinalIgnoreCase);
                Assert.Contains("Policy Store", vm.AppsPolicyStatusHint, StringComparison.OrdinalIgnoreCase);
                vm.OperatingMode = EngineOperatingMode.DryRun;
                Assert.Contains("DRY-RUN", vm.AppsPolicyStatusHint, StringComparison.OrdinalIgnoreCase);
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
        Assert.True(thread.Join(TimeSpan.FromSeconds(15)), "STA ConfirmBlockIpDialog test timed out.");

        if (staException is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(staException).Throw();
        }
    }

    [Fact]
    public void CleanupRestoreAll_ClearsPerAppCapsAndEmptiesLimiterApps()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_clean_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_clean_{Guid.NewGuid():N}.log");
        try
        {
            var fakeCom = new FakeFirewallComAdapter();
            var comBackend = new WindowsComFirewallBackend(fakeCom);
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                comFirewallBackend: comBackend,
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                enableMonitorIcons: false);

            var chromeRow = new AppRowViewModel
            {
                AppKey = @"c:\program files\google\chrome\application\chrome.exe",
                ProcessName = "chrome.exe",
                PolicyPath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                DisplayPath = @"C:\Program Files\Google\Chrome\Application\chrome.exe",
                PidSummary = "PID 100",
                ActiveConnections = 10,
                EstablishedConnections = 10,
                LiveSpeedText = "0 B/s",
                SessionUsageText = "0 B",
                IsAccessDenied = false,
                IsProxyOrVpn = false
            };
            var svchostRow = new AppRowViewModel
            {
                AppKey = @"c:\windows\system32\svchost.exe",
                ProcessName = "svchost.exe",
                PolicyPath = @"C:\Windows\System32\svchost.exe",
                DisplayPath = @"C:\Windows\System32\svchost.exe",
                PidSummary = "PID 200",
                ActiveConnections = 5,
                EstablishedConnections = 5,
                LiveSpeedText = "0 B/s",
                SessionUsageText = "0 B",
                IsAccessDenied = false,
                IsProxyOrVpn = false
            };

            vm.UpdateAppPolicy(chromeRow, downloadLimitBps: 512_000, uploadLimitBps: 204_800);
            vm.UpdateAppPolicy(svchostRow, downloadLimitBps: 256_000, isPriority: true);
            Assert.Equal(2, vm.LimiterApps.Count);
            Assert.Equal(2, store.GetAllAppPolicies().Count);

            vm.CleanupRestoreAllCommand.Execute(null);

            Assert.Empty(vm.LimiterApps);
            Assert.Empty(store.GetAllAppPolicies());
            Assert.Equal(EngineOperatingMode.MonitoringOnly, vm.OperatingMode);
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

    [Fact]
    public void RefreshApps_UpdatesInPlaceAndFreezesOrderWhilePointerOver()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_inplace_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_inplace_{Guid.NewGuid():N}.log");
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                enableMonitorIcons: false);

            var chromePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
            var svcPath = @"C:\Windows\System32\svchost.exe";

            NetworkMonitorSnapshot MakeSnapshot(int chromeConns, int svcConns) => new(
                DateTimeOffset.UtcNow,
                new EngineStatusSnapshot(
                    EngineOperatingMode.MonitoringOnly, "MONITORING ONLY", true, true, true, "OK", 0, 0,
                    new WinDivertPresenceInfo(false, false, false, AppContext.BaseDirectory, "none"), []),
                new AggregateBandwidthSnapshot(0, 0, 0, 0, 0, 0, 1, false),
                [], [], [],
                [
                    new ObservedAppSnapshot(100, "chrome.exe", chromePath, chromePath, ProcessAccessStatus.FullAccess, chromeConns, chromeConns, 0, 0, "0 B/s", ProxyVpnAwareness.AssessProcess(null), null),
                    new ObservedAppSnapshot(200, "svchost.exe", svcPath, svcPath, ProcessAccessStatus.FullAccess, svcConns, svcConns, 0, 0, "0 B/s", ProxyVpnAwareness.AssessProcess(null), null)
                ],
                new WindowsFirewallAuditReport(DateTimeOffset.UtcNow, 0, [], [], true, null));

            // Initial load: chrome first (10 > 5)
            vm.RefreshApps(MakeSnapshot(10, 5));
            Assert.Equal(2, vm.Apps.Count);
            var originalChromeRef = vm.Apps[0];
            var originalSvcRef = vm.Apps[1];
            Assert.Equal("chrome.exe", originalChromeRef.ProcessName);
            Assert.Equal("svchost.exe", originalSvcRef.ProcessName);

            // While hovering, counts flip (svchost 20 > chrome 2) — order MUST stay frozen and instances reused!
            vm.IsAppsPointerOver = true;
            vm.RefreshApps(MakeSnapshot(2, 20));
            Assert.Same(originalChromeRef, vm.Apps[0]);
            Assert.Same(originalSvcRef, vm.Apps[1]);
            Assert.Equal(2, vm.Apps[0].ActiveConnections);
            Assert.Equal(20, vm.Apps[1].ActiveConnections);

            // Once pointer leaves, reconcile reorders in-place WITHOUT recreating row instances!
            vm.IsAppsPointerOver = false;
            vm.RefreshApps(MakeSnapshot(2, 20));
            Assert.Same(originalSvcRef, vm.Apps[0]);
            Assert.Same(originalChromeRef, vm.Apps[1]);

            // Verify semantic active highlight flags flip accurately
            vm.UpdateAppPolicy(originalChromeRef, action: AppDefaultAction.Allow, downloadLimitBps: 512_000, uploadLimitBps: 204_800);
            originalChromeRef.Action = AppDefaultAction.Allow;
            originalChromeRef.DownloadLimitBps = 512_000;
            originalChromeRef.UploadLimitBps = 204_800;
            Assert.True(originalChromeRef.IsAllowActive);
            Assert.False(originalChromeRef.IsBlockActive);
            Assert.True(originalChromeRef.IsCap500KActive);
            Assert.False(originalChromeRef.IsCap1MActive);
            Assert.False(originalChromeRef.IsCapCustomDlActive);
            Assert.True(originalChromeRef.IsCapUlActive);
            Assert.False(originalChromeRef.IsUnlimitedActive);

            originalChromeRef.DownloadLimitBps = 250 * 1024;
            Assert.False(originalChromeRef.IsCap500KActive);
            Assert.True(originalChromeRef.IsCapCustomDlActive);

            originalChromeRef.DownloadLimitBps = 0;
            originalChromeRef.UploadLimitBps = 0;
            Assert.True(originalChromeRef.IsUnlimitedActive);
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

    [Fact]
    public void ClearLimiterAppCap_RemovesSingleAppCapsWhileKeepingBlockOrDistractionPolicy()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_clrcap_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_clrcap_{Guid.NewGuid():N}.log");
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                enableMonitorIcons: false);

            var chromeRow = new AppRowViewModel
            {
                AppKey = @"c:\apps\chrome.exe",
                ProcessName = "chrome.exe",
                PolicyPath = @"C:\Apps\chrome.exe",
                DisplayPath = @"C:\Apps\chrome.exe",
                PidSummary = "PID 1",
                ActiveConnections = 1,
                EstablishedConnections = 1,
                LiveSpeedText = "0 B/s",
                SessionUsageText = "0 B",
                IsAccessDenied = false,
                IsProxyOrVpn = false
            };

            vm.UpdateAppPolicy(chromeRow, action: AppDefaultAction.Block, downloadLimitBps: 512_000, uploadLimitBps: 100_000, isPriority: true, isDistraction: true);
            var limiterRow = Assert.Single(vm.LimiterApps);

            vm.ClearLimiterAppCapCommand.Execute(limiterRow);

            Assert.Empty(vm.LimiterApps);
            var policy = store.GetAppPolicy(@"C:\Apps\chrome.exe");
            Assert.NotNull(policy);
            Assert.Equal(0, policy.DownloadLimitBytesPerSec);
            Assert.Equal(0, policy.UploadLimitBytesPerSec);
            Assert.False(policy.IsPriorityUnthrottled);
            Assert.Equal(AppDefaultAction.Block, policy.Action);
            Assert.True(policy.IsDistractionApp);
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

    [Fact]
    public void NumericInputTextProperties_AllowClearingAndRetypingWithoutSnapping()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_numtxt_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_numtxt_{Guid.NewGuid():N}.log");
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                enableMonitorIcons: false);

            // DL custom speed: clearing & typing single digit must NOT snap back to 10
            vm.CustomSpeedKbText = "";
            Assert.Equal("", vm.CustomSpeedKbText);
            vm.CustomSpeedKbText = "2";
            Assert.Equal("2", vm.CustomSpeedKbText);
            vm.CustomSpeedKbText = "250";
            Assert.Equal("250", vm.CustomSpeedKbText);
            Assert.Equal(250, vm.CustomSpeedKbPerSec);

            // UL custom speed: clearing & retyping
            vm.CustomUploadSpeedKbText = "";
            Assert.Equal("", vm.CustomUploadSpeedKbText);
            vm.CustomUploadSpeedKbText = "1";
            Assert.Equal("1", vm.CustomUploadSpeedKbText);
            vm.CustomUploadSpeedKbText = "128";
            Assert.Equal(128, vm.CustomUploadSpeedKbPerSec);

            // Ask timeout: clearing & typing out-of-range prefix keeps text until NormalizeNumericInputs
            vm.AskTimeoutSecondsText = "";
            Assert.Equal("", vm.AskTimeoutSecondsText);
            vm.AskTimeoutSecondsText = "3";
            Assert.Equal("3", vm.AskTimeoutSecondsText);
            vm.AskTimeoutSecondsText = "45";
            Assert.Equal(45, vm.AskTimeoutSeconds);

            // Quota GB: decimal prefix & fraction allowed freely
            vm.NewQuotaLimitGbText = "";
            Assert.Equal("", vm.NewQuotaLimitGbText);
            vm.NewQuotaLimitGbText = "0.";
            Assert.Equal("0.", vm.NewQuotaLimitGbText);
            vm.NewQuotaLimitGbText = "2.5";
            Assert.Equal(2.5, vm.NewQuotaLimitGb, 3);

            // Out-of-range text clamps cleanly ONLY on NormalizeNumericInputs
            vm.CustomSpeedKbText = "2";
            vm.AskTimeoutSecondsText = "200";
            vm.NewQuotaLimitGbText = "0.01";
            vm.NormalizeNumericInputs();
            Assert.Equal("10", vm.CustomSpeedKbText);
            Assert.Equal(10, vm.CustomSpeedKbPerSec);
            Assert.Equal("120", vm.AskTimeoutSecondsText);
            Assert.Equal(120, vm.AskTimeoutSeconds);
            Assert.Equal("0.1", vm.NewQuotaLimitGbText);
            Assert.Equal(0.1, vm.NewQuotaLimitGb, 3);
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

    private sealed class FakeStartupManager : IWindowsStartupManager
    {
        public bool Enabled { get; set; }
        public bool ElevatedTaskEnabled { get; set; }
        public bool ShouldFail { get; set; }
        public string? LastPath { get; private set; }
        public bool LastStartMinimized { get; private set; }
        public bool LastElevatedStartMinimized { get; private set; }
        public int Calls { get; private set; }
        public int ElevatedCalls { get; private set; }

        public bool IsEnabled() => Enabled;

        public bool TrySetEnabled(bool enabled, string executablePath, out string? errorMessage, bool startMinimized = false)
        {
            Calls++;
            LastPath = executablePath;
            LastStartMinimized = startMinimized;
            if (ShouldFail)
            {
                errorMessage = "Simulated registry access denied.";
                return false;
            }

            Enabled = enabled;
            errorMessage = null;
            return true;
        }

        public bool IsElevatedTaskEnabled() => ElevatedTaskEnabled;

        public bool TrySetElevatedTaskEnabled(bool enabled, string executablePath, bool isElevated, out string? errorMessage, bool startMinimized = false)
        {
            ElevatedCalls++;
            LastPath = executablePath;
            LastElevatedStartMinimized = startMinimized;
            if (!isElevated)
            {
                errorMessage = "Elevated startup requires running Ratewall as Administrator.";
                return false;
            }

            if (ShouldFail)
            {
                errorMessage = "Simulated Task Scheduler failure.";
                return false;
            }

            ElevatedTaskEnabled = enabled;
            errorMessage = null;
            return true;
        }
    }

    [Fact]
    public void ConnectionsSort_SortsByTrafficDownloadUploadAndProcessAccurately()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_csort_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_csort_{Guid.NewGuid():N}.log");
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true,
                uiPostOverride: a => a(),
                enableMonitorIcons: false);

            var noCdn = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("198.51.100.10"), null);
            var noProxy = ProxyVpnAwareness.AssessProcess(null);

            LiveConnectionEntry MakeConn(string proc, int pid, string proto, string state, long? rx, long? tx) => new(
                "TCP", proto, false, pid, proc, $@"C:\Apps\{proc}", $@"C:\Apps\{proc}", ProcessAccessStatus.FullAccess,
                IPAddress.Parse("192.168.1.10"), 50000 + pid, IPAddress.Parse("198.51.100.10"), 443,
                state, null, rx, tx, noCdn, noProxy);

            var snap = new NetworkMonitorSnapshot(
                DateTimeOffset.UtcNow,
                new EngineStatusSnapshot(
                    EngineOperatingMode.MonitoringOnly, "MONITORING ONLY", true, true, true, "OK", 0, 0,
                    new WinDivertPresenceInfo(false, false, false, AppContext.BaseDirectory, "none"), []),
                new AggregateBandwidthSnapshot(0, 0, 0, 0, 0, 0, 1, false),
                [], [],
                [
                    MakeConn("zeta_dl.exe", 1, "TLS", "ESTABLISHED", 9000, 100),     // Total 9100, highest DL
                    MakeConn("alpha_ul.exe", 2, "TCP", "ESTABLISHED", 500, 12000),   // Total 12500, highest total & UL
                    MakeConn("mid_udp.exe", 3, "UDP", "LISTEN", null, null)          // Unknown bytes (-1)
                ],
                [],
                new WindowsFirewallAuditReport(DateTimeOffset.UtcNow, 0, [], [], true, null));

            // Default: Traffic (Total) -> alpha_ul (12500), zeta_dl (9100), mid_udp (-1)
            Assert.Equal("Traffic (Total)", vm.ConnectionsSortMode);
            vm.RefreshConnections(snap);
            Assert.Equal(["alpha_ul.exe", "zeta_dl.exe", "mid_udp.exe"], vm.Connections.Select(c => c.Entry.ProcessName).ToArray());
            Assert.Equal([12500L, 9100L, -1L], vm.Connections.Select(c => c.TotalBytes).ToArray());

            // Download -> zeta_dl (9000), alpha_ul (500), mid_udp (-1)
            vm.ConnectionsSortMode = "Download";
            vm.RefreshConnections(snap);
            Assert.Equal(["zeta_dl.exe", "alpha_ul.exe", "mid_udp.exe"], vm.Connections.Select(c => c.Entry.ProcessName).ToArray());

            // Upload -> alpha_ul (12000), zeta_dl (100), mid_udp (-1)
            vm.ConnectionsSortMode = "Upload";
            vm.RefreshConnections(snap);
            Assert.Equal(["alpha_ul.exe", "zeta_dl.exe", "mid_udp.exe"], vm.Connections.Select(c => c.Entry.ProcessName).ToArray());

            // Process -> alphabetical
            vm.ConnectionsSortMode = "Process";
            vm.RefreshConnections(snap);
            Assert.Equal(["alpha_ul.exe", "mid_udp.exe", "zeta_dl.exe"], vm.Connections.Select(c => c.Entry.ProcessName).ToArray());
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

    [Fact]
    public void StartWithWindows_ToggleCallsStartupManagerAndRevertsOnFailure()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_start_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_start_{Guid.NewGuid():N}.log");
        try
        {
            var fakeStartup = new FakeStartupManager { Enabled = true };
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher,
                logger,
                store,
                new FailOpenWatchdog(_ => { }),
                uiPostOverride: a => a(),
                enableMonitorIcons: false,
                startupManager: fakeStartup);

            // Initial state mirrors OS registry truth
            Assert.True(vm.StartWithWindows);

            // Disable succeeds
            vm.StartWithWindows = false;
            Assert.False(vm.StartWithWindows);
            Assert.False(fakeStartup.Enabled);
            Assert.Equal(1, fakeStartup.Calls);

            // Re-enable failure cleanly reverts switch and reports error
            fakeStartup.ShouldFail = true;
            vm.StartWithWindows = true;
            Assert.False(vm.StartWithWindows);
            Assert.Contains("Simulated registry access denied", vm.StatusToast, StringComparison.Ordinal);

            // Re-enable succeeds
            fakeStartup.ShouldFail = false;
            vm.StartWithWindows = true;
            Assert.True(vm.StartWithWindows);
            Assert.True(fakeStartup.Enabled);
            Assert.False(string.IsNullOrWhiteSpace(fakeStartup.LastPath));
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

    [Fact]
    public void CopyConnectionDetails_IncludesPathGeoIpBytesAndRdns()
    {
        var noCdn = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("142.250.27.188"), "dns.google");
        var noProxy = ProxyVpnAwareness.AssessProcess(null);
        const string exePath = @"C:\Users\Test\AppData\Local\Programs\Antigravity\resources\bin\language_server.exe";
        var entry = new LiveConnectionEntry(
            "TCP", "TLS", false, 13036, "language_server.exe", exePath, exePath,
            ProcessAccessStatus.FullAccess,
            IPAddress.Parse("172.23.0.183"), 51234,
            IPAddress.Parse("142.250.27.188"), 443,
            "ESTABLISHED", "dns.google", 4096, 1024, noCdn, noProxy);

        var row = new ConnectionRowViewModel(
            Entry: entry,
            AppLabel: "language_server.exe (13036)",
            ProtocolLabel: "TLS",
            IpVersionLabel: "IPv4",
            State: "ESTABLISHED",
            LocalEndpoint: "172.23.0.183:51234",
            RemoteEndpoint: "142.250.27.188:443",
            ReverseDnsDisplay: "dns.google",
            BytesDisplay: "↓ 4.00 KB / ↑ 1.00 KB",
            IsSharedCdn: noCdn.IsSharedCdnOrCritical,
            CdnProvider: noCdn.ProviderName,
            CdnWarningText: noCdn.WarningMessage,
            IsProxyOrVpn: false,
            VerdictBadge: "MONITOR",
            GeoIpDisplay: "US · Google",
            GeoIpTooltip: "United States",
            TotalBytes: 5120);

        var copied = MainViewModel.FormatConnectionCopyText(row);
        Assert.Contains("language_server.exe (13036)", copied, StringComparison.Ordinal);
        Assert.Contains($"Path: {exePath}", copied, StringComparison.Ordinal);
        Assert.Contains("TLS (IPv4)", copied, StringComparison.Ordinal);
        Assert.Contains("ESTABLISHED", copied, StringComparison.Ordinal);
        Assert.Contains("172.23.0.183:51234 -> 142.250.27.188:443", copied, StringComparison.Ordinal);
        Assert.Contains("GeoIP: US · Google", copied, StringComparison.Ordinal);
        Assert.Contains("Bytes: ↓ 4.00 KB / ↑ 1.00 KB", copied, StringComparison.Ordinal);
        Assert.Contains("rDNS: dns.google", copied, StringComparison.Ordinal);
    }

    [Fact]
    public void StartElevatedWithWindows_RequiresAdminDisablesStandardRunAndGeneratesValidTaskXml()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_elevstart_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_elevstart_{Guid.NewGuid():N}.log");
        try
        {
            // Non-admin attempt must refuse and keep switch false
            var fake = new FakeStartupManager { Enabled = true, ElevatedTaskEnabled = false };
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using (var nonAdminVm = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger, store, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => false, uiPostOverride: a => a(),
                enableMonitorIcons: false, startupManager: fake))
            {
                Assert.True(nonAdminVm.StartWithWindows);
                Assert.False(nonAdminVm.StartElevatedWithWindows);
                nonAdminVm.StartElevatedWithWindows = true;
                Assert.False(nonAdminVm.StartElevatedWithWindows);
                Assert.True(nonAdminVm.StartWithWindows);
                Assert.Contains("Administrator", nonAdminVm.StatusToast, StringComparison.OrdinalIgnoreCase);
            }

            // Admin enable succeeds and automatically disables standard HKCU Run to prevent double-launch
            using (var adminVm = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger, store, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true, uiPostOverride: a => a(),
                enableMonitorIcons: false, startupManager: fake))
            {
                adminVm.StartElevatedWithWindows = true;
                Assert.True(adminVm.StartElevatedWithWindows);
                Assert.True(fake.ElevatedTaskEnabled);
                Assert.False(adminVm.StartWithWindows);
                Assert.False(fake.Enabled);

                adminVm.StartElevatedWithWindows = false;
                Assert.False(adminVm.StartElevatedWithWindows);
                Assert.False(fake.ElevatedTaskEnabled);
            }

            // Validate generated Task Scheduler XML escaping & safety settings
            var xml = RegistryWindowsStartupManager.BuildElevatedTaskXml(@"C:\Tools\A&B\Ratewall.exe", @"PC\User");
            var doc = System.Xml.Linq.XDocument.Parse(xml);
            Assert.Contains("HighestAvailable", xml, StringComparison.Ordinal);
            Assert.Contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", xml, StringComparison.Ordinal);
            Assert.Contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", xml, StringComparison.Ordinal);
            Assert.Contains("A&amp;B\\Ratewall.exe", xml, StringComparison.Ordinal);
            Assert.NotNull(doc.Root);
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

    [Fact]
    public void SessionAppTraffic_AccumulatesRetainsClosedAppsAndSortsBySessionTraffic()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_sesstraffic_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_sesstraffic_{Guid.NewGuid():N}.log");
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger, store, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true, uiPostOverride: a => a(),
                enableMonitorIcons: false);

            var now = DateTimeOffset.UtcNow;
            var noProxy = ProxyVpnAwareness.AssessProcess(null);

            var liveChrome = new ObservedAppSnapshot(
                ProcessId: 1001,
                ProcessName: "chrome.exe",
                ExecutablePath: @"C:\Apps\chrome.exe",
                DisplayPath: @"C:\Apps\chrome.exe",
                AccessStatus: ProcessAccessStatus.FullAccess,
                ActiveConnectionCount: 8,
                EstablishedCount: 6,
                DownloadBytesPerSec: 1024,
                UploadBytesPerSec: 256,
                FormattedSpeedDisplay: "↓ 1.00 KB/s  ↑ 256 B/s",
                ProxyAdvisory: noProxy,
                SmallIconPng: null);

            var liveUpdater = new ObservedAppSnapshot(
                ProcessId: 2002,
                ProcessName: "Update.exe",
                ExecutablePath: @"C:\Apps\Update.exe",
                DisplayPath: @"C:\Apps\Update.exe",
                AccessStatus: ProcessAccessStatus.FullAccess,
                ActiveConnectionCount: 1,
                EstablishedCount: 1,
                DownloadBytesPerSec: 2 * 1024 * 1024,
                UploadBytesPerSec: 0,
                FormattedSpeedDisplay: "↓ 2.00 MB/s  ↑ 0 B/s",
                ProxyAdvisory: noProxy,
                SmallIconPng: null);

            // Seed metadata while both apps are live, then record traffic.
            vm.RefreshApps(BuildTestSnapshot(now, isElevated: true, apps: [liveChrome, liveUpdater], connections: [], sessionRx: 3 * 1024 * 1024, sessionTx: 512));
            vm.RecordLiveTrafficAndCheckQuotas(now, [
                (@"C:\Apps\chrome.exe", "chrome.exe", 512 * 1024, 128 * 1024),
                (@"C:\Apps\Update.exe", "Update.exe", 2 * 1024 * 1024, 0)
            ]);

            // Now Update.exe has closed all sockets; only chrome.exe remains live.
            vm.AppsSortMode = "Session Traffic";
            vm.RefreshApps(BuildTestSnapshot(now.AddSeconds(5), isElevated: true, apps: [liveChrome], connections: [], sessionRx: 3 * 1024 * 1024, sessionTx: 512), forceReorder: true);

            Assert.Equal(2, vm.Apps.Count);
            Assert.Equal("Update.exe", vm.Apps[0].ProcessName);
            Assert.Equal("Closed", vm.Apps[0].PidSummary);
            Assert.Equal(0, vm.Apps[0].ActiveConnections);
            Assert.Equal(2L * 1024 * 1024, vm.Apps[0].SessionTotalBytes);
            Assert.Contains("2 MB", vm.Apps[0].SessionUsageText, StringComparison.Ordinal);

            Assert.Equal("chrome.exe", vm.Apps[1].ProcessName);
            Assert.Equal(640L * 1024, vm.Apps[1].SessionTotalBytes);
            Assert.Contains("512 KB", vm.Apps[1].SessionUsageText, StringComparison.Ordinal);
            Assert.Contains("128 KB", vm.Apps[1].SessionUsageText, StringComparison.Ordinal);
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

    [Fact]
    public void NonAdminMode_ShowsRequiresAdminForSessionUsageAndConnectionsSummary()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_nonadmin_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_nonadmin_{Guid.NewGuid():N}.log");
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger, store, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => false, uiPostOverride: a => a(),
                enableMonitorIcons: false);

            var now = DateTimeOffset.UtcNow;
            var noProxy = ProxyVpnAwareness.AssessProcess(null);
            var noCdn = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("1.1.1.1"), null);

            var app = new ObservedAppSnapshot(
                3003, "chrome.exe", @"C:\Apps\chrome.exe", @"C:\Apps\chrome.exe",
                ProcessAccessStatus.FullAccess, 1, 0, null, null, "Requires Admin", noProxy, null);

            var udpConn = new LiveConnectionEntry(
                "UDP", "QUIC", false, 3003, "chrome.exe", @"C:\Apps\chrome.exe", @"C:\Apps\chrome.exe",
                ProcessAccessStatus.FullAccess,
                IPAddress.Parse("192.168.1.5"), 50000,
                IPAddress.Parse("1.1.1.1"), 443,
                "LISTEN", null, null, null, noCdn, noProxy);

            var snapshot = BuildTestSnapshot(now, isElevated: false, apps: [app], connections: [udpConn], sessionRx: 1024 * 1024, sessionTx: 2048);
            vm.RefreshApps(snapshot);
            vm.RefreshConnections(snapshot);

            var row = Assert.Single(vm.Apps);
            Assert.Equal("Requires Admin", row.SessionUsageText);
            Assert.Equal(-1L, row.SessionTotalBytes);
            Assert.Contains("Per-socket bytes require Admin", vm.ConnectionsSummaryPrimary, StringComparison.Ordinal);
            Assert.Contains("1 UDP", vm.ConnectionsSummaryPrimary, StringComparison.Ordinal);
            Assert.Contains("1 MB", vm.ConnectionsSummaryPrimary, StringComparison.Ordinal);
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

    [Fact]
    public void RefreshConnections_SummarizesOpenTcpBytesUdpCountAndSessionTotal()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_connsum_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_connsum_{Guid.NewGuid():N}.log");
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger, store, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true, uiPostOverride: a => a(),
                enableMonitorIcons: false);

            var now = DateTimeOffset.UtcNow;
            var noProxy = ProxyVpnAwareness.AssessProcess(null);
            var noCdn = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("142.250.27.188"), null);

            var tcpMeasured = new LiveConnectionEntry(
                "TCP", "TLS", false, 1001, "chrome.exe", @"C:\Apps\chrome.exe", @"C:\Apps\chrome.exe",
                ProcessAccessStatus.FullAccess,
                IPAddress.Parse("192.168.1.5"), 51234,
                IPAddress.Parse("142.250.27.188"), 443,
                "ESTABLISHED", null, 3 * 1024 * 1024, 512 * 1024, noCdn, noProxy);

            var tcpUnmeasured = new LiveConnectionEntry(
                "TCP", "TLS", false, 1001, "chrome.exe", @"C:\Apps\chrome.exe", @"C:\Apps\chrome.exe",
                ProcessAccessStatus.FullAccess,
                IPAddress.Parse("192.168.1.5"), 51235,
                IPAddress.Parse("142.250.27.188"), 443,
                "TIME_WAIT", null, null, null, noCdn, noProxy);

            var udpConn = new LiveConnectionEntry(
                "UDP", "QUIC", false, 1001, "chrome.exe", @"C:\Apps\chrome.exe", @"C:\Apps\chrome.exe",
                ProcessAccessStatus.FullAccess,
                IPAddress.Parse("192.168.1.5"), 51236,
                IPAddress.Any, 0,
                "LISTEN", null, null, null, noCdn, noProxy);

            var snapshot = BuildTestSnapshot(
                now,
                isElevated: true,
                apps: [],
                connections: [tcpMeasured, tcpUnmeasured, udpConn],
                sessionRx: 67L * 1024 * 1024,
                sessionTx: 2L * 1024 * 1024);

            vm.RefreshConnections(snapshot);

            Assert.Contains("Shown: 3 sockets", vm.ConnectionsSummaryPrimary, StringComparison.Ordinal);
            Assert.Contains("1 measured TCP, 1 UDP", vm.ConnectionsSummaryPrimary, StringComparison.Ordinal);
            Assert.Contains("Open TCP Shown: ↓ 3 MB / ↑ 512 KB", vm.ConnectionsSummaryPrimary, StringComparison.Ordinal);
            Assert.Contains("Session Total: ↓ 67 MB / ↑ 2 MB", vm.ConnectionsSummaryPrimary, StringComparison.Ordinal);
            Assert.Contains("Closed connections", vm.ConnectionsSummaryNote, StringComparison.Ordinal);
            Assert.Contains("UDP/QUIC", vm.ConnectionsSummaryNote, StringComparison.Ordinal);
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

    [Fact]
    public void MainWindowAndLicense_RemoveTelemetryCopyAndSetOwnerCopyright()
    {
        var repoRoot = FindRepoRoot();
        var xaml = File.ReadAllText(Path.Combine(repoRoot, "src", "Ratewall.App", "MainWindow.xaml"));
        Assert.DoesNotContain("100% LOCAL", xaml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("NO TELEMETRY", xaml, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("zero telemetry", xaml, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Content=\"Session Traffic\"", xaml, StringComparison.Ordinal);
        Assert.Contains("ConnectionsSummaryPrimary", xaml, StringComparison.Ordinal);

        var license = File.ReadAllText(Path.Combine(repoRoot, "LICENSE"));
        Assert.Contains("MIT License", license, StringComparison.Ordinal);
        Assert.Contains("Copyright (c) 2026 S.M.M.MAHMOODI", license, StringComparison.Ordinal);
    }

    [Fact]
    public void FirewallRuleBuilder_HasAlignedFieldLabelsProtocolDropdownAndBrowseHandler()
    {
        var repoRoot = FindRepoRoot();
        var xaml = File.ReadAllText(Path.Combine(repoRoot, "src", "Ratewall.App", "MainWindow.xaml"));
        var expectedTokens = new[]
        {
            "Rule Name *",
            "Executable Path (Optional)",
            "Remote IP / CIDR",
            "Remote Ports",
            "Local Ports",
            "Text=\"Action\"",
            "Text=\"Direction\"",
            "Text=\"Protocol\"",
            "Text=\"Scope\"",
            "NewRuleProtocol",
            "Content=\"Browse...\"",
            "OnBrowseFirewallRuleAppClick",
            "Configured Ratewall Rules"
        };

        foreach (var token in expectedTokens)
        {
            Assert.Contains(token, xaml, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void LimiterPresets_HaveRecommendedDefaultsPersistCustomEditsApplyLiveAndResetCleanly()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_limpresets_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_limpresets_{Guid.NewGuid():N}.log");
        try
        {
            using (var store = new SqliteTrafficStore(tempDb))
            using (var logger = new RotatingFileLogger(tempLog))
            using (var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger, store, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true, uiPostOverride: a => a(),
                enableMonitorIcons: false))
            {
                Assert.Equal(4, vm.LimiterPresets.Count);
                var unrestricted = vm.LimiterPresets.Single(p => p.Key == "Unrestricted");
                var focus = vm.LimiterPresets.Single(p => p.Key == "Focus");
                var gaming = vm.LimiterPresets.Single(p => p.Key == "Gaming");
                var saver = vm.LimiterPresets.Single(p => p.Key == "Saver");

                Assert.Equal((0L, 0L), (unrestricted.DownloadKbPerSec, unrestricted.UploadKbPerSec));
                Assert.Equal((2048L, 512L), (focus.DownloadKbPerSec, focus.UploadKbPerSec));
                Assert.Equal((0L, 512L), (gaming.DownloadKbPerSec, gaming.UploadKbPerSec));
                Assert.Equal((350L, 128L), (saver.DownloadKbPerSec, saver.UploadKbPerSec));

                // Apply Focus preset via key
                vm.ApplyLimiterPresetCommand.Execute("Focus");
                Assert.Equal("Focus", vm.ActiveLimiterPresetKey);
                Assert.True(focus.IsActive);
                Assert.Equal(2048L * 1024L, vm.GlobalDownloadLimitBps);
                Assert.Equal(512L * 1024L, vm.GlobalUploadLimitBps);

                // Clear & retype Metered Saver without snapping mid-typing, then apply
                saver.DownloadKbText = "";
                Assert.Equal("", saver.DownloadKbText);
                saver.DownloadKbText = "600";
                saver.UploadKbText = "200";
                vm.ApplyLimiterPresetCommand.Execute(saver);
                Assert.Equal("Saver", vm.ActiveLimiterPresetKey);
                Assert.Equal(600L * 1024L, vm.GlobalDownloadLimitBps);
                Assert.Equal(200L * 1024L, vm.GlobalUploadLimitBps);

                // Live update while Saver is active
                saver.DownloadKbText = "450";
                Assert.Equal(450L * 1024L, vm.GlobalDownloadLimitBps);
            }

            // Verify persistence across a fresh MainViewModel on the same SQLite DB
            using (var store2 = new SqliteTrafficStore(tempDb))
            using (var logger2 = new RotatingFileLogger(tempLog))
            using (var vm2 = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger2, store2, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true, uiPostOverride: a => a(),
                enableMonitorIcons: false))
            {
                var saver2 = vm2.LimiterPresets.Single(p => p.Key == "Saver");
                Assert.Equal("Saver", vm2.ActiveLimiterPresetKey);
                Assert.True(saver2.IsActive);
                Assert.Equal(450L, saver2.DownloadKbPerSec);
                Assert.Equal(200L, saver2.UploadKbPerSec);
                Assert.Equal(450L * 1024L, vm2.GlobalDownloadLimitBps);
                Assert.Equal(200L * 1024L, vm2.GlobalUploadLimitBps);

                // Reset restores recommended defaults and re-applies active preset
                vm2.ResetLimiterPresetsCommand.Execute(null);
                Assert.Equal(350L, saver2.DownloadKbPerSec);
                Assert.Equal(128L, saver2.UploadKbPerSec);
                Assert.Equal(350L * 1024L, vm2.GlobalDownloadLimitBps);
                Assert.Equal(128L * 1024L, vm2.GlobalUploadLimitBps);
            }

            // Verify XAML wiring
            var xaml = File.ReadAllText(Path.Combine(FindRepoRoot(), "src", "Ratewall.App", "MainWindow.xaml"));
            Assert.Contains("LimiterPresets", xaml, StringComparison.Ordinal);
            Assert.Contains("ResetLimiterPresetsCommand", xaml, StringComparison.Ordinal);
            Assert.Contains("Editable Profile Caps", xaml, StringComparison.Ordinal);
            Assert.Contains("DownloadKbText", xaml, StringComparison.Ordinal);
            Assert.Contains("UploadKbText", xaml, StringComparison.Ordinal);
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

    [Fact]
    public void AppIconAssets_ExistWithValidMultiSizeIcoAndCsprojWiring()
    {
        var repoRoot = FindRepoRoot();
        var icoPath = Path.Combine(repoRoot, "src", "Ratewall.App", "Assets", "Ratewall.ico");
        var pngPath = Path.Combine(repoRoot, "src", "Ratewall.App", "Assets", "Ratewall.png");
        Assert.True(File.Exists(icoPath), $"Missing icon file: {icoPath}");
        Assert.True(File.Exists(pngPath), $"Missing PNG icon file: {pngPath}");

        var icoBytes = File.ReadAllBytes(icoPath);
        Assert.True(icoBytes.Length > 1000, "ICO file unexpectedly small.");
        Assert.Equal(0, icoBytes[0]);
        Assert.Equal(0, icoBytes[1]);
        Assert.Equal(1, icoBytes[2]);
        Assert.Equal(0, icoBytes[3]);
        var imageCount = BitConverter.ToUInt16(icoBytes, 4);
        Assert.True(imageCount >= 5, $"Expected multi-resolution ICO with >= 5 frames, got {imageCount}.");

        var pngInfo = new FileInfo(pngPath);
        Assert.True(pngInfo.Length > 1000, "PNG icon unexpectedly small.");

        var csproj = File.ReadAllText(Path.Combine(repoRoot, "src", "Ratewall.App", "Ratewall.App.csproj"));
        Assert.Contains("<ApplicationIcon>Assets\\Ratewall.ico</ApplicationIcon>", csproj, StringComparison.Ordinal);
        Assert.Contains("<Version>1.1.0</Version>", csproj, StringComparison.Ordinal);

        Assert.NotNull(Ratewall.App.Services.BrandIconGenerator.CreateWindowIcon());
        using var trayIcon = Ratewall.App.Services.BrandIconGenerator.CreateTrayIcon(32);
        Assert.NotNull(trayIcon);
        Assert.True(trayIcon.Width > 0 && trayIcon.Height > 0);
    }

    [Fact]
    public void ConnectionsAndDashboardGrids_ReconcileInPlaceAndFreezeOrderOnHoverForStableTooltips()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_tooltipstab_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_tooltipstab_{Guid.NewGuid():N}.log");
        try
        {
            using var store = new SqliteTrafficStore(tempDb);
            using var logger = new RotatingFileLogger(tempLog);
            using var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger, store, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true, uiPostOverride: a => a(),
                enableMonitorIcons: false);

            var now = DateTimeOffset.UtcNow;
            var noProxy = ProxyVpnAwareness.AssessProcess(null);
            var noCdn = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("142.250.27.188"), null);

            const string chromePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
            const string lsPath = @"C:\Program Files\IDE\resources\bin\language_server.exe";

            var c1 = new LiveConnectionEntry(
                "TCP", "TLS", false, 1001, "chrome.exe", chromePath, chromePath,
                ProcessAccessStatus.FullAccess,
                IPAddress.Parse("192.168.1.5"), 51234,
                IPAddress.Parse("142.250.27.188"), 443,
                "ESTABLISHED", null, 1024, 256, noCdn, noProxy);

            var c2 = new LiveConnectionEntry(
                "TCP", "TLS", false, 2002, "language_server.exe", lsPath, lsPath,
                ProcessAccessStatus.FullAccess,
                IPAddress.Parse("192.168.1.5"), 51235,
                IPAddress.Parse("142.250.27.188"), 443,
                "ESTABLISHED", null, 512, 128, noCdn, noProxy);

            var app1 = new ObservedAppSnapshot(1001, "chrome.exe", chromePath, chromePath, ProcessAccessStatus.FullAccess, 2, 2, 1024, 256, "↓ 1 KB/s ↑ 256 B/s", noProxy, null);
            var app2 = new ObservedAppSnapshot(2002, "language_server.exe", lsPath, lsPath, ProcessAccessStatus.FullAccess, 1, 1, 512, 128, "↓ 512 B/s ↑ 128 B/s", noProxy, null);

            vm.RefreshConnections(BuildTestSnapshot(now, true, [app1, app2], [c1, c2], 2048, 512));
            vm.RefreshTopAppsPreview(BuildTestSnapshot(now, true, [app1, app2], [c1, c2], 2048, 512));

            var initialConn0 = vm.Connections[0];
            var initialConn1 = vm.Connections[1];
            var initialTopApp0 = vm.TopActiveAppsPreview[0];

            Assert.Equal("chrome.exe (1001)", initialConn0.AppLabel);
            Assert.Equal(chromePath, initialConn0.AppPathTooltip);
            Assert.Equal(chromePath, initialTopApp0.AppPathTooltip);

            // Simulate pointer hovering over both grids while traffic flips so c2 becomes heavier than c1
            vm.IsConnectionsPointerOver = true;
            vm.IsDashboardAppsPointerOver = true;
            var c1Updated = c1 with { BytesReceived = 2048, BytesSent = 512 };
            var c2Heavier = c2 with { BytesReceived = 10_000_000, BytesSent = 100_000 };
            var app1Updated = app1 with { DownloadBytesPerSec = 4096 };
            vm.RefreshConnections(BuildTestSnapshot(now.AddSeconds(1), true, [app2, app1Updated], [c1Updated, c2Heavier], 12_000_000, 101_000));
            vm.RefreshTopAppsPreview(BuildTestSnapshot(now.AddSeconds(1), true, [app2, app1Updated], [c1Updated, c2Heavier], 12_000_000, 101_000));

            // Row instances MUST be preserved in-place and order frozen while hovered so ToolTips never vanish
            Assert.Same(initialConn0, vm.Connections[0]);
            Assert.Same(initialConn1, vm.Connections[1]);
            Assert.Equal(2560L, vm.Connections[0].TotalBytes);
            Assert.Equal(10_100_000L, vm.Connections[1].TotalBytes);
            Assert.Same(initialTopApp0, vm.TopActiveAppsPreview[0]);
            Assert.Contains("4 KB/s", vm.TopActiveAppsPreview[0].LiveSpeedText, StringComparison.Ordinal);

            // Unhovering allows reordering cleanly while still keeping the exact same row object instances
            vm.IsConnectionsPointerOver = false;
            vm.RefreshConnections(BuildTestSnapshot(now.AddSeconds(2), true, [app2, app1Updated], [c1Updated, c2Heavier], 12_000_000, 101_000));
            Assert.Same(initialConn1, vm.Connections[0]);
            Assert.Same(initialConn0, vm.Connections[1]);

            var repoRoot = FindRepoRoot();
            var xaml = File.ReadAllText(Path.Combine(repoRoot, "src", "Ratewall.App", "MainWindow.xaml"));
            Assert.Contains("OnDashboardAppsGridMouseEnter", xaml, StringComparison.Ordinal);
            Assert.Contains("OnConnectionsGridMouseEnter", xaml, StringComparison.Ordinal);
            Assert.Contains("ToolTip=\"{Binding AppPathTooltip}\"", xaml, StringComparison.Ordinal);
            Assert.Contains("ToolTip=\"{Binding AppPath}\"", xaml, StringComparison.Ordinal);
            Assert.Contains("ToolTipService.InitialShowDelay=\"200\"", xaml, StringComparison.Ordinal);

            var controls = File.ReadAllText(Path.Combine(repoRoot, "src", "Ratewall.App", "Themes", "Controls.xaml"));
            Assert.Contains("TargetType=\"ToolTip\"", controls, StringComparison.Ordinal);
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

    [Fact]
    public void StartMinimizedToTray_ParsesFlagUpdatesStartupEntriesPersistsAndBuildsTaskArguments()
    {
        // --minimized is a normal single-instance launch, NOT a diagnostic flag
        var minOpts = Ratewall.App.Services.CliDiagnosticOptions.Parse(["--minimized"]);
        Assert.True(minOpts.StartMinimized);
        Assert.False(minOpts.IsAnyDiagnosticRun);

        var smokeOpts = Ratewall.App.Services.CliDiagnosticOptions.Parse(["--smoke-test"]);
        Assert.False(smokeOpts.StartMinimized);
        Assert.True(smokeOpts.IsAnyDiagnosticRun);

        // Task Scheduler XML omits <Arguments> when null and includes escaped <Arguments> when set
        var xmlNormal = RegistryWindowsStartupManager.BuildElevatedTaskXml(@"C:\Tools\Ratewall.exe", @"PC\User");
        Assert.DoesNotContain("<Arguments>", xmlNormal, StringComparison.Ordinal);
        var xmlMin = RegistryWindowsStartupManager.BuildElevatedTaskXml(@"C:\Tools\Ratewall.exe", @"PC\User", RegistryWindowsStartupManager.MinimizedArgument);
        Assert.Contains("<Arguments>--minimized</Arguments>", xmlMin, StringComparison.Ordinal);
        Assert.NotNull(System.Xml.Linq.XDocument.Parse(xmlMin).Root);

        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_startmin_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_startmin_{Guid.NewGuid():N}.log");
        try
        {
            var fake = new FakeStartupManager();
            using (var store = new SqliteTrafficStore(tempDb))
            using (var logger = new RotatingFileLogger(tempLog))
            using (var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger, store, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => true, uiPostOverride: a => a(),
                enableMonitorIcons: false, startupManager: fake))
            {
                Assert.False(vm.StartMinimizedToTray);
                vm.StartWithWindows = true;
                Assert.False(fake.LastStartMinimized);

                // Toggling StartMinimizedToTray immediately updates active HKCU Run entry
                vm.StartMinimizedToTray = true;
                Assert.True(fake.LastStartMinimized);
                Assert.Equal(2, fake.Calls);

                // Enabling Elevated Startup forwards startMinimized=true
                vm.StartElevatedWithWindows = true;
                Assert.True(fake.LastElevatedStartMinimized);

                // Toggling off while Elevated Startup is active updates Task Scheduler immediately
                vm.StartMinimizedToTray = false;
                Assert.False(fake.LastElevatedStartMinimized);
                vm.StartMinimizedToTray = true;
                Assert.True(fake.LastElevatedStartMinimized);
            }

            // Preference persists across restarts
            using (var store2 = new SqliteTrafficStore(tempDb))
            using (var logger2 = new RotatingFileLogger(tempLog))
            using (var vm2 = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger2, store2, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => false, uiPostOverride: a => a(),
                enableMonitorIcons: false, startupManager: new FakeStartupManager { ElevatedTaskEnabled = true }))
            {
                Assert.True(vm2.StartMinimizedToTray);
                vm2.StartMinimizedToTray = false;
                Assert.Contains("Run as Administrator", vm2.StatusToast, StringComparison.Ordinal);
            }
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

    private static NetworkMonitorSnapshot BuildTestSnapshot(
        DateTimeOffset now,
        bool isElevated,
        IReadOnlyList<ObservedAppSnapshot> apps,
        IReadOnlyList<LiveConnectionEntry> connections,
        ulong sessionRx,
        ulong sessionTx)
    {
        var status = new EngineStatusSnapshot(
            Mode: EngineOperatingMode.MonitoringOnly,
            ModeBadge: "MONITORING ONLY",
            IsElevated: isElevated,
            IsUacEnabled: true,
            IsExactPerAppSpeedAvailable: isElevated,
            PerAppSpeedStatusMessage: isElevated ? "Elevated EStats" : "Requires Admin",
            OrphanedRatewallRuleCount: 0,
            ConflictingWindowsOutboundBlockRuleCount: 0,
            WinDivertStatus: new WinDivertPresenceInfo(false, false, false, string.Empty, "Test"),
            ActiveProxyOrTunAdvisories: []);

        var agg = new AggregateBandwidthSnapshot(0, 0, sessionRx, sessionTx, 0, 0, 1, false);
        var audit = new WindowsFirewallAuditReport(now, 0, [], [], true, null);
        return new NetworkMonitorSnapshot(now, status, agg, [], [], connections, apps, audit);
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
