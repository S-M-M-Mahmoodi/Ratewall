using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Ratewall.Core.Alerts;
using Ratewall.Core.Engine;
using Ratewall.Core.Export;
using Ratewall.Core.Firewall;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Firewall;
using Ratewall.Platform.Windows.Monitoring;
using Ratewall.Platform.Windows.Processes;
using Ratewall.Platform.Windows.WinDivert;

namespace Ratewall.Platform.Windows.Diagnostics;

public sealed record FullSystemLiveTestReport(
    bool IsElevated,
    bool Stage1ComPassed,
    bool Stage2ChromePassed,
    bool Stage3PerAppUploadPassed,
    bool Stage4DownloadShapingPassed,
    bool Stage5Phase5AndAskPassed,
    int FinalOrphanedRules,
    bool OverallPassed,
    string Summary);

/// <summary>
/// Full active end-to-end live test suite exercising:
/// 1) Windows Firewall COM (HNetCfg.FwPolicy2): curl outbound block + [S-04] LocalPorts inbound rule + cleanup to 0.
/// 2) WinDivert 2.2.2-A on real Google Chrome (chrome.exe): isolated per-app block on example.com IPv4, restore, and 250 KB/s policy.
/// 3) WinDivert 2.2.2-A real per-app Upload bandwidth cap (20 KB/s ONLY on curl.exe, global cap = 0).
/// 4) WinDivert 2.2.2-A real Download bandwidth cap (200 KB/s) + clean stop + uncapped comparison.
/// 5) Elevated Phase 5 checks: TCP EStats bytes, Offline GeoIP, hosts/DNS tamper diff on temp copy, [S-11] Ask Fail-Closed, CSV/JSON export.
/// Explicitly prioritizes & allows Antigravity, language_server, and Windscribe IKEv2 VPN so the session never drops.
/// </summary>
public static class FullSystemLiveTestRunner
{
    private const long ChromeDemoDownloadCapBps = 250 * 1024;
    private const long ChromeDemoUploadCapBps = 100 * 1024;
    private const long CurlUploadCapBps = 20 * 1024;   // 20 KB/s per-app upload cap
    private const long GlobalDownloadCapBps = 200 * 1024; // 200 KB/s download cap
    private const int UploadPayloadBytes = 131_072; // 128 KB

    private const string PingUrl = "https://example.com";
    private const string DownloadUrl = "https://speed.cloudflare.com/__down?bytes=1048576"; // 1.0 MiB
    private const string UploadUrl = "https://speed.cloudflare.com/__up";

    public static FullSystemLiveTestReport Run(
        string baseDirectory,
        bool isElevated,
        IRatewallLogger? logger = null)
    {
        if (!isElevated)
        {
            const string msg = "Full active live test requires Administrator privileges.";
            logger?.Warn("FullLiveTest", msg);
            return new FullSystemLiveTestReport(false, false, false, false, false, false, 0, false, msg);
        }

        var curlPath = Path.Combine(Environment.SystemDirectory, "curl.exe");
        var chromePath = @"C:\Program Files\Google\Chrome\Application\chrome.exe";
        var hasChrome = File.Exists(chromePath);

        var safetyOptions = new SafetyOptions
        {
            SelfExecutablePath = Environment.ProcessPath ?? string.Empty
        };
        var safetyGuard = new SafetyPolicyGuard(safetyOptions);
        var auditor = new WindowsEnvironmentAuditor(logger);
        var comBackend = new WindowsComFirewallBackend(logger: logger);

        // ============================================================
        // STAGE 1: Windows Firewall COM + [S-04] LocalPorts Rule
        // ============================================================
        logger?.Info("FullLiveTest", "=== Stage 1: Windows Firewall COM (curl.exe block + [S-04] LocalPorts 33899) ===");
        var stage1Pass = false;
        try
        {
            var (baseExit, _, _) = RunProcess(curlPath, $"-s -I --max-time 6 {PingUrl}", 9000);
            var comRules = new[]
            {
                new FirewallRule
                {
                    Id = "fulltest_curl_blk",
                    Name = "Ratewall Full Test Block curl.exe",
                    IsEnabled = true,
                    Action = RuleAction.Block,
                    Direction = TrafficDirection.Outbound,
                    Protocol = RuleProtocol.Any,
                    Scope = NetworkScope.InternetOnly,
                    AppPath = curlPath
                },
                new FirewallRule
                {
                    Id = "fulltest_lport_in",
                    Name = "Ratewall Full Test Inbound LocalPort 33899",
                    IsEnabled = true,
                    Action = RuleAction.Block,
                    Direction = TrafficDirection.Inbound,
                    Protocol = RuleProtocol.Tcp,
                    Scope = NetworkScope.Any,
                    LocalPorts = "33899"
                }
            };

            var sync = comBackend.SyncRules(comRules, [], isPanicMode: false, safetyOptions, isElevated: true);
            var duringAudit = auditor.ReadWindowsFirewallAudit(forceRefresh: true);
            Thread.Sleep(250);
            var (blkExit, _, _) = RunProcess(curlPath, $"-s -I --max-time 5 {PingUrl}", 8000);

            var removed = comBackend.CleanupAllRatewallRules();
            var afterAudit = auditor.ReadWindowsFirewallAudit(forceRefresh: true);
            var (rstExit, _, _) = RunProcess(curlPath, $"-s -I --max-time 6 {PingUrl}", 9000);

            stage1Pass = sync.Succeeded &&
                         duringAudit.OrphanedRatewallRuleNames.Count >= 2 &&
                         baseExit == 0 &&
                         blkExit != 0 &&
                         afterAudit.OrphanedRatewallRuleNames.Count == 0 &&
                         rstExit == 0;

            logger?.Info(
                "FullLiveTest",
                $"Stage 1 COM: pass={stage1Pass} baseExit={baseExit} created={duringAudit.OrphanedRatewallRuleNames.Count} blkExit={blkExit} removed={removed} remaining={afterAudit.OrphanedRatewallRuleNames.Count} rstExit={rstExit}");
        }
        finally
        {
            comBackend.CleanupAllRatewallRules();
        }

        // ============================================================
        // STAGES 2, 3, 4: Active WinDivert (Protected Antigravity + Windscribe)
        // ============================================================
        var stage2Pass = false;
        var stage3Pass = false;
        var stage4Pass = false;

        var verification = WinDivertBinaryVerifier.VerifyDirectory(baseDirectory);
        if (!verification.IsVerified)
        {
            logger?.Error("FullLiveTest", $"[S-02] WinDivert verification failed: {verification.Message}");
        }
        else if (!DynamicWinDivertNativeApi.TryLoadFromDirectory(baseDirectory, out var api, out var loadErr) || api is null)
        {
            logger?.Error("FullLiveTest", $"WinDivert load failed: {loadErr}");
        }
        else
        {
            var tempUploadFile = Path.Combine(Path.GetTempPath(), $"rw_full_ul_{Guid.NewGuid():N}.bin");
            try
            {
                File.WriteAllBytes(tempUploadFile, new byte[UploadPayloadBytes]);

                using (api)
                using (var processCache = new ProcessMetadataCache(extractIcons: false))
                {
                    var firewallEngine = new FirewallRuleEngine(safetyGuard, logger: logger);
                    var shaper = new TrafficShaperEngine(safetyGuard)
                    {
                        AlwaysRecordPerAppTelemetry = true
                    };

                    // Explicitly protect Antigravity, language_server, and Windscribe IKEv2 VPN!
                    var protectedPolicies = DiscoverProtectedPolicies();
                    firewallEngine.ReplaceAppPolicies(protectedPolicies);
                    foreach (var p in protectedPolicies)
                    {
                        shaper.ApplyAppPolicy(p);
                    }

                    logger?.Info(
                        "FullLiveTest",
                        $"Protected critical apps (Allow + Priority): {string.Join(", ", protectedPolicies.Select(p => p.AppName).Distinct(StringComparer.OrdinalIgnoreCase))}");

                    using var engine = new WinDivertActiveEngine(api, firewallEngine, shaper, processCache, logger);
                    if (!engine.TryStart(isElevated: true, out var startErr))
                    {
                        logger?.Error("FullLiveTest", $"WinDivert start failed: {startErr}");
                    }
                    else
                    {
                        double uncappedDlBps = 0;
                        try
                        {
                            // --- Stage 2: Google Chrome (chrome.exe) isolated block, restore & 250 KB/s policy ---
                            logger?.Info("FullLiveTest", "=== Stage 2: Google Chrome (chrome.exe) WinDivert Block, Restore & 250 KB/s Cap Policy ===");
                            if (!hasChrome)
                            {
                                logger?.Warn("FullLiveTest", $"chrome.exe not found at '{chromePath}'.");
                            }
                            else
                            {
                                var exampleIp = ResolveFirstIpv4("example.com");
                                firewallEngine.ReplaceRules([
                                    new FirewallRule
                                    {
                                        Id = "fulltest_chrome_example",
                                        Name = "Ratewall Full Test Block Chrome -> example.com",
                                        IsEnabled = true,
                                        Action = RuleAction.Block,
                                        Direction = TrafficDirection.Outbound,
                                        Protocol = RuleProtocol.Any,
                                        Scope = NetworkScope.InternetOnly,
                                        AppPath = chromePath,
                                        RemoteCidr = exampleIp is null ? null : $"{exampleIp}/32"
                                    }
                                ]);

                                var blockedBefore = engine.GetMetrics().PacketsBlocked;
                                var chromeBlkOk = RunHeadlessChromeExample(chromePath, exampleIp, timeoutMs: 9000, out var blkExit, out var blkDomLen, out var blkHasTitle, out var blkErr);
                                var chromePacketsBlocked = engine.GetMetrics().PacketsBlocked - blockedBefore;
                                var chromeWasBlocked = (!chromeBlkOk || !blkHasTitle) && chromePacketsBlocked > 0;

                                // Remove block and apply 250 KB/s DL / 100 KB/s UL policy on chrome.exe
                                firewallEngine.ReplaceRules([]);
                                shaper.ApplyAppPolicy(new AppPolicy
                                {
                                    AppPath = chromePath,
                                    AppName = "chrome.exe",
                                    Action = AppDefaultAction.Allow,
                                    DownloadLimitBytesPerSec = ChromeDemoDownloadCapBps,
                                    UploadLimitBytesPerSec = ChromeDemoUploadCapBps
                                });

                                var chromeRstOk = RunHeadlessChromeExample(chromePath, exampleIp, timeoutMs: 14000, out var rstExit, out var rstDomLen, out var rstHasTitle, out var rstErr);
                                var chromeKey = SqliteTrafficStore.NormalizeAppPath(chromePath);
                                var chromeTel = shaper.GetAppTelemetry()
                                    .FirstOrDefault(t => string.Equals(t.AppPath, chromeKey, StringComparison.Ordinal));
                                var chromePolicyAttached = chromeTel is not null && chromeTel.DownloadLimitBps == ChromeDemoDownloadCapBps;

                                stage2Pass = chromeWasBlocked && chromeRstOk && rstHasTitle && chromePolicyAttached;
                                logger?.Info(
                                    "FullLiveTest",
                                    $"Stage 2 Chrome: pass={stage2Pass} targetIp={exampleIp} blocked={chromeWasBlocked} (exit={blkExit}, domLen={blkDomLen}, title={blkHasTitle}, pktBlk={chromePacketsBlocked}, err='{blkErr}') restored={rstHasTitle} (exit={rstExit}, domLen={rstDomLen}, err='{rstErr}') policyCapDl={chromeTel?.DownloadLimitBps ?? 0} ulBps={chromeTel?.ActualUploadBps ?? 0}");

                                // Clear Chrome cap so we leave shaper tidy for next stages
                                shaper.ApplyAppPolicy(new AppPolicy
                                {
                                    AppPath = chromePath,
                                    AppName = "chrome.exe",
                                    Action = AppDefaultAction.Allow
                                });
                            }

                            // --- Stage 3: Per-App Upload Bandwidth Cap (20 KB/s ONLY on curl.exe, global=0) ---
                            logger?.Info("FullLiveTest", "=== Stage 3: Per-App Upload Cap (20 KB/s ONLY on curl.exe, zero global cap) ===");
                            shaper.SetGlobalLimits(0, 0);
                            shaper.ApplyAppPolicy(new AppPolicy
                            {
                                AppPath = curlPath,
                                AppName = "curl.exe",
                                Action = AppDefaultAction.Allow,
                                DownloadLimitBytesPerSec = 0,
                                UploadLimitBytesPerSec = CurlUploadCapBps
                            });

                            var (ulCapExit, ulCapOut, ulCapErr) = RunProcess(
                                curlPath,
                                $"-s -o NUL -w \"%{{speed_upload}}|%{{size_upload}}|%{{time_total}}\" --max-time 22 -X POST --data-binary \"@{tempUploadFile}\" {UploadUrl}",
                                26_000);
                            (var cappedUlBps, var cappedUlBytes, var cappedUlSec) = ParseCurlMetrics(ulCapOut);
                            var curlKey = SqliteTrafficStore.NormalizeAppPath(curlPath);
                            var curlTelCap = shaper.GetAppTelemetry()
                                .FirstOrDefault(t => string.Equals(t.AppPath, curlKey, StringComparison.Ordinal));
                            var perAppUlDelayed = curlTelCap?.DelayedPackets ?? 0;

                            // Remove per-app upload cap and re-measure uncapped while WinDivert is still active
                            shaper.ApplyAppPolicy(new AppPolicy
                            {
                                AppPath = curlPath,
                                AppName = "curl.exe",
                                Action = AppDefaultAction.Allow,
                                DownloadLimitBytesPerSec = 0,
                                UploadLimitBytesPerSec = 0
                            });

                            var (ulUncapExit, ulUncapOut, ulUncapErr) = RunProcess(
                                curlPath,
                                $"-s -o NUL -w \"%{{speed_upload}}|%{{size_upload}}|%{{time_total}}\" --max-time 18 -X POST --data-binary \"@{tempUploadFile}\" {UploadUrl}",
                                22_000);
                            (var uncappedUlBps, var uncappedUlBytes, var uncappedUlSec) = ParseCurlMetrics(ulUncapOut);

                            stage3Pass = ulCapExit == 0 && ulUncapExit == 0 && perAppUlDelayed > 0 && cappedUlBps > 0 && cappedUlBps < uncappedUlBps;
                            logger?.Info(
                                "FullLiveTest",
                                $"Stage 3 Per-App UL (limit=20 KB/s): pass={stage3Pass} capped={cappedUlBps / 1024.0:0.0}KB/s ({cappedUlBytes}B, {cappedUlSec:0.00}s) uncapped={uncappedUlBps / 1024.0:0.0}KB/s ({uncappedUlBytes}B, {uncappedUlSec:0.00}s) delayed={perAppUlDelayed} capErr='{ulCapErr.Trim()}' uncapErr='{ulUncapErr.Trim()}'");

                            // --- Stage 4: Live Download Cap (200 KB/s) ---
                            logger?.Info("FullLiveTest", "=== Stage 4: Live Download Cap (200 KB/s) + Checksums & Watchdog ===");
                            var delayedBeforeDl = engine.GetMetrics().PacketsDelayed;
                            var shaperDropBeforeDl = engine.PacketsShaperDropped;
                            shaper.SetGlobalLimits(GlobalDownloadCapBps, 0);
                            var (dlCapExit, dlCapOut, dlCapErr) = RunProcess(
                                curlPath,
                                $"-s -o NUL -w \"%{{speed_download}}|%{{size_download}}|%{{time_total}}\" --max-time 22 {DownloadUrl}",
                                26_000);
                            (var cappedDlBps, var cappedDlBytes, var cappedDlSec) = ParseCurlMetrics(dlCapOut);
                            var metrics = engine.GetMetrics();
                            var dlDelayed = metrics.PacketsDelayed - delayedBeforeDl;
                            var dlShaperDropped = engine.PacketsShaperDropped - shaperDropBeforeDl;

                            engine.Stop();

                            var (dlUncapExit, dlUncapOut, _) = RunProcess(
                                curlPath,
                                $"-s -o NUL -w \"%{{speed_download}}|%{{size_download}}|%{{time_total}}\" --max-time 18 {DownloadUrl}",
                                22_000);
                            (uncappedDlBps, var uncappedDlBytes, var uncappedDlSec) = ParseCurlMetrics(dlUncapOut);

                            stage4Pass = dlCapExit == 0 &&
                                         dlUncapExit == 0 &&
                                         !metrics.IsFailOpenTriggered &&
                                         (dlDelayed > 0 || dlShaperDropped > 0) &&
                                         metrics.ChecksumsRecalculated > 0 &&
                                         cappedDlBps > 0 &&
                                         cappedDlBps < uncappedDlBps;

                            logger?.Info(
                                "FullLiveTest",
                                $"Stage 4 DL (limit=200 KB/s): pass={stage4Pass} capped={cappedDlBps / 1024.0:0.0}KB/s ({cappedDlBytes}B, {cappedDlSec:0.00}s) uncapped={uncappedDlBps / 1024.0:0.0}KB/s ({uncappedDlBytes}B, {uncappedDlSec:0.00}s) eval={metrics.PacketsEvaluated} dlDelayed={dlDelayed} dlShaperDrop={dlShaperDropped} totalDelayed={metrics.PacketsDelayed} fwBlocked={metrics.PacketsBlocked} overflow={metrics.PacketsFailOpenOverflow} checksums={metrics.ChecksumsRecalculated} flow={metrics.FlowEventsProcessed} failOpen={metrics.IsFailOpenTriggered} err='{dlCapErr.Trim()}'");
                        }
                        finally
                        {
                            engine.Stop();
                            logger?.Info("FullLiveTest", "WinDivertActiveEngine stopped and handles closed cleanly.");
                        }
                    }
                }
            }
            finally
            {
                TryDeleteFile(tempUploadFile);
            }
        }

        // ============================================================
        // STAGE 5: Elevated Phase 5 + [S-11] Ask Fail-Closed + Hosts Temp Diff + Export
        // ============================================================
        logger?.Info("FullLiveTest", "=== Stage 5: Elevated Phase 5 + [S-11] Ask Fail-Closed + Temp Hosts Diff + Exports ===");
        var stage5Pass = false;
        var tempHostsCopy = Path.Combine(Path.GetTempPath(), $"rw_hosts_copy_{Guid.NewGuid():N}.txt");
        var tempCsv = Path.Combine(Path.GetTempPath(), $"rw_export_{Guid.NewGuid():N}.csv");
        var tempJson = Path.Combine(Path.GetTempPath(), $"rw_export_{Guid.NewGuid():N}.json");
        try
        {
            // [S-11] Ask Queue Fail-Closed verification
            var askQueue = new AskNewAppQueue(TimeSpan.FromMilliseconds(50))
            {
                TimeoutFallbackMode = AskTimeoutFallbackMode.TemporarySessionDeny
            };
            var askFw = new FirewallRuleEngine(safetyGuard, askQueue, logger) { AskOnNewAppEnabled = true };
            var unknownFlow = new PacketFlowMetadata
            {
                ProcessId = 9999,
                AppPath = @"C:\Temp\SimulatedUnknownApp.exe",
                AppName = "SimulatedUnknownApp.exe",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 6,
                LocalAddress = IPAddress.Parse("192.168.1.50"),
                LocalPort = 55000,
                RemoteAddress = IPAddress.Parse("198.51.100.42"),
                RemotePort = 443,
                PayloadBytes = 64
            };
            _ = askFw.Evaluate(unknownFlow);
            Thread.Sleep(80);
            var askAfterTimeout = askFw.Evaluate(unknownFlow);
            var askFailClosedOk = askAfterTimeout.Action == RuleAction.Block && askAfterTimeout.Source == DecisionSource.AskQueue;

            // Live Elevated TCP EStats + Offline GeoIP + Windscribe check
            var geo = OfflineGeoIpCatalog.CreateWithDefaultLocalCsv();
            using var monitor = new WindowsNetworkMonitorService(new WindowsNetworkMonitorOptions
            {
                EnableElevatedTcpEStats = true,
                ExtractProcessIcons = false,
                EnableReverseDns = false
            });
            _ = monitor.CaptureSnapshot(currentMode: EngineOperatingMode.MonitoringOnly);
            Thread.Sleep(250);
            var liveSnap = monitor.CaptureSnapshot(currentMode: EngineOperatingMode.MonitoringOnly);
            var estatsConns = liveSnap.Connections.Count(c => c.BytesReceived.HasValue);

            // Real hosts copied to temp -> mutate temp copy ONLY (real System32 hosts stays untouched!)
            var realHostsPath = Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");
            var realHostsContent = File.Exists(realHostsPath) ? File.ReadAllText(realHostsPath) : string.Empty;
            File.WriteAllText(tempHostsCopy, realHostsContent);
            var hostsWatch = new HostsAndDnsChangeMonitor(tempHostsCopy);
            var hostsBase = hostsWatch.CheckSnapshot();
            File.AppendAllText(tempHostsCopy, Environment.NewLine + "0.0.0.0 ratewall-hijack-test.invalid" + Environment.NewLine);
            var hostsMutated = hostsWatch.CheckSnapshot();
            var hostsDiffOk = !hostsBase.HasChanges && hostsMutated.HasChanges && hostsMutated.HostsChanged;

            // Real CSV & JSON export write + verify non-empty
            var records = liveSnap.Connections.Take(30).Select(c =>
            {
                var g = geo.Lookup(c.RemoteAddress);
                return new ConnectionExportRecord(
                    c.ProcessName, c.ProcessId, c.Transport, c.AppProtocol,
                    c.IsIpV6 ? "IPv6" : "IPv4", c.State,
                    $"{c.LocalAddress}:{c.LocalPort}",
                    c.RemotePort > 0 ? $"{c.RemoteAddress}:{c.RemotePort}" : c.RemoteAddress.ToString(),
                    g.Code, g.Name, c.ReverseDns ?? string.Empty,
                    c.BytesReceived, c.BytesSent, "MONITORING ONLY");
            }).ToArray();
            File.WriteAllText(tempCsv, RatewallDataExporter.ConnectionsToCsv(records));
            File.WriteAllText(tempJson, RatewallDataExporter.ConnectionsToJson(records));
            var exportOk = new FileInfo(tempCsv).Length > 100 && new FileInfo(tempJson).Length > 100;

            stage5Pass = askFailClosedOk && liveSnap.EngineStatus.IsElevated && estatsConns > 0 && hostsDiffOk && exportOk;
            logger?.Info(
                "FullLiveTest",
                $"Stage 5 Phase5+Ask: pass={stage5Pass} askFailClosed={askFailClosedOk} estatsConns={estatsConns} conns={liveSnap.Connections.Count} hostsDiff={hostsDiffOk} exportOk={exportOk} vpn=[{string.Join(", ", liveSnap.EngineStatus.ActiveProxyOrTunAdvisories.Select(a => a.DetectedKind))}]");
        }
        finally
        {
            TryDeleteFile(tempHostsCopy);
            TryDeleteFile(tempCsv);
            TryDeleteFile(tempJson);
        }

        // ============================================================
        // STAGE 6: Final Cleanliness Audit
        // ============================================================
        var finalAudit = auditor.ReadWindowsFirewallAudit(forceRefresh: true);
        var finalOrphans = finalAudit.OrphanedRatewallRuleNames.Count;
        var overallPassed = stage1Pass && stage2Pass && stage3Pass && stage4Pass && stage5Pass && finalOrphans == 0;

        var summary =
            $"FULL_LIVE_TEST_DONE pass={overallPassed} | S1(COM+LPort)={stage1Pass} | S2(Chrome)={stage2Pass} | S3(PerAppUL)={stage3Pass} | S4(DLShape)={stage4Pass} | S5(Phase5+Ask)={stage5Pass} | Ratewall_*={finalOrphans}";
        logger?.Info("FullLiveTest", summary);

        return new FullSystemLiveTestReport(
            true, stage1Pass, stage2Pass, stage3Pass, stage4Pass, stage5Pass, finalOrphans, overallPassed, summary);
    }

    private static IReadOnlyList<AppPolicy> DiscoverProtectedPolicies()
    {
        var paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            @"C:\Program Files\Windscribe\Windscribe.exe",
            @"C:\Program Files\Windscribe\WindscribeService.exe"
        };

        var targetNames = new[] { "Antigravity", "language_server", "Windscribe", "WindscribeService" };
        foreach (var name in targetNames)
        {
            try
            {
                foreach (var p in Process.GetProcessesByName(name))
                {
                    using (p)
                    {
                        try
                        {
                            var file = p.MainModule?.FileName;
                            if (!string.IsNullOrWhiteSpace(file))
                            {
                                paths.Add(file);
                            }
                        }
                        catch
                        {
                            // Protected service module may deny MainModule read.
                        }
                    }
                }
            }
            catch
            {
                // Ignore enumeration error.
            }
        }

        return paths
            .Select(path => new AppPolicy
            {
                AppPath = path,
                AppName = Path.GetFileName(path),
                Action = AppDefaultAction.Allow,
                IsPriorityUnthrottled = true
            })
            .ToArray();
    }

    private static IPAddress? ResolveFirstIpv4(string hostname)
    {
        try
        {
            return Dns.GetHostAddresses(hostname, AddressFamily.InterNetwork).FirstOrDefault();
        }
        catch
        {
            return null;
        }
    }

    private static bool RunHeadlessChromeExample(
        string chromePath,
        IPAddress? pinnedIpv4,
        int timeoutMs,
        out int exitCode,
        out int domLength,
        out bool hasTitle,
        out string shortErr)
    {
        exitCode = -999;
        domLength = 0;
        hasTitle = false;
        shortErr = string.Empty;
        var tmpProfile = Path.Combine(Path.GetTempPath(), $"rw_chr_prof_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpProfile);

        try
        {
            var hostRule = pinnedIpv4 is null
                ? string.Empty
                : $"--host-resolver-rules=\"MAP example.com {pinnedIpv4}\" ";
            var psi = new ProcessStartInfo
            {
                FileName = chromePath,
                // Elevated headless Chrome with an isolated temp profile requires --no-sandbox / --disable-background-networking.
                Arguments = $"--headless=new --no-sandbox --disable-gpu --disable-background-networking --no-first-run --no-default-browser-check --user-data-dir=\"{tmpProfile}\" {hostRule}--dump-dom {PingUrl}",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                shortErr = "start_null";
                return false;
            }

            var outTask = proc.StandardOutput.ReadToEndAsync();
            var errTask = proc.StandardError.ReadToEndAsync();

            if (!proc.WaitForExit(timeoutMs))
            {
                exitCode = -2;
                shortErr = "timed_out";
                try { proc.Kill(entireProcessTree: true); } catch { }
                return false;
            }

            Task.WaitAll([outTask, errTask], TimeSpan.FromSeconds(2));
            exitCode = proc.ExitCode;
            var dom = outTask.Result;
            domLength = dom.Length;
            hasTitle = dom.Contains("Example Domain", StringComparison.OrdinalIgnoreCase);
            var err = errTask.Result.Replace('\r', ' ').Replace('\n', ' ').Trim();
            shortErr = err.Length > 140 ? err[..140] : err;
            return proc.ExitCode == 0;
        }
        catch (Exception ex)
        {
            shortErr = ex.Message;
            return false;
        }
        finally
        {
            try { if (Directory.Exists(tmpProfile)) Directory.Delete(tmpProfile, recursive: true); } catch { }
        }
    }

    private static (int ExitCode, string StdOut, string StdErr) RunProcess(string filePath, string args, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = filePath,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return (-1, string.Empty, "Failed to start process");
            }

            var outTask = proc.StandardOutput.ReadToEndAsync();
            var errTask = proc.StandardError.ReadToEndAsync();

            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (-2, string.Empty, "timed out");
            }

            Task.WaitAll([outTask, errTask], TimeSpan.FromSeconds(2));
            return (proc.ExitCode, outTask.Result, errTask.Result);
        }
        catch (Exception ex)
        {
            return (-3, string.Empty, ex.Message);
        }
    }

    private static (double SpeedBps, long Bytes, double Seconds) ParseCurlMetrics(string output)
    {
        var trimmed = output.Trim().Trim('"');
        var parts = trimmed.Split('|');
        if (parts.Length < 3)
        {
            return (0, 0, 0);
        }

        double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out var speed);
        long.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var bytes);
        double.TryParse(parts[2], NumberStyles.Float, CultureInfo.InvariantCulture, out var secs);
        return (speed, bytes, secs);
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Best effort temp cleanup.
        }
    }
}
