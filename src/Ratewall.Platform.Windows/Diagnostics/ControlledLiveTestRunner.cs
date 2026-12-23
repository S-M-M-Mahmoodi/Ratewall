using System.Diagnostics;
using System.Globalization;
using Ratewall.Core.Firewall;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Firewall;
using Ratewall.Platform.Windows.Processes;
using Ratewall.Platform.Windows.WinDivert;

namespace Ratewall.Platform.Windows.Diagnostics;

public sealed record ControlledLiveTestReport(
    bool IsElevated,
    bool ComRuleCreated,
    bool ComBlockedCurl,
    bool ComCleanupVerified,
    bool ComRestoredCurl,
    bool WinDivertStarted,
    bool WinDivertPerAppBlockedCurl,
    bool WinDivertPerAppRestoredCurl,
    long PacketsBlocked,
    double CappedDownloadBps,
    double UncappedDownloadBps,
    long PacketsEvaluated,
    long PacketsDelayed,
    long ChecksumsRecalculated,
    long FlowEventsProcessed,
    bool FailOpenTriggered,
    int FinalOrphanedRules,
    bool OverallPassed,
    string Summary);

/// <summary>
/// Strictly self-cleaning, zero-DB-mutation controlled live test covering:
/// 1) Stage 1: Windows Firewall COM backend (HNetCfg.FwPolicy2, single Ratewall_* rule on curl.exe + cleanup to 0).
/// 2) Stage 2A: WinDivert 2.2.2-A per-app outbound blocking on curl.exe (proves live FLOW/SOCKET PID attribution).
/// 3) Stage 2B: WinDivert 2.2.2-A live Token Bucket shaping (256 KB/s global download cap, works even over IKEv2 UDP:4500).
/// </summary>
public static class ControlledLiveTestRunner
{
    private const long DownloadCapBps = 256 * 1024; // 256 KB/s
    private const string PingUrl = "https://example.com";
    private const string PayloadUrl = "https://speed.cloudflare.com/__down?bytes=1572864"; // 1.5 MiB

    public static ControlledLiveTestReport Run(
        string baseDirectory,
        bool isElevated,
        IRatewallLogger? logger = null)
    {
        if (!isElevated)
        {
            const string msg = "Controlled live test requires Administrator privileges.";
            logger?.Warn("ControlledLiveTest", msg);
            return new ControlledLiveTestReport(
                false, false, false, false, false, false,
                false, false, 0, 0, 0, 0, 0, 0, 0, false, 0, false, msg);
        }

        var curlPath = Path.Combine(Environment.SystemDirectory, "curl.exe");
        if (!File.Exists(curlPath))
        {
            var msg = $"curl.exe not found at '{curlPath}'.";
            logger?.Error("ControlledLiveTest", msg);
            return new ControlledLiveTestReport(
                true, false, false, false, false, false,
                false, false, 0, 0, 0, 0, 0, 0, 0, false, 0, false, msg);
        }

        var safetyOptions = new SafetyOptions
        {
            SelfExecutablePath = Environment.ProcessPath ?? string.Empty
        };
        var safetyGuard = new SafetyPolicyGuard(safetyOptions);
        var auditor = new WindowsEnvironmentAuditor(logger);
        var comBackend = new WindowsComFirewallBackend(logger: logger);

        // ============================================================
        // STAGE 1: Windows Firewall COM Backend (Ratewall_* rule only)
        // ============================================================
        var comRuleCreated = false;
        var comBlockedCurl = false;
        var comCleanupVerified = false;
        var comRestoredCurl = false;

        logger?.Info("ControlledLiveTest", "=== Stage 1: Windows Firewall COM (single rule on curl.exe) ===");
        var (baseExit, _, baseErr) = RunCurl(curlPath, $"-s -I --max-time 6 {PingUrl}", 9000);
        logger?.Info("ControlledLiveTest", $"Baseline curl exit={baseExit} err='{baseErr.Trim()}'");

        try
        {
            var tempRule = new FirewallRule
            {
                Id = "livetest_curl_blk",
                Name = "Ratewall Live Test Block curl.exe",
                IsEnabled = true,
                Action = RuleAction.Block,
                Direction = TrafficDirection.Outbound,
                Protocol = RuleProtocol.Any,
                Scope = NetworkScope.InternetOnly,
                AppPath = curlPath
            };

            var sync = comBackend.SyncRules([tempRule], [], isPanicMode: false, safetyOptions, isElevated: true);
            logger?.Info("ControlledLiveTest", $"COM SyncRules: ok={sync.Succeeded} applied={sync.RulesApplied} msg='{sync.Message}'");

            var duringAudit = auditor.ReadWindowsFirewallAudit(forceRefresh: true);
            comRuleCreated = sync.Succeeded && duringAudit.OrphanedRatewallRuleNames.Count >= 1;
            logger?.Info("ControlledLiveTest", $"During COM test: Ratewall_* count={duringAudit.OrphanedRatewallRuleNames.Count}");

            Thread.Sleep(250);

            var (blockedExit, _, blockedErr) = RunCurl(curlPath, $"-s -I --max-time 5 {PingUrl}", 8000);
            comBlockedCurl = blockedExit != 0;
            logger?.Info("ControlledLiveTest", $"Blocked curl exit={blockedExit} (expected != 0) err='{blockedErr.Trim()}'");
        }
        finally
        {
            var removed = comBackend.CleanupAllRatewallRules();
            var afterAudit = auditor.ReadWindowsFirewallAudit(forceRefresh: true);
            comCleanupVerified = afterAudit.OrphanedRatewallRuleNames.Count == 0;
            logger?.Info("ControlledLiveTest", $"COM cleanup removed={removed}, remaining Ratewall_*={afterAudit.OrphanedRatewallRuleNames.Count}");
        }

        var (restoredExit, _, restoredErr) = RunCurl(curlPath, $"-s -I --max-time 6 {PingUrl}", 9000);
        comRestoredCurl = restoredExit == 0;
        logger?.Info("ControlledLiveTest", $"Restored curl exit={restoredExit} (expected 0) err='{restoredErr.Trim()}'");

        // ============================================================
        // STAGE 2A & 2B: WinDivert 2.2.2-A Active Filter + Shaper
        // ============================================================
        logger?.Info("ControlledLiveTest", "=== Stage 2A/2B: WinDivert 2.2.2-A (Per-App Block + 256 KB/s Global DL Cap) ===");
        var winDivertStarted = false;
        var winDivertBlockedCurl = false;
        var winDivertRestoredCurl = false;
        long packetsBlocked = 0;
        double cappedBps = 0;
        double uncappedBps = 0;
        long packetsEvaluated = 0;
        long packetsDelayed = 0;
        long checksumsRecalculated = 0;
        long flowEventsProcessed = 0;
        var failOpenTriggered = false;

        var verification = WinDivertBinaryVerifier.VerifyDirectory(baseDirectory);
        if (!verification.IsVerified)
        {
            logger?.Error("ControlledLiveTest", $"[S-02] WinDivert verification failed: {verification.Message}");
        }
        else if (!DynamicWinDivertNativeApi.TryLoadFromDirectory(baseDirectory, out var api, out var loadErr) || api is null)
        {
            logger?.Error("ControlledLiveTest", $"WinDivert load failed: {loadErr}");
        }
        else
        {
            using (api)
            using (var processCache = new ProcessMetadataCache(extractIcons: false))
            {
                var firewallEngine = new FirewallRuleEngine(safetyGuard, logger: logger);
                var shaper = new TrafficShaperEngine(safetyGuard)
                {
                    AlwaysRecordPerAppTelemetry = true
                };

                using var engine = new WinDivertActiveEngine(api, firewallEngine, shaper, processCache, logger)
                {
                    EnableVerboseFlowDiagnostics = false
                };

                if (!engine.TryStart(isElevated: true, out var startErr))
                {
                    logger?.Error("ControlledLiveTest", $"WinDivertActiveEngine failed to start: {startErr}");
                }
                else
                {
                    winDivertStarted = true;
                    try
                    {
                        // --- Stage 2A: Per-App WinDivert Outbound Block (zero OS firewall rules) ---
                        firewallEngine.ReplaceRules([
                            new FirewallRule
                            {
                                Id = "wd_block_curl",
                                Name = "WinDivert Live Test Block curl.exe",
                                IsEnabled = true,
                                Action = RuleAction.Block,
                                Direction = TrafficDirection.Outbound,
                                Protocol = RuleProtocol.Any,
                                Scope = NetworkScope.InternetOnly,
                                AppPath = curlPath
                            }
                        ]);

                        var (wdBlockExit, _, wdBlockErr) = RunCurl(curlPath, $"-s -I --max-time 4 {PingUrl}", 6500);
                        var afterBlockMetrics = engine.GetMetrics();
                        packetsBlocked = afterBlockMetrics.PacketsBlocked;
                        winDivertBlockedCurl = wdBlockExit != 0 && packetsBlocked > 0;
                        logger?.Info(
                            "ControlledLiveTest",
                            $"Stage 2A WinDivert Block curl.exe: exit={wdBlockExit} (expected != 0) packetsBlocked={packetsBlocked} err='{wdBlockErr.Trim()}'");

                        // Restore curl.exe inside WinDivert without stopping the engine
                        firewallEngine.ReplaceRules([]);
                        var (wdRestoreExit, _, wdRestoreErr) = RunCurl(curlPath, $"-s -I --max-time 6 {PingUrl}", 9000);
                        winDivertRestoredCurl = wdRestoreExit == 0;
                        logger?.Info(
                            "ControlledLiveTest",
                            $"Stage 2A WinDivert Restore curl.exe: exit={wdRestoreExit} (expected 0) err='{wdRestoreErr.Trim()}'");

                        // --- Stage 2B: Live Token Bucket Global Download Shaping (256 KB/s) ---
                        // Uses Global Download limit so IPsec/IKEv2 UDP:4500 tunnel downloads are also shaped accurately.
                        shaper.SetGlobalLimits(DownloadCapBps, 0);
                        var (capExit, capOut, capErr) = RunCurl(
                            curlPath,
                            $"-s -o NUL -w \"%{{speed_download}}|%{{size_download}}|%{{time_total}}\" --max-time 22 {PayloadUrl}",
                            26_000);
                        (cappedBps, var capBytes, var capSec) = ParseCurlMetrics(capOut);
                        logger?.Info(
                            "ControlledLiveTest",
                            $"Stage 2B Capped curl (global DL=256 KB/s): exit={capExit} speed={cappedBps / 1024.0:0.0} KB/s bytes={capBytes} time={capSec:0.00}s err='{capErr.Trim()}'");

                        var metrics = engine.GetMetrics();
                        packetsEvaluated = metrics.PacketsEvaluated;
                        packetsDelayed = metrics.PacketsDelayed;
                        packetsBlocked = metrics.PacketsBlocked;
                        checksumsRecalculated = metrics.ChecksumsRecalculated;
                        flowEventsProcessed = metrics.FlowEventsProcessed;
                        failOpenTriggered = metrics.IsFailOpenTriggered;

                        logger?.Info(
                            "ControlledLiveTest",
                            $"WinDivert final metrics: eval={packetsEvaluated} fwd={metrics.PacketsForwardedImmediate} delayed={packetsDelayed} blocked={packetsBlocked} overflow={metrics.PacketsFailOpenOverflow} checksums={checksumsRecalculated} flow={flowEventsProcessed} trackedFlows={engine.PidTracker.TrackedFlowCount} failOpen={failOpenTriggered}");
                    }
                    finally
                    {
                        engine.Stop();
                        logger?.Info("ControlledLiveTest", "WinDivertActiveEngine stopped and handles closed cleanly.");
                    }
                }
            }
        }

        // Measure uncapped download after WinDivert stops for before/after comparison.
        var (uncapExit, uncapOut, uncapErr) = RunCurl(
            curlPath,
            $"-s -o NUL -w \"%{{speed_download}}|%{{size_download}}|%{{time_total}}\" --max-time 15 {PayloadUrl}",
            20_000);
        (uncappedBps, var uncapBytes, var uncapSec) = ParseCurlMetrics(uncapOut);
        logger?.Info(
            "ControlledLiveTest",
            $"Uncapped curl (after stop): exit={uncapExit} speed={uncappedBps / 1024.0:0.0} KB/s bytes={uncapBytes} time={uncapSec:0.00}s err='{uncapErr.Trim()}'");

        // Final Firewall cleanliness check
        var finalAudit = auditor.ReadWindowsFirewallAudit(forceRefresh: true);
        var finalOrphans = finalAudit.OrphanedRatewallRuleNames.Count;

        var stage1Pass = comRuleCreated && comBlockedCurl && comCleanupVerified && comRestoredCurl;
        var stage2APass = winDivertStarted && winDivertBlockedCurl && winDivertRestoredCurl;
        var stage2BPass = winDivertStarted && !failOpenTriggered && cappedBps > 0 && packetsEvaluated > 0 && packetsDelayed > 0 && checksumsRecalculated > 0;
        var overallPassed = stage1Pass && stage2APass && stage2BPass && finalOrphans == 0;

        var summary =
            $"LIVE_TEST_DONE pass={overallPassed} | " +
            $"Stage1(COM): created={comRuleCreated} blocked={comBlockedCurl} cleaned={comCleanupVerified} restored={comRestoredCurl} | " +
            $"Stage2A(WD-Block): blocked={winDivertBlockedCurl} restored={winDivertRestoredCurl} pktBlocked={packetsBlocked} | " +
            $"Stage2B(WD-Shape): capped={cappedBps / 1024.0:0.0}KB/s uncapped={uncappedBps / 1024.0:0.0}KB/s eval={packetsEvaluated} delayed={packetsDelayed} checksums={checksumsRecalculated} flow={flowEventsProcessed} failOpen={failOpenTriggered} | " +
            $"Ratewall_*={finalOrphans}";

        logger?.Info("ControlledLiveTest", summary);
        return new ControlledLiveTestReport(
            true,
            comRuleCreated,
            comBlockedCurl,
            comCleanupVerified,
            comRestoredCurl,
            winDivertStarted,
            winDivertBlockedCurl,
            winDivertRestoredCurl,
            packetsBlocked,
            cappedBps,
            uncappedBps,
            packetsEvaluated,
            packetsDelayed,
            checksumsRecalculated,
            flowEventsProcessed,
            failOpenTriggered,
            finalOrphans,
            overallPassed,
            summary);
    }

    private static (int ExitCode, string StdOut, string StdErr) RunCurl(string curlPath, string args, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = curlPath,
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return (-1, string.Empty, "Failed to start curl.exe");
            }

            var outTask = proc.StandardOutput.ReadToEndAsync();
            var errTask = proc.StandardError.ReadToEndAsync();

            if (!proc.WaitForExit(timeoutMs))
            {
                try
                {
                    proc.Kill(entireProcessTree: true);
                }
                catch
                {
                    // Ignore process exit race.
                }

                return (-2, string.Empty, "curl timed out");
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
}
