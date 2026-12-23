using System.Net;
using Ratewall.Core.Engine;
using Ratewall.Core.Firewall;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Core.Simulation;

public sealed record DryRunScenarioResult(
    string ScenarioName,
    FirewallDecision FirewallDecision,
    ShaperDecision? ShaperDecision,
    bool PassedExpectation,
    string Notes);

public sealed record DryRunReport(
    EngineOperatingMode Mode,
    string ModeBadge,
    int TotalScenarios,
    int AllowedCount,
    int BlockedCount,
    int ExemptCount,
    int DelayedCount,
    int DroppedCongestionCount,
    bool AskTimedOutToTemporaryAllow,
    bool WatchdogTriggeredFailOpen,
    bool PanicRestoredCleanly,
    IReadOnlyList<DryRunScenarioResult> Scenarios,
    IReadOnlyList<AppUsageSummary> StoredTopApps,
    IReadOnlyList<QuotaAlertStatus> QuotaStatuses);

public sealed class DryRunTrafficSimulator
{
    public EngineOperatingMode Mode => EngineOperatingMode.DryRun;

    public DryRunReport RunAllScenarios(
        SqliteTrafficStore store,
        IRatewallLogger logger,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(logger);

        var clock = timeProvider ?? TimeProvider.System;
        var now = clock.GetUtcNow();
        var safety = new SafetyPolicyGuard(new SafetyOptions
        {
            SelfProcessId = 4242,
            SelfExecutablePath = @"C:\Program Files\Ratewall\Ratewall.exe",
            ExemptLanTraffic = true,
            KeepDnsInStrictAndPanic = true
        });

        var askQueue = new AskNewAppQueue(TimeSpan.FromSeconds(20), clock, logger);
        var askTimedOut = false;
        askQueue.PromptTimedOut += (_, evt) =>
        {
            if (evt.Resolution == AskResolution.TemporarySessionAllow && evt.TimedOut)
            {
                askTimedOut = true;
            }
        };

        var firewall = new FirewallRuleEngine(safety, askQueue, logger)
        {
            AskOnNewAppEnabled = true
        };

        var shaper = new TrafficShaperEngine(safety, new TrafficShaperOptions
        {
            MaxQueuedPacketsPerDirection = 64,
            MaxHoldDuration = TimeSpan.FromMilliseconds(250)
        }, clock);

        var failOpenTriggered = false;
        var watchdog = new FailOpenWatchdog(
            reason =>
            {
                failOpenTriggered = true;
                logger.Warn("DryRun", $"Watchdog simulated fail-open callback invoked: {reason}");
            },
            TimeSpan.FromMilliseconds(400),
            clock,
            logger);

        logger.Info("DryRun", $"Starting Ratewall Phase 1 simulation under mode '{Mode.ToDisplayBadge()}'.");

        // Configure sample app policies & quotas.
        var downloaderPolicy = new AppPolicy
        {
            AppPath = @"C:\Tools\Downloader.exe",
            AppName = "Downloader",
            Action = AppDefaultAction.Allow,
            DownloadLimitBytesPerSec = SpeedLimitPresets.Kb500,
            UploadLimitBytesPerSec = SpeedLimitPresets.Kb100,
            UpdatedUtc = now
        };
        store.UpsertAppPolicy(downloaderPolicy);
        shaper.ApplyAppPolicy(downloaderPolicy);

        var blockedRule = new FirewallRule
        {
            Id = "dryrun-block-telemetry-ipv6",
            Name = "Block Sample IPv6 Tracker",
            Action = RuleAction.Block,
            Direction = TrafficDirection.Outbound,
            Protocol = RuleProtocol.Tcp,
            Scope = NetworkScope.InternetOnly,
            RemoteCidr = "2001:db8:bad::/48",
            RemotePorts = "443",
            CreatedUtc = now
        };
        store.UpsertFirewallRule(blockedRule);
        firewall.ReplaceAppPolicies(store.GetAllAppPolicies());
        firewall.ReplaceRules(store.GetFirewallRules());

        store.UpsertQuota(new TrafficQuota
        {
            Id = "dryrun-monthly-quota",
            Name = "Monthly Sample Cap",
            Period = QuotaPeriod.Monthly,
            LimitBytes = 2 * 1024 * 1024, // 2 MB for dry-run alert check
            WarningThresholdPercent = 80
        });

        var scenarios = new List<DryRunScenarioResult>();
        int allowed = 0, blocked = 0, exempt = 0, delayed = 0, dropped = 0;

        void EvaluateAndRecord(
            string name,
            PacketFlowMetadata flow,
            RuleAction expectedAction,
            bool expectExempt = false,
            string? note = null)
        {
            var fw = firewall.Evaluate(flow);
            ShaperDecision? sh = null;
            if (fw.Action == RuleAction.Allow)
            {
                allowed++;
                sh = shaper.EvaluatePacket(flow, firewall.IsPanicMode || firewall.ActiveProfile == FirewallProfileKind.Strict);
                if (sh.Action == ShaperAction.Delay) delayed++;
                if (sh.Action == ShaperAction.DropCongestion) dropped++;
                if (flow.PayloadBytes > 0)
                {
                    store.RecordTrafficDelta(
                        now,
                        flow.AppPath,
                        flow.AppName,
                        flow.Direction == TrafficDirection.Inbound ? flow.PayloadBytes : 0,
                        flow.Direction == TrafficDirection.Outbound ? flow.PayloadBytes : 0);
                }
            }
            else
            {
                blocked++;
            }

            if (fw.Source == DecisionSource.ProtectedExemption)
            {
                exempt++;
            }

            var ok = fw.Action == expectedAction && (!expectExempt || fw.Source == DecisionSource.ProtectedExemption);
            scenarios.Add(new DryRunScenarioResult(name, fw, sh, ok, note ?? fw.Reason));
        }

        // 1. HTTPS TLS IPv4
        EvaluateAndRecord(
            "Browser HTTPS (IPv4/TLS)",
            new PacketFlowMetadata
            {
                ProcessId = 1001,
                AppPath = @"C:\Program Files\Browser\browser.exe",
                AppName = "Browser",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 6,
                LocalAddress = IPAddress.Parse("192.168.1.50"),
                LocalPort = 52340,
                RemoteAddress = IPAddress.Parse("104.16.132.229"),
                RemotePort = 443,
                PayloadBytes = 1400
            },
            RuleAction.Allow);

        // 2. QUIC UDP 443 IPv6
        EvaluateAndRecord(
            "Browser QUIC (IPv6/UDP 443)",
            new PacketFlowMetadata
            {
                ProcessId = 1001,
                AppPath = @"C:\Program Files\Browser\browser.exe",
                AppName = "Browser",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 17,
                LocalAddress = IPAddress.Parse("2001:db8::10"),
                LocalPort = 54321,
                RemoteAddress = IPAddress.Parse("2606:4700::6810:84e5"),
                RemotePort = 443,
                PayloadBytes = 1200
            },
            RuleAction.Allow);

        // 3. Explicit IPv6 Block Rule
        EvaluateAndRecord(
            "Blocked IPv6 Tracker Rule",
            new PacketFlowMetadata
            {
                ProcessId = 1001,
                AppPath = @"C:\Program Files\Browser\browser.exe",
                AppName = "Browser",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 6,
                LocalAddress = IPAddress.Parse("2001:db8::10"),
                LocalPort = 54322,
                RemoteAddress = IPAddress.Parse("2001:db8:bad::42"),
                RemotePort = 443,
                PayloadBytes = 800
            },
            RuleAction.Block);

        // 4. Local v2rayN Proxy on 127.0.0.1:10808
        EvaluateAndRecord(
            "Local Proxy Loopback (v2rayN:10808)",
            new PacketFlowMetadata
            {
                ProcessId = 2020,
                AppPath = @"C:\Tools\v2rayN\v2rayN.exe",
                AppName = "v2rayN",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 6,
                LocalAddress = IPAddress.Loopback,
                LocalPort = 55500,
                RemoteAddress = IPAddress.Loopback,
                RemotePort = 10808,
                PayloadBytes = 1500
            },
            RuleAction.Allow,
            expectExempt: true,
            note: ProxyVpnAwareness.AssessProcess("v2rayN.exe").Explanation);

        // 5. Downloader heavy burst hitting 500 KB/s cap
        for (var i = 0; i < 12; i++)
        {
            EvaluateAndRecord(
                $"Downloader Burst #{i + 1} (500 KB/s cap)",
                new PacketFlowMetadata
                {
                    ProcessId = 3001,
                    AppPath = downloaderPolicy.AppPath,
                    AppName = downloaderPolicy.AppName,
                    Direction = TrafficDirection.Inbound,
                    IpProtocol = 6,
                    LocalAddress = IPAddress.Parse("192.168.1.50"),
                    LocalPort = 50000,
                    RemoteAddress = IPAddress.Parse("198.51.100.77"),
                    RemotePort = 443,
                    PayloadBytes = 16_384
                },
                RuleAction.Allow);
        }

        // 6. Panic / Block Internet check: DHCPv4, DHCPv6, ICMPv6, mDNS, DNS survive; normal internet blocked.
        firewall.ActivatePanicBlockInternet();

        EvaluateAndRecord(
            "Panic Mode: Normal Internet Blocked",
            new PacketFlowMetadata
            {
                ProcessId = 1001,
                AppPath = @"C:\Program Files\Browser\browser.exe",
                AppName = "Browser",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 6,
                LocalAddress = IPAddress.Parse("192.168.1.50"),
                LocalPort = 52399,
                RemoteAddress = IPAddress.Parse("93.184.216.34"),
                RemotePort = 443,
                PayloadBytes = 1200
            },
            RuleAction.Block);

        EvaluateAndRecord(
            "Panic Mode: DHCPv4 Survives",
            new PacketFlowMetadata
            {
                ProcessId = 4,
                AppPath = @"C:\Windows\System32\svchost.exe",
                AppName = "svchost",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 17,
                LocalAddress = IPAddress.Any,
                LocalPort = 68,
                RemoteAddress = IPAddress.Broadcast,
                RemotePort = 67,
                PayloadBytes = 328
            },
            RuleAction.Allow,
            expectExempt: true);

        EvaluateAndRecord(
            "Panic Mode: DHCPv6 Survives",
            new PacketFlowMetadata
            {
                ProcessId = 4,
                AppPath = @"C:\Windows\System32\svchost.exe",
                AppName = "svchost",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 17,
                LocalAddress = IPAddress.Parse("fe80::1"),
                LocalPort = 546,
                RemoteAddress = IPAddress.Parse("ff02::1:2"),
                RemotePort = 547,
                PayloadBytes = 160
            },
            RuleAction.Allow,
            expectExempt: true);

        EvaluateAndRecord(
            "Panic Mode: ICMPv6 NDP Survives",
            new PacketFlowMetadata
            {
                ProcessId = 4,
                AppPath = "System",
                AppName = "System",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 58,
                LocalAddress = IPAddress.Parse("fe80::1"),
                LocalPort = 0,
                RemoteAddress = IPAddress.Parse("ff02::1"),
                RemotePort = 0,
                PayloadBytes = 86
            },
            RuleAction.Allow,
            expectExempt: true);

        EvaluateAndRecord(
            "Panic Mode: DNS Port 53 Preserved",
            new PacketFlowMetadata
            {
                ProcessId = 1004,
                AppPath = @"C:\Windows\System32\svchost.exe",
                AppName = "DNS Client",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 17,
                LocalAddress = IPAddress.Parse("192.168.1.50"),
                LocalPort = 53001,
                RemoteAddress = IPAddress.Parse("1.1.1.1"),
                RemotePort = 53,
                PayloadBytes = 64
            },
            RuleAction.Allow,
            expectExempt: true);

        EvaluateAndRecord(
            "Panic Mode: mDNS Multicast Survives",
            new PacketFlowMetadata
            {
                ProcessId = 1008,
                AppPath = @"C:\Windows\System32\svchost.exe",
                AppName = "mDNS",
                Direction = TrafficDirection.Outbound,
                IpProtocol = 17,
                LocalAddress = IPAddress.Parse("192.168.1.50"),
                LocalPort = 5353,
                RemoteAddress = IPAddress.Parse("224.0.0.251"),
                RemotePort = 5353,
                PayloadBytes = 128
            },
            RuleAction.Allow,
            expectExempt: true);

        firewall.RestoreFromPanic();
        var panicRestoredCleanly = !firewall.IsPanicMode && firewall.ActiveProfile == FirewallProfileKind.Normal;

        // 7. Unknown app Ask queue (if fake clock advances it triggers timeout; on real clock we record pending safely).
        var unknownAppFlow = new PacketFlowMetadata
        {
            ProcessId = 9999,
            AppPath = @"C:\Temp\NewUnknownApp.exe",
            AppName = "NewUnknownApp",
            Direction = TrafficDirection.Outbound,
            IpProtocol = 6,
            LocalAddress = IPAddress.Parse("192.168.1.50"),
            LocalPort = 60123,
            RemoteAddress = IPAddress.Parse("198.51.100.200"),
            RemotePort = 443,
            PayloadBytes = 512
        };
        EvaluateAndRecord("Ask on New App Enqueue", unknownAppFlow, RuleAction.Allow);

        // Engage watchdog for health check (if caller uses controllable clock they can test stall directly).
        watchdog.Engage();
        watchdog.RecordHeartbeat(queueDepth: 3);
        watchdog.EvaluateHealth();

        // Add CDN warning check scenario metadata.
        var cdnCheck = CdnWarningCatalog.AssessIpBlockRisk(IPAddress.Parse("104.16.132.229"));
        logger.Info("DryRun", $"CDN check sample (104.16.132.229): IsSharedCdn={cdnCheck.IsSharedCdnOrCritical}, Provider={cdnCheck.ProviderName}");

        // Push extra sample traffic to trigger Monthly Quota >= 80% warning check.
        store.RecordTrafficDelta(now, downloaderPolicy.AppPath, downloaderPolicy.AppName, 1_600_000, 0);

        var topApps = store.GetTopApps(now.AddHours(-1), now.AddHours(1));
        var quotas = store.EvaluateQuotas(now);

        logger.Info(
            "DryRun",
            $"Simulation complete: scenarios={scenarios.Count}, allowed={allowed}, blocked={blocked}, exempt={exempt}, delayed={delayed}, dropped={dropped}.");

        return new DryRunReport(
            Mode: Mode,
            ModeBadge: Mode.ToDisplayBadge(),
            TotalScenarios: scenarios.Count,
            AllowedCount: allowed,
            BlockedCount: blocked,
            ExemptCount: exempt,
            DelayedCount: delayed,
            DroppedCongestionCount: dropped,
            AskTimedOutToTemporaryAllow: askTimedOut,
            WatchdogTriggeredFailOpen: failOpenTriggered,
            PanicRestoredCleanly: panicRestoredCleanly,
            Scenarios: scenarios,
            StoredTopApps: topApps,
            QuotaStatuses: quotas);
    }
}
