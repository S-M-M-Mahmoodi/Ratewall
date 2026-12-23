using System.Net;
using Ratewall.Core.Engine;
using Ratewall.Core.Firewall;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Tests;

public sealed class FirewallEngineAndWatchdogTests
{
    [Fact]
    public void BlockPrecedesAllowWithinEqualPriorityAndRespectsLanVsInternetScope()
    {
        var engine = new FirewallRuleEngine();
        engine.ReplaceRules(
        [
            new FirewallRule
            {
                Id = "allow-same-prio",
                Name = "Allow All Outbound",
                Priority = 100,
                Action = RuleAction.Allow,
                Direction = TrafficDirection.Outbound,
                Scope = NetworkScope.InternetOnly
            },
            new FirewallRule
            {
                Id = "block-same-prio",
                Name = "Block Internet App",
                Priority = 100,
                Action = RuleAction.Block,
                Direction = TrafficDirection.Outbound,
                Scope = NetworkScope.InternetOnly,
                AppPath = @"C:\Apps\Telemetry.exe"
            }
        ]);

        var decision = engine.Evaluate(Flow(@"C:\Apps\Telemetry.exe", "93.184.216.34", 443));
        Assert.Equal(RuleAction.Block, decision.Action);
        Assert.Equal("block-same-prio", decision.MatchedRuleId);

        // LAN traffic skips InternetOnly rule and stays allowed.
        var lanDecision = engine.Evaluate(Flow(@"C:\Apps\Telemetry.exe", "192.168.1.25", 445));
        Assert.Equal(RuleAction.Allow, lanDecision.Action);
    }

    [Fact]
    public void ProfilesAndPanicModeRestorePreviousStateCleanly()
    {
        var engine = new FirewallRuleEngine();
        engine.SetProfile(FirewallProfileKind.Strict);

        var strictUnknown = engine.Evaluate(Flow(@"C:\Apps\Unknown.exe", "93.184.216.34", 443));
        Assert.Equal(RuleAction.Block, strictUnknown.Action);

        engine.SetProfile(FirewallProfileKind.Focus);
        engine.SetAppPolicy(new AppPolicy
        {
            AppPath = @"C:\Apps\GameLauncher.exe",
            AppName = "GameLauncher",
            IsDistractionApp = true
        });
        Assert.Equal(RuleAction.Block, engine.Evaluate(Flow(@"C:\Apps\GameLauncher.exe", "93.184.216.34", 443)).Action);
        Assert.Equal(RuleAction.Allow, engine.Evaluate(Flow(@"C:\Apps\Docs.exe", "93.184.216.34", 443)).Action);

        engine.ActivatePanicBlockInternet();
        Assert.True(engine.IsPanicMode);
        Assert.Equal(RuleAction.Block, engine.Evaluate(Flow(@"C:\Apps\Docs.exe", "93.184.216.34", 443)).Action);

        // DHCPv4 & ICMPv6 still exempt during Panic!
        var icmpV6 = new PacketFlowMetadata
        {
            ProcessId = 4,
            AppPath = "System",
            AppName = "System",
            Direction = TrafficDirection.Outbound,
            IpProtocol = 58,
            LocalAddress = IPAddress.Parse("fe80::1"),
            RemoteAddress = IPAddress.Parse("ff02::1")
        };
        Assert.Equal(RuleAction.Allow, engine.Evaluate(icmpV6).Action);

        engine.RestoreFromPanic();
        Assert.False(engine.IsPanicMode);
        Assert.Equal(FirewallProfileKind.Focus, engine.ActiveProfile);
        Assert.Equal(RuleAction.Allow, engine.Evaluate(Flow(@"C:\Apps\Docs.exe", "93.184.216.34", 443)).Action);
    }

    [Fact]
    public void AskOnNewAppTimeoutResolvesToTemporarySessionAllowAndLogsWarning()
    {
        var tempLog = Path.Combine(Path.GetTempPath(), $"Ratewall_Ask_{Guid.NewGuid():N}.log");
        try
        {
            var clock = new ManualTimeProvider();
            using var logger = new RotatingFileLogger(tempLog, timeProvider: clock);
            var askQueue = new AskNewAppQueue(TimeSpan.FromSeconds(20), clock, logger);
            var timedOutEvents = new List<AskDecisionEvent>();
            askQueue.PromptTimedOut += (_, e) => timedOutEvents.Add(e);

            var engine = new FirewallRuleEngine(askQueue: askQueue, logger: logger)
            {
                AskOnNewAppEnabled = true
            };

            var flow = Flow(@"C:\Apps\FreshTool.exe", "198.51.100.5", 443);
            var first = engine.Evaluate(flow);
            Assert.Equal(RuleAction.Allow, first.Action);
            Assert.Equal(DecisionSource.AskQueue, first.Source);
            Assert.Single(askQueue.GetPendingPrompts());

            // Advance past 20s timeout
            clock.Advance(TimeSpan.FromSeconds(21));
            var expired = askQueue.SweepExpiredPrompts();

            Assert.Single(expired);
            Assert.Equal(AskResolution.TemporarySessionAllow, expired[0].Resolution);
            Assert.Single(timedOutEvents);
            Assert.Empty(askQueue.GetPendingPrompts());
            Assert.True(askQueue.TryGetSessionDecision(@"C:\Apps\FreshTool.exe", out var sessionRes));
            Assert.Equal(AskResolution.TemporarySessionAllow, sessionRes);

            var logText = RotatingFileLoggerTests.ReadAllTextShared(tempLog);
            Assert.Contains("WARN", logText);
            Assert.Contains("TemporarySessionAllow", logText);
        }
        finally
        {
            if (File.Exists(tempLog))
            {
                File.Delete(tempLog);
            }
        }
    }

    [Fact]
    public void FailOpenWatchdogTriggersImmediatelyOnWorkerStall()
    {
        var clock = new ManualTimeProvider();
        string? capturedReason = null;
        var triggerCount = 0;

        var watchdog = new FailOpenWatchdog(
            reason =>
            {
                triggerCount++;
                capturedReason = reason;
            },
            TimeSpan.FromMilliseconds(400),
            clock);

        watchdog.Engage();
        clock.Advance(TimeSpan.FromMilliseconds(200));
        watchdog.RecordHeartbeat(queueDepth: 4);
        Assert.True(watchdog.EvaluateHealth());
        Assert.Equal(0, triggerCount);

        // Simulate worker freeze > 400ms
        clock.Advance(TimeSpan.FromMilliseconds(450));
        Assert.False(watchdog.EvaluateHealth());
        Assert.True(watchdog.IsFailOpenTriggered);
        Assert.Equal(1, triggerCount);
        Assert.Contains("Fail-Open", capturedReason);

        // Subsequent health calls do not double-trigger callback
        watchdog.EvaluateHealth();
        Assert.Equal(1, triggerCount);
    }

    [Fact]
    public void EngineModeBadgesMatchRequiredLabels()
    {
        Assert.Equal("MONITORING ONLY", EngineOperatingMode.MonitoringOnly.ToDisplayBadge());
        Assert.Equal("DRY-RUN", EngineOperatingMode.DryRun.ToDisplayBadge());
        Assert.Equal("WINDOWS FIREWALL", EngineOperatingMode.NetshFirewall.ToDisplayBadge());
        Assert.Equal("ACTIVE FILTER + SHAPER", EngineOperatingMode.ActiveFilterAndShaper.ToDisplayBadge());
    }

    private static PacketFlowMetadata Flow(string appPath, string remoteIp, int remotePort) =>
        new()
        {
            ProcessId = 500,
            AppPath = appPath,
            AppName = Path.GetFileNameWithoutExtension(appPath),
            Direction = TrafficDirection.Outbound,
            IpProtocol = 6,
            LocalAddress = IPAddress.Parse("192.168.1.50"),
            LocalPort = 52000,
            RemoteAddress = IPAddress.Parse(remoteIp),
            RemotePort = remotePort,
            PayloadBytes = 1024
        };
}
