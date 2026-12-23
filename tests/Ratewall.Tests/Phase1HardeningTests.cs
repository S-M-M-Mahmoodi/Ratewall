using System.Net;
using Ratewall.Core.Engine;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Tests;

public sealed class Phase1HardeningTests
{
    [Fact]
    public void FailOpenWatchdog_DefaultThresholdIs3Seconds_AndHandlesSleepWakeWithoutFalseTrigger()
    {
        var clock = new ManualTimeProvider();
        var logPath = Path.Combine(Path.GetTempPath(), $"Ratewall_Wd_{Guid.NewGuid():N}.log");
        var triggered = 0;

        try
        {
            using var logger = new RotatingFileLogger(logPath, timeProvider: clock);
            var watchdog = new FailOpenWatchdog(_ => triggered++, timeProvider: clock, logger: logger);

            Assert.Equal(TimeSpan.FromSeconds(3), watchdog.StallThreshold);
            watchdog.Engage();

            // 1. Explicit Suspend / Resume across a 10-minute sleep must NEVER false-trigger Fail-Open.
            watchdog.NotifySystemSuspending();
            clock.Advance(TimeSpan.FromMinutes(10));
            Assert.True(watchdog.EvaluateHealth());
            Assert.Equal(0, triggered);

            watchdog.NotifySystemResumed(TimeSpan.FromSeconds(5));
            clock.Advance(TimeSpan.FromSeconds(4)); // still inside post-wake grace window
            Assert.True(watchdog.EvaluateHealth());
            Assert.Equal(0, triggered);

            // 2. Implicit OS sleep jump (evalGap > 6s without suspend event) resets baseline safely.
            clock.Advance(TimeSpan.FromSeconds(2)); // leaves grace window
            Assert.True(watchdog.EvaluateHealth());
            clock.Advance(TimeSpan.FromSeconds(30)); // sudden sleep/hibernation jump
            Assert.True(watchdog.EvaluateHealth());
            Assert.Equal(0, triggered);

            // 3. Genuine worker stall (evalHealth ticked regularly within gap, heartbeat frozen > 3s) triggers Fail-Open.
            clock.Advance(TimeSpan.FromSeconds(1));
            Assert.True(watchdog.EvaluateHealth());
            clock.Advance(TimeSpan.FromSeconds(1));
            Assert.True(watchdog.EvaluateHealth());
            clock.Advance(TimeSpan.FromSeconds(1.5));
            Assert.False(watchdog.EvaluateHealth());
            Assert.Equal(1, triggered);
            Assert.True(watchdog.IsFailOpenTriggered);
        }
        finally
        {
            if (File.Exists(logPath))
            {
                File.Delete(logPath);
            }
        }
    }

    [Fact]
    public void SafetyPolicyGuard_ProxyPortsOnlyExemptOnLoopback_NeverInternetOrLan()
    {
        var guard = new SafetyPolicyGuard(new SafetyOptions
        {
            SelfProcessId = 1,
            ExemptLanTraffic = false, // isolate proxy check from LAN exemption
            ProtectLocalProxyPorts = true
        });

        // Loopback IS exempt
        var lbV4 = guard.Evaluate(Flow("127.0.0.1", 51000, "127.0.0.1", 10808), isStrictOrPanicMode: true);
        Assert.True(lbV4.IsExempt);
        Assert.Equal(ExemptionReason.LocalProxyPort, lbV4.Reason);

        var lbV6 = guard.Evaluate(Flow("::1", 51001, "::1", 7890), isStrictOrPanicMode: true);
        Assert.True(lbV6.IsExempt);
        Assert.Equal(ExemptionReason.LocalProxyPort, lbV6.Reason);

        // Internet destination on proxy ports MUST NOT be exempt!
        Assert.False(guard.Evaluate(Flow("192.168.1.50", 51002, "198.51.100.25", 1080), true).IsExempt);
        Assert.False(guard.Evaluate(Flow("192.168.1.50", 51003, "198.51.100.25", 10808), true).IsExempt);
        Assert.False(guard.Evaluate(Flow("192.168.1.50", 51004, "198.51.100.25", 7890), true).IsExempt);
        Assert.False(guard.Evaluate(Flow("127.0.0.1", 10808, "198.51.100.25", 443), true).IsExempt);
        Assert.False(guard.Evaluate(Flow("192.168.1.50", 51005, "192.168.1.20", 10808), true).IsExempt);
    }

    [Fact]
    public void TokenBucket_HandlesJumbo64KbPacketsOnLowLimitWithoutDeadlock()
    {
        var clock = new ManualTimeProvider();
        // 100 KB/s -> burst capacity is 25,600 bytes (< 65,535 jumbo packet!)
        var bucket = new TokenBucket(SpeedLimitPresets.Kb100, clock);
        Assert.True(bucket.CapacityBytes < 65_535);

        // TryAcquire succeeds via Token Debt without deadlocking
        Assert.True(bucket.TryAcquire(65_535, out var immediateWait));
        Assert.Equal(TimeSpan.Zero, immediateWait);
        Assert.True(bucket.AvailableTokens < 0);

        // Next packet MUST wait while paying off debt
        Assert.False(bucket.TryAcquire(1500, out var debtWait));
        Assert.True(debtWait > TimeSpan.FromMilliseconds(300));

        // Advance clock to clear debt and refill full burst capacity
        clock.Advance(TimeSpan.FromMilliseconds(700));
        Assert.True(bucket.TryAcquire(65_535, out _));

        // TryReserveWithDelay also succeeds for oversized packet when bucket is full
        var clock2 = new ManualTimeProvider();
        var bucket2 = new TokenBucket(SpeedLimitPresets.Kb100, clock2);
        Assert.True(bucket2.TryReserveWithDelay(65_535, TimeSpan.FromMilliseconds(250), out var assignedDelay));
        Assert.Equal(TimeSpan.Zero, assignedDelay);
        Assert.True(bucket2.AvailableTokens < 0);
    }

    [Fact]
    public void SqliteTrafficStore_SupportsPersianUnicodePathsEmptyStringsAndReleasesAllNativeHandles()
    {
        var persianDir = Path.Combine(Path.GetTempPath(), $"تست_ریتوآل_{Guid.NewGuid():N}");
        var dbPath = Path.Combine(persianDir, "دیتابیس_فارسی.db");
        var persianAppPath = @"C:\برنامه‌ها\ابزار_شبکه\پایشگر.exe";
        var persianAppName = "پایشگر شبکه فارسی";
        var now = new DateTimeOffset(2026, 12, 20, 18, 0, 0, TimeSpan.Zero);

        try
        {
            using (var store = new SqliteTrafficStore(dbPath))
            {
                store.RecordTrafficDelta(now, persianAppPath, persianAppName, 123_456, 78_900);
                store.UpsertFirewallRule(new FirewallRule
                {
                    Id = "persian-rule-1",
                    Name = "قانون تستی فارسی",
                    AppPath = persianAppPath,
                    Action = RuleAction.Block,
                    Notes = "" // empty non-null string MUST NOT bind as SQL NULL
                });

                var top = Assert.Single(store.GetTopApps(now.AddHours(-1), now.AddHours(1)));
                Assert.Equal(persianAppName, top.AppName);
                Assert.Equal(123_456, top.RxBytes);
                Assert.Equal(78_900, top.TxBytes);

                var rule = Assert.Single(store.GetFirewallRules());
                Assert.Equal("قانون تستی فارسی", rule.Name);
                Assert.Equal(string.Empty, rule.Notes);
            }

            // Immediately delete directory to verify deterministic native handle release (no locked .db/.wal/.shm).
            Directory.Delete(persianDir, recursive: true);
            Assert.False(Directory.Exists(persianDir));
        }
        finally
        {
            if (Directory.Exists(persianDir))
            {
                Directory.Delete(persianDir, recursive: true);
            }
        }
    }

    private static PacketFlowMetadata Flow(string localIp, int localPort, string remoteIp, int remotePort) =>
        new()
        {
            ProcessId = 500,
            AppPath = @"C:\Apps\Client.exe",
            AppName = "Client",
            Direction = TrafficDirection.Outbound,
            IpProtocol = 6,
            LocalAddress = IPAddress.Parse(localIp),
            LocalPort = localPort,
            RemoteAddress = IPAddress.Parse(remoteIp),
            RemotePort = remotePort,
            PayloadBytes = 512
        };
}
