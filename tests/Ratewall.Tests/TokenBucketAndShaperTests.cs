using System.Net;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Tests;

public sealed class TokenBucketAndShaperTests
{
    [Fact]
    public void TokenBucketHandlesLow100KbLimitWithoutDeadlockingMtuPackets()
    {
        var clock = new ManualTimeProvider();
        var bucket = new TokenBucket(SpeedLimitPresets.Kb100, clock);

        Assert.True(bucket.CapacityBytes >= 16_384);

        // Drain initial burst using 1500B MTU packets.
        var sentBytes = 0;
        while (bucket.TryAcquire(1500, out _))
        {
            sentBytes += 1500;
        }

        Assert.True(sentBytes >= 15_000);

        // Next packet requires a short deterministic wait (never infinite!).
        var ok = bucket.TryAcquire(1500, out var wait);
        Assert.False(ok);
        Assert.True(wait > TimeSpan.Zero && wait < TimeSpan.FromMilliseconds(50));

        // Advance clock by the requested wait time; packet succeeds.
        clock.Advance(wait + TimeSpan.FromMilliseconds(1));
        Assert.True(bucket.TryAcquire(1500, out _));
    }

    [Fact]
    public void ShaperBypassesPriorityAppsAndEnforcesGlobalAndPerAppCaps()
    {
        var clock = new ManualTimeProvider();
        var safety = new SafetyPolicyGuard(new SafetyOptions { SelfProcessId = 1 });
        var shaper = new TrafficShaperEngine(safety, new TrafficShaperOptions
        {
            MaxQueuedPacketsPerDirection = 4,
            MaxHoldDuration = TimeSpan.FromMilliseconds(200)
        }, clock);

        shaper.ApplyAppPolicy(new AppPolicy
        {
            AppPath = @"C:\Games\Game.exe",
            AppName = "Game",
            IsPriorityUnthrottled = true
        });

        shaper.ApplyAppPolicy(new AppPolicy
        {
            AppPath = @"C:\Tools\Updater.exe",
            AppName = "Updater",
            DownloadLimitBytesPerSec = SpeedLimitPresets.Kb100
        });

        shaper.SetGlobalLimits(SpeedLimitPresets.Kb500, SpeedLimitPresets.Unlimited);

        // Priority app bypasses even global limit.
        var gameDecision = shaper.EvaluatePacket(CreatePacket(@"C:\Games\Game.exe", 16_384));
        Assert.Equal(ShaperAction.ForwardImmediate, gameDecision.Action);
        Assert.True(gameDecision.IsBypassed);

        // Throttled app hits delay or bounded queue congestion drop under sudden burst.
        var actions = new List<ShaperAction>();
        for (var i = 0; i < 10; i++)
        {
            actions.Add(shaper.EvaluatePacket(CreatePacket(@"C:\Tools\Updater.exe", 16_384)).Action);
        }

        Assert.Contains(ShaperAction.Delay, actions);
        Assert.Contains(ShaperAction.DropCongestion, actions);

        var telemetry = Assert.Single(shaper.GetAppTelemetry(), t => t.AppName == "Updater");
        Assert.True(telemetry.ActualDownloadBps > 0);
        Assert.Equal(SpeedLimitPresets.Kb100, telemetry.DownloadLimitBps);
    }

    private static PacketFlowMetadata CreatePacket(string appPath, int bytes) =>
        new()
        {
            ProcessId = 200,
            AppPath = appPath,
            AppName = Path.GetFileNameWithoutExtension(appPath),
            Direction = TrafficDirection.Inbound,
            IpProtocol = 6,
            LocalAddress = IPAddress.Parse("192.168.1.50"),
            LocalPort = 51234,
            RemoteAddress = IPAddress.Parse("198.51.100.10"),
            RemotePort = 443,
            PayloadBytes = bytes
        };
}
