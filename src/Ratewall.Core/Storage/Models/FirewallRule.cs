namespace Ratewall.Core.Storage.Models;

public enum RuleAction
{
    Allow = 0,
    Block = 1
}

public enum TrafficDirection
{
    Both = 0,
    Inbound = 1,
    Outbound = 2
}

public enum RuleProtocol
{
    Any = 0,
    Tcp = 6,
    Udp = 17,
    IcmpV4 = 1,
    IcmpV6 = 58
}

public enum NetworkScope
{
    Any = 0,
    LanOnly = 1,
    InternetOnly = 2
}

public sealed record FirewallRule
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public string Name { get; init; } = string.Empty;
    public bool IsEnabled { get; init; } = true;
    public int Priority { get; init; } = 100;
    public RuleAction Action { get; init; } = RuleAction.Block;
    public TrafficDirection Direction { get; init; } = TrafficDirection.Outbound;
    public RuleProtocol Protocol { get; init; } = RuleProtocol.Any;
    public NetworkScope Scope { get; init; } = NetworkScope.Any;
    public string? AppPath { get; init; }
    public string? RemoteCidr { get; init; }
    public string? RemotePorts { get; init; }
    public string? LocalPorts { get; init; }
    public string? Notes { get; init; }
    public DateTimeOffset CreatedUtc { get; init; } = DateTimeOffset.UtcNow;
}
