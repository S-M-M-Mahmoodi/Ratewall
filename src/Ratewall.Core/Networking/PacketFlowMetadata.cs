using System.Net;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Core.Networking;

public sealed record PacketFlowMetadata
{
    public int ProcessId { get; init; }
    public string AppPath { get; init; } = string.Empty;
    public string AppName { get; init; } = string.Empty;
    public TrafficDirection Direction { get; init; } = TrafficDirection.Outbound;
    public int IpProtocol { get; init; } = 6; // TCP=6, UDP=17, ICMPv4=1, ICMPv6=58
    public required IPAddress LocalAddress { get; init; }
    public int LocalPort { get; init; }
    public required IPAddress RemoteAddress { get; init; }
    public int RemotePort { get; init; }
    public byte IcmpType { get; init; }
    public byte IcmpCode { get; init; }
    public int PayloadBytes { get; init; }
}
