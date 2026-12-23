using System.Buffers.Binary;
using System.Net;

namespace Ratewall.Platform.Windows.WinDivert;

public readonly record struct ParsedPacket5Tuple(
    bool IsIpV6,
    byte Protocol,
    IPAddress LocalAddress,
    ushort LocalPort,
    IPAddress RemoteAddress,
    ushort RemotePort,
    byte IcmpType = 0,
    byte IcmpCode = 0);

public static class IpPacketParser
{
    public static bool TryParsePacket(
        ReadOnlySpan<byte> packet,
        bool isOutbound,
        out ParsedPacket5Tuple tuple)
    {
        tuple = default;
        if (packet.Length < 20)
        {
            return false;
        }

        var version = packet[0] >> 4;
        if (version == 4)
        {
            return TryParseIpv4(packet, isOutbound, out tuple);
        }

        if (version == 6)
        {
            return TryParseIpv6(packet, isOutbound, out tuple);
        }

        return false;
    }

    private static bool TryParseIpv4(ReadOnlySpan<byte> packet, bool isOutbound, out ParsedPacket5Tuple tuple)
    {
        tuple = default;
        var ihl = (packet[0] & 0x0F) * 4;
        if (ihl < 20 || packet.Length < ihl)
        {
            return false;
        }

        var flagsAndFragOffset = BinaryPrimitives.ReadUInt16BigEndian(packet[6..8]);
        // [S-10] Non-first IPv4 fragments do NOT carry transport ports at payload offset 0.
        var isFirstFragment = (flagsAndFragOffset & 0x1FFF) == 0;

        var protocol = packet[9];
        var srcIp = new IPAddress(packet[12..16]);
        var dstIp = new IPAddress(packet[16..20]);

        ushort srcPort = 0;
        ushort dstPort = 0;
        byte icmpType = 0;
        byte icmpCode = 0;

        if (isFirstFragment)
        {
            if (protocol is 6 or 17 && packet.Length >= ihl + 4)
            {
                srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet[ihl..(ihl + 2)]);
                dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet[(ihl + 2)..(ihl + 4)]);
            }
            else if (protocol == 1 && packet.Length >= ihl + 2)
            {
                // [S-01] Extract ICMPv4 Type & Code so Type 3 (PMTUD) is exempted.
                icmpType = packet[ihl];
                icmpCode = packet[ihl + 1];
            }
        }

        tuple = isOutbound
            ? new ParsedPacket5Tuple(false, protocol, srcIp, srcPort, dstIp, dstPort, icmpType, icmpCode)
            : new ParsedPacket5Tuple(false, protocol, dstIp, dstPort, srcIp, srcPort, icmpType, icmpCode);
        return true;
    }

    private static bool TryParseIpv6(ReadOnlySpan<byte> packet, bool isOutbound, out ParsedPacket5Tuple tuple)
    {
        tuple = default;
        if (packet.Length < 40)
        {
            return false;
        }

        var nextHeader = packet[6];
        var offset = 40;
        var srcIp = new IPAddress(packet[8..24]);
        var dstIp = new IPAddress(packet[24..40]);
        var isFirstFragment = true;

        // Walk up to 4 common IPv6 extension headers (Hop-by-Hop, Routing, Fragment, Destination Options).
        for (var hop = 0; hop < 4 && nextHeader is 0 or 43 or 44 or 60; hop++)
        {
            if (nextHeader == 44) // Fragment header (fixed 8 bytes)
            {
                if (packet.Length < offset + 8)
                {
                    return false;
                }

                var fragOffset = BinaryPrimitives.ReadUInt16BigEndian(packet[(offset + 2)..(offset + 4)]) & 0xFFF8;
                if (fragOffset != 0)
                {
                    isFirstFragment = false;
                }

                nextHeader = packet[offset];
                offset += 8;
            }
            else
            {
                if (packet.Length < offset + 2)
                {
                    return false;
                }

                var extLen = (packet[offset + 1] + 1) * 8;
                if (packet.Length < offset + extLen)
                {
                    return false;
                }

                nextHeader = packet[offset];
                offset += extLen;
            }
        }

        ushort srcPort = 0;
        ushort dstPort = 0;
        if (isFirstFragment && nextHeader is 6 or 17 && packet.Length >= offset + 4)
        {
            srcPort = BinaryPrimitives.ReadUInt16BigEndian(packet[offset..(offset + 2)]);
            dstPort = BinaryPrimitives.ReadUInt16BigEndian(packet[(offset + 2)..(offset + 4)]);
        }

        tuple = isOutbound
            ? new ParsedPacket5Tuple(true, nextHeader, srcIp, srcPort, dstIp, dstPort)
            : new ParsedPacket5Tuple(true, nextHeader, dstIp, dstPort, srcIp, srcPort);
        return true;
    }
}
