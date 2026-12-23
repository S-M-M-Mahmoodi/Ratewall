using System.Runtime.InteropServices;

namespace Ratewall.Platform.Windows.Interop;

public static unsafe class IpHelperInterop
{
    private const string IpHlpApi = "iphlpapi.dll";

    public const uint NO_ERROR = 0;
    public const uint ERROR_INSUFFICIENT_BUFFER = 122;

    public const uint AF_INET = 2;
    public const uint AF_INET6 = 23;

    public const int TCP_TABLE_OWNER_PID_ALL = 5;
    public const int UDP_TABLE_OWNER_PID = 1;

    public const int IfOperStatusUp = 1;

    public const uint IfTypeEthernetCsmacd = 6;
    public const uint IfTypePpp = 23;
    public const uint IfTypeSoftwareLoopback = 24;
    public const uint IfTypeIeee80211 = 71;
    public const uint IfTypeTunnel = 131;

    public const byte FlagHardwareInterface = 0x01;
    public const byte FlagFilterInterface = 0x02;
    public const byte FlagConnectorPresent = 0x04;
    public const byte FlagNotMediaConnected = 0x10;

    public const int TcpConnectionEstatsData = 1;

    [DllImport(IpHlpApi, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern uint GetIfTable2(out nint table);

    [DllImport(IpHlpApi, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern void FreeMibTable(nint memory);

    [DllImport(IpHlpApi, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern uint GetExtendedTcpTable(
        nint pTcpTable,
        ref uint pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        uint ulAf,
        int tableClass,
        uint reserved);

    [DllImport(IpHlpApi, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern uint GetExtendedUdpTable(
        nint pUdpTable,
        ref uint pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        uint ulAf,
        int tableClass,
        uint reserved);

    [DllImport(IpHlpApi, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern uint SetPerTcpConnectionEStats(
        ref MibTcpRow row,
        int estatsType,
        byte* rw,
        uint rwVersion,
        uint rwSize,
        uint offset);

    [DllImport(IpHlpApi, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern uint GetPerTcpConnectionEStats(
        ref MibTcpRow row,
        int estatsType,
        byte* rw,
        uint rwVersion,
        uint rwSize,
        byte* ros,
        uint rosVersion,
        uint rosSize,
        byte* rod,
        uint rodVersion,
        uint rodSize);

    [DllImport(IpHlpApi, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern uint SetPerTcp6ConnectionEStats(
        ref MibTcp6Row row,
        int estatsType,
        byte* rw,
        uint rwVersion,
        uint rwSize,
        uint offset);

    [DllImport(IpHlpApi, CallingConvention = CallingConvention.StdCall, ExactSpelling = true)]
    public static extern uint GetPerTcp6ConnectionEStats(
        ref MibTcp6Row row,
        int estatsType,
        byte* rw,
        uint rwVersion,
        uint rwSize,
        byte* ros,
        uint rosVersion,
        uint rosSize,
        byte* rod,
        uint rodVersion,
        uint rodSize);

    public static ushort DecodeNetworkPort(uint rawPort) =>
        (ushort)(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF));

    public static string ReadFixedUnicode(char* ptr, int maxChars)
    {
        var len = 0;
        while (len < maxChars && ptr[len] != '\0')
        {
            len++;
        }

        return new string(ptr, 0, len);
    }

    public static string FormatTcpState(uint state) => state switch
    {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => $"STATE_{state}"
    };

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct MibIfRow2
    {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public Guid InterfaceGuid;
        public fixed char Alias[257];
        public fixed char Description[257];
        public uint PhysicalAddressLength;
        public fixed byte PhysicalAddress[32];
        public fixed byte PermanentPhysicalAddress[32];
        public uint Mtu;
        public uint Type;
        public int TunnelType;
        public int MediaType;
        public int PhysicalMediumType;
        public int AccessType;
        public int DirectionType;
        public byte InterfaceAndOperStatusFlags;
        public int OperStatus;
        public int AdminStatus;
        public int MediaConnectState;
        public Guid NetworkGuid;
        public int ConnectionType;
        public ulong TransmitLinkSpeed;
        public ulong ReceiveLinkSpeed;
        public ulong InOctets;
        public ulong InUcastPkts;
        public ulong InNUcastPkts;
        public ulong InDiscards;
        public ulong InErrors;
        public ulong InUnknownProtos;
        public ulong InUcastOctets;
        public ulong InMulticastOctets;
        public ulong InBroadcastOctets;
        public ulong OutOctets;
        public ulong OutUcastPkts;
        public ulong OutNUcastPkts;
        public ulong OutDiscards;
        public ulong OutErrors;
        public ulong OutUcastOctets;
        public ulong OutMulticastOctets;
        public ulong OutBroadcastOctets;
        public ulong OutQLen;

        public readonly bool IsHardwareInterface => (InterfaceAndOperStatusFlags & FlagHardwareInterface) != 0;
        public readonly bool IsFilterInterface => (InterfaceAndOperStatusFlags & FlagFilterInterface) != 0;
        public readonly bool IsConnectorPresent => (InterfaceAndOperStatusFlags & FlagConnectorPresent) != 0;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MibTcp6RowOwnerPid
    {
        public fixed byte LocalAddr[16];
        public uint LocalScopeId;
        public uint LocalPort;
        public fixed byte RemoteAddr[16];
        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MibUdpRowOwnerPid
    {
        public uint LocalAddr;
        public uint LocalPort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MibUdp6RowOwnerPid
    {
        public fixed byte LocalAddr[16];
        public uint LocalScopeId;
        public uint LocalPort;
        public uint OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MibTcpRow
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct MibTcp6Row
    {
        public fixed byte LocalAddr[16];
        public uint LocalScopeId;
        public uint LocalPort;
        public fixed byte RemoteAddr[16];
        public uint RemoteScopeId;
        public uint RemotePort;
        public int State;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TcpEstatsDataRwV0
    {
        public byte EnableCollection;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TcpEstatsDataRodV0
    {
        public ulong DataBytesOut;
        public ulong DataSegsOut;
        public ulong DataBytesIn;
        public ulong DataSegsIn;
        public ulong SegsOut;
        public ulong SegsIn;
        public uint SoftErrors;
        public uint SoftErrorReason;
        public uint SndUna;
        public uint SndNxt;
        public uint SndMax;
        public ulong ThruBytesAcked;
        public uint RcvNxt;
        public ulong ThruBytesReceived;
    }
}
